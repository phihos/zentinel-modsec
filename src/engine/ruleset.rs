//! Compiled ruleset for efficient rule matching.

use crate::actions::{
    execute_actions_without_metadata, rule_metadata, ActionResult, DisruptiveOutcome, RuleMetadata,
};
use crate::error::{Error, Result};
use crate::operators::schema::SchemaOperator;
use crate::operators::{
    compile_operator, compile_with_dataset, literal_braces, DetectXssUnreportedOperator,
    DetectXssWholeNamespaceNamesOperator, NoMatchOperator, Operator, PmOperator, RegexOptions,
    ValidateByteRangeValueOperator, WholeIntegerOperator, WithinSubstringOperator,
};
use crate::parser::{
    Action, DataAction, Directive, FlowAction, MetadataAction, OperatorName, OperatorSpec, Parser,
    RuleEngineMode as ParserRuleEngineMode, RuleIdSelector, Selection, UpdateTargetById,
    UpdateTargetByTag, VariableName, VariableSpec, XmlTarget,
};
use crate::transformations::TransformationPipeline;

use super::body::{BodyConfig, BodyLimitAction};
use super::diagnostics::{Diagnostics, LoadDiagnostic};
use super::operand_macro;
use super::phase::Phase;
use super::plan::RulePlan;
use super::rule_edits::apply_rule_edits;
use super::transaction::InitialState;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;

mod multiphase;
pub(super) use multiphase::split_target;
use multiphase::SourceOrder;

/// A parsed SecRule ready for execution.
#[derive(Clone)]
pub struct CompiledRule {
    /// Rule ID.
    pub id: Option<String>,
    /// Rule phase.
    pub phase: Phase,
    /// Variable specifications.
    pub variables: Vec<VariableSpec>,
    /// Compiled operator.
    pub operator: Arc<dyn Operator>,
    /// Original operator specification (retained for runtime macro expansion).
    pub operator_spec: OperatorSpec,
    /// Whether operator is negated.
    pub operator_negated: bool,
    /// Whether a numeric operator's argument holds a macro the engine cannot
    /// resolve. `operator` then never matches and the argument is not
    /// expanded. Decided at load time, so evaluation only tests this flag.
    pub operand_unresolvable: bool,
    /// Whether the operator argument holds a `%{...}` macro to expand at each
    /// evaluation. Decided at load time, as the argument can be long.
    pub operand_has_macro: bool,
    /// Transformation pipeline.
    pub transformations: TransformationPipeline,
    /// Actions to execute on match.
    pub actions: Vec<Action>,
    /// The `tag:` values among `actions`, in the order they were written.
    /// Collected at load time: once a `ctl:ruleRemoveTargetByTag` has fired,
    /// every rule evaluated after it is asked for its tags.
    pub tags: Vec<String>,
    /// Whether the operator runs at every stage of the transformation
    /// pipeline (`multiMatch`), not only on the transformed value. Collected
    /// at load time with the tags.
    pub multi_match: bool,
    /// Where a match of this rule resumes when its last flow action is
    /// `skipAfter`: the marker's position in the rule's phase, or `None` for a
    /// marker that does not exist. Resolved once every marker is known, so a
    /// jump does not look the name up. In a multiphase ruleset it is the
    /// next marker of that name after the rule, and `None` when the phase
    /// has none.
    pub skip_after_index: Option<usize>,
    /// What a match does: `actions` as `execute_actions_without_metadata`
    /// reads them. Worked out at load time, as the actions are fixed by then,
    /// so a match copies neither its `setvar`s nor its `ctl:`s.
    pub on_match: ActionResult,
    /// What a match reports: `actions` as `rule_metadata` reads them, its
    /// `msg` and `logdata` with their macros unexpanded, which a match
    /// expands. Worked out at load time, so a match that logs nothing and
    /// does not intervene reads no metadata at all.
    pub metadata: RuleMetadata,
    /// Whether this rule is part of a chain.
    pub is_chain: bool,
    /// Index of next rule in chain (if any).
    pub chain_next: Option<usize>,
}

impl CompiledRule {
    /// The rule's `tag:` values, in the order they were written.
    pub fn tags(&self) -> impl Iterator<Item = &str> + Clone {
        self.tags.iter().map(String::as_str)
    }
}

impl std::fmt::Debug for CompiledRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRule")
            .field("id", &self.id)
            .field("phase", &self.phase)
            .field("variables", &self.variables)
            .field("operator_negated", &self.operator_negated)
            .field("is_chain", &self.is_chain)
            .finish()
    }
}

/// Rules grouped by phase for efficient processing.
pub struct Rules {
    /// Rules organized by phase.
    by_phase: HashMap<Phase, Vec<CompiledRule>>,
    /// Markers for skipAfter, as the index the marker occupies in *each*
    /// phase's rule list. A marker separates rules in every phase, not only in
    /// the phase of the rules written around it, so a phase-2 `skipAfter` must
    /// be able to resume at the phase-2 position of the same marker. A name
    /// holds its declarations in the order they were written.
    markers: HashMap<String, Vec<MarkerPositions>>,
    /// The name of every marker, in the order they were declared.
    marker_order: Vec<Box<str>>,
}

/// The index a marker occupies in each phase's rule list, by phase number.
type MarkerPositions = [usize; Phase::ALL.len()];

/// A marker as the rules of one phase pass it.
pub(super) struct Marker {
    /// The rule of the phase it stands before, or the number of rules for a
    /// marker behind the last of them.
    pub(super) position: usize,
    pub(super) name: Box<str>,
}

/// Where `phase` stands in a [`MarkerPositions`].
fn phase_slot(phase: Phase) -> usize {
    usize::from(phase.number()) - 1
}

impl Rules {
    /// Create empty rules.
    pub fn new() -> Self {
        Self {
            by_phase: HashMap::new(),
            markers: HashMap::new(),
            marker_order: Vec::new(),
        }
    }

    /// Add a rule to a specific phase.
    ///
    /// Returns its position in the phase.
    pub fn add(&mut self, phase: Phase, rule: CompiledRule) -> usize {
        let rules = self.by_phase.entry(phase).or_default();
        rules.push(rule);
        rules.len() - 1
    }

    /// Add a rule that continues the chain `pending`, if there is one, and
    /// may start or extend a chain itself. Returns its position in the phase.
    fn add_link(
        &mut self,
        phase: Phase,
        rule: CompiledRule,
        pending: &mut Option<(Phase, usize)>,
    ) -> usize {
        let is_chain = rule.is_chain;
        let rules = self.by_phase.entry(phase).or_default();
        let idx = rules.len();
        rules.push(rule);
        if let Some((chain_phase, chain_idx)) = pending.take() {
            if chain_phase == phase {
                if let Some(previous) = rules.get_mut(chain_idx) {
                    previous.chain_next = Some(idx);
                }
            }
        }
        if is_chain {
            *pending = Some((phase, idx));
        }
        idx
    }

    /// Record a marker at the current end of every phase's rule list.
    pub fn add_marker(&mut self, name: String) {
        let positions = Phase::ALL.map(|phase| self.by_phase.get(&phase).map_or(0, |v| v.len()));
        self.marker_order.push(name.as_str().into());
        self.markers.entry(name).or_default().push(positions);
    }

    /// The markers of each phase, in the order they were declared, which is
    /// the order of their positions.
    fn markers_by_phase(&self) -> [Vec<Marker>; Phase::ALL.len()] {
        let mut by_phase = Phase::ALL.map(|_| Vec::with_capacity(self.marker_order.len()));
        // How many declarations of each name were seen.
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for name in &self.marker_order {
            let nth = seen.entry(name).or_default();
            let positions = self.markers.get(&**name).and_then(|all| all.get(*nth));
            *nth += 1;
            for (markers, position) in by_phase.iter_mut().zip(positions.into_iter().flatten()) {
                markers.push(Marker {
                    position: *position,
                    name: name.clone(),
                });
            }
        }
        by_phase
    }

    /// Get rules for a phase.
    pub fn for_phase(&self, phase: Phase) -> &[CompiledRule] {
        self.by_phase
            .get(&phase)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Get a marker's position within one phase. A name declared more than
    /// once answers for its last declaration.
    pub fn marker(&self, name: &str, phase: Phase) -> Option<usize> {
        let positions = self.markers.get(name)?.last()?;
        Some(positions[phase_slot(phase)])
    }

    /// The position within one phase of the first marker declared as `name`.
    fn first_marker(&self, name: &str, phase: Phase) -> Option<usize> {
        let positions = self.markers.get(name)?.first()?;
        Some(positions[phase_slot(phase)])
    }

    /// Get total rule count.
    pub fn count(&self) -> usize {
        self.by_phase.values().map(|v| v.len()).sum()
    }

    /// Set every rule's [`CompiledRule::skip_after_index`] from the markers
    /// recorded so far.
    ///
    /// Called once the whole ruleset is compiled: a marker is declared after
    /// the rules that jump to it, and a name declared twice resolves to its
    /// last declaration, as [`marker`](Self::marker) answers at request time.
    ///
    /// With `forward_only`, as Coraza resolves a jump, a rule resumes at the
    /// next marker of that name declared after it.
    fn resolve_skip_targets(&mut self, forward_only: bool) {
        let Self {
            by_phase, markers, ..
        } = self;
        for (phase, rules) in by_phase {
            let slot = phase_slot(*phase);
            for (index, rule) in rules.iter_mut().enumerate() {
                let declared = skip_after_marker(&rule.actions).and_then(|name| markers.get(name));
                rule.skip_after_index = declared.and_then(|declared| {
                    if forward_only {
                        // A marker declared before the rule sits at its
                        // position or before it.
                        let mut positions = declared.iter().map(|positions| positions[slot]);
                        positions.find(|position| *position > index)
                    } else {
                        declared.last().map(|positions| positions[slot])
                    }
                });
            }
        }
    }
}

impl Default for Rules {
    fn default() -> Self {
        Self::new()
    }
}

/// A fully compiled ruleset ready for transaction processing.
pub struct CompiledRuleset {
    /// Compiled rules.
    rules: Rules,
    /// How many rules were declared. A multiphase ruleset holds a rule once
    /// for every phase it is evaluated in.
    rule_count: usize,
    /// Rule engine mode.
    engine_mode: RuleEngineMode,
    /// What the leading rules of phase 1 leave behind in every transaction,
    /// when they read nothing of the request.
    initial_state: Option<InitialState>,
    /// A plan for every rule, by phase and position.
    plans: HashMap<Phase, Vec<RulePlan>>,
    /// The behaviors the caller selected when compiling.
    options: CompileOptions,
    /// The body policy the configuration asks for.
    body_config: BodyConfig,
    /// What the configuration asks for that the engine does not do.
    diagnostics: Vec<LoadDiagnostic>,
    /// The markers of each phase, where a marker the rules pass counts as a
    /// match (`CompileOptions::unknown_matched_var`), and none otherwise.
    passed_markers: [Vec<Marker>; Phase::ALL.len()],
}

/// Behaviors a connector can select when it compiles a ruleset.
///
/// The default follows ModSecurity v3. Each flag switches one group of rules
/// to what Coraza does where the two engines differ, for a connector that
/// has to answer as a Coraza deployment would.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompileOptions {
    /// Evaluate a rule's targets in the first phase their source is available.
    pub multiphase: bool,
    /// Compile `@rx` patterns with MULTILINE as well, as libmodsecurity's
    /// PCRE flags and a default Coraza build do: `^` and `$` also match at
    /// the line feeds within a value (`m`). `.` matches a line feed either
    /// way (`s`). A pattern can still switch each off (`(?-m)`, `(?-s)`).
    /// Without this option `^` and `$` anchor to the whole value unless the
    /// pattern enables `m`, which is also what a Coraza built without
    /// multiline matching does.
    pub regex_dotall_multiline: bool,
    /// Treat macro-like text in an `@rx` operand as part of the regex, as
    /// Coraza does: `%{tx.x}` is not expanded, and a `{` that does not open
    /// a counted repetition is a literal brace.
    pub literal_regex_arguments: bool,
    /// Validate rule defaults and expose normalized request URIs as Coraza
    /// does, apply `SecRuleUpdateActionById`, let a `SecRuleRemoveBy*` remove
    /// only the rules declared before it, and answer the status Coraza would
    /// for `status:0`, `redirect` and `drop`. The `ctl` of a chain link runs
    /// as the link matches, whether or not the chain completes.
    /// A rule removed for the transaction is not counted by `skip`.
    /// A macro that names a member its collection does not hold
    /// (`%{tx.missing}`, `%{ARGS.absent}`) expands to the text between its
    /// braces, not to nothing. A macro of a collection named alone
    /// (`%{ARGS}`) is its member with the empty key, and a member of a
    /// collection of names (`%{ARGS_NAMES.id}`) is the value of that member.
    /// A rule that intervenes in the logging phase replaces the answer of
    /// the transaction and the phase goes on, and an `allow` does nothing
    /// while the engine only detects.
    pub coraza_rule_semantics: bool,
    /// Fail the load for a `@validateSchema` argument that is not a JSON
    /// Schema file, instead of keeping the rule as one that never matches.
    pub json_schema_only: bool,
    /// Compare the argument keys a regex selects (`ARGS:/^user/`,
    /// `ARGS_NAMES:/^user/`) case-sensitively. The keys of any other
    /// collection are compared without regard to case either way.
    pub case_sensitive_key_regex: bool,
    /// Have `@detectXSS` take an attribute for a namespace vector only when
    /// its whole name is `xmlns` or `xlink`, not when it starts with either
    /// (`xmlns:meta`).
    pub whole_xss_namespace_names: bool,
    /// Handle target exclusions as Coraza does: a `ctl:ruleRemoveTargetById`
    /// or `ctl:ruleRemoveTargetByTag` naming a chain also takes the target
    /// from the links of the chain and may select keys with a regular
    /// expression, and a `SecRuleUpdateTargetById` or
    /// `SecRuleUpdateTargetByTag` whose regular expression does not compile
    /// fails the load.
    pub coraza_target_exclusions: bool,
    /// Expose a parsed request body as Coraza does: the text and attributes
    /// of an XML body, namespace declarations included, through `XML:` only
    /// and not as arguments, and `REQUEST_BODY` empty with
    /// `REQUEST_BODY_LENGTH` 0 once the XML, JSON or multipart processor has
    /// read the body. An array of a JSON body that is not empty has its
    /// length as an argument under its own path, after its members
    /// (`json.tags` = 2 after `json.tags.0` and `json.tags.1`), and a JSON
    /// body that is one scalar is read as an array of it (`json.0`). An XML
    /// attribute may be written as Go's `encoding/xml` accepts it when it is
    /// not strict: with a value of name characters without quotes
    /// (`<a x=1>`), without a value, or twice. By default each is a request
    /// body error, as it is for libxml2.
    pub coraza_body_variables: bool,
    /// Extract from a multipart body what Coraza does: `FILES` and
    /// `FILES_NAMES` without keys, `FILES_SIZES` keyed by filename,
    /// `FILES_COMBINED_SIZE` including form fields, part header names in
    /// canonical capitalization and quoted-printable content decoded.
    pub coraza_multipart: bool,
    /// Leave bodies uninspected unless the configuration turns body access
    /// on, bound them by Coraza's default limits, inspect a response body
    /// only for a configured media type and only in its own phase, and let a
    /// `SecResponseBodyMimeType` replace the types configured before it.
    ///
    /// A body of exactly its limit has reached it, and a rejected request
    /// body answers 413, a response body 500. Each phase runs once and a
    /// body phase only after its headers; a body phase runs as soon as its
    /// body is cut at the limit, and body bytes that arrive ahead of the
    /// headers are kept provisionally, until the header rules have settled
    /// the policy for them.
    ///
    /// A request body is inspected only by a body processor that was
    /// selected for it: no body is read as a form because nothing else fits,
    /// and `REQUEST_BODY` holds the body only after the URLENCODED or RAW
    /// processor, which `ctl:forceRequestBodyVariable=On` selects for a body
    /// without one. `REQBODY_PROCESSOR` has a value while none is selected,
    /// the empty one, so that a rule can ask for a request without a
    /// processor (`REQBODY_PROCESSOR "!@rx URLENCODED|..."`, CRS 901340).
    pub coraza_body_policy: bool,
    /// Keep `ctl:auditEngine` and `ctl:auditLogParts` for the embedding
    /// application, which writes the audit log
    /// ([`Transaction::audit_engine_override`],
    /// [`Transaction::audit_log_parts`]), instead of reporting them at load
    /// as directives that have no effect.
    ///
    /// [`Transaction::audit_engine_override`]: super::Transaction::audit_engine_override
    /// [`Transaction::audit_log_parts`]: super::Transaction::audit_log_parts
    pub audit_controls: bool,
    /// Have `@within` match a value the argument contains anywhere, as one
    /// string (`en,bl` within `green,blue`), not only a value that is one
    /// of its whitespace-separated words.
    pub substring_within: bool,
    /// Have the numeric operators (`@eq`, `@gt`, `@ge`, `@lt`, `@le`) read
    /// an argument or a value as an integer only when all of it is one, as
    /// Go's `strconv.Atoi` does: `7abc` and ` 7` are 0, where ModSecurity
    /// reads the digits an operand starts with.
    pub whole_integer_operands: bool,
    /// Have `setvar` arithmetic wrap round at the ends of the signed 64-bit
    /// range, as Go's does, where it saturates by default.
    pub wrapping_setvar: bool,
    /// Have `@pm`, `@pmFromFile` and `@pmf` report what they found as Coraza
    /// does: the text of the value, in its own case, of the longest phrase
    /// at the leftmost position that matches, and as captures up to nine
    /// further matches (`TX:1`..`TX:9`), each the longest phrase from a
    /// later position, which may lie within the match before it. By default
    /// a match reports the phrase as the rule wrote it, of the first match
    /// that ends, and no captures. Which values match is the same.
    pub phrase_match_reports_input: bool,
    /// Have `@validateByteRange` answer as Coraza does: a match reports the
    /// value, where it otherwise reports the first byte out of range
    /// (`invalid byte: 255`), and without an argument the operator matches
    /// every value, the empty one included, where it otherwise matches
    /// every value but the empty one.
    pub coraza_validation_operators: bool,
    /// Have `@detectXSS` report no text for a match (an empty `TX:0` and
    /// matched portion), as Coraza does, where it otherwise reports the
    /// value, as ModSecurity does.
    pub xss_match_reports_nothing: bool,
    /// Match `@rx` as Coraza's RE2 does, where it otherwise matches as PCRE
    /// without UTF does. Both run over the bytes of a value.
    ///
    /// - A pattern whose byte escapes (`\xHH`, `\x{HH}`), decoded, are not
    ///   UTF-8 names bytes, as every pattern does by default, but is
    ///   compiled without the `s` and `m` flags, so its `.` stops at a line
    ///   feed.
    /// - Any other pattern names characters: `.` and a class match a whole
    ///   character (`^.$` matches `é`), `\w`, `\d`, `\s` and case folding
    ///   follow Unicode, and `\xe9` is the character U+00E9, where by
    ///   default each is a byte or ASCII.
    /// - `\b` and `\B` stay the ASCII word boundaries (`\bcaf\b` matches
    ///   `café`).
    ///
    /// A pattern expanded from a macro at each evaluation is compiled as
    /// without this option.
    pub byte_regex: bool,
    /// Transform as Coraza does
    /// ([`create_coraza_transformation`](crate::transformations::create_coraza_transformation)
    /// lists every difference): `urlDecodeUni` maps a `%uHHHH` escape to
    /// one byte through Coraza's best-fit table, `base64Decode` and
    /// `base64DecodeExt` keep what decodes up to the first padding or
    /// foreign character, `cssDecode` writes an escape as UTF-8, `jsDecode`
    /// reads `\u{...}` and keeps the low byte of a code point, `md5`,
    /// `sha1` and `sha256` give the digest as bytes, `compressWhitespace`
    /// takes the whitespace of Latin-1 only, and `normalizePath` cleans a
    /// path as Go does.
    pub coraza_transformations: bool,
    /// Report a request or response header under the name it was received
    /// with (`REQUEST_HEADERS:User-Agent`) in `MATCHED_VAR_NAME`, in match
    /// data and as the value of `REQUEST_HEADERS_NAMES`, where the default
    /// reports the name in lower case, or as the rule's target wrote it.
    /// A header is found whatever case a rule names it in either way.
    pub received_header_names: bool,
    /// Find an argument or a cookie whatever case a rule names it in
    /// (`ARGS:id` selects `ID`), as headers are found, and report it under
    /// the name it was received with. The request stores them under their
    /// names in lower case: a regular expression selects by that key, and
    /// `ARGS_NAMES:id` and its two halves by the key exactly as written.
    ///
    /// A count is named as Coraza names it: the target without its
    /// ampersand, a regular expression between slashes
    /// (`REQUEST_COOKIES:/^sid/`), and the selection in lower case unless
    /// it selects arguments.
    pub caseless_member_keys: bool,
    /// Scope `MATCHED_VARS` and `MATCHED_VARS_NAMES` to the logical rule, as
    /// Coraza does: a link of a chain reads the matches of every link before
    /// it, not of the last one alone, and a rule or a chain begins with
    /// none, where it otherwise reads the matches of the rule before it.
    /// `MATCHED_VAR` and `MATCHED_VAR_NAME` are the match made last either
    /// way.
    pub chain_scoped_matched_vars: bool,
    /// Have a `multiMatch` rule match at every stage of its transformations
    /// whose value the operator matches, as Coraza does: the value as it
    /// came and after each transformation that changed it. Each is a match
    /// of its own, for which `capture` and `setvar` run and which
    /// `MATCHED_VARS` holds. Otherwise the first such stage is the one
    /// match of the value.
    pub multi_match_every_stage: bool,
    /// Have a match that has no variable give `MATCHED_VAR` and
    /// `MATCHED_VAR_NAME` their values, as Coraza does, which runs a
    /// `SecAction` and a `SecMarker` as rules that match without reading
    /// anything: after a `SecAction` and after a `SecMarker` the rules pass,
    /// `MATCHED_VAR` is empty and `MATCHED_VAR_NAME` is `UNKNOWN`, until the
    /// next match of a variable. A marker a `skipAfter` jumps to, or over,
    /// is not passed. Both variables also have a value before any match,
    /// the empty one. By default, as in ModSecurity v3, they are absent
    /// until a rule matches a variable and are those of the variable
    /// matched last from then on.
    pub unknown_matched_var: bool,
}

impl CompileOptions {
    /// Every Coraza behavior this engine can select. `@rx` patterns keep
    /// the default flags, `s` without `m`: those of a Coraza built without
    /// multiline matching.
    pub const CORAZA: Self = Self {
        multiphase: true,
        regex_dotall_multiline: false,
        literal_regex_arguments: true,
        coraza_rule_semantics: true,
        json_schema_only: true,
        case_sensitive_key_regex: true,
        whole_xss_namespace_names: true,
        coraza_target_exclusions: true,
        coraza_body_variables: true,
        coraza_multipart: true,
        coraza_body_policy: true,
        audit_controls: true,
        substring_within: true,
        whole_integer_operands: true,
        wrapping_setvar: true,
        phrase_match_reports_input: true,
        coraza_validation_operators: true,
        xss_match_reports_nothing: true,
        byte_regex: true,
        coraza_transformations: true,
        received_header_names: true,
        caseless_member_keys: true,
        chain_scoped_matched_vars: true,
        multi_match_every_stage: true,
        unknown_matched_var: true,
    };

    /// The operator these options have in place of the one `name` and
    /// `argument` compile to, if they select another.
    ///
    /// An argument the selected operator rejects selects none: the operator
    /// compiled in its place rejects it too, and reports why.
    pub(super) fn operator(self, name: OperatorName, argument: &str) -> Option<Arc<dyn Operator>> {
        match name {
            OperatorName::Within if self.substring_within => {
                Some(Arc::new(WithinSubstringOperator::new(argument)))
            }
            OperatorName::Pm if self.phrase_match_reports_input => {
                let phrases = argument.split_whitespace();
                Some(Arc::new(PmOperator::reporting_input(phrases).ok()?))
            }
            OperatorName::PmFromFile | OperatorName::Pmf if self.phrase_match_reports_input => {
                let operator = PmOperator::from_file_reporting_input(argument).ok()?;
                Some(Arc::new(operator))
            }
            OperatorName::ValidateByteRange if self.coraza_validation_operators => {
                let operator = ValidateByteRangeValueOperator::try_new(argument).ok()?;
                Some(Arc::new(operator))
            }
            OperatorName::DetectXss => {
                match (
                    self.xss_match_reports_nothing,
                    self.whole_xss_namespace_names,
                ) {
                    (true, true) => Some(Arc::new(DetectXssUnreportedOperator::<true>)),
                    (true, false) => Some(Arc::new(DetectXssUnreportedOperator::<false>)),
                    (false, true) => Some(Arc::new(DetectXssWholeNamespaceNamesOperator)),
                    (false, false) => None,
                }
            }
            _ if self.whole_integer_operands => {
                let operator = WholeIntegerOperator::new(name, argument.as_bytes())?;
                Some(Arc::new(operator))
            }
            _ => None,
        }
    }

    /// The pipeline of the transformations these options select for the
    /// names.
    fn transformations(self, names: &[String]) -> Result<TransformationPipeline> {
        if self.coraza_transformations {
            TransformationPipeline::coraza(names)
        } else {
            TransformationPipeline::from_names(names)
        }
    }
}

/// Rule engine operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleEngineMode {
    /// Rules are enabled and will block.
    #[default]
    On,
    /// Rules are enabled but will only detect.
    DetectionOnly,
    /// Rules are disabled.
    Off,
}

impl CompiledRuleset {
    /// Create an empty ruleset.
    pub fn new() -> Self {
        Self {
            rules: Rules::new(),
            rule_count: 0,
            engine_mode: RuleEngineMode::default(),
            initial_state: None,
            plans: HashMap::new(),
            options: CompileOptions::default(),
            body_config: BodyConfig::default(),
            diagnostics: Vec::new(),
            passed_markers: Default::default(),
        }
    }

    /// A ruleset without rules that selects `options`.
    pub(super) fn empty(options: CompileOptions) -> Self {
        Self {
            options,
            ..Self::new()
        }
    }

    /// The behaviors this ruleset was compiled with.
    pub fn options(&self) -> CompileOptions {
        self.options
    }

    /// The body policy the configuration asks for.
    pub fn body_config(&self) -> &BodyConfig {
        &self.body_config
    }

    /// The features the configuration uses that the engine accepts and does
    /// not honour, each with the rules that use it.
    ///
    /// The compiler warns about some of them and loads the ruleset all the
    /// same. An application that must not run a ruleset it cannot honour
    /// reads them here.
    pub fn diagnostics(&self) -> &[LoadDiagnostic] {
        &self.diagnostics
    }

    /// Load and compile rules from a file.
    pub fn from_file(path: &str) -> Result<Self> {
        let mut parser = Parser::new();
        parser.parse_file(std::path::Path::new(path))?;
        Self::compile(parser.into_directives())
    }

    /// Load and compile rules from a string.
    pub fn from_string(rules: &str) -> Result<Self> {
        let mut parser = Parser::new();
        parser.parse(rules)?;
        Self::compile(parser.into_directives())
    }

    /// Compile parsed directives into a ruleset.
    pub fn compile(directives: Vec<Directive>) -> Result<Self> {
        Self::compile_with_options(directives, CompileOptions::default())
    }

    /// Compile parsed directives with the behaviors `options` selects.
    pub fn compile_with_options(
        mut directives: Vec<Directive>,
        options: CompileOptions,
    ) -> Result<Self> {
        let mut ruleset = Self::new();
        ruleset.options = options;
        if options.coraza_body_policy {
            ruleset.body_config = BodyConfig::coraza();
        }
        if options.coraza_rule_semantics {
            validate_coraza_defaults(&directives)?;
            // Removals and action updates edit the rules declared before
            // them; nothing is left of either for the passes below.
            apply_rule_edits(&mut directives)?;
        }
        let mut pending_chain: Option<(Phase, usize)> = None;
        let mut order = options.multiphase.then(SourceOrder::default);
        let mut diagnostics = Diagnostics::default();

        // Static removals and SecRuleUpdateTargetById are applied against the
        // whole ruleset, wherever they are declared (like ModSecurity, which
        // consults them when a rule is evaluated). Removals are resolved up
        // front so removed rules are never compiled; target updates are
        // applied after the compile loop.
        let excluded = excluded_rules(&directives);

        // Report ctl: directives this engine cannot honour, once, at load time.
        //
        // This is a warning rather than an error on purpose: CRS ships
        // ctl:requestBodyProcessor=JSON and ctl:auditLogParts, so rejecting
        // them would make CRS unloadable. But an operator has to be told at
        // startup, because the alternative -- finding out from a rule that
        // never fired -- is the failure this reporting exists to prevent.
        report_unsupported_controls(&directives, &excluded, options, &mut diagnostics);

        // Likewise for setvar into a collection other than TX. The setvar is
        // taken out of the rule here, so nothing is left to check per request.
        skip_unsupported_setvars(&mut directives, &excluded, options, &mut diagnostics);

        let mut target_updates: Vec<TargetUpdate> = Vec::new();
        let mut unresolvable_operands: BTreeMap<String, usize> = BTreeMap::new();
        // A dataset operator reads the records declared before it.
        let mut datasets: HashMap<String, Vec<String>> = HashMap::new();

        diagnostics.restart();
        for (directive, excluded) in directives.into_iter().zip(excluded) {
            if excluded {
                continue;
            }
            diagnostics.enter(&directive, false, options.coraza_rule_semantics);
            match directive {
                Directive::SecRuleEngine(mode) => {
                    ruleset.engine_mode = match mode {
                        ParserRuleEngineMode::On => RuleEngineMode::On,
                        ParserRuleEngineMode::Off => RuleEngineMode::Off,
                        ParserRuleEngineMode::DetectionOnly => RuleEngineMode::DetectionOnly,
                    };
                }
                Directive::SecRule(mut rule) => {
                    if options.case_sensitive_key_regex {
                        rule.variables
                            .iter_mut()
                            .for_each(VariableSpec::match_key_case);
                    }
                    if options.caseless_member_keys {
                        rule.variables
                            .iter_mut()
                            .for_each(VariableSpec::fold_excluded_keys);
                    }
                    // A chained rule inherits the phase of its chain starter.
                    // ModSecurity does not allow a `phase` action on
                    // continuation rules, so deriving it from the rule's own
                    // actions would drop every continuation into the default
                    // phase and split the chain across two phases.
                    let phase = match pending_chain {
                        Some((chain_phase, _)) => chain_phase,
                        None => extract_phase(&rule.actions),
                    };
                    let id = extract_id(&rule.actions);
                    let is_chain = has_chain(&rule.actions);

                    let transformations = extract_transformations(&rule.actions, options)?;

                    report_unimplemented_variables(&rule.variables, &id);
                    report_invalid_key_regexes(&rule.variables, &id);
                    diagnostics.variables(&rule.variables);
                    diagnostics.actions(&rule.actions);

                    let operator_spec = rule.operator.clone();
                    let literal_regex =
                        options.literal_regex_arguments && rule.operator.name == OperatorName::Rx;
                    let operand_has_macro = !literal_regex && operand_has_macro(&rule.operator);
                    let operand_unresolvable = note_unresolvable_operand(
                        &rule.operator,
                        &mut unresolvable_operands,
                        &mut diagnostics,
                    );
                    diagnostics.operator(
                        &rule.operator,
                        is_placeholder(&rule.operator, options),
                        operand_has_macro && !operand_unresolvable,
                    );
                    let (operator, operator_negated) = if operand_unresolvable {
                        // Negation is kept: before numeric operators read an
                        // empty argument as 0 this operand was never compared,
                        // so `!@gt %{env.x}` matched, and it still does.
                        let never: Arc<dyn Operator> = Arc::new(NoMatchOperator);
                        (never, rule.operator.negated)
                    } else if operand_has_macro {
                        // The argument is expanded and compiled again for
                        // every evaluation, so what it compiles to here is
                        // never used. As written (`@rx %{tx.x}`) it is often
                        // not a valid pattern; reporting that, or dropping the
                        // negation as an invalid fixed pattern does below,
                        // would turn `!@rx %{...}` into `@rx %{...}`.
                        let placeholder = compile_operator(&rule.operator).or_else(|_| {
                            compile_operator(&OperatorSpec {
                                negated: false,
                                name: OperatorName::NoMatch,
                                argument: String::new(),
                            })
                        })?;
                        (placeholder, rule.operator.negated)
                    } else if let Some(operator) =
                        options.operator(rule.operator.name, &rule.operator.argument)
                    {
                        (operator, rule.operator.negated)
                    } else {
                        compile_operator_reporting(
                            &rule.operator,
                            &id,
                            rule.location.file.as_deref(),
                            options,
                            &datasets,
                            &mut diagnostics,
                        )?
                    };

                    let compiled = CompiledRule {
                        id,
                        phase,
                        variables: rule.variables,
                        operator,
                        operator_negated,
                        operand_unresolvable,
                        operand_has_macro,
                        operator_spec,
                        transformations,
                        tags: extract_tags(&rule.actions),
                        multi_match: has_multi_match(&rule.actions),
                        skip_after_index: None,
                        on_match: on_match(&rule.actions, options),
                        metadata: rule_metadata(&rule.actions),
                        actions: rule.actions,
                        is_chain,
                        chain_next: None,
                    };

                    let index = ruleset.rules.add_link(phase, compiled, &mut pending_chain);
                    if let Some(order) = &mut order {
                        order.rule(phase, index, &ruleset.rules.for_phase(phase)[index]);
                    }
                }
                Directive::SecAction(sec_action) => {
                    // SecAction is like a rule that always matches. Coraza
                    // lets it start or continue a chain as well.
                    let links = options.coraza_rule_semantics;
                    let phase = match pending_chain {
                        Some((chain_phase, _)) if links => chain_phase,
                        _ => extract_phase(&sec_action.actions),
                    };
                    let id = extract_id(&sec_action.actions);
                    let transformations = extract_transformations(&sec_action.actions, options)?;
                    diagnostics.actions(&sec_action.actions);

                    // Create a rule with unconditional match operator
                    let operator_spec = OperatorSpec {
                        negated: false,
                        name: OperatorName::UnconditionalMatch,
                        argument: String::new(),
                    };
                    let operator = compile_operator(&operator_spec)?;

                    let compiled = CompiledRule {
                        id,
                        phase,
                        variables: vec![],
                        operator,
                        operator_negated: false,
                        operand_unresolvable: false,
                        operand_has_macro: operand_has_macro(&operator_spec),
                        operator_spec,
                        transformations,
                        tags: extract_tags(&sec_action.actions),
                        multi_match: has_multi_match(&sec_action.actions),
                        skip_after_index: None,
                        on_match: on_match(&sec_action.actions, options),
                        metadata: rule_metadata(&sec_action.actions),
                        is_chain: links && has_chain(&sec_action.actions),
                        actions: sec_action.actions,
                        chain_next: None,
                    };

                    let index = if links {
                        ruleset.rules.add_link(phase, compiled, &mut pending_chain)
                    } else {
                        ruleset.rules.add(phase, compiled)
                    };
                    if let Some(order) = &mut order {
                        order.rule(phase, index, &ruleset.rules.for_phase(phase)[index]);
                    }
                }
                Directive::SecRuleUpdateTargetById(update) => {
                    // Applied after every rule is compiled: the directive may
                    // appear before or after the rule it targets, and CRS
                    // exclusion files are conventionally included last.
                    target_updates.push(TargetUpdate::ById(update));
                }
                Directive::SecRuleUpdateTargetByTag(update) => {
                    // Kept in one list with the updates by ID: a later
                    // directive may replace a target an earlier one added.
                    target_updates.push(TargetUpdate::ByTag(update));
                }
                Directive::SecRuleUpdateActionById(update) => {
                    tracing::warn!(
                        location = %update.location,
                        "SecRuleUpdateActionById is applied only with Coraza rule semantics, skipping"
                    );
                    diagnostics.directive(
                        "SecRuleUpdateActionById",
                        "directive is applied only with Coraza rule semantics",
                    );
                }
                Directive::SecDataset(name, records) => {
                    // Rules already compiled keep the records they were bound to.
                    let replaced = datasets.insert(name.clone(), records);
                    if replaced.is_some() {
                        tracing::warn!(dataset = %name, "overwriting named dataset");
                    }
                }
                Directive::SecMarker(marker) => {
                    if let Some(order) = &mut order {
                        // Coraza appends SecMarker as a rule of its own. A
                        // later SecRule can no longer attach to the chain
                        // before it.
                        pending_chain = None;
                        order.marker(marker.name.clone());
                    }
                    ruleset.rules.add_marker(marker.name);
                }
                Directive::SecRequestBodyAccess(value) => {
                    ruleset.body_config.request_access = value;
                }
                Directive::SecResponseBodyAccess(value) => {
                    ruleset.body_config.response_access = value;
                }
                Directive::SecArgumentsLimit(value) => ruleset.body_config.argument_limit = value,
                Directive::SecRequestBodyJsonDepthLimit(value) => {
                    ruleset.body_config.request_json_depth_limit = value;
                }
                Directive::SecResponseBodyJsonDepthLimit(value) => {
                    ruleset.body_config.response_json_depth_limit = value;
                }
                Directive::SecRequestBodyInMemoryLimit(value) => {
                    ruleset.body_config.request_in_memory_limit = Some(value);
                }
                Directive::SecRequestBodyLimit(value) => ruleset.body_config.request_limit = value,
                Directive::SecResponseBodyLimit(value) => {
                    ruleset.body_config.response_limit = value;
                }
                Directive::SecRequestBodyLimitAction(value) => {
                    ruleset.body_config.request_limit_action = value;
                }
                Directive::SecResponseBodyLimitAction(value) => {
                    ruleset.body_config.response_limit_action = value;
                }
                Directive::SecUploadDir(dir) => {
                    if !dir.is_dir() {
                        return Err(Error::Config {
                            message: format!("SecUploadDir {} is not a directory", dir.display()),
                        });
                    }
                    ruleset.body_config.upload_dir = Some(dir);
                }
                Directive::SecResponseBodyMimeType(mut types) => {
                    // ModSecurity adds to the configured types.
                    if options.coraza_body_policy {
                        ruleset.body_config.response_mime_types = types;
                    } else {
                        ruleset.body_config.response_mime_types.append(&mut types);
                    }
                }
                Directive::SecResponseBodyMimeTypesClear => {
                    ruleset.body_config.response_mime_types.clear();
                }
                Directive::Unknown(name) => diagnostics.unknown_directive(&name),
                _ => {
                    // Other directives (SecDefaultAction, etc.) handled elsewhere
                }
            }
        }

        ruleset.body_config.validate()?;
        if ruleset.engine_mode == RuleEngineMode::DetectionOnly {
            // An engine that only detects does not reject a body either.
            ruleset.body_config.request_limit_action = BodyLimitAction::ProcessPartial;
            ruleset.body_config.response_limit_action = BodyLimitAction::ProcessPartial;
        }
        apply_target_updates(&mut ruleset, &target_updates, options, &mut diagnostics)?;
        ruleset.rule_count = ruleset.rules.count();
        let repeated_chains = order.map(|order| order.build(&mut ruleset.rules));
        ruleset.rules.resolve_skip_targets(options.multiphase);
        report_unresolvable_operands(&unresolvable_operands);
        ruleset.diagnostics = diagnostics.finish();

        // The rules are final now. An engine that is off runs none of them.
        if options.unknown_matched_var {
            ruleset.passed_markers = ruleset.rules.markers_by_phase();
        }
        if ruleset.engine_mode != RuleEngineMode::Off {
            // A marker that counts as a match is left to the interpreter,
            // with the rules behind it.
            let leading = ruleset.rules.for_phase(Phase::RequestHeaders);
            let leading = match ruleset.markers_for_phase(Phase::RequestHeaders).first() {
                Some(marker) => &leading[..marker.position],
                None => leading,
            };
            ruleset.initial_state = InitialState::prepare(leading, options);
        }
        let shared_tx = ruleset.initial_state.as_ref().map(InitialState::tx);
        ruleset.plans = ruleset
            .rules
            .by_phase
            .iter()
            .map(|(phase, rules)| {
                let mut plans: Vec<RulePlan> = rules
                    .iter()
                    .map(|rule| RulePlan::prepare(rule, shared_tx))
                    .collect();
                if let Some(repeated) = &repeated_chains {
                    for (plan, repeated) in plans.iter_mut().zip(&repeated[phase_slot(*phase)]) {
                        plan.set_repeated_chain(*repeated);
                    }
                }
                if options.multi_match_every_stage {
                    for (plan, rule) in plans.iter_mut().zip(rules) {
                        plan.every_stage = rule.multi_match;
                    }
                }
                if options.chain_scoped_matched_vars {
                    // A rule the rule before does not chain to begins anew.
                    let mut link = false;
                    for (plan, rule) in plans.iter_mut().zip(rules) {
                        if !link {
                            plan.begin_without_matches(rule);
                        }
                        link = rule.is_chain;
                    }
                }
                if options.substring_within || options.coraza_rule_semantics {
                    // The list is one string, not the words it is read as,
                    // or the text of the macro when `TX` does not hold it.
                    plans.iter_mut().for_each(|plan| plan.within_tx_key = None);
                }
                (*phase, plans)
            })
            .collect();

        Ok(ruleset)
    }

    /// Get rules for a phase.
    pub fn rules_for_phase(&self, phase: Phase) -> &[CompiledRule] {
        self.rules.for_phase(phase)
    }

    /// The markers of a phase that count as a match when the rules pass
    /// them, in order.
    pub(super) fn markers_for_phase(&self, phase: Phase) -> &[Marker] {
        &self.passed_markers[phase_slot(phase)]
    }

    /// The plans of a phase's rules, by position.
    pub(super) fn plans_for_phase(&self, phase: Phase) -> &[RulePlan] {
        self.plans.get(&phase).map_or(&[], Vec::as_slice)
    }

    /// This ruleset with no plans, so that every rule resolves its targets
    /// from their parsed form.
    #[cfg(test)]
    pub(super) fn without_plans(mut self) -> Self {
        self.plans.clear();
        self
    }

    /// Get total rule count.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Get engine mode.
    pub fn engine_mode(&self) -> RuleEngineMode {
        self.engine_mode
    }

    /// Get a marker's position within one phase.
    pub fn marker(&self, name: &str, phase: Phase) -> Option<usize> {
        self.rules.marker(name, phase)
    }

    /// Where a phase resumes for a `skipAfter` an earlier phase could not
    /// complete: the position of the first marker declared as `name`.
    pub(super) fn first_marker(&self, name: &str, phase: Phase) -> Option<usize> {
        self.rules.first_marker(name, phase)
    }

    /// The state a transaction that starts with nothing takes over in place
    /// of running the leading rules of phase 1, if any were prepared.
    pub(super) fn initial_state(&self) -> Option<&InitialState> {
        self.initial_state.as_ref()
    }
}

impl Default for CompiledRuleset {
    fn default() -> Self {
        Self::new()
    }
}

/// The `tag:` values of a rule's actions, in order.
/// Whether the actions include `multiMatch`.
fn has_multi_match(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Flow(crate::parser::FlowAction::MultiMatch)))
}

fn extract_tags(actions: &[Action]) -> Vec<String> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Metadata(MetadataAction::Tag(tag)) => Some(tag.clone()),
            _ => None,
        })
        .collect()
}

/// The marker a match of these actions skips to, if any.
///
/// The last flow action of a rule decides what a match does next (see
/// `execute_actions_without_metadata`), so an earlier `skipAfter` followed by
/// `skip` or `chain` names no marker.
fn skip_after_marker(actions: &[Action]) -> Option<&str> {
    let last_flow = actions.iter().rev().find_map(|action| match action {
        Action::Flow(flow) => Some(flow),
        _ => None,
    })?;
    match last_flow {
        FlowAction::SkipAfter(marker) => Some(marker),
        _ => None,
    }
}

/// Extract phase from actions, defaulting to Phase 2.
fn extract_phase(actions: &[Action]) -> Phase {
    for action in actions {
        if let Action::Metadata(MetadataAction::Phase(p)) = action {
            return Phase::from_number(*p).unwrap_or(Phase::RequestBody);
        }
    }
    Phase::RequestBody // ModSecurity default
}

/// Mark the rules removed by `SecRuleRemoveById`, `SecRuleRemoveByTag` and
/// `SecRuleRemoveByMsg`, indexed like `directives`.
///
/// Like ModSecurity v3, which consults its exclusions whenever a rule is
/// evaluated, a removal applies to the whole ruleset wherever it is declared.
/// The selector is matched against the chain starter, and the continuation
/// rules are removed with it.
fn excluded_rules(directives: &[Directive]) -> Vec<bool> {
    let mut ids: Vec<&RuleIdSelector> = Vec::new();
    let mut tags = Vec::new();
    let mut msgs = Vec::new();
    for directive in directives {
        match directive {
            Directive::SecRuleRemoveById(selectors) => ids.extend(selectors),
            Directive::SecRuleRemoveByTag(tag) => tags.push(tag),
            Directive::SecRuleRemoveByMsg(msg) => msgs.push(msg),
            _ => {}
        }
    }

    let mut excluded = vec![false; directives.len()];
    if ids.is_empty() && tags.is_empty() && msgs.is_empty() {
        return excluded;
    }
    let mut child = false;
    let mut remove = false;
    for (directive, excluded) in directives.iter().zip(&mut excluded) {
        let actions = match directive {
            Directive::SecRule(rule) => &rule.actions,
            Directive::SecAction(action) => &action.actions,
            _ => continue,
        };
        if !child {
            remove = extract_id(actions)
                .and_then(|id| id.parse::<u64>().ok())
                .is_some_and(|id| ids.iter().any(|selector| selector.matches(id)))
                || actions.iter().any(
                    |a| matches!(a, Action::Metadata(MetadataAction::Tag(t)) if tags.contains(&t)),
                )
                || actions
                    .iter()
                    .rev()
                    .find_map(|a| match a {
                        Action::Metadata(MetadataAction::Msg(m)) => Some(m),
                        _ => None,
                    })
                    .is_some_and(|m| msgs.contains(&m));
        }
        *excluded = remove;
        child = has_chain(actions);
    }
    excluded
}

/// Apply `SecRuleUpdateTargetById` and `SecRuleUpdateTargetByTag` directives
/// to the compiled rules, in the order they were written.
///
/// ModSecurity semantics, as CRS exclusion files rely on them:
///
/// - `SecRuleUpdateTargetById 942100 "!ARGS:password"` adds a target exclusion,
///   so the rule stops inspecting that target. The exclusion is pushed onto
///   every variable of the rule, because the resolver applies exclusions
///   per-variable when expanding collections.
/// - `SecRuleUpdateTargetById 942100 "ARGS:foo"` appends a target.
/// - `SecRuleUpdateTargetById 942100 "ARGS:foo" "ARGS:bar"` replaces the
///   `ARGS:bar` target with `ARGS:foo`.
///
/// The update applies to the rule carrying the ID or the tag. For a chained
/// rule that is the chain starter, matching ModSecurity, which identifies a
/// chain by the starter's ID.
///
/// A regular expression that does not compile is reported and selects
/// nothing, or fails the load where the ruleset asks for Coraza's target
/// exclusions.
fn apply_target_updates(
    ruleset: &mut CompiledRuleset,
    updates: &[TargetUpdate],
    options: CompileOptions,
    diagnostics: &mut Diagnostics,
) -> Result<()> {
    for update in updates {
        let targets = update.targets();
        let exclusions: Vec<_> = targets
            .exclusions
            .iter()
            .map(|exclusion| crate::parser::TargetExclusion::parse(exclusion))
            .collect();
        let invalid = targets
            .additions
            .iter()
            .filter_map(|addition| match &addition.selection {
                Some(Selection::Regex(re)) => Some(re),
                _ => None,
            })
            .chain(exclusions.iter().filter_map(|e| e.key_regex()))
            .find_map(|re| Some((re.as_str(), re.error()?)));
        if let (Some((expression, error)), true) = (invalid, options.coraza_target_exclusions) {
            return Err(Error::parse(
                format!(
                    "{} selects keys with /{expression}/, which does not compile: {error}",
                    update.label()
                ),
                targets.location.to_string(),
            ));
        }
        let rule = Some(update.label());
        report_invalid_key_regexes(&targets.additions, &rule);
        for exclusion in &exclusions {
            report_invalid_exclusion(exclusion, &rule);
        }
    }
    for rules in ruleset.rules.by_phase.values_mut() {
        for rule in rules.iter_mut() {
            for update in updates {
                if !update.selects(rule) {
                    continue;
                }
                let update = update.targets();
                diagnostics.enter_rule(rule.id.as_deref());
                diagnostics.variables(&update.additions);
                if let Some(replaced) = &update.replaced {
                    rule.variables
                        .retain(|var| !variable_matches_target(var, replaced));
                }
                for exclusion in &update.exclusions {
                    let parsed = crate::parser::TargetExclusion::parse(exclusion);
                    diagnostics.exclusion(&parsed);
                    for var in rule.variables.iter_mut() {
                        if !var.exclusions.iter().any(|e| e.text == *exclusion) {
                            var.exclusions.push(parsed.clone());
                        }
                    }
                }
                rule.variables.extend(update.additions.iter().cloned());
            }
        }
    }
    Ok(())
}

/// A `SecRuleUpdateTargetById` or `SecRuleUpdateTargetByTag` directive.
enum TargetUpdate {
    ById(UpdateTargetById),
    ByTag(UpdateTargetByTag),
}

impl TargetUpdate {
    fn targets(&self) -> &UpdateTargetById {
        match self {
            Self::ById(targets) => targets,
            Self::ByTag(update) => &update.targets,
        }
    }

    /// Whether the directive names `rule`: by its ID, or by one of its tags,
    /// compared exactly as `RuleWithActions::containsTag` compares them.
    fn selects(&self, rule: &CompiledRule) -> bool {
        match self {
            Self::ById(update) => rule
                .id
                .as_ref()
                .and_then(|id| id.parse::<u64>().ok())
                .is_some_and(|id| update.ids.iter().any(|selector| selector.matches(id))),
            Self::ByTag(update) => rule.tags().any(|tag| tag == update.tag),
        }
    }

    /// The directive and its selector, for a diagnostic.
    fn label(&self) -> String {
        match self {
            Self::ById(update) => {
                let ids: Vec<String> = update.ids.iter().map(|id| format!("{id:?}")).collect();
                format!("SecRuleUpdateTargetById {}", ids.join(","))
            }
            Self::ByTag(update) => format!("SecRuleUpdateTargetByTag {}", update.tag),
        }
    }
}

/// Whether a rule variable refers to the target named by a directive argument
/// such as `ARGS:bar` or `REQUEST_HEADERS`.
fn variable_matches_target(var: &VariableSpec, target: &str) -> bool {
    // Parse the directive's target with the same parser used for rule
    // variables, so collection names round-trip correctly. Comparing the
    // enum's Debug output instead would work only for single-word names:
    // SecLang writes REQUEST_HEADERS where the variant renders as
    // "RequestHeaders".
    let Ok(parsed) = crate::parser::parse_single_variable(target) else {
        return false;
    };
    if var.name != parsed.name {
        return false;
    }
    match (&var.selection, &parsed.selection) {
        (None, None) => true,
        (Some(Selection::Key(existing)), Some(Selection::Key(wanted))) => {
            existing.eq_ignore_ascii_case(wanted.as_str())
        }
        _ => false,
    }
}

/// Compile a rule's operator, reporting an unusable `@rx` pattern rather than
/// failing the whole load.
///
/// An invalid regex used to be discovered lazily at match time and swallowed
/// into a no-match, so the rule was dead and nothing said so. Rejecting the
/// pattern outright would fix the silence but introduce a worse failure: a
/// single pattern this engine cannot parse — a PCRE construct the `regex`
/// crate does not implement, say — would stop the entire ruleset from
/// loading, and with it the WAF.
///
/// So the rule is kept and can never match, exactly as before, but the
/// operator is told at load time which rule is dead and why. Every other
/// operator keeps failing the load, as it did before: those arguments come
/// from the same config the operator is editing, not from a third-party
/// ruleset.
/// Warn about rule targets this engine parses but cannot resolve.
///
/// Such a variable always resolves to nothing, so the rule is dead. Under a
/// negated operator it used to be worse than dead: an empty result was reported
/// as a match, so `SecRule REQUEST_LINE "!@rx ..."` -- CRS 920100 -- denied
/// every request. The evaluator no longer inverts absence into a match, but a
/// rule that can never fire is still worth saying out loud at load time rather
/// than leaving it to be inferred from traffic that was never inspected.
///
/// Only rules whose targets are *all* unresolvable are reported. CRS routinely
/// writes `ARGS|ARGS_NAMES|XML:/*`, where the unsupported target costs nothing
/// because the rule still inspects the others.
fn report_unimplemented_variables(variables: &[VariableSpec], rule_id: &Option<String>) {
    report_unsupported_xml_selectors(variables, rule_id);

    if variables.is_empty() || variables.iter().any(|v| v.name.is_implemented()) {
        return;
    }
    let targets: Vec<String> = variables.iter().map(|v| format!("{:?}", v.name)).collect();
    tracing::warn!(
        rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
        targets = %targets.join("|"),
        "rule targets only variables this engine does not implement and can \
         never match; the rest of the ruleset was loaded"
    );
}

/// Warn about a key selection whose regular expression does not compile.
///
/// It matches no key, as in ModSecurity v3, whose `VariableRegex` and
/// `KeyExclusionRegex` keep an expression PCRE refused and never find a key
/// with it. A target (`ARGS:/bad(/`) then inspects nothing, and an exclusion
/// (`!ARGS:/bad(/`) leaves nothing out: worth saying at load rather than
/// leaving to be inferred from traffic.
fn report_invalid_key_regexes(variables: &[VariableSpec], rule_id: &Option<String>) {
    let mut reported = std::collections::BTreeSet::new();
    for var in variables {
        if let Some(Selection::Regex(re)) = &var.selection {
            if let Some(error) = re.error() {
                tracing::warn!(
                    rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
                    target = ?var.name,
                    expression = %re.as_str(),
                    error = %error,
                    "rule selects keys with a regular expression that does not \
                     compile; this target inspects nothing"
                );
            }
        }
        for exclusion in &var.exclusions {
            if reported.insert(exclusion.text.as_str()) {
                report_invalid_exclusion(exclusion, rule_id);
            }
        }
    }
}

/// Warn about an exclusion whose regular expression does not compile: it
/// leaves nothing out ([`report_invalid_key_regexes`]).
fn report_invalid_exclusion(exclusion: &crate::parser::TargetExclusion, rule_id: &Option<String>) {
    if let Some(error) = exclusion.key_regex().and_then(|re| re.error()) {
        tracing::warn!(
            rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
            exclusion = %exclusion.text,
            error = %error,
            "rule excludes keys with a regular expression that does not \
             compile; the exclusion leaves nothing out"
        );
    }
}

/// The `ctl:ruleRemoveTargetById` / `ctl:ruleRemoveTargetByTag` actions whose
/// target selects keys with a regular expression that does not compile, as
/// `directive=selector;target` with the expression's error.
fn invalid_control_target_regexes(actions: &[crate::parser::Action]) -> Vec<(String, String)> {
    use super::control::CtlDirective;
    let mut found = Vec::new();
    for action in actions {
        let crate::parser::Action::Control(ctl) = action else {
            continue;
        };
        let (directive, selector, target) = match CtlDirective::parse(ctl) {
            CtlDirective::RuleRemoveTargetById { rule_id, target } => {
                ("ruleRemoveTargetById", rule_id, target)
            }
            CtlDirective::RuleRemoveTargetByTag { tag, target } => {
                ("ruleRemoveTargetByTag", tag, target)
            }
            _ => continue,
        };
        let Ok(spec) = crate::parser::parse_single_variable(&target) else {
            continue;
        };
        if let Some(Selection::Regex(re)) = &spec.selection {
            if let Some(error) = re.error() {
                found.push((
                    format!("{directive}={selector};{target}"),
                    error.to_string(),
                ));
            }
        }
    }
    found
}

/// Warn about `XML:` targets that name an XPath expression this engine cannot
/// express.
///
/// `XML:/*` and `XML://@*` are answered from the flattened body and cover every
/// `XML:` target in the stock OWASP CRS. Anything richer needs a real XPath
/// evaluator, and a rule asking for one inspects nothing through that target --
/// worth saying at load time rather than leaving to be inferred from traffic.
fn report_unsupported_xml_selectors(variables: &[VariableSpec], rule_id: &Option<String>) {
    for var in variables {
        if var.name != VariableName::Xml {
            continue;
        }
        if XmlTarget::from_selection(var.selection.as_ref()).is_some() {
            continue;
        }
        let selector = match &var.selection {
            Some(Selection::Key(k)) => k.clone(),
            Some(Selection::Regex(r)) => format!("/{}/", r.as_str()),
            None => String::new(),
        };
        tracing::warn!(
            rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
            selector = %selector,
            "rule selects XML with an XPath expression this engine cannot \
             evaluate; only XML:/* and XML://@* are supported, and this target \
             will match nothing"
        );
    }
}

/// Hold the `SecDefaultAction` directives a rule follows to what Coraza
/// accepts of them: a phase, a disruptive action, no metadata but `logdata`
/// and `status`, no transformation, and one directive for a phase.
///
/// Coraza validates the defaults it has gathered the next time it reads a
/// rule, so those after the last rule are not looked at.
fn validate_coraza_defaults(directives: &[Directive]) -> Result<()> {
    let Some(last_rule) = directives
        .iter()
        .rposition(|d| matches!(d, Directive::SecRule(_) | Directive::SecAction(_)))
    else {
        return Ok(());
    };
    let mut defined = [false; 6];
    let invalid = |reason: &str| Error::Config {
        message: format!("SecDefaultAction {reason}"),
    };
    for directive in &directives[..last_rule] {
        let Directive::SecDefaultAction(actions) = directive else {
            continue;
        };
        let mut phase = 0;
        let mut disruptive = false;
        for action in actions {
            match action {
                Action::Metadata(MetadataAction::Phase(p)) => phase = usize::from(*p),
                Action::Metadata(MetadataAction::LogData(_) | MetadataAction::Status(_)) => {}
                Action::Metadata(_) => return Err(invalid("must not contain metadata actions")),
                Action::Transformation(_) => {
                    return Err(invalid("must not contain transformation actions"))
                }
                Action::Disruptive(_) => disruptive = true,
                _ => {}
            }
        }
        if !(1..=5).contains(&phase) {
            return Err(invalid("must contain a phase between 1 and 5"));
        }
        if !disruptive {
            return Err(invalid("must contain a disruptive action"));
        }
        if defined[phase] {
            return Err(invalid("already defined for this phase"));
        }
        defined[phase] = true;
    }
    Ok(())
}

/// What a match of a rule with these actions does.
///
/// Coraza differs from ModSecurity v3 in the status a disruptive action
/// answers: `status:0` names no status, a `redirect` keeps only 301, 302,
/// 303 and 307, and a `drop` with no status answers 0, not 444.
fn on_match(actions: &[Action], options: CompileOptions) -> ActionResult {
    if !options.coraza_rule_semantics {
        return execute_actions_without_metadata(actions, None);
    }
    let is_status = |a: &Action| matches!(a, Action::Metadata(MetadataAction::Status(_)));
    let names_zero = matches!(
        actions.iter().rev().find(|a| is_status(a)),
        Some(Action::Metadata(MetadataAction::Status(0)))
    );
    let mut result = if names_zero {
        let unnamed: Vec<Action> = actions.iter().filter(|a| !is_status(a)).cloned().collect();
        execute_actions_without_metadata(&unnamed, None)
    } else {
        execute_actions_without_metadata(actions, None)
    };
    match result.disruptive {
        Some(DisruptiveOutcome::Redirect(_)) => {
            result.status = result.status.filter(|s| matches!(s, 301 | 302 | 303 | 307));
        }
        Some(DisruptiveOutcome::Drop) => result.status = Some(result.status.unwrap_or(0)),
        _ => {}
    }
    result
}

/// Whether the operator is accepted without being implemented. A
/// `@validateSchema` is one unless it names a JSON Schema.
fn is_placeholder(spec: &OperatorSpec, options: CompileOptions) -> bool {
    spec.name.is_placeholder()
        && !(spec.name == OperatorName::ValidateSchema
            && (options.json_schema_only || SchemaOperator::is_json_file(&spec.argument)))
}

/// Whether the operand is expanded for every evaluation. A dataset name is
/// literal, whatever it contains.
fn operand_has_macro(spec: &OperatorSpec) -> bool {
    !spec.name.uses_dataset() && spec.argument.contains("%{")
}

fn compile_operator_reporting(
    spec: &OperatorSpec,
    rule_id: &Option<String>,
    rule_file: Option<&Path>,
    options: CompileOptions,
    datasets: &HashMap<String, Vec<String>>,
    diagnostics: &mut Diagnostics,
) -> Result<(Arc<dyn Operator>, bool)> {
    // A schema and the files it references are confined to the directory of
    // the rule file, or the working directory for a rule without one.
    if spec.name == OperatorName::ValidateSchema
        && (options.json_schema_only || SchemaOperator::is_json_file(&spec.argument))
    {
        let root = rule_file
            .and_then(Path::parent)
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let schema = SchemaOperator::load(&spec.argument, root)?;
        return Ok((Arc::new(schema), spec.negated));
    }
    let dataset = spec
        .name
        .uses_dataset()
        .then(|| datasets.get(&spec.argument).map(Vec::as_slice))
        .flatten();
    let regex = RegexOptions {
        multi_line: options.regex_dotall_multiline,
        bytes: options.byte_regex,
    };
    let compiled = if spec.name == OperatorName::Rx && options.literal_regex_arguments {
        compile_with_dataset(
            &OperatorSpec {
                argument: literal_braces(&spec.argument).into_owned(),
                ..spec.clone()
            },
            dataset,
            regex,
        )
    } else {
        compile_with_dataset(spec, dataset, regex)
    };
    match compiled {
        Ok(operator) => Ok((operator, spec.negated)),
        Err(e) if spec.name == OperatorName::Rx => {
            tracing::error!(
                rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
                pattern = %spec.argument,
                error = %e,
                "rule has an invalid @rx pattern and can never match; \
                 the rest of the ruleset was loaded"
            );
            diagnostics.record(
                "operator",
                "Rx",
                "pattern does not compile and the rule never matches",
            );
            let never = compile_operator(&OperatorSpec {
                negated: false,
                name: OperatorName::NoMatch,
                argument: String::new(),
            })?;
            // Negation is dropped deliberately. `!@rx <invalid>` with the
            // negation preserved would invert "never matches" into "matches
            // every request", turning a dead rule into one that blocks all
            // traffic -- far worse than the silence being fixed here.
            Ok((never, false))
        }
        Err(e) => Err(e),
    }
}

/// Whether a numeric operator's argument holds a macro the engine cannot
/// resolve, counting each such macro in `seen`.
///
/// libmodsecurity would resolve the macro. Here it expands to an empty string,
/// which a numeric operator reads as 0: `@gt %{env.MAX_LEN}` would compare
/// against a limit of 0 and match every non-empty value. The rule is left
/// unable to match instead, and [`report_unresolvable_operands`] says so.
///
/// A bare name that is no variable the engine resolves is the same case:
/// libmodsecurity reads the variable of that name. One it resolves
/// (`%{REMOTE_PORT}`) is read as libmodsecurity reads it.
///
/// A macro that can be resolved but has no value (`%{tx.unset}`) is not this
/// case: it is 0 in libmodsecurity too.
fn note_unresolvable_operand(
    spec: &OperatorSpec,
    seen: &mut BTreeMap<String, usize>,
    diagnostics: &mut Diagnostics,
) -> bool {
    if !spec.name.reads_argument_as_integer() {
        return false;
    }
    // A set, so a rule naming one macro twice is counted once.
    let macros: BTreeSet<&str> = operand_macro::unresolvable(&spec.argument).collect();
    for written in &macros {
        *seen.entry(written.to_string()).or_default() += 1;
        diagnostics.record(
            "macro",
            written.trim_start_matches("%{").trim_end_matches('}'),
            "numeric operator argument uses a macro this engine cannot resolve; \
             the operator never matches",
        );
    }
    !macros.is_empty()
}

/// Warn once per distinct macro that left a numeric operator unable to match.
///
/// Deduplicated by the macro as written, with the number of rules using it,
/// like [`report_unsupported_controls`]: a ruleset that reads one limit from
/// `%{env.MAX_LEN}` in many rules has one thing to fix.
fn report_unresolvable_operands(seen: &BTreeMap<String, usize>) {
    for (operand, count) in seen {
        tracing::warn!(
            macro = %operand,
            rules_affected = count,
            "numeric operator argument uses a macro this engine cannot \
             resolve; the operator will never match"
        );
    }
}

/// Warn once per distinct unsupported `ctl:` directive found in a ruleset.
///
/// Deduplicated by `directive=value`: CRS applies the same `ctl:` to hundreds
/// of rules, and one line per rule would bury the message it is trying to
/// deliver.
///
/// With `audit_controls` the two the embedding application honours are not
/// among them.
fn report_unsupported_controls(
    directives: &[Directive],
    removed: &[bool],
    options: CompileOptions,
    diagnostics: &mut Diagnostics,
) {
    let mut seen: std::collections::BTreeMap<String, (&'static str, usize)> =
        std::collections::BTreeMap::new();
    let mut invalid_targets: std::collections::BTreeMap<String, (String, usize)> =
        std::collections::BTreeMap::new();

    diagnostics.restart();
    for (directive, removed) in directives.iter().zip(removed) {
        let actions = match directive {
            Directive::SecRule(rule) => &rule.actions,
            Directive::SecAction(action) => &action.actions,
            _ => continue,
        };
        diagnostics.enter(directive, *removed, options.coraza_rule_semantics);
        for (name, value, reason) in super::control::unsupported_controls(actions) {
            if options.audit_controls && super::control::is_audit_control(&name, &value) {
                continue;
            }
            let key = if value.is_empty() {
                name
            } else {
                format!("{name}={value}")
            };
            diagnostics.record("ctl", &key, reason);
            let entry = seen.entry(key).or_insert((reason, 0));
            entry.1 += 1;
        }
        for (spec, error) in invalid_control_target_regexes(actions) {
            diagnostics.record(
                "ctl",
                &spec,
                "target exclusion selects keys with a regular expression that \
                 does not compile and leaves nothing out",
            );
            let entry = invalid_targets.entry(spec).or_insert((error, 0));
            entry.1 += 1;
        }
    }

    for (spec, (error, count)) in invalid_targets {
        tracing::warn!(
            directive = %spec,
            rules_affected = count,
            error = %error,
            "ctl: target exclusion selects keys with a regular expression that \
             does not compile and will leave nothing out"
        );
    }

    for (spec, (reason, count)) in seen {
        tracing::warn!(
            directive = %spec,
            rules_affected = count,
            reason = %reason,
            "ctl: directive is not implemented and will have no effect"
        );
    }
}

/// Drop every `setvar` that writes outside TX, warning once per collection.
///
/// libmodsecurity keeps IP, SESSION, USER, GLOBAL and RESOURCE as persistent
/// collections; this engine has only TX. A write to another collection used to
/// land in TX under the same member name, so `setvar:ip.score=1` overwrote
/// `TX:score`. Rejecting it would make any ruleset that uses a persistent
/// collection unloadable, so the setvar is removed and the rest of the rule
/// keeps working.
///
/// Deduplicated by collection, like [`report_unsupported_controls`]: a ruleset
/// that tracks state per IP does so from many rules.
fn skip_unsupported_setvars(
    directives: &mut [Directive],
    removed: &[bool],
    options: CompileOptions,
    diagnostics: &mut Diagnostics,
) {
    let mut skipped: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();

    diagnostics.restart();
    for (directive, removed) in directives.iter_mut().zip(removed) {
        diagnostics.enter(directive, *removed, options.coraza_rule_semantics);
        let actions = match directive {
            Directive::SecRule(rule) => &mut rule.actions,
            Directive::SecAction(action) => &mut action.actions,
            _ => continue,
        };
        actions.retain(|action| match action {
            Action::Data(DataAction::SetVar(spec)) if spec.collection != "tx" => {
                *skipped.entry(spec.collection.clone()).or_default() += 1;
                diagnostics.record(
                    "action",
                    &format!("setvar:{}", spec.collection),
                    "setvar writes to a collection this engine does not implement \
                     and is skipped; only TX is supported",
                );
                false
            }
            _ => true,
        });
    }

    for (collection, count) in skipped {
        tracing::warn!(
            collection = %collection,
            setvars_skipped = count,
            "setvar writes to a collection this engine does not implement and \
             was skipped; only TX is supported"
        );
    }
}

fn extract_id(actions: &[Action]) -> Option<String> {
    for action in actions {
        if let Action::Metadata(MetadataAction::Id(id)) = action {
            return Some(id.to_string());
        }
    }
    None
}

/// Check if chain action is present.
fn has_chain(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Flow(FlowAction::Chain)))
}

/// Extract and compile transformation pipeline.
fn extract_transformations(
    actions: &[Action],
    options: CompileOptions,
) -> Result<TransformationPipeline> {
    let mut names = Vec::new();
    for action in actions {
        if let Action::Transformation(t) = action {
            names.push(t.clone());
        }
    }
    if names.is_empty() {
        Ok(TransformationPipeline::new())
    } else {
        options.transformations(&names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_simple_rule() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        assert_eq!(ruleset.rule_count(), 1);

        let phase1_rules = ruleset.rules_for_phase(Phase::RequestHeaders);
        assert_eq!(phase1_rules.len(), 1);
        assert_eq!(phase1_rules[0].id, Some("1".to_string()));
    }

    #[test]
    fn test_compile_multiple_phases() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
            SecRule REQUEST_BODY "@rx attack" "id:2,phase:2,deny"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        assert_eq!(ruleset.rule_count(), 2);

        assert_eq!(ruleset.rules_for_phase(Phase::RequestHeaders).len(), 1);
        assert_eq!(ruleset.rules_for_phase(Phase::RequestBody).len(), 1);
    }

    #[test]
    fn test_tags_are_collected_in_order() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,pass,tag:'b',msg:'m',tag:'a',chain"
                SecRule REQUEST_METHOD "@streq GET" "tag:'link'"
            SecAction "id:2,phase:1,pass"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        let rules = ruleset.rules_for_phase(Phase::RequestHeaders);
        assert_eq!(rules[0].tags().collect::<Vec<_>>(), ["b", "a"]);
        assert_eq!(rules[1].tags().collect::<Vec<_>>(), ["link"]);
        assert_eq!(rules[2].tags().count(), 0);
    }

    #[test]
    fn test_skip_after_index_is_the_marker_position_in_the_rule_phase() {
        let rules = r#"
            SecAction "id:1,phase:1,pass,skipAfter:M"
            SecAction "id:2,phase:2,pass,skipAfter:M"
            SecAction "id:3,phase:2,pass,skipAfter:NOWHERE"
            SecAction "id:4,phase:2,pass,skipAfter:M,skip:1"
            SecAction "id:5,phase:2,pass"
            SecMarker M
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        let phase1 = ruleset.rules_for_phase(Phase::RequestHeaders);
        let phase2 = ruleset.rules_for_phase(Phase::RequestBody);
        assert_eq!(phase1[0].skip_after_index, Some(1));
        assert_eq!(phase2[0].skip_after_index, Some(4));
        assert_eq!(
            phase2[0].skip_after_index,
            ruleset.marker("M", Phase::RequestBody)
        );
        // An unknown marker, a `skipAfter` that is not the last flow action,
        // and a rule without one.
        assert_eq!(phase2[1].skip_after_index, None);
        assert_eq!(phase2[2].skip_after_index, None);
        assert_eq!(phase2[3].skip_after_index, None);
    }

    #[test]
    fn test_engine_mode() {
        let rules = r#"
            SecRuleEngine DetectionOnly
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        assert_eq!(ruleset.engine_mode(), RuleEngineMode::DetectionOnly);
    }
}
