//! What a ruleset asks for that the engine does not do, gathered while the
//! ruleset is compiled.
//!
//! The findings are the ones the compiler warns about, and the features it
//! accepts without a word, by feature and with the rules that use each. An
//! embedding application reads them from
//! [`CompiledRuleset::diagnostics`](super::CompiledRuleset::diagnostics) to
//! decide whether to run the ruleset; nothing here is logged.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::operand_macro;
use crate::parser::{
    Action, DataAction, Directive, FlowAction, LoggingAction, MetadataAction, OperatorSpec,
    Selection, SetVarValue, TargetExclusion, VariableName, VariableSpec, XmlTarget,
};

/// A feature a ruleset uses that the engine accepts and does not honour.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoadDiagnostic {
    /// The kind of feature: `action`, `ctl`, `directive`, `macro`,
    /// `operator`, `transformation`, `variable` or `variable-regex`.
    pub feature: &'static str,
    /// Which one: the action, the operator, the expression, as the kind
    /// names its members.
    pub name: String,
    /// The rules that use it, in ascending order. A chain link without an ID
    /// is listed by the ID of its chain, and a rule of no chain without one as
    /// `(no id)`. A directive is not used by a rule and lists every rule of
    /// the ruleset.
    pub rule_ids: Vec<String>,
    /// What the engine does instead.
    pub reason: String,
}

impl fmt::Display for LoadDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} in rules {}: {}",
            self.feature,
            self.name,
            self.rule_ids.join(","),
            self.reason
        )
    }
}

const ACTION_IGNORED: &str = "action is accepted but is not executed";
const DIRECTIVE_IGNORED: &str = "directive is not implemented and has no effect";

/// The findings of one compilation.
///
/// A finding is recorded for the rule last passed to [`Self::enter`], so the
/// compiler names each rule once and reports what it finds in it as it goes.
#[derive(Default)]
pub(super) struct Diagnostics {
    found: BTreeMap<(&'static str, String, String), BTreeSet<Option<u64>>>,
    /// Findings about the ruleset as a whole.
    directives: BTreeSet<(String, &'static str)>,
    /// The ID of every rule declared.
    declared: BTreeSet<u64>,
    /// The rule findings are recorded for.
    current: Option<u64>,
    /// Whether that rule is removed, and nothing is recorded for it.
    removed: bool,
    /// The ID of the chain the next rule continues.
    chain: Option<u64>,
}

impl Diagnostics {
    /// Record what follows for the rule `directive` declares, if it declares
    /// one, or nothing of it if the rule is `removed` from the ruleset. With
    /// `action_links` a `SecAction` starts and continues a chain as a
    /// `SecRule` does.
    pub(super) fn enter(&mut self, directive: &Directive, removed: bool, action_links: bool) {
        let (actions, links) = match directive {
            Directive::SecRule(rule) => (&rule.actions, true),
            Directive::SecAction(action) => (&action.actions, action_links),
            _ => return,
        };
        let id = actions.iter().find_map(|action| match action {
            Action::Metadata(MetadataAction::Id(id)) => Some(*id),
            _ => None,
        });
        self.removed = removed;
        if !removed {
            self.declared.extend(id);
        }
        if !links {
            self.current = id;
            return;
        }
        self.current = id.or(self.chain);
        let chains = actions
            .iter()
            .any(|a| matches!(a, Action::Flow(FlowAction::Chain)));
        self.chain = if chains { self.current } else { None };
    }

    /// Record what follows for the compiled rule with this ID.
    pub(super) fn enter_rule(&mut self, id: Option<&str>) {
        self.removed = false;
        self.current = id.and_then(|id| id.parse().ok());
    }

    /// Forget the rule entered last and the chain it left open, before the
    /// rules are walked again.
    pub(super) fn restart(&mut self) {
        self.current = None;
        self.removed = false;
        self.chain = None;
    }

    /// Record a finding for the rule entered last.
    pub(super) fn record(&mut self, feature: &'static str, name: &str, reason: &str) {
        if self.removed {
            return;
        }
        self.found
            .entry((feature, name.to_owned(), reason.to_owned()))
            .or_default()
            .insert(self.current);
    }

    /// Record a directive the engine leaves without effect.
    pub(super) fn directive(&mut self, name: &str, reason: &'static str) {
        self.directives.insert((name.to_owned(), reason));
    }

    /// Record a directive the engine does not know.
    pub(super) fn unknown_directive(&mut self, name: &str) {
        self.directive(name, DIRECTIVE_IGNORED);
    }

    /// Record the targets of a rule that inspect nothing and the exclusions
    /// that leave nothing out.
    pub(super) fn variables(&mut self, variables: &[VariableSpec]) {
        for variable in variables {
            if !variable.name.is_implemented() {
                self.record(
                    "variable",
                    &format!("{:?}", variable.name),
                    "variable is not implemented and contributes no values",
                );
            }
            if variable.name == VariableName::Xml
                && XmlTarget::from_selection(variable.selection.as_ref()).is_none()
            {
                self.record(
                    "variable",
                    "XML selector",
                    "only XML, XML:/* and XML://@* are supported; the target matches nothing",
                );
            } else if let Some(Selection::Regex(re)) = &variable.selection {
                if re.error().is_some() {
                    self.record(
                        "variable-regex",
                        re.as_str(),
                        "key selection does not compile and the target inspects nothing",
                    );
                }
            }
            for exclusion in &variable.exclusions {
                self.exclusion(exclusion);
            }
        }
    }

    /// Record an exclusion whose regular expression does not compile.
    pub(super) fn exclusion(&mut self, exclusion: &TargetExclusion) {
        if let Some(re) = exclusion.key_regex().filter(|re| re.error().is_some()) {
            self.record(
                "variable-regex",
                re.as_str(),
                "key selection does not compile and the exclusion leaves nothing out",
            );
        }
    }

    /// Record an operator that is accepted without being implemented, and
    /// the macros of its argument the engine does not resolve. `expanded`
    /// says whether the argument is expanded at all.
    pub(super) fn operator(&mut self, spec: &OperatorSpec, placeholder: bool, expanded: bool) {
        if placeholder {
            self.record(
                "operator",
                &format!("{:?}", spec.name),
                "operator is a placeholder and never matches (negated, it always does)",
            );
        }
        if expanded {
            self.macros(&spec.argument);
        }
    }

    /// Record the actions of a rule the engine does not execute, and the
    /// macros in the others it does not resolve.
    pub(super) fn actions(&mut self, actions: &[Action]) {
        for action in actions {
            let name = match action {
                Action::Unsupported(name) => name,
                Action::Data(DataAction::InitCol { .. }) => "initcol",
                Action::Data(DataAction::SetUid(_)) => "setuid",
                Action::Data(DataAction::SetSid(_)) => "setsid",
                Action::Data(DataAction::ExpireVar { .. }) => "expirevar",
                Action::Data(DataAction::DeprecateVar(_)) => "deprecatevar",
                Action::Data(DataAction::Exec(_)) => "exec",
                Action::Data(DataAction::Prepend(_)) => "prepend",
                Action::Data(DataAction::Append(_)) => "append",
                Action::Logging(
                    LoggingAction::SanitiseMatched | LoggingAction::SanitizeMatched,
                ) => "sanitiseMatched",
                Action::Logging(LoggingAction::SanitiseArg(_)) => "sanitiseArg",
                Action::Logging(LoggingAction::SanitiseRequestHeader(_)) => "sanitiseRequestHeader",
                Action::Logging(LoggingAction::SanitiseResponseHeader(_)) => {
                    "sanitiseResponseHeader"
                }
                Action::Transformation(name)
                    if matches!(
                        name.to_ascii_lowercase().as_str(),
                        "parityeven7bit" | "parityodd7bit" | "parityzero7bit"
                    ) =>
                {
                    self.record(
                        "transformation",
                        name,
                        "transformation is a placeholder and leaves its input unchanged",
                    );
                    continue;
                }
                Action::Metadata(MetadataAction::Msg(text) | MetadataAction::LogData(text)) => {
                    self.macros(text);
                    continue;
                }
                Action::Data(DataAction::SetVar(spec)) => {
                    self.macros(&spec.key);
                    if let SetVarValue::Macro(value) = &spec.value {
                        self.macros(value);
                    }
                    continue;
                }
                _ => continue,
            };
            self.record("action", name, ACTION_IGNORED);
        }
    }

    fn macros(&mut self, text: &str) {
        for name in operand_macro::unresolved(text) {
            self.record(
                "macro",
                name,
                "macro names a collection that is not implemented and expands to an empty string",
            );
        }
    }

    /// The findings, by feature, name and reason.
    pub(super) fn finish(self) -> Vec<LoadDiagnostic> {
        let display =
            |id: Option<u64>| id.map_or_else(|| "(no id)".to_owned(), |id| id.to_string());
        let ruleset: Vec<String> = self.declared.iter().map(|id| id.to_string()).collect();
        let mut found: Vec<LoadDiagnostic> = self
            .directives
            .into_iter()
            .map(|(name, reason)| LoadDiagnostic {
                feature: "directive",
                name,
                rule_ids: ruleset.clone(),
                reason: reason.to_owned(),
            })
            .collect();
        found.extend(
            self.found
                .into_iter()
                .map(|((feature, name, reason), ids)| LoadDiagnostic {
                    feature,
                    name,
                    rule_ids: ids.into_iter().map(display).collect(),
                    reason,
                }),
        );
        // Stable: the findings of a feature keep the order of their names.
        found.sort_by_key(|diagnostic| diagnostic.feature);
        found
    }
}
