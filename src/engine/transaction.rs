//! Transaction processing for ModSecurity.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

mod body;
mod initial;
mod multiphase;
mod record;
mod report;

use super::body::{BodyState, RequestSpool};
use body::BodySide;
pub(super) use initial::InitialState;
use record::{MatchDataLog, MessageRecord, Records, RuleAt};
use report::Reporting;

use super::chain::ChainState;
use super::control::{CtlDirective, TransactionControls, SUPPORTED_BODY_PROCESSORS};
use super::intervention::{Intervention, RuleMessage};
use super::operand_macro::{self, OperandMacro};
use super::phase::Phase;
use super::plan::{RulePlan, TargetPlan, Widths};
use super::ruleset::{CompiledRule, CompiledRuleset, Marker, RuleEngineMode};
use super::scoring::ANOMALY_SCORE;
use crate::actions::{DisruptiveOutcome, FlowOutcome, SetVarOp as RuleSetVar, SetVarOperation};
use crate::error::Result;
use crate::operators::{compile_operator, Operator, OperatorResult};
use crate::parser::{
    Action, ControlAction, DataAction, OperatorName, OperatorSpec, Selection, VariableName,
    VariableSpec,
};
use crate::variables::{
    since_epoch, Collection, HashMapCollection, MutableCollection, RequestData, ResolvedName,
    ResponseData, TxCollection, VariableResolver, CAPTURE_KEYS,
};

/// Whether a lowercased Content-Type denotes a JSON body.
///
/// Covers the `+json` structured suffix (RFC 6839) as well as `application/json`,
/// so `application/vnd.api+json`, `application/problem+json` and friends are
/// inspected rather than silently falling through to the urlencoded parser.
fn is_json_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/json" || media_type == "text/json" || media_type.ends_with("+json")
}

/// Whether a lowercased Content-Type denotes an XML body.
///
/// Covers the `+xml` structured suffix (RFC 6839), so SOAP
/// (`application/soap+xml`), Atom and friends are inspected rather than
/// falling through to a parser that finds nothing in them.
fn is_xml_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/xml" || media_type == "text/xml" || media_type.ends_with("+xml")
}

/// A ModSecurity transaction for processing a single request.
pub struct Transaction {
    /// Compiled ruleset reference.
    ruleset: Arc<CompiledRuleset>,
    /// Request data.
    request: RequestData,
    /// Response data.
    response: ResponseData,
    /// TX collection (mutable variables).
    tx: TxCollection,
    /// Current phase.
    phase: Phase,
    /// Intervention (if any).
    intervention: Option<Intervention>,
    /// Default block status.
    default_status: u16,
    /// The rules that matched, published as their ids.
    matched_rules: Records<RuleAt>,
    /// The last phase an `allow` leaves unevaluated, if a rule allowed the
    /// transaction: the logging phase for `allow`, the request body phase
    /// for `allow:request`.
    allow_through: Option<Phase>,
    /// Matched variables for current rule evaluation.
    matched_vars: Vec<(String, String)>,
    /// The first of `matched_vars` the rule that matched last matched
    /// itself. Not 0 only with `CompileOptions::chain_scoped_matched_vars`,
    /// for a link of a chain, which keeps the matches of the links before it.
    matched_link_start: usize,
    /// The messages of the rules that matched (`RuleMessage`).
    messages: Records<MessageRecord>,
    /// Regex captures from last match.
    captures: Vec<String>,
    /// Per-transaction `ctl:` overrides.
    controls: TransactionControls,
    /// Every variable that caused a rule to match, in order.
    ///
    /// Separate from `matched_vars`, which ModSecurity scopes to the current
    /// rule so that `MATCHED_VARS` reads correctly. This accumulates for the
    /// whole transaction, because audit logging wants to answer "what did
    /// rule 942100 actually see" after the fact.
    matched_data: MatchDataLog,
    /// What each `setvar` that ran did, in order. See [`SetVarEffect`].
    setvar_effects: Vec<SetVarEffect>,
    /// Whether `setvar_effects` is filled. Off by default.
    record_setvar_effects: bool,
    /// Whether no phase has run yet and the embedding application has not
    /// asked for `TX` to write to. Only then is the transaction in the state
    /// the ruleset's [`InitialState`] was prepared from.
    untouched: bool,
    /// The widths of the request's collections as the current phase found them.
    widths: Widths,
    /// Whether a JSON or XML Content-Type selects that body processor.
    pub(super) autodetect_structured_bodies: bool,
    /// How far the request body has come.
    request_body_state: BodyState,
    /// The request body, once it has outgrown `SecRequestBodyInMemoryLimit`.
    request_spool: Option<Box<RequestSpool>>,
    /// How far the response body has come.
    response_body_state: BodyState,
    /// What the embedding application asked to have recorded.
    reporting: Reporting,
    /// The marker a `skipAfter` of a multiphase ruleset did not find ahead
    /// in its phase. The next phase resumes there.
    pending_marker: Option<Box<str>>,
    /// What the chains a multiphase ruleset repeats have matched on.
    chain_history: Option<Box<multiphase::ChainHistory>>,
}

/// The variable a rule matched on.
#[derive(Debug, Clone)]
struct MatchedVariable {
    name: String,
    value: String,
    portion: Option<String>,
}

/// The parameters of a route, each under its name, as a rule found them.
type RouteParameters = Mutex<Vec<(String, Vec<u8>)>>;

/// A `@restpath` operator within a rule: it keeps the parameters of a route
/// it matches for the transaction.
struct RouteOperator {
    route: Arc<dyn Operator>,
    parameters: Arc<RouteParameters>,
}

impl Operator for RouteOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let mut parameters = self.parameters.lock().unwrap_or_else(|e| e.into_inner());
        let value = crate::bytes::request_bytes(value);
        let matched = self.route.route_parameters(&value, &mut |name, value| {
            parameters.push((name.to_owned(), value.to_vec()));
        });
        OperatorResult {
            matched,
            ..Default::default()
        }
    }

    fn name(&self) -> &'static str {
        self.route.name()
    }
}

/// The name of a value a rule tests, rendered only when the value matches.
enum TargetName<'n, 'a> {
    /// A resolved variable value.
    Value(&'n ResolvedName<'a>),
    /// The count of a `&VARIABLE` target.
    Count(&'a VariableSpec),
}

impl TargetName<'_, '_> {
    /// The name the match is reported under. `coraza` is whether a count
    /// is named as Coraza names it.
    fn rendered(&self, coraza: bool) -> String {
        match self {
            Self::Value(name) => name.reported(),
            Self::Count(spec) if coraza => spec.coraza_counted_name(),
            Self::Count(spec) => spec.counted_name(),
        }
    }
}

/// One variable value a rule's operator matched.
struct RuleMatch {
    captures: Vec<String>,
    matched_variable: Option<MatchedVariable>,
}

/// Where the record of the rule that matched last is while its variable and
/// value are still only in `matched_vars`: the last entry of the transaction's
/// records, or of those held for a chain that has not completed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenRecord {
    Recorded,
    Held,
}

/// What a rule matched on.
///
/// `matched_rules()` gives rule IDs, which says a rule fired but not why.
/// Without the variable and value there is no way to tell a true positive
/// from a false one, or to write a useful audit log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedData {
    /// ID of the rule that matched, if it has one.
    pub rule_id: Option<String>,
    /// Name of the variable that matched, e.g. `ARGS:json.q`.
    pub variable: String,
    /// The variable's value, after transformations were applied.
    ///
    /// This is what `MATCHED_VAR` resolves to -- the whole value, not the
    /// portion the operator hit.
    pub value: String,
    /// The portion of the value the operator matched, when it reports one.
    ///
    /// `@contains evil` against `something-evil-here` gives `evil` here and
    /// the full string in `value`. Operators that match the whole value, or
    /// do not report a portion, leave this `None`.
    pub matched_portion: Option<String>,
}

impl MatchedData {
    /// `variable` byte for byte. A key that is not UTF-8 is part of the
    /// name, which `variable` shows with a stand-in character for each such
    /// byte.
    pub fn variable_bytes(&self) -> Cow<'_, [u8]> {
        crate::bytes::request_bytes(&self.variable)
    }

    /// `value` byte for byte: the bytes the operator was run on.
    pub fn value_bytes(&self) -> Cow<'_, [u8]> {
        crate::bytes::request_bytes(&self.value)
    }

    /// `matched_portion` byte for byte.
    pub fn matched_portion_bytes(&self) -> Option<Cow<'_, [u8]>> {
        self.matched_portion
            .as_deref()
            .map(crate::bytes::request_bytes)
    }

    /// Take the variable and value of the match at `index` of `matched`,
    /// which stays there for a later link of the chain to read in
    /// `MATCHED_VARS`.
    fn close_copied(&mut self, matched: &[(String, String)], index: usize) {
        if let Some((variable, value)) = matched.get(index) {
            self.variable.clone_from(variable);
            self.value.clone_from(value);
        }
    }
}

/// What a `setvar` did to a collection.
///
/// The values are the ones that were applied: any `%{...}` macro in the rule
/// has been expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetVarChange {
    /// `setvar:tx.name=value`
    Set(String),
    /// `setvar:tx.name=+n`
    Increment(i64),
    /// `setvar:tx.name=-n`
    Decrement(i64),
    /// `setvar:!tx.name`
    Delete,
}

impl SetVarChange {
    /// The value a [`Set`](Self::Set) stored, byte for byte. A macro can
    /// expand to a matched or captured value that is not UTF-8, which the
    /// text shows with a stand-in character for each such byte.
    pub fn set_bytes(&self) -> Option<Cow<'_, [u8]>> {
        match self {
            Self::Set(value) => Some(crate::bytes::request_bytes(value)),
            _ => None,
        }
    }
}

/// One `setvar` that ran, with the rule it belongs to.
///
/// The engine records these without interpreting them: it does not know which
/// variables a ruleset uses for scoring. A caller that wants "the rules that
/// raised the anomaly score" filters on `key` and `op` itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetVarEffect {
    /// ID of the rule, or for a chain link without an id of its own, of the
    /// chain's starter.
    pub rule_id: String,
    /// Collection named by the rule, lowercased: `"tx"`.
    pub collection: String,
    /// Variable name as written in the rule, e.g. `inbound_anomaly_score_pl1`.
    pub key: String,
    /// The operation, with macros already expanded.
    pub op: SetVarChange,
}

impl Transaction {
    /// Create a new transaction.
    pub fn new(ruleset: Arc<CompiledRuleset>, default_status: u16) -> Self {
        let mut request = RequestData::new();
        request.started = since_epoch();
        request.unique_id = generate_unique_id(request.started);
        request.coraza_body_variables = ruleset.options().coraza_body_variables;
        request.coraza_request_uri = ruleset.options().coraza_rule_semantics;
        if ruleset.options().unknown_matched_var {
            request.unmatched_name = Some("");
        }
        let mut response = ResponseData::new();
        if ruleset.options().received_header_names {
            request.headers = HashMapCollection::named();
            response.headers = HashMapCollection::named();
        }
        let mut controls = if ruleset.options().coraza_target_exclusions {
            TransactionControls::with_regex_targets()
        } else {
            TransactionControls::default()
        };
        if ruleset.options().multiphase {
            controls.split_argument_targets();
        }
        if ruleset.options().caseless_member_keys {
            request.args_get = HashMapCollection::named();
            request.args_post = HashMapCollection::named();
            request.cookies = HashMapCollection::named();
            controls.fold_member_keys();
        }
        let mut tx = Self {
            ruleset,
            request,
            response,
            tx: TxCollection::new(),
            phase: Phase::RequestHeaders,
            intervention: None,
            default_status,
            matched_rules: Records::default(),
            allow_through: None,
            matched_vars: Vec::new(),
            matched_link_start: 0,
            messages: Records::default(),
            captures: Vec::new(),
            controls,
            matched_data: MatchDataLog::default(),
            setvar_effects: Vec::new(),
            record_setvar_effects: false,
            untouched: true,
            widths: Widths::default(),
            autodetect_structured_bodies: true,
            request_body_state: BodyState::default(),
            request_spool: None,
            response_body_state: BodyState::default(),
            reporting: Reporting::default(),
            pending_marker: None,
            chain_history: None,
        };
        // Coraza shows a body only once its phase selected it.
        tx.request.body_withheld = tx.ruleset.options().coraza_body_policy;
        tx.request.unselected_body_processor_is_empty = tx.ruleset.options().coraza_body_policy;
        tx.controls
            .keep_audit_controls(tx.ruleset.options().audit_controls);
        tx.response.body_withheld = tx.ruleset.options().coraza_body_policy;
        tx
    }

    /// The identifier of this transaction, backing `UNIQUE_ID`.
    ///
    /// Generated when the transaction is created; see
    /// [`set_unique_id`](Self::set_unique_id) to use the embedding
    /// application's own request ID instead.
    pub fn unique_id(&self) -> &str {
        &self.request.unique_id
    }

    /// Replace the generated `UNIQUE_ID` with the caller's own request ID,
    /// so that rule logs and the application's logs share one identifier.
    ///
    /// Call it before processing the request: rules already evaluated have
    /// seen the previous value. An empty `id` is ignored.
    ///
    /// # Security
    ///
    /// The ID must not be under the client's control: do not pass a request
    /// header such as `X-Request-ID` taken as received. CRS derives its
    /// sampling decision from `UNIQUE_ID` (rule 901410), so with
    /// `tx.sampling_percentage` below 100 a client that chooses the ID can
    /// pick values that fall outside the sample and skip the CRS entirely.
    /// Use an ID the application or proxy generated itself, and that differs
    /// between requests.
    pub fn set_unique_id(&mut self, id: &str) {
        if !id.is_empty() {
            self.request.unique_id = id.to_string();
        }
    }

    /// Set the client address, backing `REMOTE_ADDR` and `REMOTE_PORT`.
    ///
    /// Without this there is no way for a caller to populate them, so every
    /// IP-based rule -- `@ipMatch`, CRS IP reputation, allow and deny lists --
    /// evaluated against an empty string and never matched.
    pub fn set_client_addr(&mut self, ip: &str, port: u16) {
        self.request.client_ip = ip.to_string();
        self.request.client_port = port;
    }

    /// Set the local address, backing `SERVER_ADDR` and `SERVER_PORT`.
    pub fn set_server_addr(&mut self, ip: &str, port: u16) {
        self.request.server_addr = ip.to_string();
        self.request.server_port = port;
    }

    /// Set the server name, backing `SERVER_NAME`.
    pub fn set_server_name(&mut self, name: &str) {
        self.request.server_name = name.to_string();
    }

    /// Every variable that caused a rule to match, in order.
    ///
    /// Pairs with [`matched_rules`](Self::matched_rules): that says which
    /// rules fired, this says what they saw.
    pub fn matched_data(&self) -> &[MatchedData] {
        self.matched_data.as_slice(&self.ruleset)
    }

    /// Record what every `setvar` does, for [`setvar_effects`](Self::setvar_effects).
    ///
    /// Off by default: a rule that matches many values runs its `setvar` for
    /// each, so a request with hundreds of arguments records thousands of
    /// entries (about 250 KB with stock CRS at paranoia 1 for 200 arguments
    /// that each trip several rules). Call this before processing the request.
    pub fn set_record_setvar_effects(&mut self, enabled: bool) {
        self.record_setvar_effects = enabled;
    }

    /// Every `setvar` that ran in this transaction, in order of execution.
    ///
    /// Empty unless [`set_record_setvar_effects`](Self::set_record_setvar_effects)
    /// was enabled first. A rule over several values (`ARGS`, request headers)
    /// runs its `setvar` once per matching value, as libmodsecurity does, and
    /// each run is an entry.
    ///
    /// A `setvar` on a chain link runs when that link matches, so a chain that
    /// fails later still leaves the effects of its earlier links here; they are
    /// attributed to the chain's starter. A `setvar` of a rule with no id is
    /// not listed.
    ///
    /// Pairs with [`matched_rules`](Self::matched_rules) and
    /// [`matched_data`](Self::matched_data): those say which rules fired and
    /// what they saw, this says what they did to TX.
    pub fn setvar_effects(&self) -> &[SetVarEffect] {
        &self.setvar_effects
    }

    /// Process the request URI.
    pub fn process_uri(&mut self, uri: &str, method: &str, protocol: &str) -> Result<()> {
        self.request.set_uri(uri);
        self.request.set_method(method);
        self.request.set_protocol(protocol);
        Ok(())
    }

    /// Process the request line as the bytes the request carried, none of
    /// which need be UTF-8. No byte is replaced before the rules see it.
    pub fn process_uri_bytes(&mut self, uri: &[u8], method: &[u8], protocol: &[u8]) -> Result<()> {
        self.request.set_uri_bytes(uri);
        self.request.set_method_bytes(method);
        self.request.set_protocol_bytes(protocol);
        Ok(())
    }

    /// Add a request header.
    pub fn add_request_header(&mut self, name: &str, value: &str) -> Result<()> {
        self.request.add_header(name, value);
        Ok(())
    }

    /// Add a parameter of the route the request was matched to, for
    /// `ARGS_PATH`. `ARGS` and `ARGS_NAMES` read the parameters after the
    /// arguments of the query string and the body.
    ///
    /// A rule finds a parameter whatever case it names it in, and a match
    /// is reported under the name given here. `@restpath` supplies the
    /// parameters of the template it matches the same way.
    pub fn add_path_argument(&mut self, name: &str, value: &str) {
        self.add_path_argument_bytes(name.as_bytes(), value.as_bytes());
    }

    /// Add a parameter of the route as the bytes the request carried, which
    /// need not be UTF-8.
    pub fn add_path_argument_bytes(&mut self, name: &[u8], value: &[u8]) {
        self.request.add_path_argument(name, value);
    }

    /// Add a request header as the bytes the request carried, which need
    /// not be UTF-8.
    pub fn add_request_header_bytes(&mut self, name: &[u8], value: &[u8]) -> Result<()> {
        self.request.add_header_bytes(name, value);
        Ok(())
    }

    /// Process request headers (Phase 1).
    pub fn process_request_headers(&mut self) -> Result<()> {
        self.process_headers(BodySide::Request, |_| {})
    }

    /// Append data to request body.
    ///
    /// What [`write_request_body`](Self::write_request_body) does, without
    /// telling how much of the data was kept.
    pub fn append_request_body(&mut self, data: &[u8]) -> Result<()> {
        self.write_request_body(data).map(|_| ())
    }

    /// Process request body (Phase 2).
    pub fn process_request_body(&mut self) -> Result<()> {
        self.process_body(BodySide::Request)
    }

    /// Run the body processor the request selects over the body.
    fn inspect_request_body(&mut self) {
        let content_type = self
            .request
            .headers
            .get("content-type")
            .and_then(|v| v.first().map(|s| s.to_string()));
        let ct_lower = content_type
            .as_deref()
            .map(|ct| ct.trim_start().to_ascii_lowercase())
            .unwrap_or_default();

        // ctl:requestBodyAccess=Off, typically set in phase 1, suppresses body
        // parsing entirely. Phase 2 rules still run; they just find no ARGS_POST
        // or FILES, which is what disabling body access means.
        if !self.request_body_accessible() {
            return;
        }

        // ctl:requestBodyProcessor overrides Content-Type sniffing. CRS relies
        // on this to force a processor when the header is absent or lying.
        if let Some(forced) = self.forced_body_processor() {
            self.run_body_processor(forced, content_type.as_deref().unwrap_or_default());
            return;
        }

        if ct_lower.starts_with("multipart/form-data") {
            // Multipart body processor: populates ARGS_POST, FILES,
            // MULTIPART_PART_HEADERS and the MULTIPART_* flags. Never fall
            // back to the urlencoded parser for multipart payloads — that
            // would produce bogus ARGS.
            self.process_multipart_body(content_type.as_deref());
        } else if self.autodetect_structured_bodies && is_xml_content_type(&ct_lower) {
            self.process_xml_body();
        } else if self.autodetect_structured_bodies && is_json_content_type(&ct_lower) {
            // JSON bodies previously fell through to the urlencoded parser,
            // which extracts nothing usable from them -- so ARGS was empty and
            // rules like CRS 942100 (`SecRule ARGS "@detectSQLi"`) had nothing
            // to inspect. An injection payload was blocked in a form body and
            // passed unexamined in a JSON body.
            self.process_json_body();
        } else {
            self.request.parse_form_body();
            if ct_lower.starts_with("application/x-www-form-urlencoded") {
                self.request.body_processor = "URLENCODED".to_string();
            }
        }
    }

    /// Run the multipart body processor, recording any failure.
    ///
    /// As with JSON and XML, a failure is not fatal: phase 2 still runs so
    /// rules testing `REQBODY_ERROR` or `MULTIPART_STRICT_ERROR` can act on
    /// it. Not a warning: the client chooses the body, per request.
    ///
    /// The ruleset selects the reading: ModSecurity's, or Coraza's with
    /// `CompileOptions::coraza_multipart`.
    fn process_multipart_body(&mut self, content_type: Option<&str>) {
        let content_type = content_type.unwrap_or_default();
        let parsed = if self.ruleset.options().coraza_multipart {
            // The header's bytes: a boundary need not be UTF-8
            self.request
                .parse_coraza_multipart_body(&crate::bytes::request_bytes(content_type))
        } else {
            self.request.parse_multipart_body(content_type)
        };
        if !parsed {
            tracing::debug!(
                error = ?self.request.body_error,
                "multipart body could not be processed; REQBODY_ERROR is set"
            );
        }
    }

    /// The body processor `ctl:requestBodyProcessor` selected, if any.
    fn forced_body_processor(&self) -> Option<&'static str> {
        let forced = self.controls.request_body_processor()?;
        SUPPORTED_BODY_PROCESSORS
            .iter()
            .copied()
            .find(|known| *known == forced)
    }

    /// Run the body processor called `processor` over the body.
    fn run_body_processor(&mut self, processor: &str, content_type: &str) {
        match processor {
            "MULTIPART" => self.process_multipart_body(Some(content_type)),
            "URLENCODED" => {
                self.request.parse_form_body();
                self.request.body_processor = "URLENCODED".to_string();
            }
            "JSON" => self.process_json_body(),
            "XML" => self.process_xml_body(),
            // The body as it is, for REQUEST_BODY.
            "RAW" => self.request.body_processor = "RAW".to_string(),
            // CtlDirective::parse admits no other value.
            other => debug_assert!(false, "unsupported body processor: {other}"),
        }
    }

    /// Run the XML body processor, recording any failure.
    ///
    /// As with JSON, a failure is not fatal: phase 2 still runs so a rule
    /// testing `REQBODY_ERROR` can act on it.
    fn process_xml_body(&mut self) {
        if let Err(e) = self.request.parse_xml_body() {
            tracing::debug!(
                error = %e,
                "request body could not be processed as XML; REQBODY_ERROR is set"
            );
        }
    }

    /// Run the JSON body processor, recording any failure.
    ///
    /// A failure is deliberately not fatal: the request still goes through
    /// phase 2 so that rules testing `REQBODY_ERROR` can act on it, which is
    /// how CRS rule 200002 blocks bodies it could not parse. Dropping the
    /// request here instead would take that decision away from the ruleset.
    fn process_json_body(&mut self) {
        if let Err(e) = self.request.parse_json_body() {
            tracing::debug!(
                error = %e,
                "request body could not be processed as JSON; REQBODY_ERROR is set"
            );
        }
    }

    /// Set the response's status code and protocol (`RESPONSE_STATUS`,
    /// `RESPONSE_PROTOCOL`), before `process_response_headers`.
    pub fn set_response_status(&mut self, status: u16, protocol: &str) {
        self.response.set_status(status);
        self.response.set_protocol(protocol);
    }

    /// Add a response header.
    pub fn add_response_header(&mut self, name: &str, value: &str) -> Result<()> {
        self.response.add_header(name, value);
        Ok(())
    }

    /// Add a response header as the bytes the response carried, which need
    /// not be UTF-8.
    pub fn add_response_header_bytes(&mut self, name: &[u8], value: &[u8]) -> Result<()> {
        self.response.add_header_bytes(name, value);
        Ok(())
    }

    /// Store the response's status code and protocol and process the
    /// response headers (Phase 3).
    ///
    /// [`set_response_status`](Self::set_response_status) followed by
    /// [`process_response_headers`](Self::process_response_headers), except
    /// that a call that does not run the phase leaves the status and the
    /// protocol the phase saw in place.
    pub fn process_response_headers_with_status(
        &mut self,
        status: u16,
        protocol: &str,
    ) -> Result<()> {
        self.process_headers(BodySide::Response, |tx| {
            tx.set_response_status(status, protocol)
        })
    }

    /// Process response headers (Phase 3).
    pub fn process_response_headers(&mut self) -> Result<()> {
        self.process_headers(BodySide::Response, |_| {})
    }

    /// Append data to response body.
    ///
    /// What [`write_response_body`](Self::write_response_body) does, without
    /// telling how much of the data was kept.
    pub fn append_response_body(&mut self, data: &[u8]) -> Result<()> {
        self.write_response_body(data).map(|_| ())
    }

    /// Process response body (Phase 4).
    pub fn process_response_body(&mut self) -> Result<()> {
        self.process_body(BodySide::Response)
    }

    /// Process logging phase (Phase 5).
    pub fn process_logging(&mut self) -> Result<()> {
        self.phase = Phase::Logging;
        self.run_phase(Phase::Logging)?;
        Ok(())
    }

    /// Get current intervention (if any).
    pub fn intervention(&self) -> Option<&Intervention> {
        self.intervention.as_ref()
    }

    /// Check if there's an intervention.
    pub fn has_intervention(&self) -> bool {
        self.intervention.is_some()
    }

    /// The messages of the rules that matched, in order, as ModSecurity logs
    /// them (`RuleMessage::log_line`).
    pub fn messages(&self) -> &[RuleMessage] {
        self.messages.as_slice(&self.ruleset)
    }

    /// Why the request body processor could not process the body
    /// (`REQBODY_ERROR_MSG`), if it could not.
    pub fn request_body_error(&self) -> Option<&str> {
        self.request.body_error.as_deref()
    }

    /// Get matched rule IDs.
    pub fn matched_rules(&self) -> &[String] {
        self.matched_rules.as_slice(&self.ruleset)
    }

    /// The ids [`matched_rules`](Self::matched_rules) gives, borrowed from
    /// the ruleset: a caller that only looks each one up, on every request,
    /// does not have them copied first.
    pub fn matched_rule_ids(&self) -> impl Iterator<Item = &str> {
        self.matched_rules.ids(&self.ruleset)
    }

    /// Get the anomaly score: the value of `TX:anomaly_score`, or 0 when no
    /// rule has set it.
    pub fn anomaly_score(&self) -> i32 {
        self.tx
            .get(ANOMALY_SCORE)
            .and_then(|values| values.first()?.parse().ok())
            .unwrap_or(0)
    }

    /// Get the TX collection.
    pub fn tx(&self) -> &TxCollection {
        &self.tx
    }

    /// Get mutable TX collection.
    pub fn tx_mut(&mut self) -> &mut TxCollection {
        self.untouched = false;
        &mut self.tx
    }

    /// The engine mode in force for this transaction.
    ///
    /// `ctl:ruleEngine` overrides the ruleset's configured mode for the
    /// remainder of the transaction; with no override this is the ruleset's
    /// own mode.
    pub fn engine_mode(&self) -> RuleEngineMode {
        self.controls.engine_mode(self.ruleset.engine_mode())
    }

    /// The request as the rules saw it: its line, addresses, headers and
    /// arguments. For an embedding application that reports on the
    /// transaction once it has been inspected.
    pub fn request_data(&self) -> &RequestData {
        &self.request
    }

    /// The response as the rules saw it: its status and headers.
    pub fn response_data(&self) -> &ResponseData {
        &self.response
    }

    /// Run rules for a specific phase.
    fn run_phase(&mut self, phase: Phase) -> Result<()> {
        let mut open_record = None;
        let result = self.run_rules(phase, &mut open_record);
        // The phase is over and its last match stays `MATCHED_VAR` for the
        // next one, so this one record gets a copy.
        if open_record == Some(OpenRecord::Recorded) {
            if let (Some(record), Some((name, value))) = (
                self.matched_data.records_mut().last_mut(),
                self.matched_vars.first(),
            ) {
                record.variable.clone_from(name);
                record.value.clone_from(value);
            }
        }
        result
    }

    /// Run the rules of a phase. `open_record` is set while the last record
    /// still waits for its variable and value (see [`OpenRecord`]).
    fn run_rules(&mut self, phase: Phase, open_record: &mut Option<OpenRecord>) -> Result<()> {
        let untouched = std::mem::take(&mut self.untouched);
        // The logging phase runs for a transaction a rule intervened in, as
        // in ModSecurity: it is where a ruleset reports what it found.
        if self.allow_through.is_some_and(|last| phase <= last)
            || (self.intervention.is_some() && phase != Phase::Logging)
        {
            return Ok(());
        }

        // ctl:ruleEngine overrides the ruleset's mode for this transaction, so
        // the effective mode has to be re-read rather than captured once: a
        // rule in an earlier phase may have switched it off.
        if self.engine_mode() == RuleEngineMode::Off {
            return Ok(());
        }

        // Keep the immutable ruleset alive independently of mutable transaction state.
        let ruleset = Arc::clone(&self.ruleset);
        let rules = ruleset.rules_for_phase(phase);
        let plans = ruleset.plans_for_phase(phase);
        // A phase that resumes behind a marker has passed none up to it.
        let mut resumed_behind = None;
        self.widths = Widths::of(&self.request);

        // The leading rules of phase 1 that read only TX leave the same state
        // behind in every transaction that starts them with nothing in it, so
        // that state was prepared when the ruleset loaded. A caller that wants
        // the `setvar` effects gets them from the rules themselves.
        let start = match ruleset.initial_state() {
            Some(initial)
                if phase == Phase::RequestHeaders && untouched && !self.record_setvar_effects =>
            {
                initial.restore(self, open_record)
            }
            _ => match self.pending_marker.take() {
                Some(marker) => match ruleset.first_marker(&marker, phase) {
                    Some(position) => {
                        resumed_behind = Some(marker);
                        position
                    }
                    None => {
                        self.pending_marker = Some(marker);
                        return Ok(());
                    }
                },
                None => 0,
            },
        };
        if !ruleset.options().unknown_matched_var {
            return self.run_rules_from(rules, plans, Uncounted, start, phase, open_record);
        }
        let markers = ruleset.markers_for_phase(phase);
        let next = match resumed_behind {
            Some(marker) => markers
                .iter()
                .position(|ahead| *ahead.name == *marker)
                .map_or(0, |marker| marker + 1),
            None => markers.partition_point(|marker| marker.position < start),
        };
        let markers = Counted::new(&markers[next..], rules.len());
        self.run_rules_from(rules, plans, markers, start, phase, open_record)
    }

    /// Run `rules`, the rules of `phase`, from the one at `start`. `plans`
    /// holds their plans by position; a rule past its end runs without one.
    /// `variableless` says whether a match without a variable counts, and
    /// holds the markers still ahead if so.
    fn run_rules_from<M: VariablelessMatches>(
        &mut self,
        rules: &[CompiledRule],
        plans: &[RulePlan],
        mut variableless: M,
        start: usize,
        phase: Phase,
        open_record: &mut Option<OpenRecord>,
    ) -> Result<()> {
        let mut chain_state = ChainState::new();
        // A chain is one logical rule: the starter's actions fire only when
        // every link matches, so they are held here until the chain completes.
        // Held as the starter itself, whose disruptive action, flow and
        // metadata the chain takes, with the `ctl:` of every link so far.
        let mut pending_chain_actions: Option<(usize, Vec<&ControlAction>)> = None;
        // What each link matched, held with the starter's id: a chain that
        // fails part-way did not match, so it leaves nothing in matched_data.
        let mut pending_chain_data: Vec<MatchedData> = Vec::new();
        let mut skip_count: u32 = 0;
        let removal_precedes_skip = self.ruleset.options().coraza_rule_semantics;
        let chain_scoped = self.ruleset.options().chain_scoped_matched_vars;
        // Set by a matched `skipAfter`: where to resume, which is `None` when
        // the marker does not exist. Resolved at load time
        // (`CompiledRule::skip_after_index`).
        let mut skip_after: Option<Option<usize>> = None;

        // Every match is consumed before advancing the rule cursor. Reuse
        // the allocation for later rules that match several values.
        let mut matches = Vec::new();
        let mut idx = start;
        while variableless.rule_at(idx, rules.len(), &mut self.request) {
            // Handle skip. A chain is one rule, as it is in ModSecurity:
            // its links are passed over with its starter.
            if skip_count > 0 {
                // Coraza takes a removed rule out before it counts.
                let uncounted = removal_precedes_skip && {
                    let rule = &rules[idx];
                    self.controls.is_rule_removed(rule.id.as_deref())
                        || self.controls.is_rule_removed_by_tag(rule.tags())
                };
                if !uncounted {
                    skip_count -= 1;
                }
                idx += 1;
                while idx < rules.len() && rules[idx - 1].is_chain {
                    idx += 1;
                }
                continue;
            }

            // Handle skipAfter
            if let Some(target) = skip_after {
                if let Some(marker_idx) = target {
                    // `idx` is already the rule after the one that jumped, so
                    // a marker directly behind that rule sits exactly here.
                    if marker_idx >= idx {
                        idx = marker_idx;
                        skip_after = None;
                        continue;
                    }
                }
                // The marker is unknown, or sits behind the rule that jumped:
                // ModSecurity does not jump backwards, so the rest of the
                // phase is skipped.
                idx += 1;
                continue;
            }

            // A ctl:ruleEngine=Off from an earlier rule stops this phase where
            // it stands, rather than only taking effect from the next phase.
            if self.engine_mode() == RuleEngineMode::Off {
                return Ok(());
            }

            let rule = &rules[idx];

            // ctl:ruleRemoveById or ctl:ruleRemoveByTag excluded this rule for
            // this transaction. Skip it as though it were not in the ruleset --
            // including its chain links, which cannot fire without their
            // starter. A removal selects a chain by its starter: the id or
            // a tag of a link takes nothing out of a chain that is running.
            if !chain_state.in_chain
                && (self.controls.is_rule_removed(rule.id.as_deref())
                    || self.controls.is_rule_removed_by_tag(rule.tags()))
            {
                if rule.is_chain {
                    chain_state.reset();
                    pending_chain_actions = None;
                    pending_chain_data.clear();
                    open_record.take_if(|open| *open == OpenRecord::Held);
                    idx += 1;
                    while idx < rules.len() && rules[idx - 1].is_chain {
                        idx += 1;
                    }
                    continue;
                }
                idx += 1;
                continue;
            }

            // Handle chain continuation
            if chain_state.in_chain && !rule.is_chain && rule.chain_next.is_none() {
                // End of chain, check if previous rules in chain matched
                if !chain_state.chain_matched {
                    chain_state.reset();
                    idx += 1;
                    continue;
                }
            }

            // Evaluate rule
            let plan = plans.get(idx);
            let comparison = plan
                .and_then(|plan| plan.shared_comparison.as_deref())
                .filter(|comparison| {
                    !chain_state.in_chain
                        && self.ruleset.initial_state().is_some_and(|initial| {
                            self.tx.uses_default(initial.tx(), comparison.position)
                        })
                        && !self.controls.has_target_removals(rule.id.as_deref())
                        && !self.controls.has_tag_target_removals(rule.tags())
                });
            if comparison.is_none() && !plan.is_some_and(|plan| plan.rules_out_rule(&self.widths)) {
                // Coraza takes a target removed from a chain out of its links
                // too; ModSecurity compares each link's own id and tags.
                let removals = match chain_state.chain_start {
                    Some(start) if self.ruleset.options().coraza_target_exclusions => &rules[start],
                    _ => rule,
                };
                match plan {
                    Some(plan) if plan.out_of_line => {
                        let starter = chain_state.chain_start.unwrap_or(idx);
                        let chain = (&rules[starter], idx - starter);
                        self.evaluate_out_of_line(rule, removals, plan, chain, &mut matches)?;
                    }
                    _ => self.evaluate_rule(rule, removals, plan, &mut matches)?,
                }
            }
            let prepared = comparison.and_then(|comparison| comparison.record.as_ref());
            let matched = prepared.is_some() || !matches.is_empty();
            // What the rule left behind for the chain: the last match's captures.
            let mut captures = Vec::new();

            if matched {
                // MATCHED_VARS is scoped to the current rule in ModSecurity,
                // so this replaces rather than appends -- otherwise a later
                // rule would read the previous rule's matches. The record of
                // the rule before takes its variable and value from there
                // now that no rule reads them any more.
                //
                // A link of a chain whose matches are scoped to the chain
                // adds to them, and the record of the starter copies what
                // it shows.
                let adds_to_chain = chain_scoped && chain_state.in_chain;
                if M::COUNT {
                    self.request.unmatched_name = None;
                }
                if chain_scoped {
                    self.matched_link_start = if adds_to_chain {
                        self.matched_vars.len()
                    } else {
                        0
                    };
                }
                if let Some(open) = open_record.take() {
                    let record = match open {
                        OpenRecord::Recorded => self.matched_data.records_mut().last_mut(),
                        OpenRecord::Held => pending_chain_data.last_mut(),
                    };
                    if adds_to_chain {
                        if let Some(record) = record {
                            record.close_copied(&self.matched_vars, 0);
                        }
                    } else if let (Some(record), Some((name, value))) =
                        (record, self.matched_vars.first_mut())
                    {
                        record.variable = std::mem::take(name);
                        record.value = std::mem::take(value);
                    }
                }
                if adds_to_chain {
                    // Nothing to clear: the matches of the chain stay.
                } else if let Some(record) = prepared {
                    self.matched_data
                        .push_prepared(RuleAt { phase, index: idx }, &self.ruleset);
                    self.matched_vars.truncate(1);
                    if let Some((name, value)) = self.matched_vars.first_mut() {
                        name.clone_from(&record.variable);
                        value.clone_from(&record.value);
                    } else {
                        self.matched_vars
                            .push((record.variable.clone(), record.value.clone()));
                    }
                } else {
                    self.matched_vars.clear();
                }

                // What a match does was worked out when the rules loaded.
                let on_match = &rule.on_match;
                let capture = rule
                    .actions
                    .iter()
                    .any(|a| matches!(a, Action::Data(DataAction::Capture)));
                let link_rule_id = rule.id.as_deref().or_else(|| {
                    pending_chain_actions
                        .as_ref()
                        .and_then(|(start, _)| rules[*start].id.as_deref())
                });

                // `capture` and `setvar` run once for each variable the
                // operator matched, in order, as libmodsecurity does
                // (`rule_with_operator.cc:255-317`; the TX:N stores are in
                // `operators/rx.cc:104-113`): CRS 920450 sets
                // `tx.header_name_920450_<name>` for every request header so
                // that its chained `@within` can look the restricted ones up.
                // `setvar` runs as soon as its own link matches, whether or
                // not the rest of the chain does (`executeActionsIndependent
                // OfChainedRuleResult`), and CRS relies on it (a starter's
                // `setvar:tx.x=%{MATCHED_VAR}` is read by the links after it).
                // Every other action waits for the whole chain. A continuation
                // link has no id; its effects belong to the chain's starter.
                for (n, m) in matches.drain(..).enumerate() {
                    let mut whole = None;
                    if let Some(var) = m.matched_variable {
                        whole = var.portion;
                        // The audit record keeps the first match only: one
                        // entry per rule, however many values it hit. Its
                        // variable and value stay in `matched_vars` until the
                        // next match replaces them (`OpenRecord`).
                        // A chain link's entry waits for the chain to complete.
                        if n == 0 {
                            let entry = MatchedData {
                                rule_id: link_rule_id.map(str::to_string),
                                variable: String::new(),
                                value: String::new(),
                                matched_portion: if capture { whole.clone() } else { whole.take() },
                            };
                            if rule.is_chain || chain_state.in_chain {
                                pending_chain_data.push(entry);
                                *open_record = Some(OpenRecord::Held);
                            } else {
                                self.matched_data.records_mut().push(entry);
                                *open_record = Some(OpenRecord::Recorded);
                            }
                        }
                        self.matched_vars.push((var.name, var.value));
                    } else if M::COUNT {
                        self.request.unmatched_name = Some(UNKNOWN_NAME);
                    }
                    // TX:0 (the whole match) and TX:1..TX:9, before any setvar
                    // reads `%{tx.N}`.
                    if capture {
                        match rule.operator_spec.name {
                            // An address dataset match publishes nothing.
                            OperatorName::IpMatchFromDataset => {}
                            OperatorName::ValidateNid => self.store_candidates(&m.captures),
                            _ => self.store_captures(whole, &m.captures),
                        }
                    }
                    for op in &on_match.setvar_ops {
                        self.apply_setvar(op, link_rule_id);
                    }
                    if self.reporting.is_on() {
                        let at = RuleAt { phase, index: idx };
                        self.report_match(at, rule, n == 0, chain_state.in_chain);
                    }
                    captures = m.captures;
                }
                // The record of a link that added to the matches of its
                // chain does not show the first of them, which the next
                // match would give it.
                if adds_to_chain {
                    if let Some(open) = open_record.take() {
                        let record = match open {
                            OpenRecord::Recorded => self.matched_data.records_mut().last_mut(),
                            OpenRecord::Held => pending_chain_data.last_mut(),
                        };
                        if let Some(record) = record {
                            record.close_copied(&self.matched_vars, self.matched_link_start);
                        }
                    }
                }

                if rule.is_chain {
                    // A link that expects more links after it. Hold the
                    // starter's remaining actions: nothing else may fire until
                    // the whole chain has matched. The starter's id is held
                    // back too, so a chain that later fails does not count as
                    // a match.
                    //
                    // Coraza runs the ctl of a link as the link matches,
                    // whatever becomes of the chain.
                    let eager = self.ruleset.options().coraza_rule_semantics;
                    if eager {
                        self.apply_controls(&on_match.control_ops, phase);
                    }
                    if !chain_state.in_chain {
                        chain_state.start_chain(idx);
                        let held = if eager {
                            Vec::new()
                        } else {
                            on_match.control_ops.iter().collect()
                        };
                        pending_chain_actions = Some((idx, held));
                    } else if let (Some((_, held_controls)), false) =
                        (pending_chain_actions.as_mut(), eager)
                    {
                        // A middle link: its ctl runs with the chain.
                        held_controls.extend(&on_match.control_ops);
                    }
                    chain_state.continue_chain(true, &captures);
                    idx += 1;
                    continue;
                }

                // Either a standalone rule, or the final link of a chain that
                // has now matched in full. A completed chain keeps the
                // starter's disruptive action, flow and metadata, and runs the
                // ctl of every link.
                let record_id = !chain_state.in_chain || pending_chain_actions.is_some();
                let (acting_index, held_controls) = if chain_state.in_chain {
                    chain_state.reset();
                    self.matched_data
                        .records_mut()
                        .append(&mut pending_chain_data);
                    if *open_record == Some(OpenRecord::Held) {
                        *open_record = Some(OpenRecord::Recorded);
                    }
                    let held = pending_chain_actions.take().unwrap_or((idx, Vec::new()));
                    if plans.get(held.0).is_some_and(|plan| plan.repeated_chain) {
                        if let (Some(history), Some(id)) =
                            (&mut self.chain_history, &rules[held.0].id)
                        {
                            history.complete(id);
                        }
                    }
                    held
                } else {
                    (idx, Vec::new())
                };
                let acting_rule = &rules[acting_index];
                let acting_at = RuleAt {
                    phase,
                    index: acting_index,
                };
                if record_id && acting_rule.id.is_some() {
                    self.matched_rules.push(acting_at, &self.ruleset);
                }
                if record_id && self.reporting.is_on() {
                    self.report_rule(acting_at, acting_rule);
                }

                // The acting rule's metadata, prepared at load, with its
                // message's macros expanded now, while MATCHED_VAR and TX:0 are
                // this match's: for a match that logs (every rule but a nolog
                // one, as v3's m_saveMessage) or intervenes, and the
                // intervention below carries the same text
                let prepared = &acting_rule.metadata;
                let logs = !prepared.nolog;
                let disruptive = acting_rule.on_match.disruptive.is_some();
                // A text without a macro is the rule's own and is not copied.
                let expand = |text: &Option<String>| {
                    text.as_ref()
                        .filter(|text| operand_macro::macro_start(text).is_some())
                        .map(|text| self.expand_operator_macros(text).into_owned())
                };
                let mut texts = (logs || disruptive)
                    .then(|| (expand(&prepared.msg), expand(&prepared.logdata)));
                if logs {
                    // The texts are copied only when an intervention may
                    // carry them too.
                    let (msg, data) = if disruptive {
                        texts.clone()
                    } else {
                        texts.take()
                    }
                    .unwrap_or_default();
                    let record = MessageRecord {
                        rule: acting_at,
                        msg,
                        data,
                    };
                    self.messages.push(record, &self.ruleset);
                }
                // What an intervention carries, made only if there is one.
                let metadata = move || {
                    let mut meta = prepared.clone();
                    if let Some((msg, logdata)) = texts {
                        meta.msg = msg.or(meta.msg);
                        meta.logdata = logdata.or(meta.logdata);
                    }
                    meta
                };

                // Apply ctl: overrides before the disruptive action below, so
                // that ctl:ruleEngine=DetectionOnly on the same rule governs
                // whether that rule blocks. The links' ctl held so far, then
                // this rule's own.
                self.apply_controls(held_controls, phase);
                self.apply_controls(&on_match.control_ops, phase);

                // Handle flow control
                match &acting_rule.on_match.flow {
                    FlowOutcome::Chain => {
                        if !chain_state.in_chain {
                            chain_state.start_chain(idx);
                        }
                        chain_state.continue_chain(true, &captures);
                    }
                    FlowOutcome::Skip(n) => {
                        skip_count = *n;
                    }
                    FlowOutcome::SkipAfter(marker) => {
                        // The flow outcome is the last flow action of the
                        // rule it came from, which is the one resolved.
                        skip_after = Some(acting_rule.skip_after_index);
                        variableless.jump(acting_rule.skip_after_index, marker, rules.len());
                        // A multiphase ruleset goes on at a marker this
                        // phase does not have ahead in the next phase.
                        if acting_rule.skip_after_index.is_none()
                            && self.ruleset.options().multiphase
                        {
                            self.pending_marker = Some(marker.as_str().into());
                        }
                    }
                    FlowOutcome::Continue => {}
                }

                // Handle disruptive action
                if let Some(outcome) = &acting_rule.on_match.disruptive {
                    // Only apply if not in detection-only mode
                    let should_block = self.engine_mode() == RuleEngineMode::On;
                    if !should_block {
                        self.report_detection(outcome, acting_rule.on_match.status, phase);
                    }
                    let coraza = self.ruleset.options().coraza_rule_semantics;

                    let intervention = match outcome {
                        DisruptiveOutcome::Deny(status) => should_block
                            .then(|| Intervention::deny(*status, phase, rule.id.clone())),
                        DisruptiveOutcome::Block => should_block.then(|| {
                            Intervention::deny(self.default_status, phase, rule.id.clone())
                        }),
                        // Coraza allows nothing in an engine that only
                        // detects.
                        DisruptiveOutcome::Allow
                        | DisruptiveOutcome::AllowPhase
                        | DisruptiveOutcome::AllowRequest
                            if coraza && !should_block =>
                        {
                            None
                        }
                        DisruptiveOutcome::Allow => {
                            self.allow_through = Some(Phase::Logging);
                            return Ok(());
                        }
                        // The rest of this phase.
                        DisruptiveOutcome::AllowPhase => return Ok(()),
                        // The rest of the request phases; in a later phase
                        // there is nothing left to allow.
                        DisruptiveOutcome::AllowRequest => {
                            if phase.is_request_phase() {
                                self.allow_through = Some(Phase::RequestBody);
                                return Ok(());
                            }
                            None
                        }
                        DisruptiveOutcome::Redirect(url) => should_block.then(|| {
                            let mut intervention =
                                Intervention::redirect(url.clone(), phase, rule.id.clone());
                            if let Some(status) = acting_rule.on_match.status {
                                intervention.status = status;
                            }
                            intervention
                        }),
                        DisruptiveOutcome::Drop => should_block.then(|| {
                            let mut intervention = Intervention::drop(phase, rule.id.clone());
                            if let Some(status) = acting_rule.on_match.status {
                                intervention.status = status;
                            }
                            intervention
                        }),
                        // Continue processing
                        DisruptiveOutcome::Pass => None,
                    };
                    if let Some(mut intervention) = intervention {
                        intervention.add_metadata(metadata());
                        if coraza && phase == Phase::Logging {
                            // Coraza answers for the last rule that
                            // intervened while logging, and logs on.
                            self.intervention = Some(intervention);
                        } else {
                            // The logging phase also runs for a transaction
                            // that was answered already, and that answer
                            // stands.
                            self.intervention.get_or_insert(intervention);
                            return Ok(());
                        }
                    }
                }
            } else {
                // Rule didn't match. If it belongs to a chain, the chain as a
                // whole cannot match: drop the starter's held actions and skip
                // past the remaining links so they are never evaluated on
                // their own.
                if chain_state.in_chain || rule.is_chain {
                    chain_state.reset();
                    pending_chain_actions = None;
                    pending_chain_data.clear();
                    open_record.take_if(|open| *open == OpenRecord::Held);
                    while idx < rules.len() && rules[idx].is_chain {
                        idx += 1;
                    }
                    idx += 1;
                    continue;
                }
            }

            // End chain if this is the last rule in chain
            if chain_state.in_chain && !rule.is_chain {
                chain_state.end_chain();
            }

            idx += 1;
        }

        Ok(())
    }

    /// Apply the `ctl:` actions of a rule that matched in `phase`.
    fn apply_controls<'c>(
        &mut self,
        controls: impl IntoIterator<Item = &'c ControlAction>,
        phase: Phase,
    ) {
        for ctl in controls {
            let directive = CtlDirective::parse(ctl);
            // A body limit set once the body is in has nothing left
            // to bound.
            let late = match directive {
                CtlDirective::RequestBodyLimit(_) => phase > Phase::RequestHeaders,
                CtlDirective::ResponseBodyLimit(_) => phase > Phase::ResponseHeaders,
                _ => false,
            };
            if !late {
                // REQBODY_PROCESSOR names the choice from here on.
                if let CtlDirective::RequestBodyProcessor(processor) = &directive {
                    self.request.body_processor.clone_from(processor);
                }
                self.controls.apply(directive);
            }
        }
    }

    /// Take out of `matches`, the matches of the link at `depth` of a chain
    /// evaluated in more than one phase, those that would complete the chain
    /// on values it has completed with before.
    #[cold]
    fn drop_repeated_matches(
        &mut self,
        starter: &CompiledRule,
        depth: usize,
        link: &CompiledRule,
        matches: &mut Vec<RuleMatch>,
    ) {
        let Some(id) = starter.id.as_deref() else {
            return;
        };
        let history = self.chain_history.get_or_insert_with(Default::default);
        let mut first = true;
        matches.retain(|found| {
            let field = found.matched_variable.as_ref().map(|variable| {
                let collection = variable.name.split(':').next().unwrap_or_default();
                (collection.into(), variable.value.clone())
            });
            let accepted = history.accept(id, depth, first, !link.is_chain, field);
            first &= !accepted;
            accepted
        });
    }

    /// Evaluate a single rule.
    ///
    /// Inlined into the loop over a phase's rules: preparing the initial
    /// state at load calls it too, and a second caller would otherwise make
    /// it a function of its own on the request path. Always, because as a
    /// hint it stopped being followed once the function had grown.
    #[inline(always)]
    fn evaluate_rule(
        &self,
        rule: &CompiledRule,
        // The rule whose id and tags `ctl:` target removals are compared with.
        removals: &CompiledRule,
        plan: Option<&RulePlan>,
        matches: &mut Vec<RuleMatch>,
    ) -> Result<()> {
        let resolver = VariableResolver::new(
            &self.request,
            &self.response,
            &self.tx,
            // MATCHED_VAR is the value the previous rule matched on. This was
            // a literal `None`, so a rule reading MATCHED_VAR could never
            // fire, however many rules had matched before it.
            self.matched_vars.last().map(|(_, value)| value.as_str()),
            &self.matched_vars,
            &self.captures,
        );

        // A rule with no variable specs at all (i.e. SecAction) runs its
        // operator unconditionally — this is how CRS sets up TX thresholds.
        if rule.variables.is_empty() {
            let result = rule.operator.execute("");
            let matched = if rule.operator_negated {
                !result.matched
            } else {
                result.matched
            };
            // A SecAction has no variable, so there is nothing to report
            // as the match target.
            if matched {
                matches.push(RuleMatch {
                    captures: result.captures,
                    matched_variable: None,
                });
            }
            return Ok(());
        }

        // If the operator argument references runtime macros (e.g.
        // `@ge %{tx.inbound_anomaly_score_threshold}`), expand them against the
        // current TX state and recompile the operator so the comparison runs
        // against the resolved value. Otherwise use the precompiled operator,
        // which for an operand the engine cannot resolve is one that never
        // matches. The expansion waits for the first value: a rule whose
        // targets resolve to nothing never runs its operator.
        let expands_operand = !rule.operand_unresolvable && rule.operand_has_macro;
        let mut within_words = None;
        let mut dynamic_operator: Option<Option<Arc<dyn Operator>>> = None;

        // Apply transformations and match every value, as the resolver
        // produces it: no target's values are gathered first.
        //
        // Variables that resolve to nothing (e.g. an absent header) leave
        // nothing to test. ModSecurity does not run the operator when there
        // is no value to run it against, so the rule does not match --
        // including when the operator is negated. Reporting a negated
        // operator as a match there inverts "this variable is absent" into
        // "every request matches", which is how an unimplemented variable
        // turned CRS 920100 (`REQUEST_LINE "!@rx ..."`) into a rule that
        // denied all traffic. Absence is tested with `&VAR "@eq 0"`, which
        // always has a value, the count. The same holds for a rule whose
        // targets `ctl:` exclusions removed entirely.
        let too_short = plan.and_then(|plan| plan.too_short.as_ref());
        // `@validateSchema` checks the JSON request body once it has been
        // processed, whatever the rule targets. Before that, or for a body
        // of another kind, it checks the target's value.
        let schema_body = (rule.operator_spec.name == OperatorName::ValidateSchema)
            .then(|| self.request.json_body())
            .flatten();
        // The operator of a rule whose operand has no macro is the one
        // compiled with the rule.
        let compiled_operator: Option<&dyn Operator> =
            (!expands_operand).then(|| rule.operator.as_ref());
        let mut test = |name: TargetName<'_, '_>, value: &str| {
            let operator: &dyn Operator = if let Some(operator) = compiled_operator {
                operator
            } else if let Some(key) = plan.and_then(|p| p.within_tx_key.as_deref()) {
                within_words.get_or_insert_with(|| {
                    let words = self.tx.values(key).first().map_or("", String::as_str);
                    crate::operators::WithinWords::new(words)
                })
            } else {
                let compiled = dynamic_operator.get_or_insert_with(|| {
                    let expanded = self.expand_operator_macros(&rule.operator_spec.argument);
                    let options = self.ruleset.options();
                    if let Some(selected) = options.operator(rule.operator_spec.name, &expanded) {
                        Ok(selected)
                    } else {
                        compile_operator(&OperatorSpec {
                            negated: rule.operator_spec.negated,
                            name: rule.operator_spec.name,
                            argument: expanded.into_owned(),
                        })
                    }
                    // An expanded argument can come from the request
                    // (`@rx %{request_headers.x}`), so it may not compile.
                    // ModSecurity v3 treats that as neither a match nor a
                    // mismatch: the rule does not fire, negated or not, and
                    // evaluation goes on (operators/rx.cc,
                    // owasp-modsecurity/ModSecurity#3123). Returning the
                    // error instead would end the phase, and the rules after
                    // this one, the blocking evaluation among them, would
                    // never run.
                    .map_err(|err| {
                        tracing::debug!(
                            rule_id = rule.id.as_deref().unwrap_or("-"),
                            error = %err,
                            "expanded operator argument does not compile; the rule does not match"
                        );
                    })
                    .ok()
                });
                match compiled.as_deref() {
                    Some(operator) => operator,
                    None => return,
                }
            };

            // A value the rule's regex cannot match whatever the
            // transformations make of it is not transformed.
            if too_short.is_some_and(|bounds| bounds.rules_out(value.as_bytes())) {
                return;
            }

            // multiMatch: the operator at every stage of the pipeline, the
            // first stage that matches being the match (CRS 930110 finds
            // `..\` before t:cmdLine deletes the backslash)
            let (transformed, result) = if let Some(body) = schema_body {
                let transformed = rule.transformations.apply(value);
                let mut result = operator.execute_for_rule(body, rule.operator_negated);
                // A violation is reported against the target the rule named.
                if result.matched {
                    result.matched_value = Some(transformed.to_string());
                }
                (transformed, result)
            } else if rule.multi_match {
                if plan.is_some_and(|plan| plan.every_stage) {
                    self.test_every_stage(rule, operator, &name, value, matches);
                    return;
                }
                let Some(hit) = rule.transformations.find_stage(value, |stage| {
                    let result = operator.execute_for_rule(stage, rule.operator_negated);
                    (result.matched != rule.operator_negated).then_some(result)
                }) else {
                    return;
                };
                hit
            } else {
                let transformed = rule.transformations.apply(value);
                let result = operator.execute_for_rule(&transformed, rule.operator_negated);
                (transformed, result)
            };

            let final_match = if rule.operator_negated {
                !result.matched
            } else {
                result.matched
            };

            if final_match {
                let matched = MatchedVariable {
                    name: name.rendered(self.ruleset.options().caseless_member_keys),
                    // ModSecurity's MATCHED_VAR is the *variable's* value, not
                    // the portion the operator hit. The portion is reported
                    // separately, since an audit log wants both: the value to
                    // judge the match, the portion to see what triggered it.
                    value: transformed.into_owned(),
                    portion: result.matched_value,
                };
                matches.push(RuleMatch {
                    captures: result.captures,
                    matched_variable: Some(matched),
                });
            }
        };

        // A spec in count mode (`&VAR`) contributes the *number* of matching
        // values as a single value — 0 when the variable is absent — rather
        // than the values themselves. This matches ModSecurity's `&VARIABLE`
        // semantics and is what CRS's `SecRule &TX:x "@eq 0"` initialization
        // relies on.
        //
        // ctl:ruleRemoveTargetById and ctl:ruleRemoveTargetByTag drop
        // individual targets from this rule for this transaction. Both checks
        // are hoisted so rules with no exclusion -- effectively all of them --
        // pay one comparison rather than a scan per variable.
        let filter_by_id = self.controls.has_target_removals(removals.id.as_deref());
        let filter_by_tag = self.controls.has_tag_target_removals(removals.tags());
        let rule_has_removals = filter_by_id || filter_by_tag;

        for (position, spec) in rule.variables.iter().enumerate() {
            // An exclusion reduces the count, which is what a rule like
            // `SecRule &ARGS:x "@eq 0"` is asking about.
            let mut count = 0usize;
            if plan.is_some_and(|plan| plan.rules_out_target(position, &self.widths)) {
                continue;
            }
            // An exclusion names one variable, so it can only take values of
            // a target with that variable: the others are not filtered.
            let filter_targets = rule_has_removals
                && self.controls.removes_from_variable(
                    removals.id.as_deref(),
                    removals.tags(),
                    spec,
                );
            let each = |name: ResolvedName<'_>, value: Cow<'_, str>| {
                if filter_targets {
                    // Rendered only for a target a `ctl:` exclusion can concern.
                    let name = &name.rendered();
                    let removed_by_id = filter_by_id
                        && self
                            .controls
                            .is_target_removed(removals.id.as_deref(), spec, name);
                    let removed_by_tag = filter_by_tag
                        && self
                            .controls
                            .is_target_removed_by_tag(removals.tags(), spec, name);
                    if removed_by_id || removed_by_tag {
                        return;
                    }
                }
                if spec.count_mode {
                    count += 1;
                } else {
                    test(TargetName::Value(&name), &value);
                }
            };
            // A target the plan prepared is read where the plan says; the
            // resolver finds any other, and every target without a plan.
            match plan.map(|plan| plan.target(position)) {
                Some(TargetPlan::TxKey {
                    key,
                    lowered,
                    position,
                }) => resolver.visit_tx_key(key, lowered, *position, each),
                Some(TargetPlan::TxRegex { pattern, positions }) => resolver.visit_tx_regex(
                    spec,
                    pattern,
                    positions,
                    self.ruleset.initial_state().map(|state| state.tx()),
                    each,
                ),
                Some(TargetPlan::HeaderKey { key, lowered }) => {
                    resolver.visit_header_key(key, lowered, each)
                }
                Some(TargetPlan::Nothing) => {}
                Some(TargetPlan::Resolver) | None => resolver.visit(spec, each),
            }
            if spec.count_mode {
                test(TargetName::Count(spec), &count.to_string());
            }
        }

        Ok(())
    }

    /// Expand `%{...}` macros in an operator argument, or a rule's message,
    /// against the transaction as it is now.
    ///
    /// Any variable expands, as in libmodsecurity: `MATCHED_VAR` and
    /// `MATCHED_VAR_NAME`, the `TX` collection (thresholds,
    /// `tx.allowed_methods`), `REQUEST_HEADERS.<name>`, a member of any other
    /// collection (CRS 920650 compares REQUEST_METHOD with `%{ARGS._method}`)
    /// and a bare variable name (`%{REQUEST_METHOD}`), else a TX key of that
    /// name. A variable this engine does not resolve expands to nothing.
    fn expand_operator_macros<'a>(&'a self, arg: &'a str) -> Cow<'a, str> {
        // `None` for a variable `TX` does not hold.
        let tx = |name: &str| {
            let value = self.tx.values(name).first()?;
            Some(Cow::Borrowed(value.as_str()))
        };
        // Coraza expands a member its collection does not hold to the text
        // of the macro, where ModSecurity expands it to nothing.
        let keep_absent = self.ruleset.options().coraza_rule_semantics;
        operand_macro::expand(arg, keep_absent, |operand| match operand {
            OperandMacro::MatchedVar => Some(Cow::Borrowed(self.last_match().1)),
            OperandMacro::MatchedVarName => Some(Cow::Borrowed(self.last_match().0)),
            OperandMacro::Tx(name) => tx(name),
            OperandMacro::Bare(name) => {
                let variable = name.to_ascii_uppercase();
                if self.ruleset.options().coraza_rule_semantics {
                    if let Some(member) = self.coraza_member_macro(&variable, "") {
                        return member.map(Cow::Owned);
                    }
                }
                Some(match self.macro_variable(&variable) {
                    Some(value) => Cow::Owned(value.unwrap_or_default()),
                    None => tx(name).unwrap_or_default(),
                })
            }
            OperandMacro::RequestHeader(name) => {
                let headers = &self.request.headers;
                let value = headers.values(&name.to_ascii_lowercase()).first()?;
                Some(Cow::Borrowed(value.as_str()))
            }
            OperandMacro::Member(collection, name) => {
                let collection = collection.to_ascii_uppercase();
                if self.ruleset.options().coraza_rule_semantics {
                    if let Some(member) = self.coraza_member_macro(&collection, name) {
                        return member.map(Cow::Owned);
                    }
                }
                self.macro_variable(&format!("{collection}:{name}"))
                    .flatten()
                    .map(Cow::Owned)
            }
        })
    }

    /// What Coraza expands a macro of the collection `variable` to, or
    /// `None` for a macro it reads as ModSecurity does.
    ///
    /// A collection named alone is its member with the empty key
    /// (`%{ARGS}` for `?=value`), and a member of a collection of names is
    /// that member of the collection it names: `%{ARGS_NAMES.id}` is the
    /// value of `id`.
    #[cold]
    fn coraza_member_macro(&self, variable: &str, key: &str) -> Option<Option<String>> {
        let named = variable.strip_suffix("_NAMES");
        if named.is_none() && !key.is_empty() {
            return None;
        }
        let name = VariableName::from_str(named.unwrap_or(variable))
            .filter(|name| name.is_collection() && name.is_implemented())?;
        let spec = VariableSpec {
            name,
            selection: Some(Selection::Key(key.to_owned())),
            count_mode: false,
            exclusions: Vec::new(),
        };
        Some(self.first_value(&spec))
    }

    /// Evaluate a rule whose plan asks for a step around its evaluation.
    /// `chain` is the starter of the rule's chain and the rule's depth in it.
    #[cold]
    #[inline(never)]
    fn evaluate_out_of_line(
        &mut self,
        rule: &CompiledRule,
        removals: &CompiledRule,
        plan: &RulePlan,
        chain: (&CompiledRule, usize),
        matches: &mut Vec<RuleMatch>,
    ) -> Result<()> {
        if plan.route {
            self.evaluate_route_rule(rule, removals, plan, matches)?;
        } else {
            self.evaluate_rule(rule, removals, Some(plan), matches)?;
        }
        if plan.repeated_chain {
            let (starter, depth) = chain;
            self.drop_repeated_matches(starter, depth, rule, matches);
        }
        Ok(())
    }

    /// Add to `matches` every stage of the transformations of a
    /// `multiMatch` `rule` at which `operator` matches `value`: the value as
    /// it came and after each transformation that changed it
    /// (`CompileOptions::multi_match_every_stage`).
    #[cold]
    #[inline(never)]
    fn test_every_stage(
        &self,
        rule: &CompiledRule,
        operator: &dyn Operator,
        name: &TargetName<'_, '_>,
        value: &str,
        matches: &mut Vec<RuleMatch>,
    ) {
        rule.transformations.find_stage(value, |stage| {
            let result = operator.execute_for_rule(stage, rule.operator_negated);
            if result.matched != rule.operator_negated {
                matches.push(RuleMatch {
                    captures: result.captures,
                    matched_variable: Some(MatchedVariable {
                        name: name.rendered(self.ruleset.options().caseless_member_keys),
                        value: stage.to_owned(),
                        portion: result.matched_value,
                    }),
                });
            }
            // No stage ends the search.
            None::<()>
        });
    }

    /// Evaluate a `@restpath` rule and make the parameters it finds for
    /// its route members of `ARGS_PATH`, for the rules after it. The rule
    /// names them whether or not it is negated.
    fn evaluate_route_rule(
        &mut self,
        rule: &CompiledRule,
        removals: &CompiledRule,
        plan: &RulePlan,
        matches: &mut Vec<RuleMatch>,
    ) -> Result<()> {
        let parameters = Arc::new(RouteParameters::default());
        let recording = CompiledRule {
            operator: Arc::new(RouteOperator {
                route: Arc::clone(&rule.operator),
                parameters: Arc::clone(&parameters),
            }),
            // A route template is not expanded: its braces are placeholders.
            operand_has_macro: false,
            ..rule.clone()
        };
        self.evaluate_rule(&recording, removals, Some(plan), matches)?;
        let mut parameters = parameters.lock().unwrap_or_else(|e| e.into_inner());
        if !parameters.is_empty() {
            for (name, value) in parameters.drain(..) {
                self.request.set_route_parameter(&name, &value);
            }
            // `ARGS` has members the phase did not start with.
            self.widths = Widths::of(&self.request);
        }
        Ok(())
    }

    /// `MATCHED_VAR_NAME` and `MATCHED_VAR` as a macro expands them.
    fn last_match(&self) -> (&str, &str) {
        match (self.request.unmatched_name, self.matched_vars.last()) {
            (Some(name), _) => (name, ""),
            (None, Some((name, value))) => (name, value),
            (None, None) => ("", ""),
        }
    }

    /// The first value of a variable written as a rule target (`ARGS:_method`,
    /// `REQUEST_METHOD`), for a macro, if it has a value. `None` when the
    /// name is not a variable this engine resolves.
    fn macro_variable(&self, target: &str) -> Option<Option<String>> {
        let spec = crate::parser::parse_single_variable(target).ok()?;
        if !spec.name.is_implemented() {
            return None;
        }
        Some(self.first_value(&spec))
    }

    /// The first value `spec` resolves to.
    fn first_value(&self, spec: &VariableSpec) -> Option<String> {
        let resolver = VariableResolver::new(
            &self.request,
            &self.response,
            &self.tx,
            self.matched_vars.last().map(|(_, value)| value.as_str()),
            &self.matched_vars,
            &self.captures,
        );
        resolver.resolve(spec).into_iter().next().map(|(_, v)| v)
    }

    /// Publish the captures of a `capture` rule as `TX:0`..`TX:9`.
    ///
    /// `whole` is the text the operator matched (TX:0); `groups` are the regex
    /// groups, in order (TX:1...). Slots the match did not fill are removed so
    /// a stale value from an earlier rule cannot be read.
    ///
    /// Clearing all ten slots first is deliberate, and differs from
    /// libmodsecurity v3: there each capture is stored on its own and nothing
    /// is removed (`operators/rx.cc:104-113`), so a higher slot written by an
    /// earlier rule survives a match that did not fill it. A rule that reads
    /// `%{tx.3}` after a match with two groups then sees the old value. No
    /// ruleset should depend on a leftover like that, so the stale read is
    /// closed here.
    // Called once, from each copy of the interpreter (`VariablelessMatches`).
    #[inline(always)]
    fn store_captures(&mut self, whole: Option<String>, groups: &[String]) {
        self.tx.delete_captures();
        if let Some(w) = whole {
            self.tx.set(CAPTURE_KEYS[0].to_owned(), w);
        }
        for (i, g) in groups.iter().take(9).enumerate() {
            self.tx.set(CAPTURE_KEYS[i + 1].to_owned(), g.clone());
        }
    }

    /// Publish the candidates `@validateNid` accepted, each under its
    /// position. Slots of rejected candidates keep what they held.
    // Called once, from each copy of the interpreter (`VariablelessMatches`).
    #[inline(always)]
    fn store_candidates(&mut self, candidates: &[String]) {
        for (slot, candidate) in candidates.iter().enumerate() {
            if !candidate.is_empty() {
                self.tx.set(slot.to_string(), candidate.clone());
            }
        }
    }

    /// Apply a setvar operation.
    // Called once, from each copy of the interpreter (`VariablelessMatches`).
    #[inline(always)]
    fn apply_setvar(&mut self, op: &RuleSetVar, rule_id: Option<&str>) {
        // The variable name may carry a macro too (CRS 920450:
        // `tx.header_name_920450_%{tx.0}`, one variable per request header);
        // without expanding it every header would overwrite one variable.
        let name = if operand_macro::macro_start(&op.name).is_some() {
            Cow::Owned(self.expand_operator_macros(&op.name).into_owned())
        } else {
            Cow::Borrowed(op.name.as_str())
        };
        // A macro-bearing value (e.g. `+%{tx.critical_anomaly_score}`) is
        // resolved here, where TX state is available. Which operation it is
        // comes from the text as written, before any expansion.
        let change = match &op.operation {
            SetVarOperation::Macro(raw) => {
                let (kind, operand) = split_setvar_rhs(raw);
                let operand = self.expand_operator_macros(operand);
                match kind {
                    SetVarKind::Set => SetVarChange::Set(operand.into_owned()),
                    SetVarKind::Add => SetVarChange::Increment(leading_int(&operand)),
                    SetVarKind::Subtract => SetVarChange::Decrement(leading_int(&operand)),
                }
            }
            SetVarOperation::Set(value) => SetVarChange::Set(value.clone()),
            SetVarOperation::Increment(n) => SetVarChange::Increment(*n),
            SetVarOperation::Decrement(n) => SetVarChange::Decrement(*n),
            SetVarOperation::Delete => SetVarChange::Delete,
        };

        if let Some(rule_id) = rule_id.filter(|_| self.record_setvar_effects) {
            self.setvar_effects.push(SetVarEffect {
                rule_id: rule_id.to_string(),
                collection: op.collection.to_ascii_lowercase(),
                key: name.to_string(),
                op: change.clone(),
            });
        }

        // The rule's own text is copied only where TX has to own it.
        match change {
            SetVarChange::Set(value) => self.tx.set(name.into_owned(), value),
            SetVarChange::Increment(n) | SetVarChange::Decrement(n)
                if self.ruleset.options().wrapping_setvar =>
            {
                let subtract = matches!(change, SetVarChange::Decrement(_));
                self.tx.add_wrapping(&name, n, subtract);
            }
            SetVarChange::Increment(n) => self.tx.increment(&name, n),
            SetVarChange::Decrement(n) => self.tx.decrement(&name, n),
            SetVarChange::Delete => self.tx.delete(&name),
        }
    }
}

/// How a `setvar` right-hand side changes its variable.
enum SetVarKind {
    /// `setvar:tx.x=value`
    Set,
    /// `setvar:tx.x=+n`
    Add,
    /// `setvar:tx.x=-n`
    Subtract,
}

/// Split a `setvar` right-hand side, as written in the rule, into the
/// operation and the text of its operand.
///
/// libmodsecurity fixes the operation when it parses the rule: `=+` and `=-`
/// are tokens of their own (`seclang-scanner.ll:489-490`, `726-728`, mapped
/// to `sumAndSetOperation` and `substractAndSetOperation` at
/// `seclang-parser.yy:3145-3152`), and only the operand after them is a
/// run-time string. So `setvar:tx.x=%{tx.0}` is an assignment even when
/// `TX:0` expands to `-7`; reading the sign after expansion would turn it into
/// a decrement.
fn split_setvar_rhs(raw: &str) -> (SetVarKind, &str) {
    if let Some(rest) = raw.strip_prefix('+') {
        (SetVarKind::Add, rest)
    } else if let Some(rest) = raw.strip_prefix('-') {
        (SetVarKind::Subtract, rest)
    } else {
        (SetVarKind::Set, raw)
    }
}

/// The integer at the start of an expanded operand, or 0 when there is none.
///
/// libmodsecurity reads the operand with `stoi` and takes 0 if that throws
/// (`set_var.cc:93-100`), so `5abc` is 5, `abc` and the empty string are 0,
/// and a sign belongs to the number: `=+%{tx.0}` with `TX:0` = `-7` adds -7.
/// (Not identical to `stoi`: that is 32-bit, this is 64-bit, and `trim_start`
/// skips Unicode whitespace where `stoi` skips the C locale's `isspace`.)
fn leading_int(s: &str) -> i64 {
    let s = s.trim_start();
    let digits = s
        .strip_prefix(['+', '-'])
        .unwrap_or(s)
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    let sign = s.len() - s.strip_prefix(['+', '-']).unwrap_or(s).len();
    s[..sign + digits].parse().unwrap_or(0)
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("phase", &self.phase)
            .field("has_intervention", &self.intervention.is_some())
            .field("anomaly_score", &self.anomaly_score())
            .field("matched_rules", &self.matched_rules())
            .finish()
    }
}

/// Whether a match that has no variable counts as a match of the variable
/// `UNKNOWN` (`CompileOptions::unknown_matched_var`), and the markers the
/// rules of a phase pass on their way, which are such matches then.
///
/// The interpreter is compiled once for each implementation, so that a
/// ruleset without the option runs the loop it always ran. What the loop
/// calls in one place only is inlined into both copies, as it was into the
/// one: the compiler leaves a function that has two callers out of line.
trait VariablelessMatches {
    /// Whether such a match counts.
    const COUNT: bool;

    /// Whether there is a rule at `idx` of the `len` rules of the phase,
    /// having counted the markers before it, or behind the last rule, as
    /// matches of `request`.
    fn rule_at(&mut self, idx: usize, len: usize, request: &mut RequestData) -> bool;

    /// A rule jumps behind the marker `name` at `position`, or past the
    /// last of the `len` rules when there is no position: the markers up to
    /// the one named are not passed.
    fn jump(&mut self, position: Option<usize>, name: &str, len: usize);
}

/// A match without a variable leaves `MATCHED_VAR` as it is.
struct Uncounted;

impl VariablelessMatches for Uncounted {
    const COUNT: bool = false;

    #[inline(always)]
    fn rule_at(&mut self, idx: usize, len: usize, _: &mut RequestData) -> bool {
        idx < len
    }

    #[inline(always)]
    fn jump(&mut self, _: Option<usize>, _: &str, _: usize) {}
}

/// A match without a variable counts, and so do these markers: those of a
/// phase that are still ahead, in order.
struct Counted<'a> {
    ahead: &'a [Marker],
    /// The rule the first of them stands before, or the number of rules:
    /// the rules up to it run without a look at the markers.
    bound: usize,
}

impl<'a> Counted<'a> {
    /// `ahead` before the rules of a phase that has `len` of them.
    fn new(ahead: &'a [Marker], len: usize) -> Self {
        let bound = ahead.first().map_or(len, |marker| marker.position);
        Self { ahead, bound }
    }

    /// Count the markers up to the rule at `idx` as matches.
    #[cold]
    fn pass(&mut self, idx: usize, len: usize, request: &mut RequestData) {
        let passed = self
            .ahead
            .iter()
            .take_while(|marker| marker.position <= idx)
            .count();
        if passed > 0 {
            request.unmatched_name = Some(UNKNOWN_NAME);
        }
        *self = Self::new(&self.ahead[passed..], len);
    }
}

impl VariablelessMatches for Counted<'_> {
    const COUNT: bool = true;

    fn rule_at(&mut self, idx: usize, len: usize, request: &mut RequestData) -> bool {
        if idx >= self.bound {
            self.pass(idx, len, request);
        }
        idx < len
    }

    fn jump(&mut self, position: Option<usize>, name: &str, len: usize) {
        let target = position.and_then(|position| {
            let named = |marker: &Marker| marker.position == position && *marker.name == *name;
            self.ahead.iter().position(named)
        });
        let behind = target.map_or(self.ahead.len(), |target| target + 1);
        *self = Self::new(&self.ahead[behind..], len);
    }
}

/// The name `MATCHED_VAR_NAME` has after a match without a variable, with
/// `CompileOptions::unknown_matched_var`: that of the variable Coraza
/// records for a `SecAction` and a `SecMarker`.
const UNKNOWN_NAME: &str = "UNKNOWN";

/// A fresh identifier for a new transaction, backing `UNIQUE_ID`.
///
/// Three parts: the creation time `now` in microseconds, so IDs stay distinct
/// across restarts; a process-wide sequence number, so two transactions
/// created in the same microsecond still differ; and a random part, so the
/// value cannot be predicted. CRS hashes it to decide which requests fall
/// inside its sampling percentage (rule 901410), and a client able to
/// predict it could choose to fall outside the sample.
///
/// The random part comes from the standard library's per-process hash seed,
/// which avoids a dependency on a random number crate for a value that does
/// not need to be cryptographically strong.
fn generate_unique_id(now: std::time::Duration) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(seq);
    hasher.write_u128(now.as_nanos());
    format!(
        "{}{:06}-{:x}-{:016x}",
        now.as_secs(),
        now.subsec_micros(),
        seq,
        hasher.finish()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::variables::Collection;

    fn make_ruleset(rules: &str) -> Arc<CompiledRuleset> {
        Arc::new(CompiledRuleset::from_string(rules).unwrap())
    }

    #[test]
    fn test_basic_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(tx.has_intervention());
        let intervention = tx.intervention().unwrap();
        assert_eq!(intervention.status, 403);
    }

    #[test]
    fn test_no_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/public/index.html", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
    }

    #[test]
    fn test_setvar() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /test" "id:1,phase:1,pass,setvar:TX.score=5"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/test/page", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
        let score = tx
            .tx()
            .get("score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(score, Some("5".to_string()));
    }

    #[test]
    fn test_operator_arg_macro_ge_threshold() {
        // @ge with a %{tx.*} argument must compare against the resolved value.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.has_intervention(),
            "score 10 >= threshold 5 should block"
        );
    }

    #[test]
    fn test_operator_arg_macro_ge_below_threshold() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=3"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            !tx.has_intervention(),
            "score 3 < threshold 5 should not block"
        );
    }

    #[test]
    fn test_negated_within_macro_does_not_block_allowed() {
        // Regression for the 911100 case: a negated @within whose argument is a
        // resolvable macro must not block when the value IS in the list.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(!tx.has_intervention(), "GET is allowed, must not block");
    }

    #[test]
    fn test_negated_within_macro_blocks_disallowed() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "POST is not allowed, must block");
    }

    #[test]
    fn test_secaction_sets_tx_and_macro_resolves() {
        // CRS-style: SecAction (no variables) seeds a TX threshold that a later
        // rule's operator macro resolves against.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let threshold = tx
            .tx()
            .get("threshold")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            threshold,
            Some("5".to_string()),
            "SecAction setvar must apply"
        );
        assert!(tx.has_intervention(), "10 >= 5 should block");
    }

    #[test]
    fn test_request_header_named_selector_matches() {
        // REQUEST_HEADERS:User-Agent must match regardless of header-name case.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("User-Agent", "sqlmap/1.0").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "User-Agent selector should match");
    }

    #[test]
    fn test_setvar_value_macro_accumulates() {
        // CRS-style score accumulation: setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'
        // must add the resolved delta (5), and twice must yield 10.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.critical_anomaly_score=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
            SecRule REQUEST_URI "@contains /" "id:3,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            score,
            Some("10".to_string()),
            "two +5 macro increments should total 10"
        );
    }

    #[test]
    fn test_setvar_value_macro_unresolved_is_noop() {
        // An unresolved macro delta must not silently increment by 1.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.missing}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            score,
            Some("0".to_string()),
            "unresolved macro increment should be a no-op"
        );
    }

    #[test]
    fn test_detection_only_mode() {
        let _ruleset = make_ruleset(
            r#"
            SecRuleEngine DetectionOnly
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(
            Arc::new(
                CompiledRuleset::from_string(
                    r#"
                SecRuleEngine DetectionOnly
                SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
            "#,
                )
                .unwrap(),
            ),
            403,
        );
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        // Should match but not block
        assert!(!tx.has_intervention());
        assert!(tx.matched_rules().contains(&"1".to_string()));
    }
}
