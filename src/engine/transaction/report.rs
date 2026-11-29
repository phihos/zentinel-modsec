//! What a transaction records only when the embedding application asks.
//!
//! [`Transaction::messages`] is what ModSecurity logs: nothing for a `nolog`
//! rule, and the message as it stands once the rule is through with every
//! value. An application with a log of its own decides for itself which
//! rules it reports, so it asks for the message of every rule that matched.
//! It wants it as the rule's first matching value left it: a later value
//! overwrites the captures and the scores the message quotes.
//!
//! An application that writes an audit record wants more still: what each
//! matching value of a rule, and each link of a chain, had to say.
//! And one that tells its own caller where the offending input was wants
//! the names of the variables a rule matched, not their values.
//!
//! [`Transaction::messages`]: super::Transaction::messages

use super::record::{MessageRecord, Record, Records, RuleAt};
use super::Transaction;
use crate::actions::DisruptiveOutcome;
use crate::engine::control::AuditEngineMode;
use crate::engine::intervention::{Intervention, RuleMessage};
use crate::engine::operand_macro;
use crate::engine::phase::Phase;
use crate::engine::ruleset::{CompiledRule, CompiledRuleset};
use std::borrow::Cow;
use std::sync::OnceLock;

/// The records the embedding application asked for.
#[derive(Default)]
pub(in crate::engine) struct Reporting {
    /// The message of every rule that matched, when asked for.
    rule_messages: Option<Records<MessageRecord>>,
    /// The message of a rule outside a chain as its first matching value
    /// left it, until the rule is through with its values.
    first_message: Option<MessageRecord>,
    /// The message of every matching value, when asked for.
    audit: Option<Box<AuditMessages>>,
    /// The names of the variables that matched, when asked for.
    fields: Option<Box<MatchedFields>>,
    /// The rule the open records of `audit` and `fields` belong to: a
    /// chain's starter.
    open_for: Option<RuleAt>,
    /// The status of the first rule that would have intervened, had the
    /// engine not been in detection-only mode.
    detection_only_status: Option<u16>,
}

/// The names of the variables each rule matched, as the application selects
/// them.
struct MatchedFields {
    /// Whether a name is wanted at all, asked before it is selected.
    accepts: fn(&[u8]) -> bool,
    /// The name to report for a variable, or none.
    select: fn(&str) -> Option<&str>,
    /// How many distinct names a rule or chain reports at most.
    limit: usize,
    /// Those of the rule or chain being evaluated, which may yet fail.
    open: Vec<String>,
    /// How many of the current rule's matched variables were looked at.
    seen: usize,
    /// Those of every rule that matched, in order.
    records: Vec<(RuleAt, String)>,
}

impl MatchedFields {
    fn new(limit: usize, accepts: fn(&[u8]) -> bool, select: fn(&str) -> Option<&str>) -> Self {
        Self {
            accepts,
            select,
            limit,
            open: Vec::new(),
            seen: 0,
            records: Vec::new(),
        }
    }

    /// Keep the name of a variable that matched, if it is wanted and new.
    fn collect(&mut self, name: &str) {
        // The bytes of the name: a byte of a key that was not UTF-8 as itself
        if self.open.len() >= self.limit || !(self.accepts)(&crate::bytes::request_bytes(name)) {
            return;
        }
        if let Some(name) = (self.select)(name) {
            if !self.open.iter().any(|kept| kept == name) {
                self.open.push(name.to_owned());
            }
        }
    }

    /// The rule at `at` matched: what is open is its.
    fn complete(&mut self, at: RuleAt) {
        self.records
            .extend(self.open.drain(..).map(|name| (at, name)));
    }

    /// Start over from every name the leading rules of phase 1 matched.
    fn restore(&mut self, prepared: &[(RuleAt, String)]) {
        self.open.clear();
        self.records.clear();
        for rule in prepared.chunk_by(|(a, _), (b, _)| a == b) {
            for (_, name) in rule {
                self.collect(name);
            }
            self.complete(rule[0].0);
        }
    }
}

/// The messages of the matching values of each rule that matched.
#[derive(Default)]
struct AuditMessages {
    /// Those of the rule or chain being evaluated, which may yet fail.
    open: Vec<MessageRecord>,
    /// Those of every rule that matched, by rule.
    completed: Vec<Vec<MessageRecord>>,
    /// `completed` as a caller reads it, until the next rule matches.
    published: OnceLock<Vec<Vec<RuleMessage>>>,
}

impl AuditMessages {
    /// The messages of one rule. A chain link without an id of its own is
    /// reported under its starter's.
    fn publish(group: &[MessageRecord], ruleset: &CompiledRuleset) -> Vec<RuleMessage> {
        let mut messages: Vec<RuleMessage> = group
            .iter()
            .filter_map(|record| record.publish(ruleset))
            .collect();
        let id = messages.first().and_then(|first| first.rule_id.clone());
        for message in messages.iter_mut().skip(1) {
            if message.rule_id.is_none() {
                message.rule_id.clone_from(&id);
            }
        }
        messages
    }
}

impl Reporting {
    /// Whether a match has anything to record here.
    #[inline]
    pub(super) fn is_on(&self) -> bool {
        self.rule_messages.is_some() || self.audit.is_some() || self.fields.is_some()
    }

    /// What the leading rules of phase 1 leave behind in any transaction,
    /// whatever its application asks for.
    pub(super) fn of_every_match() -> Self {
        Self {
            rule_messages: Some(Records::default()),
            first_message: None,
            audit: Some(Box::default()),
            fields: Some(Box::new(MatchedFields::new(
                usize::MAX,
                |_| true,
                |name| Some(name),
            ))),
            open_for: None,
            detection_only_status: None,
        }
    }

    /// The part of this that a transaction takes over from the ruleset.
    pub(super) fn into_prepared(self) -> PreparedReport {
        PreparedReport {
            rule_messages: self
                .rule_messages
                .map(Records::into_pending)
                .unwrap_or_default(),
            audit: self.audit.map(|audit| audit.completed).unwrap_or_default(),
            fields: self.fields.map(|fields| fields.records).unwrap_or_default(),
        }
    }

    /// Start over from what the leading rules of phase 1 left behind.
    pub(super) fn restore(&mut self, prepared: &PreparedReport) {
        if let Some(messages) = &mut self.rule_messages {
            messages.restore(&prepared.rule_messages);
        }
        if let Some(audit) = &mut self.audit {
            **audit = AuditMessages {
                completed: prepared.audit.clone(),
                ..AuditMessages::default()
            };
        }
        if let Some(fields) = &mut self.fields {
            fields.restore(&prepared.fields);
        }
    }
}

/// What the leading rules of phase 1 record for an application that asks.
pub(in crate::engine) struct PreparedReport {
    rule_messages: Vec<MessageRecord>,
    audit: Vec<Vec<MessageRecord>>,
    fields: Vec<(RuleAt, String)>,
}

impl Transaction {
    /// Report a match on a member of `ARGS` or `ARGS_NAMES` under the
    /// collection the member came from: `ARGS_GET:id` or `ARGS_POST:id` for
    /// `ARGS:id`, `ARGS_GET_NAMES:id` or `ARGS_POST_NAMES:id` for
    /// `ARGS_NAMES:id`. Off by default; call it before processing the
    /// request.
    ///
    /// An application that reports the offending input to its caller can
    /// then say whether it was in the query string or in the body. The name
    /// is the one [`matched_data`](Self::matched_data),
    /// [`matched_fields`](Self::matched_fields) and `MATCHED_VAR_NAME` give.
    /// Which values a rule tests, and what its exclusions take, does not
    /// change; a count (`&ARGS`) is still that of the whole collection.
    pub fn set_source_qualified_argument_names(&mut self, enabled: bool) {
        self.request.source_qualified_arguments = enabled;
    }

    /// Record the message of every rule that matches, for
    /// [`rule_messages`](Self::rule_messages). Off by default; call it
    /// before processing the request. It changes nothing about how rules
    /// are evaluated.
    pub fn set_record_rule_messages(&mut self, enabled: bool) {
        if !enabled {
            self.reporting.rule_messages = None;
        } else if self.reporting.rule_messages.is_none() {
            self.reporting.rule_messages = Some(Records::default());
        }
    }

    /// The message of every rule with an id that matched, in order: one for
    /// a rule, one for a chain that matched in full, with its starter's
    /// metadata. Empty unless
    /// [`set_record_rule_messages`](Self::set_record_rule_messages) was
    /// enabled first.
    ///
    /// Unlike [`messages`](Self::messages) this includes `nolog` rules: the
    /// application applies its own logging policy. `msg` and `logdata` are
    /// expanded once the first matching value's `capture` and `setvar` have
    /// run, before another value or a later rule changes what they quote; a
    /// chain's are expanded when its last link has matched.
    pub fn rule_messages(&self) -> &[RuleMessage] {
        match &self.reporting.rule_messages {
            Some(messages) => messages.as_slice(&self.ruleset),
            None => &[],
        }
    }

    /// Record the message of every value that matches, for
    /// [`audit_messages`](Self::audit_messages). Off by default; call it
    /// before processing the request.
    pub fn set_record_audit_messages(&mut self, enabled: bool) {
        if !enabled {
            self.reporting.audit = None;
        } else if self.reporting.audit.is_none() {
            self.reporting.audit = Some(Box::default());
        }
    }

    /// For every rule with an id that matched, in order, the messages of
    /// its matching values: each as the rule's `msg` and `logdata` read once
    /// that value's `capture` and `setvar` had run. Empty unless
    /// [`set_record_audit_messages`](Self::set_record_audit_messages) was
    /// enabled first.
    ///
    /// A chain that matched in full is one entry. Its first message is its
    /// starter's, expanded again when the last link has matched; the others
    /// are those of the values its starter and links matched, each with the
    /// metadata of its own rule and, for a link without an id, the id of the
    /// starter. A rule that matched without a value, a `SecAction`, has one
    /// message.
    pub fn audit_messages(&self) -> &[Vec<RuleMessage>] {
        match &self.reporting.audit {
            Some(audit) => audit.published.get_or_init(|| {
                audit
                    .completed
                    .iter()
                    .map(|group| AuditMessages::publish(group, &self.ruleset))
                    .collect()
            }),
            None => &[],
        }
    }

    /// Record the names of the variables each rule matches, for
    /// [`matched_fields`](Self::matched_fields): up to `limit` distinct names
    /// for a rule, or for a chain over all its links. Call it before
    /// processing the request.
    ///
    /// `select` gives the name to report for a variable (`ARGS:id`), which
    /// may be a part of it, or `None` to leave the variable out. The values
    /// are not kept: [`matched_data`](Self::matched_data) has the first of
    /// each rule.
    pub fn record_matched_fields(&mut self, limit: usize, select: fn(&str) -> Option<&str>) {
        self.record_filtered_matched_fields(limit, |_| true, select);
    }

    /// [`record_matched_fields`](Self::record_matched_fields) for the
    /// variables whose name `accepts` takes, asked with the bytes of the
    /// name before `select` sees it.
    pub fn record_filtered_matched_fields(
        &mut self,
        limit: usize,
        accepts: fn(&[u8]) -> bool,
        select: fn(&str) -> Option<&str>,
    ) {
        self.reporting.fields = Some(Box::new(MatchedFields::new(limit, accepts, select)));
    }

    /// The selected names of the variables that matched, in order, each
    /// with the id of the rule that matched, a chain's starter. A chain that
    /// failed leaves none. Empty unless
    /// [`record_matched_fields`](Self::record_matched_fields) was called
    /// first.
    pub fn matched_fields(&self) -> impl Iterator<Item = (Option<&str>, &str)> {
        self.reporting.fields.iter().flat_map(|fields| {
            fields.records.iter().map(|(at, name)| {
                let id = at.rule(&self.ruleset).and_then(|rule| rule.id.as_deref());
                (id, name.as_str())
            })
        })
    }

    /// What [`matched_fields`](Self::matched_fields) gives, each name as the
    /// bytes the request carried: a name that is not UTF-8 holds a stand-in
    /// character for each such byte as text.
    pub fn matched_fields_bytes(&self) -> impl Iterator<Item = (Option<&str>, Cow<'_, [u8]>)> {
        self.matched_fields()
            .map(|(id, name)| (id, crate::bytes::request_bytes(name)))
    }

    /// The status the transaction would have been answered with, had the
    /// engine not been in detection-only mode: that of the first rule whose
    /// `deny`, `block`, `redirect` or `drop` was held back. An application
    /// that records the transactions relevant by their status
    /// (`SecAuditLogRelevantStatus`) has nothing else to go by.
    pub fn detection_only_status(&self) -> Option<u16> {
        self.reporting.detection_only_status
    }

    /// What the last `ctl:auditEngine` of this transaction asked of the
    /// application that writes the audit log, if a rule ran one. `None`
    /// without [`CompileOptions::audit_controls`].
    ///
    /// [`CompileOptions::audit_controls`]: crate::engine::ruleset::CompileOptions::audit_controls
    pub fn audit_engine_override(&self) -> Option<AuditEngineMode> {
        self.controls.audit_engine()
    }

    /// The parts of the audit record for this transaction: `base`, the parts
    /// the configuration selects (`SecAuditLogParts`), as the
    /// `ctl:auditLogParts` of the rules that matched changed them. `base`
    /// itself without [`CompileOptions::audit_controls`].
    ///
    /// [`CompileOptions::audit_controls`]: crate::engine::ruleset::CompileOptions::audit_controls
    pub fn audit_log_parts(&self, base: &str) -> String {
        self.controls.audit_log_parts(base)
    }

    /// A rule's disruptive action was held back in detection-only mode.
    // Called once, from each copy of the interpreter (`VariablelessMatches`).
    #[inline(always)]
    pub(super) fn report_detection(
        &mut self,
        outcome: &DisruptiveOutcome,
        status: Option<u16>,
        phase: Phase,
    ) {
        let status = match outcome {
            DisruptiveOutcome::Deny(status) => *status,
            DisruptiveOutcome::Block => self.default_status,
            DisruptiveOutcome::Redirect(url) => {
                status.unwrap_or_else(|| Intervention::redirect(url.clone(), phase, None).status)
            }
            DisruptiveOutcome::Drop => {
                status.unwrap_or_else(|| Intervention::drop(phase, None).status)
            }
            DisruptiveOutcome::Allow
            | DisruptiveOutcome::AllowPhase
            | DisruptiveOutcome::AllowRequest
            | DisruptiveOutcome::Pass => return,
        };
        self.reporting.detection_only_status.get_or_insert(status);
    }

    /// The message of `rule`, which sits at `at`, as the transaction stands.
    /// A text without a macro is the rule's own and is not copied.
    fn message_record(&self, at: RuleAt, rule: &CompiledRule) -> MessageRecord {
        let expand = |text: &Option<String>| {
            text.as_ref()
                .filter(|text| operand_macro::macro_start(text).is_some())
                .map(|text| self.expand_operator_macros(text).into_owned())
        };
        MessageRecord {
            rule: at,
            msg: expand(&rule.metadata.msg),
            data: expand(&rule.metadata.logdata),
        }
    }

    /// A value matched `rule`, which sits at `at`, and the rule's `capture`
    /// and `setvar` have run for it: the rule's `first` value or a later
    /// one, of a rule that continues a chain (`in_chain`) or begins anew.
    // Called once, from each copy of the interpreter (`VariablelessMatches`).
    #[inline(always)]
    pub(super) fn report_match(
        &mut self,
        at: RuleAt,
        rule: &CompiledRule,
        first: bool,
        in_chain: bool,
    ) {
        let begins = first && !in_chain;
        if begins && !rule.is_chain && self.reporting.rule_messages.is_some() && rule.id.is_some() {
            self.reporting.first_message = Some(self.message_record(at, rule));
        }
        if self.reporting.audit.is_some() {
            let record = self.message_record(at, rule);
            if let Some(audit) = &mut self.reporting.audit {
                if begins {
                    // Whatever a chain that failed left behind.
                    audit.open.clear();
                }
                audit.open.push(record);
            }
        }
        if let Some(fields) = &mut self.reporting.fields {
            if begins {
                fields.open.clear();
            }
            if first {
                fields.seen = self.matched_link_start;
            }
            // A match without a variable, a `SecAction`'s, adds none.
            if self.matched_vars.len() > fields.seen {
                fields.seen = self.matched_vars.len();
                if let Some((name, _)) = self.matched_vars.last() {
                    fields.collect(name);
                }
            }
        }
        if begins {
            self.reporting.open_for = Some(at);
        }
    }

    /// `rule`, which sits at `at`, matched: a rule outside a chain, or the
    /// starter of a chain whose last link has now matched.
    // Called once, from each copy of the interpreter (`VariablelessMatches`).
    #[inline(always)]
    pub(super) fn report_rule(&mut self, at: RuleAt, rule: &CompiledRule) {
        let first = self.reporting.first_message.take();
        // What is open belongs to this rule, or to a chain that failed
        // before a rule that matched without its values passing through
        // `report_match`: one compared when the ruleset loaded.
        let open_is_ours = self.reporting.open_for.take() == Some(at);
        if let Some(fields) = &mut self.reporting.fields {
            if !open_is_ours {
                fields.open.clear();
                for (name, _) in &self.matched_vars {
                    fields.collect(name);
                }
            }
            fields.complete(at);
        }
        if rule.id.is_none() {
            return;
        }
        if self.reporting.rule_messages.is_some() {
            let record = first.unwrap_or_else(|| self.message_record(at, rule));
            if let Some(messages) = &mut self.reporting.rule_messages {
                messages.push(record, &self.ruleset);
            }
        }
        let Some(audit) = &mut self.reporting.audit else {
            return;
        };
        if !open_is_ours {
            audit.open.clear();
        }
        // A chain's starter speaks for the chain as it completes, and a rule
        // whose values did not pass through `report_match` speaks now.
        let speaks = rule.is_chain || audit.open.is_empty();
        let record = speaks.then(|| self.message_record(at, rule));
        let Some(audit) = &mut self.reporting.audit else {
            return;
        };
        if let Some(record) = record {
            match audit.open.first_mut() {
                Some(first) if first.rule == at => *first = record,
                _ => audit.open.insert(0, record),
            }
        }
        audit.completed.push(std::mem::take(&mut audit.open));
        audit.published.take();
    }
}
