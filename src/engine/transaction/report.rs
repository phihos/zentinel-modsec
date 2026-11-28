//! What a transaction records only when the embedding application asks.
//!
//! [`Transaction::messages`] is what ModSecurity logs: nothing for a `nolog`
//! rule, and the message as it stands once the rule is through with every
//! value. An application with a log of its own decides for itself which
//! rules it reports, so it asks for the message of every rule that matched.
//! It wants it as the rule's first matching value left it: a later value
//! overwrites the captures and the scores the message quotes.
//!
//! [`Transaction::messages`]: super::Transaction::messages

use super::record::{MessageRecord, Records, RuleAt};
use super::Transaction;
use crate::engine::intervention::RuleMessage;
use crate::engine::ruleset::CompiledRule;

/// The records the embedding application asked for.
#[derive(Default)]
pub(in crate::engine) struct Reporting {
    /// The message of every rule that matched, when asked for.
    rule_messages: Option<Records<MessageRecord>>,
    /// The message of a rule outside a chain as its first matching value
    /// left it, until the rule is through with its values.
    first_message: Option<MessageRecord>,
}

impl Reporting {
    /// Whether a match has anything to record here.
    #[inline]
    pub(super) fn is_on(&self) -> bool {
        self.rule_messages.is_some()
    }

    /// What the leading rules of phase 1 leave behind in any transaction,
    /// whatever its application asks for.
    pub(super) fn of_every_match() -> Self {
        Self {
            rule_messages: Some(Records::default()),
            first_message: None,
        }
    }

    /// The part of this that a transaction takes over from the ruleset.
    pub(super) fn into_prepared(self) -> PreparedReport {
        PreparedReport {
            rule_messages: self
                .rule_messages
                .map(Records::into_pending)
                .unwrap_or_default(),
        }
    }

    /// Start over from what the leading rules of phase 1 left behind.
    pub(super) fn restore(&mut self, prepared: &PreparedReport) {
        if let Some(messages) = &mut self.rule_messages {
            messages.restore(&prepared.rule_messages);
        }
    }
}

/// What the leading rules of phase 1 record for an application that asks.
pub(in crate::engine) struct PreparedReport {
    rule_messages: Vec<MessageRecord>,
}

impl Transaction {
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

    /// The message of `rule`, which sits at `at`, as the transaction stands.
    /// A text without a macro is the rule's own and is not copied.
    fn message_record(&self, at: RuleAt, rule: &CompiledRule) -> MessageRecord {
        let expand = |text: &Option<String>| {
            text.as_ref()
                .filter(|text| text.contains("%{"))
                .map(|text| self.expand_operator_macros(text).into_owned())
        };
        MessageRecord {
            rule: at,
            msg: expand(&rule.metadata.msg),
            data: expand(&rule.metadata.logdata),
        }
    }

    /// A value matched `rule`, which sits at `at`, and the rule's `capture`
    /// and `setvar` have run for it. `opens` when it is the first value of a
    /// rule outside a chain.
    pub(super) fn report_match(&mut self, at: RuleAt, rule: &CompiledRule, opens: bool) {
        if opens && self.reporting.rule_messages.is_some() && rule.id.is_some() {
            self.reporting.first_message = Some(self.message_record(at, rule));
        }
    }

    /// `rule`, which sits at `at`, matched: a rule outside a chain, or the
    /// starter of a chain whose last link has now matched.
    pub(super) fn report_rule(&mut self, at: RuleAt, rule: &CompiledRule) {
        let first = self.reporting.first_message.take();
        if rule.id.is_none() {
            return;
        }
        if self.reporting.rule_messages.is_some() {
            let record = first.unwrap_or_else(|| self.message_record(at, rule));
            if let Some(messages) = &mut self.reporting.rule_messages {
                messages.push(record, &self.ruleset);
            }
        }
    }
}
