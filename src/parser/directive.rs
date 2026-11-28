//! Directive types for ModSecurity configuration.

use super::{Action, OperatorSpec, VariableSpec};
use crate::error::SourceLocation;
use std::path::PathBuf;

/// What happens to a body that reaches its configured limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyLimitAction {
    /// Stop the transaction without keeping the chunk that reached the limit.
    Reject,
    /// Inspect the part within the limit and leave the rest to the connector.
    ProcessPartial,
}

/// A parsed ModSecurity directive.
#[derive(Debug, Clone)]
pub enum Directive {
    /// SecRule directive - the main rule type.
    SecRule(SecRule),
    /// SecAction directive - actions without matching.
    SecAction(SecAction),
    /// SecMarker directive - named marker for skipAfter.
    SecMarker(SecMarker),
    /// SecRuleEngine directive - enable/disable rules.
    SecRuleEngine(RuleEngineMode),
    /// SecDataset directive - named records for the dataset operators that follow.
    SecDataset(String, Vec<String>),
    /// SecDefaultAction directive - default actions for rules.
    SecDefaultAction(Vec<Action>),
    /// SecComponentSignature directive - the signature of a component of
    /// the ruleset, as written. It has no effect on rule evaluation.
    SecComponentSignature(String),
    /// SecRuleRemoveById directive - remove rules by ID or ID range.
    SecRuleRemoveById(Vec<RuleIdSelector>),
    /// SecRuleRemoveByTag directive - remove rules carrying this exact tag.
    SecRuleRemoveByTag(String),
    /// SecRuleRemoveByMsg directive - remove rules with this exact message.
    SecRuleRemoveByMsg(String),
    /// SecRuleUpdateTargetById directive - update rule targets (CRS exclusions).
    SecRuleUpdateTargetById(UpdateTargetById),
    /// SecRuleUpdateTargetByTag directive - update the targets of the rules
    /// carrying this exact tag.
    SecRuleUpdateTargetByTag(UpdateTargetByTag),
    /// SecRuleUpdateActionById directive - update rule actions.
    SecRuleUpdateActionById(UpdateActionById),
    /// SecRequestBodyAccess directive.
    SecRequestBodyAccess(bool),
    /// SecResponseBodyAccess directive.
    SecResponseBodyAccess(bool),
    /// SecArgumentsLimit directive - most arguments one collection holds.
    SecArgumentsLimit(usize),
    /// SecRequestBodyJsonDepthLimit directive.
    SecRequestBodyJsonDepthLimit(usize),
    /// SecResponseBodyJsonDepthLimit directive.
    SecResponseBodyJsonDepthLimit(usize),
    /// SecRequestBodyInMemoryLimit directive.
    SecRequestBodyInMemoryLimit(usize),
    /// SecRequestBodyLimit directive.
    SecRequestBodyLimit(usize),
    /// SecResponseBodyLimit directive.
    SecResponseBodyLimit(usize),
    /// SecRequestBodyLimitAction directive.
    SecRequestBodyLimitAction(BodyLimitAction),
    /// SecResponseBodyLimitAction directive.
    SecResponseBodyLimitAction(BodyLimitAction),
    /// SecUploadDir directive - where uploaded files are stored.
    SecUploadDir(PathBuf),
    /// SecResponseBodyMimeType directive - response media types to inspect.
    SecResponseBodyMimeType(Vec<String>),
    /// SecResponseBodyMimeTypesClear directive.
    SecResponseBodyMimeTypesClear,
    /// Include directive - include another file.
    Include(PathBuf),
    /// Unknown directive (logged and skipped).
    Unknown(String),
}

/// A rule ID selector: a single ID or an inclusive ID range.
///
/// ModSecurity accepts both forms in `SecRuleRemoveById` and
/// `SecRuleUpdateTargetById` (e.g. `942100` or `942100-942199`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleIdSelector {
    /// A single rule ID.
    Single(u64),
    /// An inclusive range of rule IDs.
    Range(u64, u64),
}

impl RuleIdSelector {
    /// Check whether a rule ID matches this selector.
    pub fn matches(&self, id: u64) -> bool {
        match *self {
            Self::Single(s) => id == s,
            Self::Range(start, end) => (start..=end).contains(&id),
        }
    }
}

/// A `SecRuleUpdateActionById` directive.
///
/// ModSecurity v3 and Coraza read its arguments differently, so they are
/// kept as written and parsed when the ruleset is compiled.
#[derive(Debug, Clone)]
pub struct UpdateActionById {
    /// The rule IDs or ranges and the action list, as written.
    pub arguments: String,
    /// Where the directive was declared.
    pub location: SourceLocation,
}

impl UpdateActionById {
    /// The actions the directive gives the rules it selects, read as Coraza
    /// reads them, or why its arguments cannot be read that way.
    pub fn actions(&self) -> crate::Result<Vec<Action>> {
        super::parse_action_update(self).map(|(_, actions)| actions)
    }
}

/// A parsed `SecRuleUpdateTargetById` directive.
///
/// Per ModSecurity semantics:
/// - positive targets (`ARGS:foo`) are appended to the rule's variable list
///   (or replace `replaced` when a third argument is given);
/// - `!`-prefixed targets (`!ARGS:password`) add a target exclusion so that
///   the named variable is no longer inspected by the rule.
#[derive(Debug, Clone)]
pub struct UpdateTargetById {
    /// The rule IDs (or ranges) to update.
    pub ids: Vec<RuleIdSelector>,
    /// Positive targets to append (or to substitute for `replaced`).
    pub additions: Vec<VariableSpec>,
    /// Target exclusions (the text after `!`, e.g. `ARGS:password`).
    pub exclusions: Vec<String>,
    /// Optional target to replace (third directive argument).
    pub replaced: Option<String>,
    /// Source location for diagnostics.
    pub location: SourceLocation,
}

/// A parsed `SecRuleUpdateTargetByTag` directive: a target update for every
/// rule carrying a tag, compared exactly.
#[derive(Debug, Clone)]
pub struct UpdateTargetByTag {
    /// The tag of the rules to update.
    pub tag: String,
    /// The update, appended, excluded and replaced as by ID. Its ID selectors
    /// are empty: the tag selects the rules.
    pub targets: UpdateTargetById,
}

/// A SecRule directive.
#[derive(Debug, Clone)]
pub struct SecRule {
    /// Variables to inspect.
    pub variables: Vec<VariableSpec>,
    /// Operator to apply.
    pub operator: OperatorSpec,
    /// Actions to execute on match: those `SecDefaultAction` gives the
    /// rule's phase, then the rule's own, which replace the defaults they
    /// supersede.
    pub actions: Vec<Action>,
    /// The actions the rule declares itself, as written: no default is among
    /// them, and a `block` is not yet resolved against one.
    pub explicit_actions: Vec<Action>,
    /// Source location for error reporting.
    pub location: SourceLocation,
}

/// A SecAction directive.
#[derive(Debug, Clone)]
pub struct SecAction {
    /// Actions to execute.
    pub actions: Vec<Action>,
    /// Source location for error reporting.
    pub location: SourceLocation,
}

/// A SecMarker directive.
#[derive(Debug, Clone)]
pub struct SecMarker {
    /// Marker name.
    pub name: String,
}

/// Rule engine mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleEngineMode {
    /// Rules are enabled and will block.
    On,
    /// Rules are disabled.
    #[default]
    Off,
    /// Rules are enabled but will only log, not block.
    DetectionOnly,
}

impl SecRule {
    /// Check if this rule has the chain action.
    pub fn is_chained(&self) -> bool {
        self.actions
            .iter()
            .any(|a| matches!(a, Action::Flow(super::FlowAction::Chain)))
    }

    /// Get the rule ID if present.
    pub fn id(&self) -> Option<u64> {
        for action in &self.actions {
            if let Action::Metadata(super::MetadataAction::Id(id)) = action {
                return Some(*id);
            }
        }
        None
    }

    /// Get the phase for this rule (defaults to 2).
    pub fn phase(&self) -> u8 {
        for action in &self.actions {
            if let Action::Metadata(super::MetadataAction::Phase(phase)) = action {
                return *phase;
            }
        }
        2 // Default phase is 2 (request body)
    }
}
