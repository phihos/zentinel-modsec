//! Load-time rule removals and action updates in declaration order, as
//! Coraza applies them: each directive edits the rules declared before it.

use std::collections::HashSet;

use crate::error::{Error, Result};
use crate::parser::{
    action_supersedes, parse_action_update, Action, Directive, DisruptiveAction, FlowAction,
    MetadataAction, RuleIdSelector,
};

/// Apply `SecRuleRemoveBy*` and `SecRuleUpdateActionById` to the rules
/// declared before each of them, and take those directives and the removed
/// rules out of the list.
pub(super) fn apply_rule_edits(directives: &mut Vec<Directive>) -> Result<()> {
    let is_update = |d: &Directive| matches!(d, Directive::SecRuleUpdateActionById(_));
    let is_removal = |d: &Directive| {
        matches!(
            d,
            Directive::SecRuleRemoveById(_)
                | Directive::SecRuleRemoveByTag(_)
                | Directive::SecRuleRemoveByMsg(_)
        )
    };
    let updates = directives.iter().any(is_update);
    if !updates && !directives.iter().any(is_removal) {
        return Ok(());
    }
    let mut index = RuleEditIndex {
        removed: vec![false; directives.len()],
        track_starters: updates,
        ..Default::default()
    };
    for slot in 0..directives.len() {
        let (earlier, current) = directives.split_at_mut(slot);
        if index.chain_added && index.in_chain && declares_disruptive(&current[0]) {
            return Err(Error::Config {
                message: "disruptive actions can only be specified in the chain starter".into(),
            });
        }
        match &current[0] {
            Directive::SecRuleRemoveById(ids) => index.remove(earlier, |actions| {
                numeric_id(actions)
                    .is_some_and(|id| ids.iter().any(|selector| selector.matches(id)))
            }),
            Directive::SecRuleRemoveByTag(tag) => index.remove(earlier, |actions| {
                actions
                    .iter()
                    .any(|a| matches!(a, Action::Metadata(MetadataAction::Tag(t)) if t == tag))
            }),
            Directive::SecRuleRemoveByMsg(msg) => index.remove(earlier, |actions| {
                actions.iter().rev().find_map(|action| match action {
                    Action::Metadata(MetadataAction::Msg(value)) => Some(value),
                    _ => None,
                }) == Some(msg)
            }),
            Directive::SecRuleUpdateActionById(update) => {
                let (selectors, actions) = parse_action_update(update)?;
                index.update(earlier, &selectors, &actions)?;
            }
            declaration => {
                if let Some(actions) = rule_actions(declaration) {
                    index.record(slot, actions)?;
                }
            }
        }
    }
    if updates && index.in_chain {
        // With no rule after it, the last link is evaluated by itself.
        if let Some(slot) = index.last_rule {
            rule_actions_mut(&mut directives[slot]).retain(|a| !is_chain(a));
        }
    }
    let mut removed = index.removed.into_iter();
    directives.retain(|d| !removed.next().unwrap() && !is_update(d) && !is_removal(d));
    Ok(())
}

/// Tracks the live rules as earlier declarations are removed or amended.
/// Slots refer to the original directive list until all edits are applied.
#[derive(Default)]
struct RuleEditIndex {
    removed: Vec<bool>,
    /// Whether any update needs the chain starters and their IDs.
    track_starters: bool,
    starters: Vec<usize>,
    ids: HashSet<u64>,
    last_rule: Option<usize>,
    in_chain: bool,
    /// Whether an update has asked for a chain. From then on a link may
    /// inherit a disruptive action but not declare one.
    chain_added: bool,
}

impl RuleEditIndex {
    fn record(&mut self, slot: usize, actions: &[Action]) -> Result<()> {
        if self.track_starters && !self.in_chain {
            if let Some(id) = numeric_id(actions) {
                if !self.ids.insert(id) {
                    return Err(Error::DuplicateRuleId { id });
                }
            }
            self.starters.push(slot);
        }
        self.in_chain = actions.iter().any(is_chain);
        self.last_rule = Some(slot);
        Ok(())
    }

    fn remove(&mut self, earlier: &[Directive], matches: impl Fn(&[Action]) -> bool) {
        let mut child = false;
        let mut remove = false;
        for (declaration, deleted) in earlier.iter().zip(&mut self.removed) {
            let Some(actions) = rule_actions(declaration) else {
                continue;
            };
            if *deleted {
                continue;
            }
            if !child {
                remove = matches(actions);
            }
            *deleted = remove;
            child = actions.iter().any(is_chain);
        }
        if self.last_rule.is_some_and(|slot| self.removed[slot]) {
            self.last_rule = earlier.iter().enumerate().rposition(|(slot, declaration)| {
                !self.removed[slot] && rule_actions(declaration).is_some()
            });
            self.in_chain = self
                .last_rule
                .and_then(|slot| rule_actions(&earlier[slot]))
                .is_some_and(|actions| actions.iter().any(is_chain));
        }
        if self.track_starters {
            self.starters.retain(|&slot| !self.removed[slot]);
            self.refresh_ids(earlier);
        }
    }

    fn update(
        &mut self,
        earlier: &mut [Directive],
        selectors: &[RuleIdSelector],
        changes: &[Action],
    ) -> Result<()> {
        self.chain_added |= changes.iter().any(is_chain);
        for selector in selectors {
            let mut found = false;
            for &slot in &self.starters {
                let original = rule_actions_mut(&mut earlier[slot]);
                if !numeric_id(original).is_some_and(|id| selector.matches(id)) {
                    continue;
                }
                for change in changes {
                    // Only the latest declaration can acquire a continuation.
                    if is_chain(change) {
                        if self.last_rule != Some(slot) {
                            continue;
                        }
                        self.in_chain = true;
                    }
                    original.retain(|old| !action_supersedes(change, old));
                    original.push(match change {
                        // An update has no default action list to resolve `block` against.
                        Action::Disruptive(DisruptiveAction::Block) => {
                            Action::Disruptive(DisruptiveAction::Pass)
                        }
                        _ => change.clone(),
                    });
                }
                found = true;
                if matches!(selector, RuleIdSelector::Single(_)) {
                    break;
                }
            }
            // A range may select nothing; a single ID has to name a rule.
            if let RuleIdSelector::Single(id) = selector {
                if !found {
                    return Err(Error::Config {
                        message: format!(
                            "SecRuleUpdateActionById: rule {id} not found before this directive"
                        ),
                    });
                }
            }
        }
        if changes
            .iter()
            .any(|action| matches!(action, Action::Metadata(MetadataAction::Id(_))))
        {
            self.refresh_ids(earlier);
        }
        Ok(())
    }

    fn refresh_ids(&mut self, directives: &[Directive]) {
        self.ids.clear();
        self.ids.extend(
            self.starters
                .iter()
                .filter_map(|&slot| rule_actions(&directives[slot]).and_then(numeric_id)),
        );
    }
}

fn rule_actions(directive: &Directive) -> Option<&[Action]> {
    match directive {
        Directive::SecRule(rule) => Some(&rule.actions),
        Directive::SecAction(action) => Some(&action.actions),
        _ => None,
    }
}

/// Whether a rule names a disruptive action itself. One it inherits from
/// `SecDefaultAction` does not count.
fn declares_disruptive(directive: &Directive) -> bool {
    let own = match directive {
        Directive::SecRule(rule) => &rule.explicit_actions,
        Directive::SecAction(action) => &action.actions,
        _ => return false,
    };
    own.iter().any(|a| matches!(a, Action::Disruptive(_)))
}

fn rule_actions_mut(directive: &mut Directive) -> &mut Vec<Action> {
    match directive {
        Directive::SecRule(rule) => &mut rule.actions,
        Directive::SecAction(rule) => &mut rule.actions,
        _ => unreachable!("only rule declarations are indexed"),
    }
}

fn numeric_id(actions: &[Action]) -> Option<u64> {
    actions.iter().find_map(|action| match action {
        Action::Metadata(MetadataAction::Id(id)) => Some(*id),
        _ => None,
    })
}

fn is_chain(action: &Action) -> bool {
    matches!(action, Action::Flow(FlowAction::Chain))
}
