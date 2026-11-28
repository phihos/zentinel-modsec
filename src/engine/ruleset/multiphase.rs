//! Coraza's multiphase evaluation schedules a rule at its declared phase and
//! at the phases its targets become available in, then reads in each phase
//! only the targets of that phase. The schedule is compiled once, so a
//! transaction runs the rules of a phase as it does without it.

use super::{CompiledRule, Phase, Rules};
use crate::operators::NoMatchOperator;
use crate::parser::{TargetExclusion, VariableName, VariableSpec};
use std::sync::Arc;

/// The rules and markers of a ruleset in the order they were declared.
#[derive(Default)]
pub(super) struct SourceOrder(Vec<Event>);

enum Event {
    Rule {
        phase: Phase,
        index: usize,
        inferred: Phases,
    },
    Marker(String),
}

/// A set of phases. Bit zero denotes a target with no inferred phase (such
/// as TX).
#[derive(Default, Clone, Copy)]
struct Phases(u8);

impl Phases {
    fn of(phase: Phase) -> u8 {
        1 << phase.number()
    }

    fn contains(self, phase: Phase) -> bool {
        self.0 & Self::of(phase) != 0
    }

    fn through(self, phase: Phase) -> bool {
        self.0 & ((Self::of(phase) << 1) - 1) != 0
    }
}

/// For every phase and position, whether the rule there is a link of a chain
/// that is scheduled in more than one phase.
pub(super) type RepeatedChains = [Vec<bool>; Phase::ALL.len()];

impl SourceOrder {
    pub fn marker(&mut self, name: String) {
        self.0.push(Event::Marker(name));
    }

    pub fn rule(&mut self, phase: Phase, index: usize, rule: &CompiledRule) {
        // Coraza records inferred phases on insertion. Subsequent target edits
        // change the targets examined when the rule runs.
        let mut inferred = Phases(Phases::of(phase));
        for target in &rule.variables {
            match target.name {
                VariableName::Args | VariableName::ArgsNames => {
                    inferred.0 |=
                        Phases::of(Phase::RequestHeaders) | Phases::of(Phase::RequestBody);
                }
                name => inferred.0 |= earliest(name).map_or(1, Phases::of),
            }
        }
        self.0.push(Event::Rule {
            phase,
            index,
            inferred,
        });
    }

    /// Replace `rules`, which holds every rule in its declared phase, by the
    /// rules of each phase it is evaluated in, and declare the markers
    /// between them.
    ///
    /// A copy that reads no target in its phase stays where it is, as a rule
    /// that never matches: `skip` counts it.
    pub fn build(self, rules: &mut Rules) -> RepeatedChains {
        let mut declared = std::mem::take(rules);
        for rule in declared.by_phase.values_mut().flatten() {
            rule.variables = std::mem::take(&mut rule.variables)
                .into_iter()
                .flat_map(split_target)
                .collect();
        }
        let mut repeated = RepeatedChains::default();
        let mut phases = Phases::default();
        let mut child = false;
        let mut chain_min = None;
        let mut repeated_chain = false;
        for event in self.0 {
            let (phase, index, inferred) = match event {
                Event::Rule {
                    phase,
                    index,
                    inferred,
                } => (phase, index, inferred),
                Event::Marker(name) => {
                    rules.add_marker(name);
                    continue;
                }
            };
            let siblings = declared.for_phase(phase);
            let rule = &siblings[index];
            if !child {
                chain_min = child_min_phase(rule, siblings);
                phases = if rule.is_chain {
                    let mut phases = Phases(Phases::of(phase));
                    for candidate in Phase::ALL {
                        if candidate < phase
                            && Some(candidate) >= chain_min
                            && inferred.through(candidate)
                        {
                            phases.0 |= Phases::of(candidate);
                        }
                    }
                    phases
                } else {
                    inferred
                };
                repeated_chain = rule.is_chain && phases.0.count_ones() > 1;
            }
            for candidate in Phase::ALL.into_iter().filter(|p| phases.contains(*p)) {
                let mut scheduled = rule.clone();
                scheduled.is_chain = rule.chain_next.is_some();
                if !child {
                    scheduled.variables.retain(|target| {
                        let min = earliest(target.name);
                        if rule.is_chain {
                            // Earlier parent targets run once when the last
                            // required child becomes available. Other parent
                            // targets may run again until the declared phase.
                            Some(candidate) >= chain_min
                                && !(min.is_some()
                                    && min < chain_min
                                    && Some(candidate) != chain_min)
                        } else {
                            min.is_none_or(|min| min == candidate)
                        }
                    });
                }
                if !rule.variables.is_empty() && scheduled.variables.is_empty() {
                    // A rule without targets is one that matches without
                    // reading anything, which this copy is not.
                    scheduled.operator = Arc::new(NoMatchOperator);
                    scheduled.operator_negated = false;
                }
                let output_index = rules.for_phase(candidate).len();
                scheduled.chain_next = rule.chain_next.map(|_| output_index + 1);
                repeated[usize::from(candidate.number()) - 1].push(repeated_chain);
                rules.add(candidate, scheduled);
            }
            child = rule.chain_next.is_some();
        }
        repeated
    }
}

fn child_min_phase(rule: &CompiledRule, siblings: &[CompiledRule]) -> Option<Phase> {
    let mut next = rule.chain_next;
    let mut min = None;
    while let Some(index) = next {
        let link = &siblings[index];
        min = min.max(link.variables.iter().filter_map(|v| earliest(v.name)).min());
        next = link.chain_next;
    }
    min
}

/// The targets a multiphase ruleset reads for `target`: `ARGS` and
/// `ARGS_NAMES` are their query string and body halves, each available in
/// its own phase, and an exclusion of the whole follows its half.
pub(in crate::engine) fn split_target(
    mut target: VariableSpec,
) -> impl Iterator<Item = VariableSpec> {
    use VariableName::*;
    let post = match target.name {
        Args => {
            target.name = ArgsGet;
            Some(ArgsPost)
        }
        ArgsNames => {
            target.name = ArgsGetNames;
            Some(ArgsPostNames)
        }
        _ => None,
    };
    let post = post.map(|name| VariableSpec {
        name,
        ..target.clone()
    });
    std::iter::once(target).chain(post).map(|mut target| {
        let half = match target.name {
            ArgsGet => "ARGS_GET",
            ArgsPost => "ARGS_POST",
            ArgsGetNames => "ARGS_GET_NAMES",
            ArgsPostNames => "ARGS_POST_NAMES",
            _ => return target,
        };
        for exclusion in &mut target.exclusions {
            let (collection, selector) = exclusion
                .text
                .split_once(':')
                .map_or((exclusion.text.as_str(), None), |(c, s)| (c, Some(s)));
            if collection.eq_ignore_ascii_case("ARGS")
                || collection.eq_ignore_ascii_case("ARGS_NAMES")
            {
                let expanded = match selector {
                    Some(selector) => format!("{half}:{selector}"),
                    None => half.to_owned(),
                };
                *exclusion = TargetExclusion::parse(&expanded);
            }
        }
        target
    })
}

/// Mirrors minPhase in Coraza v3.8.1's rule_multiphase.go. Unlisted
/// collections (including TX) are evaluated whenever the rule is scheduled.
fn earliest(name: VariableName) -> Option<Phase> {
    use VariableName::*;
    Some(match name {
        ArgsGet | ArgsGetNames | ArgsPath | ArgsCombinedSize | UniqueId | Time | TimeDay
        | TimeEpoch | TimeHour | TimeMin | TimeMon | TimeSec | TimeWday | TimeYear
        | QueryString | RemoteAddr | RemoteHost | RemotePort | RequestBasename
        | RequestFilename | RequestLine | RequestMethod | RequestProtocol | RequestUri
        | RequestUriRaw | ServerAddr | ServerName | ServerPort | RequestHeadersNames
        | RequestCookies | RequestHeaders | Geo | RequestCookiesNames | Env => {
            Phase::RequestHeaders
        }
        ArgsPost
        | ArgsPostNames
        | FilesCombinedSize
        | FullRequestLength
        | InboundDataError
        | MultipartDataAfter
        | MultipartDuplicatePartHeader
        | MultipartInvalidQuoting
        | ReqBodyError
        | ReqBodyErrorMsg
        | ReqBodyProcessorError
        | ReqBodyProcessorErrorMsg
        | RequestBody
        | RequestBodyLength
        | FilesSizes
        | FilesNames
        | MultipartFilename
        | MultipartName
        | Files
        | FilesTmpnames
        | Xml
        | MultipartPartHeaders
        | Args
        | ArgsNames => Phase::RequestBody,
        ResponseContentType | ResponseProtocol | ResponseStatus | StatusLine
        | ResponseHeadersNames | ResponseHeaders => Phase::ResponseHeaders,
        OutboundDataError | ResponseBody | ResponseContentLength => Phase::ResponseBody,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ruleset::{CompileOptions, CompiledRuleset};
    use crate::parser::Parser;

    fn compile(text: &str) -> CompiledRuleset {
        let mut parser = Parser::new();
        parser.parse(text).unwrap();
        let options = CompileOptions {
            multiphase: true,
            ..CompileOptions::default()
        };
        CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap()
    }

    fn ids(rules: &[CompiledRule]) -> Vec<Option<&str>> {
        rules.iter().map(|rule| rule.id.as_deref()).collect()
    }

    #[test]
    fn keeps_order_and_resolves_markers_in_each_execution_phase() {
        let rules = compile(
            r#"
            SecRule REQUEST_METHOD "@streq POST" "id:101,phase:2,pass,skipAfter:done"
            SecAction "id:102,phase:1,pass"
            SecRule REQUEST_BODY "@streq abc" "id:103,phase:2,pass"
            SecMarker done
            SecMarker second
            SecRule ARGS "@streq blue" "id:104,phase:2,pass"
        "#,
        );
        assert_eq!(rules.rule_count(), 4);
        for (phase, expected) in [(Phase::RequestHeaders, "102"), (Phase::RequestBody, "103")] {
            let scheduled = rules.rules_for_phase(phase);
            assert_eq!(ids(scheduled), [Some("101"), Some(expected), Some("104")]);
            assert_eq!(scheduled[0].phase, Phase::RequestBody);
            // The method is read with the headers; the copy of the body
            // phase reads nothing.
            assert_eq!(
                scheduled[0].variables.is_empty(),
                phase == Phase::RequestBody
            );
            assert_eq!(rules.marker("second", phase), Some(2));
            assert_eq!(scheduled[0].skip_after_index, Some(2));
        }
    }

    #[test]
    fn splits_counts_and_exclusions_including_updated_targets() {
        let rules = compile(
            r#"
            SecRule &ARGS|ARGS_NAMES|!ARGS_NAMES:color "@eq 2" "id:101,phase:2,pass"
            SecRuleUpdateTargetById 101 "!ARGS:size"
        "#,
        );
        for (phase, arg, names, written) in [
            (
                Phase::RequestHeaders,
                VariableName::ArgsGet,
                VariableName::ArgsGetNames,
                ["ARGS_GET", "ARGS_GET_NAMES"],
            ),
            (
                Phase::RequestBody,
                VariableName::ArgsPost,
                VariableName::ArgsPostNames,
                ["ARGS_POST", "ARGS_POST_NAMES"],
            ),
        ] {
            let targets = &rules.rules_for_phase(phase)[0].variables;
            assert_eq!(targets.len(), 2);
            assert!(targets[0].count_mode);
            for ((target, name), written) in targets.iter().zip([arg, names]).zip(written) {
                assert_eq!(target.name, name);
                for key in ["color", "size"] {
                    let expected = format!("{written}:{key}");
                    assert!(target.exclusions.iter().any(|e| e.text == expected));
                }
            }
        }
    }

    #[test]
    fn defers_chain_to_latest_required_child_and_keeps_child_targets() {
        let rules = compile(
            r#"
            SecRule REQUEST_METHOD "@streq POST" "id:101,phase:3,pass,chain"
                SecRule REQUEST_BODY "@streq blue" "chain"
                SecRule ARGS_NAMES "@streq color" "pass"
            SecRule TX:enabled "@eq 1" "id:102,phase:2,pass,chain"
                SecRule REQUEST_METHOD "@streq GET" "pass"
        "#,
        );
        let headers = rules.rules_for_phase(Phase::RequestHeaders);
        assert_eq!(ids(headers), [Some("102"), None]);
        assert_eq!(headers[0].chain_next, Some(1));
        let body = rules.rules_for_phase(Phase::RequestBody);
        assert_eq!(ids(body), [Some("101"), None, None, Some("102"), None]);
        assert_eq!(body[0].chain_next, Some(1));
        assert_eq!(body[1].chain_next, Some(2));
        assert_eq!(body[3].chain_next, Some(4));
        assert_eq!(body[2].variables.len(), 2);
        assert!(rules
            .plans_for_phase(Phase::RequestBody)
            .iter()
            .all(|plan| plan.repeated_chain));
        // The chain has run once its last link could: its copy in the
        // declared phase reads nothing and cannot match.
        let declared = &rules.rules_for_phase(Phase::ResponseHeaders)[0];
        assert!(declared.variables.is_empty());
        assert!(!declared.operator.execute("").matched);
    }

    #[test]
    fn target_update_changes_evaluation_without_reinferring_phase() {
        let rules = compile(
            r#"
            SecRule TX:color "@streq blue" "id:101,phase:2,pass"
            SecRuleUpdateTargetById 101 "ARGS"
        "#,
        );
        assert!(rules.rules_for_phase(Phase::RequestHeaders).is_empty());
        let targets = &rules.rules_for_phase(Phase::RequestBody)[0].variables;
        assert_eq!(
            targets.iter().map(|v| v.name).collect::<Vec<_>>(),
            [VariableName::Tx, VariableName::ArgsPost]
        );
    }
}
