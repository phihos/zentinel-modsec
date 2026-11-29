//! `multiMatch`: the operator runs on the value before any transformation and
//! after each one that changed it, as in ModSecurity. CRS 930110 finds a
//! `..\` traversal that its last transformation, t:cmdLine, removes the
//! backslash from.

use zentinel_modsec::parser::Parser;
use zentinel_modsec::variables::Collection;
use zentinel_modsec::{CompileOptions, CompiledRuleset, ModSecurity, Transaction};

fn matched(rules: &str, uri: &str) -> Vec<String> {
    let m = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = m.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

const TRAVERSAL: &str = r#"SecRule ARGS "@rx (?:^|[/;\x5c])\.{2,3}[/;\x5c]" "id:1,phase:2,pass,t:none,t:urlDecodeUni,t:cmdLine,multiMatch""#;

#[test]
fn a_match_at_an_earlier_stage_counts() {
    let rules = format!("SecRuleEngine On\n{TRAVERSAL}");
    assert_eq!(matched(&rules, "/?arg=..%5Cpineapple"), ["1"]);
}

#[test]
fn without_multi_match_only_the_last_stage_is_read() {
    let rules = format!("SecRuleEngine On\n{}", TRAVERSAL.replace(",multiMatch", ""));
    assert!(matched(&rules, "/?arg=..%5Cpineapple").is_empty());
}

#[test]
fn a_value_that_never_matches_does_not() {
    let rules = format!("SecRuleEngine On\n{TRAVERSAL}");
    assert!(matched(&rules, "/?arg=pine.apple").is_empty());
}

#[test]
fn negated_multi_match_records_the_first_changed_stage_that_qualifies() {
    let rules = r#"SecRuleEngine On
SecRule ARGS:q "!@streq Tea" "id:42,phase:2,pass,t:none,t:trim,t:lowercase,t:uppercase,multiMatch"
"#;
    let engine = ModSecurity::from_string(rules).unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/?q=Tea", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["42"]);
    assert_eq!(tx.matched_data()[0].value, "tea");
}

// --- every stage a match (`CompileOptions::multi_match_every_stage`) -------

/// A GET of `uri` under `rules`, each stage of a `multiMatch` rule that
/// matches being a match or, without `every_stage`, the first alone.
fn staged(every_stage: bool, rules: &str, uri: &str) -> Transaction {
    let mut parser = Parser::new();
    parser
        .parse(&format!("SecRuleEngine DetectionOnly\n{rules}"))
        .unwrap();
    let options = CompileOptions {
        multi_match_every_stage: every_stage,
        ..CompileOptions::default()
    };
    let rules = CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap();
    let mut tx = ModSecurity::new(rules).new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx
}

fn score(tx: &Transaction) -> Option<Vec<&str>> {
    tx.tx().get("score")
}

#[test]
fn changed_stages_run_actions_once_each_and_keep_the_last_captures() {
    // `a`, then `A`; the second t:uppercase changes nothing.
    let rules = r#"SecRule ARGS:x "@rx (?i)(a)" "id:10,phase:2,pass,multiMatch,t:none,t:lowercase,t:uppercase,t:uppercase,capture,setvar:tx.score=+5""#;
    let tx = staged(true, rules, "/?x=a");
    assert_eq!(tx.matched_rules(), ["10"]);
    assert_eq!(score(&tx), Some(vec!["10"]));
    assert_eq!(tx.tx().get("0"), Some(vec!["A"]));
    assert_eq!(tx.tx().get("1"), Some(vec!["A"]));
    // One record for the rule, of the first stage.
    assert_eq!(tx.matched_data().len(), 1);
    assert_eq!(tx.matched_data()[0].value, "a");

    let tx = staged(false, rules, "/?x=a");
    assert_eq!(score(&tx), Some(vec!["5"]));
    assert_eq!(tx.tx().get("0"), Some(vec!["a"]));
}

#[test]
fn negation_applies_to_each_stage_and_absence_is_not_a_value() {
    let rules = r#"SecRule ARGS:x "!@contains X" "id:10,phase:2,pass,multiMatch,t:uppercase,setvar:tx.score=+1"
SecRule ARGS:absent "!@contains X" "id:11,phase:2,pass,multiMatch,t:uppercase,setvar:tx.score=+100""#;
    let tx = staged(true, rules, "/?x=x");
    assert_eq!(tx.matched_rules(), ["10"]);
    assert_eq!(score(&tx), Some(vec!["1"]));
}

#[test]
fn a_chained_link_reads_every_stage_that_matched() {
    for (child, expected, matched) in [("A", "17", true), ("nope", "10", false)] {
        let rules = format!(
            r#"SecRule ARGS:x "@rx (?i)(a)" "id:10,phase:2,pass,multiMatch,t:uppercase,capture,setvar:tx.score=+5,chain"
SecRule MATCHED_VARS "@streq {child}" "t:none,setvar:tx.score=+7""#
        );
        let tx = staged(true, &rules, "/?x=a");
        assert_eq!(tx.matched_rules().iter().any(|id| id == "10"), matched);
        assert_eq!(score(&tx), Some(vec![expected]));
        assert_eq!(tx.matched_data().is_empty(), !matched);
    }
}

#[test]
fn returning_to_an_earlier_value_after_a_change_is_another_stage() {
    let rules = r#"SecRule ARGS:x "@streq a" "id:10,phase:2,pass,multiMatch,t:uppercase,t:lowercase,setvar:tx.score=+1""#;
    assert_eq!(score(&staged(true, rules, "/?x=a")), Some(vec!["2"]));
    assert_eq!(score(&staged(false, rules, "/?x=a")), Some(vec!["1"]));
}

#[test]
fn every_stage_of_a_value_that_is_not_utf8_is_a_match_too() {
    // `%FF` decodes to a byte that is no UTF-8: `%ffa`, the byte and `a`,
    // then the byte and `A`.
    let rules = r#"SecRule ARGS:x "@rx (?i)a" "id:10,phase:2,pass,multiMatch,t:none,t:uppercase,setvar:tx.score=+1""#;
    assert_eq!(score(&staged(true, rules, "/?x=%FFa")), Some(vec!["2"]));
    assert_eq!(score(&staged(false, rules, "/?x=%FFa")), Some(vec!["1"]));
}
