//! `MATCHED_VAR` and `MATCHED_VAR_NAME` of a match that has no variable, with
//! `CompileOptions::unknown_matched_var`.
//!
//! Coraza runs a `SecAction` and a `SecMarker` as rules that match without
//! having read anything: the scalars then hold the empty value under the
//! name `UNKNOWN`, and both have a value, the empty one, before any rule
//! matched. By default, as in ModSecurity v3, neither is a match of a
//! variable, and the scalars are absent until a rule matches one.

use zentinel_modsec::{parser::Parser, CompileOptions, CompiledRuleset, ModSecurity, Transaction};

fn request(options: CompileOptions, rules: &str) -> Transaction {
    let mut parser = Parser::new();
    parser.parse(&format!("SecRuleEngine On\n{rules}")).unwrap();
    let rules = CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap();
    let mut tx = ModSecurity::new(rules).new_transaction();
    tx.process_uri("/home", "GET", "HTTP/1.1").unwrap();
    tx
}

/// The rule that denied the request in phase 1, if one did.
fn denied_by(options: CompileOptions, rules: &str) -> Option<String> {
    let mut tx = request(options, rules);
    tx.process_request_headers().unwrap();
    tx.intervention().map(|i| i.rule_ids.join(","))
}

/// The option alone.
fn unknown() -> CompileOptions {
    CompileOptions {
        unknown_matched_var: true,
        ..CompileOptions::default()
    }
}

const BEFORE_ANY_MATCH: &str = r#"SecRule MATCHED_VAR_NAME "@rx ^$" "id:7,phase:1,deny""#;
const BEFORE_ANY_MATCH_VALUE: &str = r#"SecRule MATCHED_VAR "@rx ^$" "id:7,phase:1,deny""#;
const AFTER_AN_ACTION: &str = r#"SecAction "id:4,phase:1,pass,setvar:'tx.name=%{MATCHED_VAR_NAME}',setvar:'tx.value=[%{MATCHED_VAR}]'"
SecRule TX:name "@streq UNKNOWN" "id:5,phase:1,deny,chain"
SecRule TX:value "@streq []""#;
const AFTER_A_MARKER: &str = r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass"
SecMarker MARK
SecRule MATCHED_VAR_NAME "@streq UNKNOWN" "id:2,phase:1,deny""#;

#[test]
fn the_scalars_are_empty_before_any_match() {
    for rules in [BEFORE_ANY_MATCH, BEFORE_ANY_MATCH_VALUE] {
        assert_eq!(denied_by(unknown(), rules).as_deref(), Some("7"), "{rules}");
        assert_eq!(denied_by(CompileOptions::default(), rules), None, "{rules}");
    }
}

#[test]
fn an_action_matches_under_the_name_unknown() {
    assert_eq!(denied_by(unknown(), AFTER_AN_ACTION).as_deref(), Some("5"));
    assert_eq!(denied_by(CompileOptions::default(), AFTER_AN_ACTION), None);
    // Also where the action is not among the rules a ruleset prepares.
    let later =
        format!("SecRule REQUEST_METHOD \"@streq GET\" \"id:1,phase:1,pass\"\n{AFTER_AN_ACTION}");
    assert_eq!(denied_by(unknown(), &later).as_deref(), Some("5"));
}

#[test]
fn a_rule_that_does_not_match_leaves_the_scalars() {
    let rules = r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass"
SecRule REQUEST_URI "@streq /missing" "id:2,phase:1,pass"
SecRule MATCHED_VAR "@streq GET" "id:3,phase:1,deny,chain"
SecRule MATCHED_VAR_NAME "@streq MATCHED_VAR""#;
    assert_eq!(denied_by(unknown(), rules).as_deref(), Some("3"));
}

#[test]
fn a_marker_that_is_passed_matches_under_the_name_unknown() {
    assert_eq!(denied_by(unknown(), AFTER_A_MARKER).as_deref(), Some("2"));
    assert_eq!(denied_by(CompileOptions::default(), AFTER_A_MARKER), None);

    for (rules, id) in [
        // The value is the empty one.
        (
            r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass"
SecMarker MARK
SecRule MATCHED_VAR "@rx ^$" "id:2,phase:1,deny""#,
            "2",
        ),
        // A marker between rules that do not match.
        (
            r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass"
SecRule REQUEST_HEADERS:Missing "@streq green" "id:2,phase:1,pass"
SecMarker BETWEEN
SecRule REQUEST_HEADERS:Missing "@streq blue" "id:3,phase:1,pass"
SecRule MATCHED_VAR_NAME "@streq UNKNOWN" "id:4,phase:1,deny""#,
            "4",
        ),
        // The matches of the rules after a marker replace it.
        (
            r#"SecAction "id:1,phase:1,pass,setvar:tx.a=1"
SecMarker MIDDLE
SecRule &TX:a "@eq 1" "id:2,phase:1,pass,setvar:tx.z=1"
SecRule MATCHED_VAR_NAME "@streq TX:a" "id:3,phase:1,deny""#,
            "3",
        ),
        // A marker behind the last rule of the phase.
        (
            r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass"
SecRule MATCHED_VAR_NAME "@streq UNKNOWN" "id:2,phase:2,deny"
SecMarker TRAIL
SecRule MATCHED_VAR_NAME "@streq UNKNOWN" "id:3,phase:1,deny""#,
            "3",
        ),
    ] {
        assert_eq!(denied_by(unknown(), rules).as_deref(), Some(id), "{rules}");
    }
}

#[test]
fn a_marker_a_rule_jumps_to_or_over_is_not_passed() {
    for (rules, id) in [
        // The jump lands behind its marker: neither it nor the one before
        // it is run.
        (
            r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,skipAfter:MARK"
SecMarker BEFORE
SecMarker MARK
SecRule MATCHED_VAR_NAME "@streq REQUEST_METHOD" "id:2,phase:1,deny""#,
            "2",
        ),
        // The marker after the one the jump names is.
        (
            r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,skipAfter:MARK"
SecMarker MARK
SecMarker AFTER
SecRule MATCHED_VAR_NAME "@streq UNKNOWN" "id:2,phase:1,deny""#,
            "2",
        ),
        // Markers the jump passes on its way are not run either.
        (
            r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,skipAfter:END"
SecMarker FIRST
SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,deny"
SecMarker SECOND
SecMarker END
SecRule MATCHED_VAR_NAME "@streq REQUEST_METHOD" "id:3,phase:1,deny""#,
            "3",
        ),
    ] {
        assert_eq!(denied_by(unknown(), rules).as_deref(), Some(id), "{rules}");
    }
}

#[test]
fn a_trailing_marker_is_passed_before_the_next_phase() {
    let mut tx = request(
        unknown(),
        r#"SecRule MATCHED_VAR_NAME "@streq UNKNOWN" "id:2,phase:2,deny"
SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass"
SecMarker TRAIL"#,
    );
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["1"]);
    tx.process_request_body().unwrap();
    assert_eq!(tx.intervention().unwrap().rule_ids, ["2"]);
    assert_eq!(tx.matched_rules(), ["1", "2"]);
}

#[test]
fn every_coraza_behavior_includes_it() {
    for (rules, id) in [
        (BEFORE_ANY_MATCH, "7"),
        (AFTER_AN_ACTION, "5"),
        (AFTER_A_MARKER, "2"),
        // A jump goes to the next marker of its name there, and the one
        // after it is passed once the rules reach it.
        (
            r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,skipAfter:SAME"
SecMarker SAME
SecRule MATCHED_VAR_NAME "@streq REQUEST_METHOD" "id:2,phase:1,pass"
SecMarker SAME
SecRule MATCHED_VAR_NAME "@streq UNKNOWN" "id:3,phase:1,deny""#,
            "3",
        ),
        // A marker ends the chain before it there, which then matches as
        // far as it was written.
        (
            r#"SecRule REQUEST_METHOD "@streq GET" "id:9,phase:1,deny,chain"
SecMarker MARK
SecRule REQUEST_URI "@streq /missing" "t:none""#,
            "9",
        ),
    ] {
        assert_eq!(
            denied_by(CompileOptions::CORAZA, rules).as_deref(),
            Some(id),
            "{rules}"
        );
    }
}

#[test]
fn the_match_before_a_marker_keeps_its_record() {
    let mut tx = request(
        unknown(),
        r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass"
SecMarker MARK
SecAction "id:2,phase:1,pass"
SecRule REQUEST_URI "@streq /home" "id:3,phase:1,pass""#,
    );
    tx.process_request_headers().unwrap();
    let recorded: Vec<_> = tx
        .matched_data()
        .iter()
        .map(|data| (data.rule_id.as_deref(), &*data.variable, &*data.value))
        .collect();
    assert_eq!(
        recorded,
        [
            (Some("1"), "REQUEST_METHOD", "GET"),
            (Some("3"), "REQUEST_URI", "/home"),
        ]
    );
}
