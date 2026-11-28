//! Cross-phase flow in Coraza's multiphase evaluation.
use zentinel_modsec::variables::Collection;
use zentinel_modsec::{
    engine::ruleset::CompileOptions, parser::Parser, CompiledRuleset, ModSecurity,
};

fn compile(parser: Parser) -> CompiledRuleset {
    let options = CompileOptions {
        multiphase: true,
        ..CompileOptions::default()
    };
    CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap()
}

#[test]
fn skip_after_resumes_at_an_earlier_marker_on_the_next_phase() {
    for (marker, expected_status) in [("SecMarker before", Some(409)), ("", None)] {
        let mut parser = Parser::new();
        parser
            .parse(&format!(
                r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS_POST:a "@streq green" "id:10501,phase:2,deny,status:412"
{marker}
SecRule REQUEST_METHOD "@streq POST" "id:10502,phase:1,pass,skipAfter:before"
SecRule ARGS_POST:b "@streq green" "id:10503,phase:2,deny,status:409"
"#
            ))
            .unwrap();
        let rules = compile(parser);
        let mut tx = ModSecurity::new(rules).new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"a=green&b=green").unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(tx.intervention().map(|i| i.status), expected_status);
    }
}

fn transaction(rules: &str) -> zentinel_modsec::Transaction {
    let mut parser = Parser::new();
    parser.parse(rules).unwrap();
    let mut tx = ModSecurity::new(compile(parser)).new_transaction();
    tx.process_uri("/?a=green", "GET", "HTTP/1.1").unwrap();
    tx
}

#[test]
fn a_target_is_read_in_the_phase_its_source_arrives_in() {
    let mut tx = transaction(
        r#"
SecRuleEngine On
SecRule ARGS:a "@streq green" "id:10511,phase:2,deny,status:409"
"#,
    );
    tx.process_request_headers().unwrap();
    assert_eq!(tx.intervention().map(|i| i.status), Some(409));
}

#[test]
fn a_chain_scheduled_in_two_phases_matches_once_on_the_same_values() {
    let mut tx = transaction(
        r#"
SecRuleEngine On
SecAction "id:10520,phase:1,pass,setvar:tx.enabled=1"
SecRule TX:enabled "@eq 1" "id:10521,phase:2,pass,chain"
    SecRule REQUEST_METHOD "@streq GET" "setvar:tx.seen=+1"
"#,
    );
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["10520", "10521"]);
    assert_eq!(tx.tx().get("seen"), Some(vec!["1"]));
}

#[test]
fn a_removed_argument_target_is_taken_from_both_halves() {
    let mut tx = transaction(
        r#"
SecRuleEngine On
SecAction "id:10530,phase:1,pass,ctl:ruleRemoveTargetById=10531;ARGS:a"
SecRule ARGS "@streq green" "id:10531,phase:2,deny,status:409"
"#,
    );
    tx.process_request_headers().unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.append_request_body(b"a=green").unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.intervention().is_none());
}
