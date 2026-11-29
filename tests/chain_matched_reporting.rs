//! A chain that fails part-way did not match: it must leave nothing in
//! `matched_rules()` or `matched_data()` (zentinelproxy/zentinel-modsec#59).

use zentinel_modsec::parser::Parser;
use zentinel_modsec::{CompileOptions, CompiledRuleset, ModSecurity};

/// The shape of CRS 920170: a GET without a body must not report the rule.
const RULE_920170: &str = "SecRuleEngine On\n\
    SecRule REQUEST_METHOD \"@rx ^(?:GET|HEAD)$\" \"id:920170,phase:1,block,chain\"\n\
    SecRule REQUEST_HEADERS:Content-Length \"!@rx ^0?$\" \"setvar:'tx.score=+5'\"";

fn run(rules: &str, headers: &[(&str, &str)]) -> zentinel_modsec::engine::Transaction {
    let msc = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = msc.new_transaction();
    tx.process_uri(
        "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "GET",
        "HTTP/1.1",
    )
    .unwrap();
    tx.add_request_header("host", "example.com").unwrap();
    for (name, value) in headers {
        tx.add_request_header(name, value).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx
}

#[test]
fn an_incomplete_chain_is_not_in_matched_rules() {
    let tx = run(RULE_920170, &[]);
    assert!(tx.matched_rules().is_empty(), "{:?}", tx.matched_rules());
}

#[test]
fn an_incomplete_chain_leaves_no_matched_data() {
    let tx = run(RULE_920170, &[]);
    assert!(tx.matched_data().is_empty(), "{:?}", tx.matched_data());
}

#[test]
fn a_complete_chain_reports_every_link_under_the_starters_id() {
    let tx = run(RULE_920170, &[("content-length", "12")]);
    assert_eq!(tx.matched_rules(), ["920170"]);
    let data = tx.matched_data();
    assert_eq!(data.len(), 2, "{data:?}");
    assert!(data.iter().all(|d| d.rule_id.as_deref() == Some("920170")));
    assert_eq!(data[0].variable, "REQUEST_METHOD");
    assert_eq!(data[0].value, "GET");
    assert_eq!(data[1].value, "12");
}

#[test]
fn a_failed_chain_does_not_hide_a_later_rules_data() {
    let rules = format!(
        "{RULE_920170}\n\
         SecRule REQUEST_METHOD \"@streq GET\" \"id:2,phase:1,pass\""
    );
    let tx = run(&rules, &[]);
    assert_eq!(tx.matched_rules(), ["2"]);
    let data = tx.matched_data();
    assert_eq!(data.len(), 1, "{data:?}");
    assert_eq!(data[0].rule_id.as_deref(), Some("2"));
}

#[test]
fn a_three_link_chain_failing_on_the_last_link_leaves_nothing() {
    let rules = "SecRuleEngine On\n\
        SecRule REQUEST_METHOD \"@streq GET\" \"id:3,phase:1,pass,chain\"\n\
        SecRule REQUEST_HEADERS:Host \"@streq example.com\" \"chain\"\n\
        SecRule REQUEST_URI \"@contains nothing-here\"";
    let tx = run(rules, &[]);
    assert!(tx.matched_rules().is_empty());
    assert!(tx.matched_data().is_empty(), "{:?}", tx.matched_data());
}

#[test]
fn selected_fields_span_a_completed_chain_and_keep_the_first_audit_value_per_link() {
    let engine = ModSecurity::from_string(
        r#"
SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,chain"
SecRule REQUEST_URI "@streq /missing" "t:none"
SecRule ARGS:a|ARGS:b "@streq green" "id:2,phase:1,pass,chain"
SecRule ARGS:b|ARGS:c|ARGS:d "@streq green" "t:none"
"#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.record_matched_fields(3, |name| Some(name));
    tx.process_uri("/?a=green&b=green&c=green&d=green", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.matched_fields().collect::<Vec<_>>(),
        [
            (Some("2"), "ARGS:a"),
            (Some("2"), "ARGS:b"),
            (Some("2"), "ARGS:c")
        ]
    );
    assert_eq!(
        tx.matched_data()
            .iter()
            .map(|m| m.variable.as_str())
            .collect::<Vec<_>>(),
        ["ARGS:a", "ARGS:b"]
    );
}

#[test]
fn concurrent_phase_reads_preserve_starter_link_and_anonymous_ids() {
    let engine = ModSecurity::from_string(
        r#"
SecRule REQUEST_METHOD "@streq GET" "id:7,phase:1,pass,chain"
SecRule REQUEST_URI "@streq /" "t:none"
SecRule REQUEST_METHOD "@streq GET" "phase:1,pass"
SecRule REQUEST_METHOD "@streq GET" "id:99,phase:2,pass"
"#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.set_record_rule_messages(true);
    tx.set_record_audit_messages(true);
    tx.record_matched_fields(4, |name| Some(name));
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                assert_eq!(tx.matched_rules(), ["7"]);
                assert_eq!(tx.matched_rule_ids().collect::<Vec<_>>(), ["7"]);
                let ids: Vec<_> = tx
                    .matched_data()
                    .iter()
                    .map(|d| d.rule_id.as_deref())
                    .collect();
                assert_eq!(ids, [Some("7"), Some("7"), None]);
                assert_eq!(tx.rule_messages().len(), 1);
                assert_eq!(tx.audit_messages().len(), 1);
                assert_eq!(
                    tx.matched_fields().collect::<Vec<_>>(),
                    [
                        (Some("7"), "REQUEST_METHOD"),
                        (Some("7"), "REQUEST_URI"),
                        (None, "REQUEST_METHOD"),
                    ]
                );
            });
        }
    });
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["7", "99"]);
    assert_eq!(
        tx.matched_data().last().unwrap().rule_id.as_deref(),
        Some("99")
    );
    assert_eq!(tx.rule_messages().len(), 2);
    assert_eq!(tx.audit_messages().len(), 2);
    assert_eq!(tx.matched_fields().count(), 4);
}

// --- MATCHED_VARS of a logical rule ----------------------------------------

/// A GET of `/home` from example.com, with `MATCHED_VARS` scoped to the
/// chain (`CompileOptions::chain_scoped_matched_vars`) or to the rule.
fn chain_scoped(chain_scoped_matched_vars: bool, rules: &str) -> zentinel_modsec::Transaction {
    let mut parser = Parser::new();
    parser
        .parse(&format!("SecRuleEngine DetectionOnly\n{rules}"))
        .unwrap();
    let options = CompileOptions {
        chain_scoped_matched_vars,
        ..CompileOptions::default()
    };
    let rules = CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap();
    let mut tx = ModSecurity::new(rules).new_transaction();
    tx.process_uri("/home", "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx
}

#[test]
fn a_link_reads_the_matches_of_the_links_before_it_on_request() {
    // The shape of CRS 932200: the last link tests what the chain matched,
    // and scores once for each value.
    let rules = r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,chain"
SecRule REQUEST_HEADERS:Host "@streq example.com" "chain"
SecRule MATCHED_VARS "@rx ^" "setvar:tx.values=+1,setvar:tx.names=%{tx.names}/%{MATCHED_VAR_NAME}"
SecRule TX:values "@eq 2" "id:2,phase:1,pass"
SecRule TX:names "@streq /MATCHED_VARS:REQUEST_METHOD/MATCHED_VARS:REQUEST_HEADERS:Host" "id:3,phase:1,pass"
SecRule REQUEST_METHOD "@streq GET" "id:4,phase:1,pass,chain"
SecRule REQUEST_URI "@streq /home" "chain"
SecRule MATCHED_VARS:REQUEST_METHOD "@streq GET" "t:none"
"#;
    let tx = chain_scoped(true, rules);
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
    // Each link is recorded with the first value it matched itself.
    let recorded: Vec<_> = tx
        .matched_data()
        .iter()
        .map(|data| (data.rule_id.as_deref(), &*data.variable, &*data.value))
        .collect();
    assert_eq!(
        recorded[..3],
        [
            (Some("1"), "REQUEST_METHOD", "GET"),
            (Some("1"), "REQUEST_HEADERS:Host", "example.com"),
            (Some("1"), "MATCHED_VARS:REQUEST_METHOD", "GET"),
        ]
    );
    assert_eq!(
        recorded[5..],
        [
            (Some("4"), "REQUEST_METHOD", "GET"),
            (Some("4"), "REQUEST_URI", "/home"),
            (Some("4"), "MATCHED_VARS:REQUEST_METHOD", "GET"),
        ]
    );

    // By default a link reads the matches of the link before it alone.
    let tx = chain_scoped(false, rules);
    assert_eq!(tx.matched_rules(), ["1"]);
}

#[test]
fn a_rule_begins_without_matches_of_its_own_on_request() {
    let rules = r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass"
SecRule &MATCHED_VARS "@eq 0" "id:2,phase:1,pass"
SecRule REQUEST_URI "@streq /missing" "id:3,phase:1,pass"
SecRule MATCHED_VAR "@streq 0" "id:4,phase:1,pass"
SecRule MATCHED_VARS_NAMES "@rx ^" "id:5,phase:1,pass"
SecRule REQUEST_METHOD "@streq GET" "id:6,phase:1,pass,chain"
SecRule REQUEST_URI "@streq /missing"
SecRule &MATCHED_VARS "@eq 0" "id:7,phase:1,pass"
"#;
    // The scalar keeps the match made last, of whichever rule.
    assert_eq!(
        chain_scoped(true, rules).matched_rules(),
        ["1", "2", "4", "7"]
    );
    // By default the matches of the rule before are there to read.
    assert_eq!(chain_scoped(false, rules).matched_rules(), ["1", "5"]);
}
