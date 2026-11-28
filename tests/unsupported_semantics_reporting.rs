//! What a ruleset asks for that the engine does not do is listed when the
//! ruleset is compiled, before any request is processed.

mod common;

use zentinel_modsec::{parser::Parser, CompileOptions, CompiledRuleset, ModSecurity};

/// Load `config` and render what it reports, one finding per line.
fn load_with(config: &str, options: CompileOptions) -> (ModSecurity, String) {
    let mut parser = Parser::new();
    parser.parse(config).unwrap();
    let ruleset = CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap();
    let log = ruleset
        .diagnostics()
        .iter()
        .map(|d| {
            format!(
                "feature={} name={} rule_ids={} reason={}\n",
                d.feature,
                d.name,
                d.rule_ids.join(","),
                d.reason
            )
        })
        .collect();
    (ModSecurity::new(ruleset), log)
}

fn load_logs(config: &str) -> (ModSecurity, String) {
    load_with(config, CompileOptions::default())
}

#[test]
fn placeholder_operators_report_the_affected_rule_at_load() {
    for operator in [
        "verifyCC",
        "verifySSN",
        "verifyCPF",
        "validateHash",
        "validateDTD",
        "validateSchema",
        "rbl",
        "geoLookup",
        "gsbLookup",
        "inspectFile",
        "fuzzyHash",
        "rsub",
    ] {
        let (_, log) = load_logs(&format!(
            r#"SecRule ARGS "@{operator} example" "id:101,phase:2,pass""#
        ));
        assert!(
            log.contains("feature=operator") && log.contains("rule_ids=101"),
            "{operator}: {log}"
        );
    }
}

#[test]
fn a_placeholder_operator_never_matches_and_an_implemented_one_is_not_reported() {
    let (engine, log) = load_logs(
        r#"
SecAction "id:1,phase:1,pass,setvar:tx.needle=ET"
SecRule REQUEST_METHOD "@strmatch %{tx.needle}" "id:2,phase:1,pass"
SecRule REQUEST_METHOD "@geoLookup" "id:4,phase:1,pass"
SecRule REQUEST_METHOD "!@geoLookup" "id:5,phase:1,pass""#,
    );
    assert!(
        log.contains("name=GeoLookup rule_ids=4,5 reason=operator is a placeholder"),
        "{log}"
    );
    assert!(!log.contains("StrMatch"), "{log}");
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "5"]);
}

#[test]
fn an_invalid_pattern_is_reported_with_its_rule() {
    let (_, log) = load_logs(r#"SecRule ARGS "@rx (" "id:102,phase:2,pass""#);
    assert!(
        log.contains("feature=operator name=Rx rule_ids=102"),
        "{log}"
    );
}

#[test]
fn ignored_transformations_are_reported_with_rule_ids() {
    for transform in ["parityEven7bit", "parityOdd7bit", "parityZero7bit"] {
        let (_, log) = load_logs(&format!(
            r#"SecRule ARGS "@contains attack" "id:103,phase:2,pass,t:{transform}""#
        ));
        assert!(
            log.contains("feature=transformation") && log.contains("rule_ids=103"),
            "{transform}: {log}"
        );
    }
}

fn chain_child(action: &str) -> String {
    load_logs(&format!(
        r#"
SecRule REQUEST_METHOD "@streq GET" "id:104,phase:1,pass,chain"
SecRule ARGS "@contains attack" "{action}"
"#
    ))
    .1
}

#[test]
fn ignored_actions_on_chain_children_name_the_chain_starter() {
    for action in [
        "initcol:ip=%{REMOTE_ADDR}",
        "setuid:user",
        "setsid:session",
        "expirevar:ip.x=10",
        "deprecatevar:ip.x=1/10",
        "exec:/bin/false",
        "prepend:text",
        "append:text",
        "sanitiseMatched",
        "proxy:example",
        "pause:10",
        "xmlns:x=http://example.com",
        "setvar:ip.x=1",
    ] {
        let log = chain_child(action);
        assert!(
            log.contains("feature=action") && log.contains("rule_ids=104"),
            "{action}: {log}"
        );
        assert!(!log.contains("rule_ids=(no id)"), "{action}: {log}");
    }
}

#[test]
fn logging_actions_are_not_reported() {
    // `log` and `nolog` decide what the transaction records, and the audit
    // log is the embedding application's, which reads the rule's actions.
    for action in ["auditlog", "noauditlog", "log", "nolog"] {
        let log = chain_child(action);
        assert!(log.is_empty(), "{action}: {log}");
    }
}

#[test]
fn ignored_unknown_directives_name_ruleset_ids() {
    for directive in ["SecCollectionTimeout 1234", "SecUnknownExample On"] {
        let (_, log) = load_logs(&format!(
            r#"
{directive}
SecRule ARGS "@contains attack" "id:105,phase:2,pass"
SecRule ARGS "@contains attack" "id:106,phase:2,pass"
"#
        ));
        assert!(
            log.contains("feature=directive") && log.contains("rule_ids=105,106"),
            "{directive}: {log}"
        );
    }
}

#[test]
fn mixed_supported_and_unsupported_targets_do_not_hide_the_gap() {
    let (_, log) =
        load_logs(r#"SecRule ARGS|REMOTE_USER "@contains attack" "id:107,phase:2,pass""#);
    assert!(
        log.contains("RemoteUser") && log.contains("rule_ids=107"),
        "{log}"
    );
}

#[test]
fn unsupported_macro_sources_name_the_affected_rule() {
    for config in [
        r#"SecRule ARGS "@contains %{rule.msg}" "id:108,phase:2,pass""#,
        r#"SecRule ARGS "@gt %{env.limit}" "id:108,phase:2,pass""#,
        r#"SecAction "id:108,phase:1,pass,setvar:tx.source=%{SESSION.member}""#,
        r#"SecAction "id:108,phase:1,pass,msg:'%{SESSION.member}'""#,
        r#"SecAction "id:108,phase:1,pass,logdata:'%{rule.msg}'""#,
    ] {
        let (_, log) = load_logs(config);
        assert!(
            log.contains("feature=macro") && log.contains("rule_ids=108"),
            "{log}"
        );
    }
}

#[test]
fn supported_semantics_and_component_metadata_do_not_warn() {
    let (_, log) = load_logs(
        r#"
SecComponentSignature "example"
SecRule REQUEST_METHOD "@streq %{ReQuEsT_MeThOd}" "id:101,phase:1,pass,msg:'%{ARGS}',logdata:'%{ARGS_NAMES.item}',setvar:tx.source=%{REMOTE_ADDR},setvar:tx.copy=%{custom_name}"
SecAction "id:107,phase:2,allow:phase"
SecAction "id:108,phase:2,allow:request"
SecRule ARGS "@contains attack" "id:109,phase:2,pass,t:lowercase,setvar:tx.score=+1"
"#,
    );
    assert!(log.is_empty(), "{log}");
}

#[test]
fn supported_multi_match_does_not_warn_and_keeps_the_initial_match() {
    let (engine, log) =
        load_logs(r#"SecRule ARGS:x "@contains x" "id:1,phase:2,pass,multiMatch,t:uppercase""#);
    assert!(log.is_empty(), "{log}");
    let mut tx = engine.new_transaction();
    tx.process_uri("/?x=x", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1"]);
}

#[test]
fn unsupported_sanitization_actions_already_fail_loading() {
    for action in [
        "sanitiseArg:x",
        "sanitiseRequestHeader:X-Test",
        "sanitiseResponseHeader:X-Test",
    ] {
        assert!(
            ModSecurity::from_string(&format!(r#"SecAction "id:110,phase:1,pass,{action}""#))
                .is_err()
        );
    }
}

#[test]
fn known_unsupported_controls_warn_only_during_loading() {
    let config = r#"SecAction "id:111,phase:1,pass,ctl:auditLogParts=+Z""#;
    let ((engine, log), _) = common::capture_log(|| load_logs(config));
    assert!(
        log.contains("feature=ctl name=auditLogParts=+Z rule_ids=111"),
        "{log}"
    );
    let ((), logged) = common::capture_log(|| {
        for _ in 0..3 {
            let mut tx = engine.new_transaction();
            tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
            tx.process_request_headers().unwrap();
            tx.process_request_body().unwrap();
        }
    });
    assert!(
        logged.is_empty(),
        "known limitations must not log per request: {logged}"
    );
}

#[test]
fn a_control_the_application_honours_is_not_reported() {
    let options = CompileOptions {
        audit_controls: true,
        ..CompileOptions::default()
    };
    let config = r#"SecAction "id:111,phase:1,pass,ctl:auditLogParts=+E""#;
    let (_, log) = load_logs(config);
    assert!(log.contains("name=auditLogParts=+E rule_ids=111"), "{log}");
    let (_, log) = load_with(config, options);
    assert!(log.is_empty(), "{log}");
}

#[test]
fn an_action_update_is_reported_unless_it_is_applied() {
    let config = r#"
SecRule ARGS "@contains attack" "id:112,phase:2,pass"
SecRuleUpdateActionById 112 "deny,status:403"
"#;
    let (_, log) = load_with(config, CompileOptions::CORAZA);
    assert!(log.is_empty(), "{log}");
    let (_, log) = load_logs(config);
    assert!(
        log.contains("feature=directive name=SecRuleUpdateActionById rule_ids=112"),
        "{log}"
    );
}

#[test]
fn invalid_variable_regexes_warn_before_evaluation() {
    for variables in ["ARGS:/[/", "ARGS|!ARGS:/[/"] {
        let (_, log) = load_logs(&format!(
            r#"SecRule {variables} "@contains attack" "id:113,phase:2,pass""#
        ));
        assert!(
            log.contains("feature=variable-regex") && log.contains("rule_ids=113"),
            "{log}"
        );
    }
}

#[test]
fn an_updated_target_is_reported_with_the_rule_it_is_added_to() {
    let (_, log) = load_logs(
        r#"
SecRule ARGS "@contains attack" "id:116,phase:2,pass"
SecRule ARGS "@contains attack" "id:117,phase:2,pass"
SecRuleUpdateTargetById 116 "!ARGS:/[/"
SecRuleUpdateTargetById 117 "REMOTE_USER"
"#,
    );
    assert!(
        log.contains("feature=variable name=RemoteUser rule_ids=117"),
        "{log}"
    );
    assert!(
        log.contains("feature=variable-regex name=[ rule_ids=116"),
        "{log}"
    );
}

#[test]
fn malformed_id_target_controls_warn_before_evaluation() {
    for target in ["112;TYPO:key", "112;ARGS:/[/", "112;&ARGS:key"] {
        let (_, log) = load_logs(&format!(
            r#"SecAction "id:114,phase:1,pass,ctl:ruleRemoveTargetById={target}""#
        ));
        assert!(
            log.contains("ruleRemoveTargetById") && log.contains("rule_ids=114"),
            "{target}: {log}"
        );
    }
}

#[test]
fn oversized_variable_regex_programs_warn_at_load_even_with_negation() {
    // Valid syntax, but the Unicode character class repeated this many times
    // exceeds regex::Regex's default compiled program limit.
    let pattern = r"(?u:\w{100000})";
    assert!(matches!(
        regex::Regex::new(pattern),
        Err(regex::Error::CompiledTooBig(_))
    ));
    for variables in [
        format!("ARGS:/{pattern}/"),
        format!("ARGS|!ARGS:/{pattern}/"),
    ] {
        for operator in ["@contains attack", "!@contains attack"] {
            let (_, log) = load_logs(&format!(
                r#"SecRule {variables} "{operator}" "id:115,phase:2,pass""#
            ));
            assert!(
                log.contains("feature=variable-regex") && log.contains("rule_ids=115"),
                "{variables}, {operator}: {log}"
            );
        }
    }
}

#[test]
fn a_removed_rule_reports_nothing() {
    let (_, log) = load_logs(
        r#"
SecRule REMOTE_USER "@verifyCC x" "id:118,phase:2,pass,exec:/bin/false,ctl:auditLogParts=+Z,setvar:ip.x=1"
SecRuleRemoveById 118
"#,
    );
    assert!(log.is_empty(), "{log}");
}

#[test]
fn findings_are_grouped_by_feature_with_their_rules_in_ascending_order() {
    let (engine, _) = load_logs(
        r#"
SecAction "id:20,phase:1,pass,exec:/bin/false"
SecAction "phase:1,pass,exec:/bin/false"
SecAction "id:3,phase:1,pass,exec:/bin/false,t:parityEven7bit"
"#,
    );
    let found: Vec<String> = engine
        .ruleset()
        .diagnostics()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        found,
        [
            "action exec in rules (no id),3,20: action is accepted but is not executed",
            "transformation parityEven7bit in rules 3: \
             transformation is a placeholder and leaves its input unchanged",
        ]
    );
}

#[test]
fn supported_argument_macros_do_not_warn_and_read_present_values() {
    let (engine, log) = load_logs(
        r#"SecAction "id:1,phase:1,pass,setvar:tx.charset=%{ARGS._charset_}"
SecRule TX:charset "@streq utf-8" "id:2,phase:1,pass""#,
    );
    assert!(log.is_empty(), "{log}");
    let mut tx = engine.new_transaction();
    tx.process_uri("/?_charset_=utf-8", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2"]);
}

#[test]
fn supported_body_policy_does_not_warn_and_enforces_access() {
    let (engine, log) = load_logs(
        r#"SecRequestBodyAccess Off
SecResponseBodyAccess Off
SecRequestBodyLimit 4
SecResponseBodyLimit 4
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyLimitAction Reject
SecResponseBodyMimeType text/plain
SecRule ARGS_POST:x "@contains attack" "id:201,phase:2,pass""#,
    );
    assert!(log.is_empty(), "{log}");
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.write_request_body(b"x=attack").unwrap().consumed, 0);
    tx.process_request_body().unwrap();
    assert!(tx.matched_rules().is_empty());
}
