//! Load-order and disruption policy for SecRuleUpdateActionById with Coraza
//! rule semantics.
use zentinel_modsec::{
    parser::{Action, Directive, DisruptiveAction, MetadataAction, Parser},
    variables::Collection,
    CompileOptions, CompiledRuleset, ModSecurity, Result,
};

fn load(rules: &str) -> Result<ModSecurity> {
    let mut parser = Parser::new();
    parser.parse(rules)?;
    let options = CompileOptions {
        coraza_rule_semantics: true,
        ..CompileOptions::default()
    };
    CompiledRuleset::compile_with_options(parser.into_directives(), options).map(ModSecurity::new)
}

const RULE: &str =
    r#"SecRule REQUEST_URI "@streq /catalog" "id:11,phase:1,pass,setvar:tx.seen=+1""#;

#[test]
fn updates_keep_the_last_disruptive_action_and_status_independently() {
    for (edits, expected) in [
        ("deny,status:409", Some(409)),
        ("deny,status:409\nstatus:410", Some(410)),
        ("deny,status:409\npass", None),
        ("status:410,pass\npass,deny", Some(410)),
    ] {
        let mut rules = RULE.to_owned();
        for update in edits.lines() {
            rules.push_str(&format!("\nSecRuleUpdateActionById 11 \"{update}\""));
        }
        let engine = load(&rules).unwrap();
        let mut tx = engine.new_transaction();
        tx.process_uri("/catalog", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.intervention().map(|it| it.status), expected);
        assert_eq!(tx.matched_rules(), ["11"]);
        assert_eq!(tx.tx().get("seen"), Some(vec!["1"]));
    }
}

#[test]
fn updating_the_chain_starter_preserves_the_condition_and_child_actions() {
    let engine = load(
        r#"
SecRule REQUEST_METHOD "@streq GET" "id:13,phase:1,chain,pass"
SecRuleUpdateActionById 13 "deny,status:412"
SecRule REQUEST_URI "@streq /catalog" "setvar:tx.seen=+1"
SecAction "id:15,phase:1,pass""#,
    )
    .unwrap();
    for (path, matches) in [("/catalog", true), ("/archive", false)] {
        let mut tx = engine.new_transaction();
        tx.process_uri(path, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if matches {
            let denied = tx.intervention().unwrap();
            assert_eq!(denied.status, 412);
            assert_eq!(denied.rule_ids, ["13"]);
            assert_eq!(tx.tx().get("seen"), Some(vec!["1"]));
        } else {
            assert!(tx.intervention().is_none());
            assert_eq!(tx.matched_rules(), ["15"]);
            assert_eq!(tx.tx().get("seen"), None);
        }
    }
}

#[test]
fn updates_respect_declaration_order_and_removals() {
    let update = r#"SecRuleUpdateActionById 11 "deny""#;
    for bad in [
        format!("{update}\n{RULE}"),
        format!("{RULE}\nSecRuleRemoveById 10-12\n{update}"),
        format!("{RULE}\n{RULE}\n{update}"),
    ] {
        assert!(load(&bad).is_err(), "{bad}");
    }
    assert!(load(&format!("SecRuleRemoveById 11\n{RULE}\n{update}")).is_ok());
    let engine = load(&format!("{RULE}\n{update}\nSecRuleRemoveById 11")).unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/catalog", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert!(tx.matched_rules().is_empty());
}

#[test]
fn invalid_actions_selectors_and_missing_ids_reject_the_configuration() {
    for update in [
        r#"11 "deny:extra""#,
        r#"11 "status:x""#,
        r#"11 """#,
        r#"11 "deny,""#,
        r#"11 "phase:9""#,
        r#"11 "id:0""#,
        r#"11 "msg:''""#,
        r#"11 "msg:'two words'""#,
        r#"11 "tag:""#,
        r#"11 "allow:unknown""#,
        r#"11 "accuracy:10""#,
        r#"11 "maturity:0""#,
        r#"11 "unknown""#,
        r#"0 "deny""#,
        r#"11-10 "deny""#,
        r#"13-13 "deny""#,
        r#"-11 "deny""#,
        r#""11" "deny""#,
        r#"'11' "deny""#,
        r#"11 'deny'"#,
    ] {
        let rules = format!("{RULE}\nSecRuleUpdateActionById {update}");
        assert!(load(&rules).is_err(), "{update}");
    }
}

#[test]
fn ranges_scan_declared_starters_and_a_singleton_finishes_the_edit() {
    for (selectors, expected) in [
        ("0-9223372036854775807", Some("2")),
        ("10-11 12-13", Some("2")),
        ("10-11 11-12", Some("3")),
        ("11 12", Some("1")),
        ("11-11 12", Some("1")),
        ("98-99", None),
    ] {
        let engine = load(&format!("{RULE}\nSecAction \"id:12,phase:1,pass\"\nSecRuleUpdateActionById {selectors} \"setvar:tx.edited=+1\"")).unwrap();
        let mut tx = engine.new_transaction();
        tx.process_uri("/catalog", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.tx().get("edited"),
            expected.map(|e| vec![e]),
            "{selectors}"
        );
        assert_eq!(tx.matched_rules(), ["11", "12"]);
    }
}

#[test]
fn metadata_rekeys_moves_or_removes_existing_rules() {
    let engine = load(&format!(
        r#"{RULE}
SecAction "id:12,phase:1,pass"
SecRuleUpdateActionById 11 "id:13,phase:request"
SecRuleUpdateActionById 13 "deny,status:416"
SecRuleUpdateActionById 12 "tag:remove"
SecRuleRemoveByTag remove"#
    ))
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/catalog", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert!(tx.matched_rules().is_empty());
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["13"]);
    assert_eq!(tx.intervention().unwrap().status, 416);
}

#[test]
fn updates_apply_to_unconditional_and_unfinished_chains() {
    let update = r#"SecRuleUpdateActionById 11 "deny""#;
    for chain in [
        r#"SecRule REQUEST_URI "@streq /catalog" "id:11,phase:1,pass,chain""#,
        r#"SecAction "id:11,phase:1,pass,chain"
SecRule REQUEST_METHOD "@streq GET" "setvar:tx.seen=1""#,
        r#"SecRule REQUEST_METHOD "@streq GET" "id:11,phase:1,chain,pass"
SecAction "setvar:tx.seen=1""#,
    ] {
        let engine = load(&format!("{chain}\n{update}")).unwrap();
        let mut tx = engine.new_transaction();
        tx.process_uri("/catalog", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.intervention().unwrap().status, 403, "{chain}");
        assert_eq!(tx.matched_rules(), ["11"]);
    }
}

#[test]
fn an_updated_chain_rejects_explicit_disruption_and_accepts_inherited_defaults() {
    let config = r#"SecDefaultAction "phase:2,pass"
SecRule REQUEST_URI "@streq /catalog" "id:11,phase:1,deny"
SecRuleUpdateActionById 11 chain"#;
    for child in [
        r#"SecRule REQUEST_METHOD "@streq GET" "pass""#,
        r#"SecRule REQUEST_METHOD "@streq GET" "id:12,phase:1,deny""#,
        r#"SecAction "allow""#,
    ] {
        assert!(load(&format!("{config}\n{child}")).is_err(), "{child}");
    }
    let engine = load(&format!(
        r#"{config}
SecRule REQUEST_METHOD "@streq GET" "setvar:tx.seen=1""#
    ))
    .unwrap();
    for (method, blocked) in [("GET", true), ("POST", false)] {
        let mut tx = engine.new_transaction();
        tx.process_uri("/catalog", method, "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.intervention().is_some(), blocked);
    }
}

#[test]
fn the_default_semantics_leave_the_directive_unapplied() {
    let engine = ModSecurity::from_string(&format!(
        "{RULE}\nSecRuleUpdateActionById 11 \"deny\"\nSecRuleUpdateActionById 99 'unknown'"
    ))
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/catalog", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert!(tx.intervention().is_none());
    assert_eq!(tx.matched_rules(), ["11"]);
}

#[test]
fn a_directive_gives_its_actions_without_being_compiled() {
    let mut parser = Parser::new();
    parser
        .parse("SecRuleUpdateActionById 11 \"deny,status:403\"\nSecRuleUpdateActionById 11")
        .unwrap();
    let actions: Vec<_> = parser
        .into_directives()
        .into_iter()
        .map(|directive| match directive {
            Directive::SecRuleUpdateActionById(update) => update.actions(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert!(matches!(
        actions[0].as_deref(),
        Ok([
            Action::Disruptive(DisruptiveAction::Deny),
            Action::Metadata(MetadataAction::Status(403))
        ])
    ));
    assert!(actions[1].is_err());
}
