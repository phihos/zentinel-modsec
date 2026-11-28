use zentinel_modsec::{parser::Parser, CompileOptions, CompiledRuleset, ModSecurity};

fn matched(config: &str, uri: &str) -> Vec<String> {
    matched_with(CompileOptions::default(), config, uri)
}

fn matched_with(options: CompileOptions, config: &str, uri: &str) -> Vec<String> {
    let mut parser = Parser::new();
    parser.parse(config).unwrap();
    let ruleset = CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap();
    let engine = ModSecurity::new(ruleset);
    let mut tx = engine.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn crs_multipart_charset_selects_lowercase_tx_keys_with_uppercase_pattern() {
    let ids = matched(
        r#"SecRuleEngine DetectionOnly
SecAction "id:1,phase:1,pass,setvar:'tx.multipart_headers_content_types_0=text/plain; charset=utf-7'"
SecRule TX:/MULTIPART_HEADERS_CONTENT_TYPES_*/ "@contains utf-7" "id:922110,phase:2,pass""#,
        "/",
    );
    assert!(ids.iter().any(|id| id == "922110"));
}

#[test]
fn tx_regex_folding_preserves_escape_operators_and_explicit_flags() {
    let ids = matched(
        r#"SecRuleEngine DetectionOnly
SecAction "id:1,phase:1,pass,setvar:tx.name=attack"
SecRule TX:/^\D+$/ "@streq attack" "id:2,phase:2,pass"
SecRule TX:/^(?-i:NAME)$/ "@streq attack" "id:3,phase:2,pass"
SecRule TX:/^(?i:NAME)$/ "@streq attack" "id:4,phase:2,pass""#,
        "/",
    );
    assert!(ids.iter().any(|id| id == "2"));
    assert!(!ids.iter().any(|id| id == "3"));
    assert!(ids.iter().any(|id| id == "4"));
}

#[test]
fn tx_regex_exclusions_fold_literals_without_affecting_args_case() {
    let ids = matched_with(
        CompileOptions {
            case_sensitive_key_regex: true,
            ..CompileOptions::default()
        },
        r#"SecRuleEngine DetectionOnly
SecAction "id:1,phase:1,pass,setvar:tx.secret_name=attack"
SecRule TX|!TX:/^SECRET_/ "@streq attack" "id:2,phase:2,pass"
SecRule ARGS:/^NAME$/ "@streq attack" "id:3,phase:2,pass"
SecRule ARGS:/^name$/ "@streq attack" "id:4,phase:2,pass""#,
        "/?name=attack",
    );
    assert!(!ids.iter().any(|id| id == "2"));
    assert!(!ids.iter().any(|id| id == "3"));
    assert!(ids.iter().any(|id| id == "4"));
}

#[test]
fn argument_exclusions_compare_case_only_when_selected() {
    let config = r#"SecRuleEngine DetectionOnly
SecRule ARGS|!ARGS:/^NAME$/ "@streq attack" "id:2,phase:2,pass""#;
    assert!(matched(config, "/?name=attack").is_empty());
    let sensitive = CompileOptions {
        case_sensitive_key_regex: true,
        ..CompileOptions::default()
    };
    assert_eq!(matched_with(sensitive, config, "/?name=attack"), ["2"]);
    assert!(matched_with(sensitive, config, "/?NAME=attack").is_empty());
}

#[test]
fn only_argument_keys_are_compared_case_sensitively_when_selected() {
    let sensitive = CompileOptions {
        case_sensitive_key_regex: true,
        ..CompileOptions::default()
    };
    let config = r#"SecRuleEngine DetectionOnly
SecRule REQUEST_HEADERS:/^X-PROBE$/ "@streq attack" "id:2,phase:2,pass"
SecRule REQUEST_HEADERS|!REQUEST_HEADERS:/^X-PROBE$/ "@streq attack" "id:3,phase:2,pass"
SecRule ARGS_NAMES:/^NAME$/ "@streq name" "id:4,phase:2,pass"
SecRule ARGS_GET|!ARGS_GET:/^NAME$/ "@streq attack" "id:5,phase:2,pass""#;
    for (options, expected) in [
        (CompileOptions::default(), &["2", "4"][..]),
        (sensitive, &["2", "5"]),
    ] {
        let mut parser = Parser::new();
        parser.parse(config).unwrap();
        let rules =
            CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap();
        let mut tx = ModSecurity::new(rules).new_transaction();
        tx.process_uri("/?name=attack", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("X-Probe", "attack").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(tx.matched_rules(), expected);
    }
}
