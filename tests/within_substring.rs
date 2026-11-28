//! `@within` as Coraza reads it, on request: the argument is one string and
//! a value matches when the argument contains it.
use zentinel_modsec::engine::ruleset::CompileOptions;
use zentinel_modsec::parser::Parser;
use zentinel_modsec::{CompiledRuleset, ModSecurity};

#[test]
fn within_matches_partial_and_empty_substrings_in_static_and_expanded_arguments() {
    let rules = r#"
SecAction "id:1,phase:1,pass,setvar:'tx.palette=green,blue'"
SecRule ARGS:static "@within green,blue" "id:2,phase:1,pass"
SecRule ARGS:expanded "@within %{tx.palette}" "id:3,phase:1,pass"
"#;
    let options = CompileOptions {
        substring_within: true,
        ..CompileOptions::default()
    };
    for (value, within) in [("en,bl", true), ("", true), ("Green", false)] {
        let mut parser = Parser::new();
        parser.parse(rules).unwrap();
        let rules =
            CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap();
        let mut tx = ModSecurity::new(rules).new_transaction();
        tx.process_uri(
            &format!("/?static={value}&expanded={value}"),
            "GET",
            "HTTP/1.1",
        )
        .unwrap();
        tx.process_request_headers().unwrap();
        let expected: &[&str] = if within { &["1", "2", "3"] } else { &["1"] };
        assert_eq!(tx.matched_rules(), expected, "{value:?}");
    }
}
