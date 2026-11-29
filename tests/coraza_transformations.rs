//! Coraza's transformations in rules: a decoder or a digest hands its bytes
//! to the next transformation and to the operator, also where the value was
//! text and the bytes are not.
use zentinel_modsec::engine::ruleset::CompileOptions;
use zentinel_modsec::parser::Parser;
use zentinel_modsec::{CompiledRuleset, ModSecurity};

const RULES: &str = r#"
SecRule ARGS:digest "@streq aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d" "id:1,phase:1,pass,t:sha1,t:hexEncode"
SecRule ARGS:escaped "@rx ^\xbcscript\xbe$" "id:2,phase:1,pass,t:urlDecodeUni"
SecRule ARGS:escaped "@validateUtf8Encoding" "id:3,phase:1,pass,t:urlDecodeUni"
SecRule ARGS:escaped "@streq 3c7363726970743e" "id:4,phase:1,pass,t:urlDecodeUni,t:hexEncode"
SecRule ARGS:quote "@streq '" "id:5,phase:1,pass,t:urlDecodeUni"
SecRule ARGS:path "@streq //" "id:6,phase:1,pass,t:normalizePath"
SecRule ARGS:encoded "!@streq abc" "id:7,phase:1,pass,t:base64Decode"
SecRule ARGS:digest "!@rx ^[0-9a-f]{40}$" "id:8,phase:1,pass,t:sha1"
"#;

fn matched(options: CompileOptions, query: &str) -> Vec<String> {
    let mut parser = Parser::new();
    parser.parse(RULES).unwrap();
    let rules = CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap();
    let mut tx = ModSecurity::new(rules).new_transaction();
    tx.process_uri(&format!("/?{query}"), "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn rules_read_the_bytes_coraza_transformations_leave() {
    let coraza = CompileOptions {
        coraza_transformations: true,
        ..CompileOptions::default()
    };
    let default = CompileOptions::default();
    // The digest reaches hexEncode as its 20 bytes, and a rule as bytes.
    assert_eq!(matched(coraza, "digest=hello"), ["1", "8"]);
    assert!(matched(default, "digest=hello").is_empty());
    // `%u00BC` is the byte 0xBC, which is not UTF-8: the operator reads it.
    assert_eq!(
        matched(coraza, "escaped=%25u00BCscript%25u00BE"),
        ["2", "3"]
    );
    // By default it is the character U+00BC, two bytes of UTF-8, where the
    // pattern names the byte.
    assert!(matched(default, "escaped=%25u00BCscript%25u00BE").is_empty());
    // A fullwidth form is ASCII either way.
    assert_eq!(matched(coraza, "escaped=%25uFF1Cscript%25uFF1E"), ["4"]);
    assert_eq!(matched(default, "escaped=%25uFF1Cscript%25uFF1E"), ["4"]);
    assert_eq!(matched(coraza, "quote=%25u2018"), ["5"]);
    assert!(matched(default, "quote=%25u2018").is_empty());
    assert_eq!(matched(coraza, "path=/"), ["6"]);
    assert!(matched(default, "path=/").is_empty());
    assert!(matched(coraza, "encoded=YWJj??ZGVm").is_empty());
    assert_eq!(matched(default, "encoded=YWJj??ZGVm"), ["7"]);
}

#[test]
fn the_coraza_preset_selects_them() {
    let rules = r#"SecRule ARGS:path "@streq //" "id:6,phase:1,pass,t:normalizePath""#;
    let mut parser = Parser::new();
    parser.parse(rules).unwrap();
    let rules =
        CompiledRuleset::compile_with_options(parser.into_directives(), CompileOptions::CORAZA)
            .unwrap();
    let mut tx = ModSecurity::new(rules).new_transaction();
    tx.process_uri("/?path=/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["6"]);
}
