use zentinel_modsec::{
    engine::ruleset::{CompileOptions, CompiledRuleset},
    operators::{Operator, RxOperator},
    parser::Parser,
    ModSecurity,
};

/// The flags libmodsecurity compiles a pattern with: MULTILINE on top of the
/// DOTALL every pattern has.
fn dotall_multiline() -> CompileOptions {
    CompileOptions {
        regex_dotall_multiline: true,
        ..CompileOptions::default()
    }
}

fn engine(config: &str, options: CompileOptions) -> ModSecurity {
    let mut parser = Parser::new();
    parser.parse(config).unwrap();
    ModSecurity::new(
        CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap(),
    )
}

fn matches(pattern: &str, value: &str, options: CompileOptions) -> bool {
    let engine = engine(
        &format!(r#"SecRule REQUEST_HEADERS:Value "@rx {pattern}" "id:1,phase:1,deny""#),
        options,
    );
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Value", value).unwrap();
    tx.process_request_headers().unwrap();
    tx.has_intervention()
}

#[test]
fn a_pattern_is_dotall_and_not_multiline_by_default() {
    let input = "prefix\na\nb\nsuffix";
    let plain = CompileOptions::default();
    assert!(!matches("^a.*b$", input, plain));
    assert!(matches("^prefix.*suffix$", input, plain));
    assert!(!matches("(?-s)^prefix.*suffix$", input, plain));
    assert!(matches("(?sm)^a.*b$", input, plain));
    assert!(!RxOperator::new("^a.*b$").unwrap().execute(input).matched);
}

#[test]
fn the_option_adds_multiline() {
    assert!(matches(
        "^a.*b$",
        "prefix\na\nb\nsuffix",
        dotall_multiline()
    ));
}

#[test]
fn explicit_global_and_scoped_flags_override_the_option() {
    let input = "prefix\na\nb\nsuffix";
    for pattern in ["(?-s)^a.*b$", "(?-m)^a.*b$", "(?-sm:^a.*b$)"] {
        assert!(!matches(pattern, input, dotall_multiline()), "{pattern}");
    }
    assert!(matches("(?sm)^a.*b$", input, dotall_multiline()));
    assert!(matches("(?s-m)^a.*b$", "a\nb", dotall_multiline()));
    assert!(!matches("(?s-m)^a.*b$", input, dotall_multiline()));
}

#[test]
fn match_requirements_follow_the_flags() {
    assert!(matches("^a.b$", "a\nb", dotall_multiline()));
    assert!(matches("^a.b$", "a\nb", CompileOptions::default()));
    // A match may start after a line feed only with MULTILINE.
    assert!(matches("^b$", "a\nb", dotall_multiline()));
    assert!(!matches("^b$", "a\nb", CompileOptions::default()));
}

#[test]
fn exact_crs_php_comment_and_sql_newline_cases_match() {
    let engine = engine(
        &format!(
            "SecRequestBodyAccess On\n{}",
            include_str!("fixtures/crs-regex-defaults.conf")
        ),
        dotall_multiline(),
    );
    for (method, uri, body, id) in [
        (
            "GET",
            "/get?foo=exec%09%2f%2afoo%0d%0abar%2a%2f%09%20%28%29",
            "",
            "933160",
        ),
        ("POST", "/post", "var=newline%0A%5C' and 1", "942522"),
    ] {
        let mut tx = engine.new_transaction();
        tx.process_uri(uri, method, "HTTP/1.1").unwrap();
        if !body.is_empty() {
            tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
                .unwrap();
            tx.append_request_body(body.as_bytes()).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert!(
            tx.matched_rules().iter().any(|actual| actual == id),
            "missing {id}"
        );
    }
}
