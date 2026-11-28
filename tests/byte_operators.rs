use zentinel_modsec::operators::{create_operator, Operator, OperatorResult};
use zentinel_modsec::parser::OperatorName;

#[test]
fn byte_comparisons_use_original_bytes() {
    for (operator, argument, input, expected) in [
        (OperatorName::Contains, "attack", &b"\xffattack\0"[..], true),
        (OperatorName::BeginsWith, "safe", &b"safe\xff"[..], true),
        (OperatorName::EndsWith, "attack", &b"\xffattack"[..], true),
        (OperatorName::StreQ, "\\xff", &b"\xff"[..], false),
        // No leading digits: the value converts to zero.
        (OperatorName::Eq, "0", &b"\xff"[..], true),
        (OperatorName::Gt, "6", &b"7\xff"[..], true),
        (OperatorName::Ne, "normal", &b"\xff"[..], true),
        (OperatorName::Within, "GET POST", &b"POST"[..], true),
        (OperatorName::Within, "GET POST", &b"POST\xff"[..], false),
        (
            OperatorName::IpMatch,
            "192.0.2.0/24",
            &b"192.0.2.7"[..],
            true,
        ),
        (
            OperatorName::IpMatch,
            "192.0.2.0/24",
            &b"192.0.2.7\xff"[..],
            false,
        ),
        (OperatorName::UnconditionalMatch, "", &b"\xff"[..], true),
        (OperatorName::NoMatch, "", &b"\xff"[..], false),
        (OperatorName::ValidateUtf8Encoding, "", &b"\xff"[..], true),
        (
            OperatorName::ValidateUtf8Encoding,
            "",
            &b"\0valid"[..],
            false,
        ),
        (OperatorName::ValidateUrlEncoding, "", &b"\xff%0X"[..], true),
        (
            OperatorName::ValidateUrlEncoding,
            "",
            &b"\xff%FF"[..],
            false,
        ),
        (
            OperatorName::ValidateByteRange,
            "0-255",
            &b"\xff\0"[..],
            false,
        ),
        (
            OperatorName::ValidateByteRange,
            "1-127",
            &b"a\xff"[..],
            true,
        ),
    ] {
        let op = create_operator(operator, argument).unwrap();
        assert_eq!(
            op.execute_bytes(input).unwrap().matched,
            expected,
            "{operator:?}"
        );
    }
}

#[test]
fn matched_portions_keep_the_bytes_of_the_value() {
    for (operator, argument, input, portion) in [
        (OperatorName::Contains, "b", &b"\xffb"[..], &b"b"[..]),
        (OperatorName::Eq, "0", &b"\xff"[..], &b"\xff"[..]),
        (OperatorName::Ne, "1", &b"\xff"[..], &b"\xff"[..]),
        (
            OperatorName::UnconditionalMatch,
            "",
            &b"\xff\0"[..],
            &b"\xff\0"[..],
        ),
        (
            OperatorName::ValidateNid,
            r"us \d{3}-?\d{2}-?\d{4}",
            &b"\xff078-05-1120\xff"[..],
            &b"078-05-1120"[..],
        ),
    ] {
        let op = create_operator(operator, argument).unwrap();
        let result = op.execute_bytes(input).unwrap();
        assert_eq!(
            result.matched_value.as_deref(),
            Some(portion),
            "{operator:?}"
        );
    }
}

/// On UTF-8 input the byte method answers as the text method does.
#[test]
fn byte_and_text_methods_agree_on_text() {
    let inputs = [
        "",
        "0",
        "7",
        "-7",
        " 12abc",
        "abc",
        "admin",
        "/admin/users",
        "GET",
        "get",
        "192.0.2.7",
        "caf\u{e9}",
        "a\0b",
        "078-05-1120",
        "x 078-05-1120 y 219-09-9999",
    ];
    for (operator, argument) in [
        (OperatorName::Contains, "admin"),
        (OperatorName::Contains, "\u{e9}"),
        (OperatorName::BeginsWith, "/admin"),
        (OperatorName::EndsWith, "users"),
        (OperatorName::StreQ, "admin"),
        (OperatorName::Eq, "7"),
        (OperatorName::Eq, "0"),
        (OperatorName::Gt, "6"),
        (OperatorName::Ge, "7"),
        (OperatorName::Lt, "7"),
        (OperatorName::Le, "-7"),
        (OperatorName::Ne, "7"),
        (OperatorName::Ne, "abc"),
        (OperatorName::Within, "GET abc 7"),
        (OperatorName::IpMatch, "192.0.2.0/24"),
        (OperatorName::ValidateNid, r"us \d{3}-?\d{2}-?\d{4}"),
        (OperatorName::UnconditionalMatch, ""),
        (OperatorName::NoMatch, ""),
    ] {
        let op = create_operator(operator, argument).unwrap();
        for input in inputs {
            let text = op.execute(input);
            let bytes = op.execute_bytes(input.as_bytes()).unwrap().into_text();
            let context = format!("{operator:?} {argument:?} on {input:?}");
            assert_eq!(bytes.matched, text.matched, "{context}");
            assert_eq!(bytes.matched_value, text.matched_value, "{context}");
            assert_eq!(bytes.captures, text.captures, "{context}");
        }
    }
}

/// An operator that implements only the text method inspects binary input
/// through it: a byte that is not UTF-8 reaches it as its stand-in
/// character and comes back as the byte.
#[test]
fn custom_text_only_operators_inspect_binary_input_unchanged() {
    struct TextOnly;
    impl Operator for TextOnly {
        fn execute(&self, input: &str) -> OperatorResult {
            OperatorResult::matched_with_captures(input.to_string(), vec!["group".into()])
        }
        fn name(&self) -> &'static str {
            "custom"
        }
    }
    for capture in [false, true] {
        for input in [b"example".as_slice(), b"\xff", b"a\xc0\xafb\0"] {
            let result = TextOnly.execute_rule_bytes(input, capture).unwrap();
            assert!(result.matched);
            assert_eq!(result.matched_value.as_deref(), Some(input));
            assert_eq!(result.captures, [b"group"]);
        }
    }
    let text = TextOnly.execute_bytes(b"\xff").unwrap().into_text();
    assert_eq!(text.matched_value.as_deref(), Some("\u{f7ff}"));
}

#[test]
fn detection_operators_inspect_binary_values() {
    let op = create_operator(OperatorName::DetectXss, "").unwrap();
    assert!(
        op.execute_bytes(b"\xff\0<script>alert(1)</script>")
            .unwrap()
            .matched
    );
}

#[test]
fn static_regex_keeps_match_evidence_across_negation_and_changed_stages() {
    use zentinel_modsec::{variables::ByteCollection, ModSecurity};

    for negated in [false, true] {
        let operator = if negated { "!@rx" } else { "@rx" };
        let rules = format!(
            r#"SecRuleEngine DetectionOnly
SecRule REQUEST_HEADERS:Mode "@rx (sample)" "id:11,phase:1,pass,capture"
SecRule REQUEST_HEADERS:Value "{operator} (draft)(-(42))?" "id:12,phase:1,pass,capture,multiMatch,t:lowercase""#
        );
        let engine = ModSecurity::from_string(&rules).unwrap();
        let mut tx = engine.new_transaction();
        tx.process_uri("/catalog", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("Mode", "sample").unwrap();
        tx.add_request_header_bytes(b"Value", b"\xffDRAFT-42")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), ["11", "12"]);
        let data = &tx.matched_data()[1];
        if negated {
            assert_eq!(&*data.value_bytes(), b"\xffDRAFT-42");
            assert_eq!(data.matched_portion_bytes(), None);
            assert!(tx.tx().get_bytes(b"0").is_none());
            assert!(tx.tx().get_bytes(b"1").is_none());
        } else {
            assert_eq!(&*data.value_bytes(), b"\xffdraft-42");
            assert_eq!(
                data.matched_portion_bytes().as_deref(),
                Some(b"draft-42".as_slice())
            );
            assert_eq!(tx.tx().get_bytes(b"0").unwrap(), [b"draft-42".as_slice()]);
            assert_eq!(tx.tx().get_bytes(b"3").unwrap(), [b"42".as_slice()]);
        }
    }
}
