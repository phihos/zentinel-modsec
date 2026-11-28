use zentinel_modsec::engine::ruleset::CompileOptions;
use zentinel_modsec::operators::{
    create_operator, Operator, ValidateByteRangeOperator, ValidateByteRangeValueOperator,
    ValidateUrlEncodingOperator, ValidateUtf8EncodingOperator,
};
use zentinel_modsec::parser::{OperatorName, Parser};
use zentinel_modsec::{CompiledRuleset, ModSecurity};

#[test]
fn compiled_ranges_match_the_reference_at_every_byte_boundary() {
    for (spec, ranges) in [
        ("0-255", std::iter::once(0..=255).collect()),
        (
            "0, 9, 32-126, 80-150, 255",
            vec![0..=0, 9..=9, 32..=150, 255..=255],
        ),
        ("7-3,+09,254-255", vec![9..=9, 254..=255]),
        ("2-1", vec![]),
    ] {
        let op = create_operator(OperatorName::ValidateByteRange, spec).unwrap();
        assert!(!op.execute_bytes(b"").unwrap().matched);
        for b in 0..=255 {
            let expected = !ranges.iter().any(|r| r.contains(&b));
            let matched = op.execute_bytes(&[b]).unwrap();
            assert_eq!(matched.matched, expected, "{spec} byte {b}");
            assert_eq!(
                matched.matched_value,
                expected.then(|| format!("invalid byte: {b}").into_bytes())
            );
        }
    }
    let op = ValidateByteRangeOperator::try_new("65-90").unwrap();
    assert_eq!(
        op.execute("Az").matched_value.as_deref(),
        Some("invalid byte: 122")
    );
    assert_eq!(
        op.execute_bytes(b"A\xff").unwrap().matched_value.as_deref(),
        Some(b"invalid byte: 255".as_slice())
    );
}

#[test]
fn malformed_entries_fail_the_load_and_the_lenient_constructor_skips_them() {
    for entry in [
        "x", "256", "1-256", "2-3-4", "1-", ",0", "255,", "0,,9", "3 - 4", "%{}", "1,%{}%{",
    ] {
        let error = ValidateByteRangeOperator::try_new(entry)
            .err()
            .expect("invalid range");
        assert!(error.to_string().contains("@validateByteRange"), "{error}");
        // An operand with a macro is expanded and read for each evaluation.
        if entry.contains("%{") {
            continue;
        }
        let rules = format!(r#"SecRule ARGS:x "@validateByteRange {entry}" "id:1,phase:1,pass""#);
        let error = ModSecurity::from_string(&rules).expect_err("invalid config");
        assert!(error.to_string().contains("@validateByteRange"), "{error}");
    }
    let empty = ValidateByteRangeOperator::try_new("").unwrap();
    assert!(empty.execute_bytes(b"a").unwrap().matched);
    let legacy = ValidateByteRangeOperator::new("invalid,65-90");
    assert!(!legacy.execute("ABC").matched);
}

#[test]
fn encoding_validators_agree_on_text_and_keep_binary_validation() {
    for text in ["", "a\0b", "é ☕", "a%20b%2F", "end%", "%x0", "%00%"] {
        for op in [
            &ValidateUtf8EncodingOperator as &dyn Operator,
            &ValidateUrlEncodingOperator,
            &ValidateByteRangeOperator::new("1-127"),
        ] {
            let bytes = op.execute_bytes(text.as_bytes()).unwrap().into_text();
            let text = op.execute(text);
            assert_eq!(text.matched, bytes.matched);
            assert_eq!(text.matched_value, bytes.matched_value);
        }
        assert!(!ValidateUtf8EncodingOperator.execute(text).matched);
    }
    assert!(
        ValidateUtf8EncodingOperator
            .execute_bytes(b"\xff")
            .unwrap()
            .matched
    );
    // An overlong encoding and a surrogate are not UTF-8 either.
    for invalid in [&b"\xc0\xaf"[..], b"\xed\xa0\x80", b"\xe2\x82"] {
        assert!(
            ValidateUtf8EncodingOperator
                .execute_bytes(invalid)
                .unwrap()
                .matched
        );
    }
    assert!(
        ValidateUrlEncodingOperator
            .execute_bytes(b"\xff%0")
            .unwrap()
            .matched
    );
    assert!(
        !ValidateUrlEncodingOperator
            .execute_bytes(b"\xff%0F")
            .unwrap()
            .matched
    );
}

/// With Coraza's validation operators a match reports the value and an
/// omitted argument matches every value.
#[test]
fn coraza_byte_ranges_report_the_value_and_match_everything_without_an_argument() {
    for (spec, ranges) in [
        ("0-255", vec![0..=255]),
        (
            "0, 9, 32-126, 80-150, 255",
            vec![0..=0, 9..=9, 32..=150, 255..=255],
        ),
        ("7-3,+09,254-255", vec![9..=9, 254..=255]),
        ("2-1", vec![]),
    ] {
        let op = ValidateByteRangeValueOperator::try_new(spec).unwrap();
        assert!(!op.execute_bytes(b"").unwrap().matched);
        for b in 0..=255u8 {
            let expected = !ranges.iter().any(|r| r.contains(&b));
            let matched = op.execute_bytes(&[b]).unwrap();
            assert_eq!(matched.matched, expected, "{spec} byte {b}");
            assert_eq!(matched.matched_value, expected.then(|| vec![b]));
        }
    }
    let omitted = ValidateByteRangeValueOperator::try_new("").unwrap();
    for value in [b"".as_slice(), b"normal"] {
        assert!(omitted.execute_bytes(value).unwrap().matched);
    }
    assert!(omitted.execute("").matched);
    let op = ValidateByteRangeValueOperator::try_new("65-90").unwrap();
    assert_eq!(op.execute("Az").matched_value.as_deref(), Some("Az"));
    assert_eq!(
        op.execute_bytes(b"Az").unwrap().matched_value.as_deref(),
        Some(b"Az".as_slice())
    );
    assert!(ValidateByteRangeValueOperator::try_new("1-256").is_err());
}

#[test]
fn coraza_validation_matches_after_transformation_and_negation() {
    let mut parser = Parser::new();
    parser
        .parse(
            r#"SecRuleEngine DetectionOnly
SecRule ARGS "@validateByteRange 45-58,65-90,95,97-122" "id:1,phase:1,pass,t:none"
SecRule ARGS "@validateByteRange 48-57,65-90,97-122" "id:2,phase:1,pass,t:none"
SecRule ARGS "@validateByteRange 48-57,65-89,97-122" "id:3,phase:1,pass,t:none"
SecRule ARGS "@validateByteRange" "id:4,phase:1,pass,t:none"
SecRule ARGS "!@validateUrlEncoding" "id:5,phase:1,pass,t:none"
SecRule ARGS "@validateByteRange 32-126" "id:6,phase:1,pass,t:hexDecode,multiMatch"
SecRule ARGS "@validateUrlEncoding" "id:7,phase:1,pass,t:hexDecode,multiMatch"
SecRule ARGS "@validateByteRange 1-500" "id:8,phase:1,pass,t:none""#,
        )
        .unwrap();
    let options = CompileOptions {
        coraza_validation_operators: true,
        ..CompileOptions::default()
    };
    let error = CompiledRuleset::compile_with_options(parser.into_directives(), options)
        .err()
        .expect("a range beyond a byte");
    assert!(error.to_string().contains("1-500"), "{error}");
    let mut parser = Parser::new();
    parser
        .parse(
            r#"SecRuleEngine DetectionOnly
SecRule ARGS "@validateByteRange 45-58,65-90,95,97-122" "id:1,phase:1,pass,t:none"
SecRule ARGS "@validateByteRange 48-57,65-90,97-122" "id:2,phase:1,pass,t:none"
SecRule ARGS "@validateByteRange 48-57,65-89,97-122" "id:3,phase:1,pass,t:none"
SecRule ARGS "@validateByteRange" "id:4,phase:1,pass,t:none"
SecRule ARGS "!@validateUrlEncoding" "id:5,phase:1,pass,t:none"
SecRule ARGS "@validateByteRange 32-126" "id:6,phase:1,pass,t:hexDecode,multiMatch"
SecRule ARGS "@validateUrlEncoding" "id:7,phase:1,pass,t:hexDecode,multiMatch""#,
        )
        .unwrap();
    let engine = ModSecurity::new(
        CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap(),
    );
    for (value, expected) in [
        ("AZ09", &["3", "4", "5"][..]),
        ("part/sub", &["2", "3", "4", "5"]),
        ("25", &["4", "5", "7"]),
        ("%25", &["1", "2", "3", "4", "7"]),
        ("", &["4", "5"]),
    ] {
        let mut tx = engine.new_transaction();
        tx.process_uri(&format!("/?q={value}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), expected, "{value:?}");
    }
}
