use zentinel_modsec::operators::{
    create_operator, Operator, ValidateByteRangeOperator, ValidateUrlEncodingOperator,
    ValidateUtf8EncodingOperator,
};
use zentinel_modsec::parser::OperatorName;
use zentinel_modsec::ModSecurity;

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
