use zentinel_modsec::operators::{
    compile_operator_bytes, create_operator, Operator, PmOperator, RxOperator,
};
use zentinel_modsec::parser::{OperatorName, OperatorSpec};

#[test]
fn raw_signatures_match_bytes_and_capture_them() {
    let op = RxOperator::new(r"(\xac\xed\x00\x05)").unwrap();
    let result = op.execute_bytes(b"prefix\xac\xed\0\x05suffix").unwrap();
    assert!(result.matched);
    assert_eq!(result.captures, [b"\xac\xed\0\x05".to_vec()]);
    // Half a character, in a value that is not UTF-8.
    let op = RxOperator::new(r"(\xe2\x80)[\x98\x99]").unwrap();
    let result = op.execute_bytes(b"\xff\xe2\x80\x98").unwrap();
    assert!(result.matched);
    assert_eq!(result.captures, [vec![0xe2, 0x80]]);
}

#[test]
fn text_patterns_keep_their_meaning_on_binary_values() {
    let op = RxOperator::new(r"(\p{Greek}+)=(\w+)").unwrap();
    let result = op
        .execute_bytes("\u{3b1}\u{3b2}=v\u{e9}\u{ff}".as_bytes())
        .unwrap();
    assert_eq!(
        result.captures,
        ["\u{3b1}\u{3b2}".as_bytes(), "v\u{e9}\u{ff}".as_bytes()]
    );
    let result = op.execute_bytes(b"\xff\xce\xb1=v\xc3\xa9\xff").unwrap();
    assert_eq!(
        result.matched_value.as_deref(),
        Some(&b"\xce\xb1=v\xc3\xa9"[..])
    );
    // `.` is any byte, also one that is not UTF-8.
    assert!(
        RxOperator::new("a.b")
            .unwrap()
            .execute_bytes(b"a\xffb")
            .unwrap()
            .matched
    );
    assert!(
        !RxOperator::new(r"(?-s)a.b")
            .unwrap()
            .execute("a\nb")
            .matched
    );
}

#[test]
fn rule_search_without_groups_preserves_the_same_binary_match_portion() {
    let op = RxOperator::new(r"(a)?(b)(\xff)").unwrap();
    for input in [
        b"ab\xff".as_slice(),
        b"b\xff",
        b"abc",
        "ab\u{ff}".as_bytes(),
    ] {
        let full = op.execute_bytes(input).unwrap();
        let without_groups = op.execute_rule_bytes(input, false).unwrap();
        assert_eq!(without_groups.matched, full.matched);
        assert_eq!(without_groups.matched_value, full.matched_value);
        assert!(without_groups.captures.is_empty());
        assert_eq!(
            op.execute_rule_bytes(input, true).unwrap().captures,
            full.captures
        );
    }
    assert_eq!(
        op.execute_bytes(b"b\xff").unwrap().captures,
        [b"".as_slice(), b"b", b"\xff"]
    );
}

/// On UTF-8 input the byte method answers as the text method does, also for
/// a pattern that names raw bytes.
#[test]
fn byte_and_text_methods_agree_on_text() {
    let inputs = [
        "",
        "admin",
        "user=john",
        "a\nb",
        "\u{3b1}\u{3b2}",
        "\u{ac}\u{ed}\0\u{5}",
        "\u{2018}",
        "x\u{ff}y",
        "the admin user",
        "AdMiN root",
        "caf\u{e9} au lait",
    ];
    let operators: Vec<Box<dyn Operator>> = vec![
        Box::new(RxOperator::new("^admin").unwrap()),
        Box::new(RxOperator::new(r"user=(\w+)").unwrap()),
        Box::new(RxOperator::new(r"(a)?(.)(b)?").unwrap()),
        Box::new(RxOperator::new(r"(\p{Greek})+").unwrap()),
        Box::new(RxOperator::new(r"(\xac\xed\x00\x05)").unwrap()),
        Box::new(RxOperator::new(r"(\xe2\x80)[\x98\x99]").unwrap()),
        Box::new(RxOperator::new(r"[\x7f-\x{ff}]+").unwrap()),
        Box::new(PmOperator::new("admin root user caf\u{e9}").unwrap()),
    ];
    for op in &operators {
        for input in inputs {
            for capture in [true, false] {
                let mut text = op.execute(input);
                if !capture {
                    text.captures.clear();
                }
                let bytes = op
                    .execute_rule_bytes(input.as_bytes(), capture)
                    .unwrap()
                    .into_text();
                assert_eq!(bytes.matched, text.matched, "{input:?}");
                assert_eq!(bytes.matched_value, text.matched_value, "{input:?}");
                assert_eq!(bytes.captures, text.captures, "{input:?}");
            }
        }
    }
}

#[test]
fn phrases_match_binary_values_and_report_the_phrase() {
    let op = create_operator(OperatorName::Pm, "admin root").unwrap();
    let result = op.execute_bytes(b"\xffRoOt\0").unwrap();
    assert_eq!(result.matched_value.as_deref(), Some(&b"root"[..]));
    assert!(!op.execute_bytes(b"\xffguest").unwrap().matched);
}

#[test]
fn expanded_arguments_are_matched_byte_for_byte() {
    let spec = |name| OperatorSpec {
        name,
        negated: false,
        argument: "%{tx.arg}".into(),
    };
    for (name, argument, input, expected) in [
        (OperatorName::Rx, &b"^a\xff+$"[..], &b"a\xff\xff"[..], true),
        (OperatorName::Rx, b"^a\xff+$", b"a\xfe", false),
        (OperatorName::Rx, b"^a+$", b"aa", true),
        (OperatorName::Pm, b"b abc \x80", b"\xfe\x80", true),
        (OperatorName::Pm, b"b abc \x80", b"\xfe\x81", false),
        (OperatorName::Contains, b"\xff", b"x\xffy", true),
        (
            OperatorName::Contains,
            b"\xff",
            "x\u{ff}y".as_bytes(),
            false,
        ),
        (OperatorName::BeginsWith, b"\xff", b"\xffy", true),
        (OperatorName::EndsWith, b"\xff", b"\xffy", false),
        (OperatorName::StreQ, b"\xff", b"\xff", true),
        (OperatorName::Ne, b"\xff", b"\xff", false),
        (OperatorName::Within, b"a \xff b", b"\xff", true),
        (OperatorName::Within, b"a \xff b", b"", false),
        (OperatorName::Eq, b"12\xff", b"12", true),
        (OperatorName::Gt, b"12\xff", b"13\xff", true),
        (OperatorName::Le, b"12\xff", b"13", false),
        (OperatorName::StreQ, b"admin", b"admin", true),
    ] {
        let op = compile_operator_bytes(&spec(name), argument).unwrap();
        assert_eq!(
            op.execute_bytes(input).unwrap().matched,
            expected,
            "{name:?} {input:?}"
        );
    }
    // An address list is text: a byte that is not UTF-8 is no address.
    assert!(compile_operator_bytes(&spec(OperatorName::IpMatch), b"\xff").is_err());
}
