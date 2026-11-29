use zentinel_modsec::ModSecurity;

#[test]
fn binary_macro_argument_comparisons_report_the_matched_portion() {
    let ms = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecRule ARGS:x "@rx (\xff)" "id:1,phase:2,pass,capture"
SecRule ARGS:y "@contains %{tx.1}" "id:2,phase:2,pass""#,
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/?x=%FF&y=pre%FFpost", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    let entry = tx
        .matched_data()
        .iter()
        .find(|entry| entry.rule_id.as_deref() == Some("2"))
        .unwrap();
    assert_eq!(&*entry.value_bytes(), b"pre\xffpost");
    assert_eq!(entry.matched_portion_bytes().as_deref(), Some(&[0xff][..]));
}

#[test]
fn dynamic_within_compares_with_a_binary_list_and_reports_the_matched_bytes() {
    use zentinel_modsec::variables::ByteCollection;

    let engine = ModSecurity::from_string(
        r#"SecRuleEngine On
SecRule ARGS:a|ARGS:b "@within %{TX.Wanted}" "id:1,phase:2,pass,capture,setvar:tx.hits=+1,setvar:tx.wanted=next"
SecRule ARGS:b "!@within %{TX.missing}" "id:2,phase:2,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.tx_mut().set_bytes("wanted", &[0xff][..]);
    tx.process_uri("/?a=miss&a=skip&a=%FF&a=next&b=next", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();

    // The list is expanded once for the rule, before the `setvar` of its
    // first match replaces it.
    assert_eq!(tx.matched_rules(), ["1", "2"]);
    assert_eq!(tx.tx().get_bytes(b"hits").unwrap(), [b"1".as_slice()]);
    assert_eq!(tx.tx().get_bytes(b"0").unwrap(), [&[0xff][..]]);
    assert_eq!(tx.tx().get_bytes(b"wanted").unwrap(), [b"next".as_slice()]);
    let matches = tx.matched_data();
    assert_eq!(&*matches[0].value_bytes(), [0xff]);
    assert_eq!(
        matches[0].matched_portion_bytes().as_deref(),
        Some(&[0xff][..])
    );
    assert_eq!(matches[1].matched_portion_bytes(), None);
}

#[test]
fn binary_phrase_list_is_matched_and_captured_byte_for_byte() {
    use zentinel_modsec::variables::ByteCollection;

    let engine = ModSecurity::from_string(
        r#"SecRule ARGS:q "@pm %{ARGS.words}" "id:1,phase:1,pass,capture""#,
    )
    .unwrap();
    for (uri, matched) in [
        ("/?q=%FEaBC%80&words=%80+%81", true),
        ("/?q=%FEaBC&words=%80+%81", false),
        // The escaped presentation of a byte is not the byte.
        ("/?q=%5Cx80&words=%80", false),
    ] {
        let mut tx = engine.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules().len(), usize::from(matched), "{uri}");
        if matched {
            assert_eq!(tx.tx().get_bytes(b"0").unwrap(), [&[0x80u8][..]]);
            assert_eq!(
                tx.matched_data()[0].matched_portion_bytes().as_deref(),
                Some(&[0x80u8][..])
            );
            assert_eq!(&*tx.matched_data()[0].value_bytes(), b"\xfeaBC\x80");
        }
    }
}
