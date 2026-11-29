//! Binary input must survive acquisition, collections, transforms and captures.
use zentinel_modsec::engine::ruleset::CompileOptions;
use zentinel_modsec::parser::Parser;
use zentinel_modsec::{CompiledRuleset, ModSecurity};

fn request(ms: &ModSecurity, uri: &str, body: &[u8]) -> Vec<String> {
    let mut tx = ms.new_transaction();
    tx.process_uri(uri, "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn invalid_utf8_from_form_and_query_is_not_replaced_before_validation() {
    let ms = load_with_request_body(
        r#"SecRuleEngine DetectionOnly
SecRule ARGS|ARGS_NAMES "@validateUtf8Encoding" "id:920250,phase:2,pass""#,
    )
    .unwrap();
    for (uri, body) in [
        ("/", &b"x=\xff\0"[..]),
        ("/?x=%E2%A3", &b""[..]),
        ("/?%FF=value", &b""[..]),
    ] {
        assert_eq!(request(&ms, uri, body), ["920250"], "{uri}");
    }
}

#[test]
fn raw_java_signature_is_detected_in_binary_request_body() {
    let ms = load_with_request_body(
        r#"SecRuleEngine DetectionOnly
SecRule REQUEST_BODY|ARGS "@rx \xac\xed\x00\x05" "id:944200,phase:2,pass""#,
    )
    .unwrap();
    assert_eq!(request(&ms, "/", b"test=\xac\xed\0\x05"), ["944200"]);
}

#[test]
fn raw_capture_reaches_tx_and_setvar_macro_without_display_roundtrip() {
    let ms = load_with_request_body(
        r#"SecRuleEngine DetectionOnly
SecRule ARGS:x "@rx (\xff)" "id:1,phase:2,pass,capture,setvar:tx.raw=%{tx.1}"
SecRule TX:raw "@rx ^\xff$" "id:2,phase:2,pass"
SecRule TX:raw "@streq \\xff" "id:3,phase:2,pass""#,
    )
    .unwrap();
    assert_eq!(request(&ms, "/?x=%FF", b""), ["1", "2"]);
}

#[test]
fn binary_names_and_literal_escape_text_are_distinct_engine_inputs() {
    use zentinel_modsec::variables::ByteCollection;
    let ms = load_with_request_body(
        r#"SecRuleEngine DetectionOnly
SecRule ARGS_NAMES "@rx ^\xff$" "id:1,phase:2,pass"
SecRule &ARGS "@eq 2" "id:2,phase:2,pass""#,
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/?%FF=binary&%5Cxff=literal", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2"]);
    assert_eq!(&*tx.matched_data()[0].value_bytes(), b"\xff");
    assert!(tx.tx().get_bytes(b"nothing").is_none());
}

#[test]
fn captured_binary_macros_can_be_operator_arguments_and_binary_tx_keys() {
    use zentinel_modsec::variables::ByteCollection;
    let ms = load_with_request_body(
        r#"SecRuleEngine DetectionOnly
SecRule ARGS:x "@rx (\xff)" "id:1,phase:2,pass,capture,setvar:tx.key_%{tx.1}=%{tx.1}"
SecRule ARGS:y "@streq %{tx.1}" "id:2,phase:2,pass""#,
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/?x=%FF&y=%FF", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2"]);
    assert_eq!(tx.tx().get_bytes(b"KEY_\xff").unwrap(), [&b"\xff"[..]]);
    assert!(tx.tx().get_bytes(b"key_\\xff").is_none());
}

#[test]
fn request_line_uses_the_current_uri_method_and_protocol_in_each_phase() {
    let ms = ModSecurity::from_string(
        r#"SecRule REQUEST_LINE "@unconditionalMatch" "id:10,phase:1,pass"
SecRule REQUEST_LINE "@unconditionalMatch" "id:20,phase:2,pass"
SecRule REQUEST_LINE "@unconditionalMatch" "id:50,phase:5,pass""#,
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/first", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_uri_bytes(b"/second\xff", b"POST", b"HTTP/2")
        .unwrap();
    tx.process_request_body().unwrap();
    tx.process_uri("/third", "HEAD", "HTTP/3").unwrap();
    tx.process_logging().unwrap();

    let data = tx.matched_data();
    assert_eq!(data.len(), 3);
    assert_eq!(&*data[0].value_bytes(), b"GET /first HTTP/1.1");
    assert_eq!(&*data[1].value_bytes(), b"POST /second\xff HTTP/2");
    assert_eq!(&*data[2].value_bytes(), b"HEAD /third HTTP/3");
}

#[test]
fn arbitrary_header_and_request_line_bytes_reach_their_variables() {
    let ms = load_with_request_body(
        r#"SecRuleEngine DetectionOnly
SecRule REQUEST_HEADERS "@rx \xff" "id:1,phase:1,pass"
SecRule REQUEST_HEADERS_NAMES "@rx \x80" "id:2,phase:1,pass"
SecRule REQUEST_URI_RAW|REQUEST_FILENAME "@rx \xfe" "id:3,phase:1,pass""#,
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri_bytes(b"/\xfe", b"GET", b"HTTP/1.1").unwrap();
    tx.add_request_header_bytes(b"X-\x80", b"\xff").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "3"]);
}

#[test]
fn multimatch_reads_a_binary_value_at_each_stage_and_keeps_the_stage_that_matched() {
    use zentinel_modsec::variables::ByteCollection;
    // The value as it arrived does not match; in lower case it does.
    let ms = load_with_request_body(
        r#"SecRuleEngine DetectionOnly
SecRule ARGS:x "@rx ^(\xff)a$" "id:1,phase:2,pass,multiMatch,t:lowercase,capture,setvar:tx.count=+1""#,
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/?x=%FFA", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1"]);
    assert_eq!(tx.tx().get_bytes(b"count").unwrap(), [&b"1"[..]]);
    assert_eq!(tx.tx().get_bytes(b"0").unwrap(), [&b"\xffa"[..]]);
    assert_eq!(tx.tx().get_bytes(b"1").unwrap(), [&b"\xff"[..]]);
    assert_eq!(&*tx.matched_data()[0].value_bytes(), b"\xffa");
    assert_eq!(tx.matched_data()[0].value, "\u{f7ff}a");
}

#[test]
fn invalid_decoded_filename_bytes_observe_absolute_target_and_fragment_rules() {
    // The path of an absolute target, and the end of the path at a
    // fragment, are those Coraza reads.
    let mut parser = Parser::new();
    parser
        .parse(
            r#"SecRuleEngine DetectionOnly
SecRule REQUEST_FILENAME "@rx ^/\xff$" "id:1,phase:1,pass""#,
        )
        .unwrap();
    let options = CompileOptions {
        coraza_rule_semantics: true,
        ..CompileOptions::default()
    };
    let ms = ModSecurity::new(
        CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap(),
    );
    for uri in [
        &b"/%FF"[..],
        &b"http://example/%FF"[..],
        &b"/%FF#ignore"[..],
        &b"http://example/\xff#ignore"[..],
    ] {
        let mut tx = ms.new_transaction();
        tx.process_uri_bytes(uri, b"GET", b"HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), ["1"], "{uri:?}");
    }
}

// These positive body fixtures explicitly request inspection; the engine's
// bare defaults match Coraza and leave body access off.
fn load_with_request_body(config: &str) -> zentinel_modsec::Result<ModSecurity> {
    ModSecurity::from_string(&format!("SecRequestBodyAccess On\n{config}"))
}
