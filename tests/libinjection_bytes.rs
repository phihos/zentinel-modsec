//! Both detectors accept the original bytes without UTF-8 replacement.
use zentinel_modsec::libinjection;
use zentinel_modsec::operators::{create_operator, DetectXssWholeNamespaceNamesOperator, Operator};
use zentinel_modsec::parser::OperatorName;

#[test]
fn detectors_inspect_arbitrary_bytes_after_nul_and_invalid_utf8() {
    assert!(libinjection::detect_xss_bytes(b"\xff\x00<script>alert(1)</script>").is_injection);
    assert!(libinjection::detect_sqli_bytes(b"-1839\" or \"1\"=\"2\xff").is_injection);
    assert!(!libinjection::detect_sqli_bytes(b"/update-assets\xff\x00").is_injection);
    assert!(!libinjection::detect_xss_bytes(b"plain\xff\x00text").is_injection);
    for input in [&b"\xff<script>"[..], &b"<script>"[..]] {
        assert!(libinjection::detect_xss_bytes(input).is_injection);
    }
}

#[test]
fn detection_operators_inspect_binary_values() {
    let xss = create_operator(OperatorName::DetectXss, "").unwrap();
    let payload = b"\xff\0<script>alert(1)</script>";
    let result = xss.execute_bytes(payload).unwrap();
    assert_eq!(result.matched_value.as_deref(), Some(&payload[..]));
    assert!(!xss.execute_bytes(b"plain\xff\0text").unwrap().matched);

    let sqli = create_operator(OperatorName::DetectSqli, "").unwrap();
    let result = sqli.execute_bytes(b"\xff' or 1=1 -- ").unwrap();
    assert!(result.matched);
    assert_eq!(
        result.matched_value,
        libinjection::detect_sqli_bytes(b"\xff' or 1=1 -- ")
            .fingerprint
            .map(String::into_bytes)
    );
    assert!(!sqli.execute_bytes(b"/update-assets\xff\0").unwrap().matched);

    let namespace = b"\xff<a xmlns:meta=\"urn:example\">";
    assert!(xss.execute_bytes(namespace).unwrap().matched);
    assert!(
        !DetectXssWholeNamespaceNamesOperator
            .execute_bytes(namespace)
            .unwrap()
            .matched
    );
}

#[test]
fn byte_and_text_detection_agree_on_text() {
    let operators = [
        create_operator(OperatorName::DetectXss, "").unwrap(),
        create_operator(OperatorName::DetectSqli, "").unwrap(),
        std::sync::Arc::new(DetectXssWholeNamespaceNamesOperator),
    ];
    for input in [
        "",
        "hello world",
        "1' OR '1'='1",
        "1; DROP TABLE users--",
        "admin'--",
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<a xmlns:meta=\"urn:example\">",
        "caf\u{e9} <svg onload=alert(1)>",
        "\u{e9}' or 1=1 -- ",
        "a\0<script>",
    ] {
        for op in &operators {
            let text = op.execute(input);
            let bytes = op.execute_bytes(input.as_bytes()).unwrap().into_text();
            assert_eq!(bytes.matched, text.matched, "{input:?}");
            assert_eq!(bytes.matched_value, text.matched_value, "{input:?}");
        }
    }
}

#[test]
fn binary_arguments_complete_detection_and_continue_the_phase() {
    let engine = zentinel_modsec::ModSecurity::from_string(
        r#"
SecRule ARGS:q "@detectXSS" "id:1,phase:1,pass"
SecRule ARGS:q "@detectSQLi" "id:2,phase:1,pass"
SecRule ARGS:q "@endsWith blue" "id:3,phase:1,pass"
"#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/?q=plain%ff%00blue", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["3"]);
}
