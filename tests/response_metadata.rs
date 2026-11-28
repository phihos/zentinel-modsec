use zentinel_modsec::parser::Parser;
use zentinel_modsec::{CompileOptions, CompiledRuleset, ModSecurity, Result};

/// Load `rules` with Coraza's body policy.
fn coraza(rules: &str) -> Result<ModSecurity> {
    let mut parser = Parser::new();
    parser.parse(rules)?;
    let options = CompileOptions {
        coraza_body_policy: true,
        ..CompileOptions::default()
    };
    CompiledRuleset::compile_with_options(parser.into_directives(), options).map(ModSecurity::new)
}

fn inspect(status: u16, protocol: &str) -> Vec<String> {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecRule RESPONSE_STATUS "@eq 200" "id:100,phase:3,pass"
SecRule RESPONSE_STATUS "@eq 403" "id:101,phase:3,pass"
SecRule RESPONSE_STATUS "@eq 0" "id:102,phase:3,pass"
SecRule RESPONSE_PROTOCOL "@streq HTTP/2.0" "id:103,phase:3,pass"
SecRule RESPONSE_STATUS "@eq 403" "id:104,phase:4,pass"
SecRule RESPONSE_HEADERS:Content-Type "@contains text/plain" "id:105,phase:3,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.add_response_header("Content-Type", "text/plain")
        .unwrap();
    tx.process_response_headers_with_status(status, protocol)
        .unwrap();
    tx.process_response_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn response_status_and_protocol_are_visible_in_response_phases() {
    assert_eq!(inspect(403, "HTTP/2.0"), ["101", "103", "105", "104"]);
    assert_eq!(inspect(200, "HTTP/1.1"), ["100", "105"]);
}

#[test]
fn response_metadata_is_transaction_local() {
    let engine = ModSecurity::from_string(
        r#"SecRule RESPONSE_STATUS "@eq 403" "id:1,phase:3,pass"
SecRule RESPONSE_PROTOCOL "@streq HTTP/2.0" "id:2,phase:3,pass""#,
    )
    .unwrap();
    let mut denied = engine.new_transaction();
    denied
        .process_response_headers_with_status(403, "HTTP/2.0")
        .unwrap();
    let mut ok = engine.new_transaction();
    ok.process_response_headers_with_status(200, "HTTP/1.1")
        .unwrap();
    assert_eq!(denied.matched_rules(), ["1", "2"]);
    assert!(ok.matched_rules().is_empty());
}

#[test]
fn final_media_type_governs_response_rules_and_body_inspection() {
    let engine = coraza(
        r#"
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule RESPONSE_HEADERS:Content-Type "@streq text/plain; charset=utf-8" "id:2,phase:3,pass"
SecRule RESPONSE_BODY "@streq hello" "id:3,phase:4,pass"
"#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.add_response_header("Content-Type", "text/html").unwrap();
    tx.add_response_header("Content-Type", "text/plain; charset=utf-8")
        .unwrap();
    tx.process_response_headers().unwrap();
    assert!(tx.response_body_processable());
    tx.write_response_body(b"hello").unwrap();
    tx.process_response_body().unwrap();
    assert_eq!(tx.matched_rules(), ["2", "3"]);
}

#[test]
fn response_content_length_tracks_inspected_bytes_across_phases() {
    use zentinel_modsec::variables::Collection;

    // The empty scalar is observable. A missing match never writes the marker.
    for (access, media, action, chunks, inspected) in [
        ("On", "text/plain", "ProcessPartial", &[][..], Some("0")),
        ("On", "text/plain", "ProcessPartial", &["é", "a"], Some("3")),
        (
            "On",
            "text/plain",
            "ProcessPartial",
            &["ab", "cd"],
            Some("4"),
        ),
        (
            "On",
            "text/plain",
            "ProcessPartial",
            &["ab", "cdef"],
            Some("4"),
        ),
        ("On", "image/png", "ProcessPartial", &["abc"], None),
        ("Off", "text/plain", "ProcessPartial", &["abc"], None),
        ("On", "text/plain", "Reject", &["ab", "cdef"], None),
    ] {
        let engine = coraza(&format!(
            r#"SecRuleEngine On
SecResponseBodyAccess {access}
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 4
SecResponseBodyLimitAction {action}
SecRule RESPONSE_CONTENT_LENGTH "@rx ^[0-9]*$" "id:3,phase:3,pass,setvar:tx.len3=v%{{MATCHED_VAR}}"
SecRule RESPONSE_CONTENT_LENGTH "@rx ^[0-9]*$" "id:4,phase:4,pass,setvar:tx.len4=v%{{MATCHED_VAR}}"
SecRule RESPONSE_CONTENT_LENGTH "@rx ^[0-9]*$" "id:5,phase:5,pass,setvar:tx.len5=v%{{MATCHED_VAR}}""#
        ))
        .unwrap();
        let mut tx = engine.new_transaction();
        tx.add_response_header("Content-Type", media).unwrap();
        tx.add_response_header("Content-Length", "99").unwrap();
        tx.process_response_headers_with_status(200, "HTTP/1.1")
            .unwrap();
        assert_eq!(tx.tx().get("len3"), Some(vec!["v"]));
        for chunk in chunks {
            tx.write_response_body(chunk.as_bytes()).unwrap();
        }
        // ProcessPartial runs phase 4 as soon as the limit is reached.
        let after_write = if inspected == Some("4") {
            Some(vec!["v4"])
        } else {
            None
        };
        assert_eq!(tx.tx().get("len4"), after_write);
        tx.process_response_body().unwrap();
        let expected = format!("v{}", inspected.unwrap_or_default());
        if action == "Reject" {
            assert_eq!(tx.intervention().unwrap().status, 500);
            assert_eq!(tx.tx().get("len4"), None);
        } else {
            assert_eq!(tx.tx().get("len4"), Some(vec![expected.as_str()]));
        }
        // The logging phase does not run for a transaction that was rejected.
        if action != "Reject" {
            tx.process_logging().unwrap();
            assert_eq!(tx.tx().get("len5"), Some(vec![expected.as_str()]));
        }
    }
}

#[test]
fn forcing_response_inspection_changes_mime_selection_per_transaction() {
    for (access, media, actions, selected) in [
        ("On", "text/csv", "ctl:forceResponseBodyVariable=oN", true),
        ("On", "", "ctl:forceResponseBodyVariable=On", true),
        ("Off", "text/csv", "ctl:forceResponseBodyVariable=On", true),
        (
            "On",
            "text/csv",
            "ctl:forceResponseBodyVariable=On,ctl:forceResponseBodyVariable=OFF",
            false,
        ),
        (
            "On",
            "text/plain",
            "ctl:forceResponseBodyVariable=Off",
            true,
        ),
    ] {
        let engine = coraza(&format!(
            r#"SecResponseBodyAccess {access}
SecResponseBodyMimeType text/plain
SecRule RESPONSE_STATUS "@streq 200" "id:1,phase:3,pass,{actions}"
SecRule RESPONSE_BODY "@streq hello" "id:2,phase:4,pass"
SecRule RESPONSE_CONTENT_LENGTH "@eq 5" "id:3,phase:4,pass""#
        ))
        .unwrap();
        for early in [true, false] {
            let mut tx = engine.new_transaction();
            if !media.is_empty() {
                tx.add_response_header("Content-Type", media).unwrap();
            }
            if early {
                assert_eq!(
                    tx.write_response_body(b"he").unwrap().consumed,
                    if access == "On" { 2 } else { 0 }
                );
            }
            tx.process_response_headers_with_status(200, "HTTP/1.1")
                .unwrap();
            assert_eq!(tx.response_body_processable(), selected);
            assert_eq!(tx.response_body_accessible(), access == "On");
            tx.append_response_body(if early { b"llo" } else { b"hello" })
                .unwrap();
            tx.process_response_body().unwrap();
            let expected: &[_] = if selected && access == "On" {
                &["1", "2", "3"]
            } else {
                &["1"]
            };
            assert_eq!(tx.matched_rules(), expected);
        }
        let mut next = engine.new_transaction();
        next.add_response_header("Content-Type", "text/csv")
            .unwrap();
        next.process_response_headers_with_status(204, "HTTP/1.1")
            .unwrap();
        assert!(!next.response_body_processable());
    }
}

#[test]
fn phase_four_force_updates_connector_query_without_reprocessing_the_body() {
    let engine = coraza(
        r#"SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecAction "id:1,phase:4,pass,ctl:forceResponseBodyVariable=On"
SecRule RESPONSE_BODY "@streq hello" "id:2,phase:4,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.add_response_header("Content-Type", "text/csv").unwrap();
    tx.process_response_headers_with_status(200, "HTTP/1.1")
        .unwrap();
    assert!(!tx.response_body_processable());
    tx.append_response_body(b"hello").unwrap();
    tx.process_response_body().unwrap();
    assert!(tx.response_body_processable());
    tx.process_response_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1"]);
}

#[test]
fn response_header_names_are_listed_once_per_value() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecRule &RESPONSE_HEADERS_NAMES "@eq 3" "id:1,phase:3,pass"
SecRule RESPONSE_HEADERS_NAMES "@streq x-color" "id:2,phase:3,pass"
SecRule RESPONSE_HEADERS_NAMES:X-Color "@streq x-color" "id:3,phase:3,pass"
SecRule RESPONSE_HEADERS_NAMES:/^x-/ "@streq x-color" "id:4,phase:3,pass"
SecRule RESPONSE_HEADERS_NAMES:x-missing "@unconditionalMatch" "id:5,phase:3,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.add_response_header("X-Color", "green").unwrap();
    tx.add_response_header("x-color", "blue").unwrap();
    tx.add_response_header("Server", "test").unwrap();
    tx.process_response_headers_with_status(200, "HTTP/1.1")
        .unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
    assert_eq!(
        tx.matched_data()[1].variable,
        "RESPONSE_HEADERS_NAMES:x-color"
    );
}
