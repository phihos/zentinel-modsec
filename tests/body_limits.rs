use zentinel_modsec::parser::Parser;
use zentinel_modsec::variables::Collection;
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

#[test]
fn invalid_body_limits_and_actions_fail_loading() {
    for directive in [
        "SecRequestBodyLimit 0",
        "SecRequestBodyLimit -1",
        "SecRequestBodyLimit 1073741825",
        "SecResponseBodyLimit 0",
        "SecResponseBodyLimit 1073741825",
        "SecRequestBodyLimitAction Ignore",
        "SecResponseBodyLimitAction Ignore",
        "SecResponseBodyMimeTypesClear text/plain",
        "SecRequestBodyInMemoryLimit 0",
        "SecRequestBodyInMemoryLimit -1",
        "SecRequestBodyInMemoryLimit 3\nSecRequestBodyLimit 2",
    ] {
        assert!(ModSecurity::from_string(directive).is_err(), "{directive}");
    }
    assert!(
        ModSecurity::from_string("SecRequestBodyInMemoryLimit 3\nSecRequestBodyLimit 3").is_ok()
    );
}

#[test]
fn a_body_within_its_limit_is_inspected_whole_by_default() {
    let engine = ModSecurity::from_string(
        r#"SecRequestBodyLimit 8
SecResponseBodyLimit 6
SecRule ARGS_POST:x "@streq attack" "id:1,phase:2,pass"
SecRule INBOUND_DATA_ERROR "@eq 0" "id:2,phase:2,pass"
SecRule RESPONSE_BODY "@streq attack" "id:3,phase:4,pass"
SecRule OUTBOUND_DATA_ERROR "@eq 0" "id:4,phase:4,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    let written = tx.write_request_body(b"x=attack").unwrap();
    assert_eq!(written.consumed, 8);
    assert!(!written.limit_reached);
    tx.process_request_body().unwrap();
    tx.process_response_headers().unwrap();
    assert_eq!(tx.write_response_body(b"attack").unwrap().consumed, 6);
    tx.process_response_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
    assert!(tx.intervention().is_none());
}

#[test]
fn a_body_beyond_its_limit_is_rejected_with_403_by_default() {
    for request in [true, false] {
        let engine = ModSecurity::from_string(
            r#"SecRequestBodyLimit 4
SecResponseBodyLimit 4
SecResponseBodyLimitAction Reject
SecAction "id:1,phase:2,pass"
SecAction "id:2,phase:4,pass""#,
        )
        .unwrap();
        let mut tx = engine.new_transaction();
        tx.process_request_headers().unwrap();
        let written = if request {
            tx.write_request_body(b"abcde").unwrap()
        } else {
            tx.process_request_body().unwrap();
            tx.process_response_headers().unwrap();
            tx.write_response_body(b"abcde").unwrap()
        };
        assert_eq!(written.consumed, 0);
        assert!(written.limit_reached);
        assert_eq!(tx.intervention().map(|it| it.status), Some(403));
        tx.process_request_body().unwrap();
        tx.process_response_body().unwrap();
        let ran: &[&str] = if request { &[] } else { &["1"] };
        assert_eq!(tx.matched_rules(), ran);
    }
}

#[test]
fn a_partially_processed_body_keeps_its_prefix_by_default() {
    let engine = ModSecurity::from_string(
        r#"SecRequestBodyLimit 8
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyLimit 4
SecRule ARGS_POST:x "@streq attack" "id:1,phase:2,pass"
SecRule INBOUND_DATA_ERROR "@eq 1" "id:2,phase:2,pass"
SecRule RESPONSE_BODY "@streq evil" "id:3,phase:4,pass"
SecRule OUTBOUND_DATA_ERROR "@eq 1" "id:4,phase:4,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    let written = tx.write_request_body(b"x=attackTAIL").unwrap();
    assert_eq!(written.consumed, 8);
    assert!(written.limit_reached && !written.inspection_complete);
    assert_eq!(tx.write_request_body(b"more").unwrap().consumed, 0);
    assert!(tx.matched_rules().is_empty());
    tx.process_request_body().unwrap();
    tx.process_response_headers().unwrap();
    assert_eq!(tx.write_response_body(b"evilTAIL").unwrap().consumed, 4);
    tx.process_response_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
    assert_eq!(tx.request_body_buffered_len(), 8);
    assert_eq!(tx.response_body_buffered_len(), 4);
    assert!(tx.intervention().is_none());
}

#[test]
fn configured_body_access_is_honoured_by_default() {
    let engine = ModSecurity::from_string(
        r#"SecRequestBodyAccess Off
SecResponseBodyAccess Off
SecRule ARGS_POST:x "@streq attack" "id:1,phase:2,pass"
SecRule REQUEST_BODY "@contains attack" "id:2,phase:2,pass"
SecRule RESPONSE_BODY "@contains attack" "id:3,phase:4,pass"
SecRule ARGS_GET:x "@streq attack" "id:4,phase:2,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/?x=attack", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert!(!tx.request_body_accessible() && !tx.response_body_accessible());
    assert_eq!(tx.write_request_body(b"x=attack").unwrap().consumed, 0);
    tx.process_request_body().unwrap();
    tx.process_response_headers().unwrap();
    tx.append_response_body(b"attack").unwrap();
    tx.process_response_body().unwrap();
    assert_eq!(tx.matched_rules(), ["4"]);
}

#[test]
fn request_rejects_the_exact_limit_without_running_phase_two() {
    let engine = coraza(
        r#"SecRequestBodyAccess On
SecRequestBodyLimit 4
SecRequestBodyLimitAction Reject
SecAction "id:1,phase:2,pass,setvar:tx.runs=+1""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b"abcd").unwrap();
    assert_eq!(tx.intervention().map(|it| it.status), Some(413));
    tx.process_request_body().unwrap();
    assert_eq!(tx.tx().get("runs"), None);
}

#[test]
fn request_partial_retains_only_the_prefix_and_runs_phase_two_once() {
    let engine = coraza(
        r#"SecRequestBodyAccess On
SecRequestBodyLimit 8
SecRequestBodyLimitAction ProcessPartial
SecRule ARGS_POST:x "@streq attack" "id:1,phase:2,pass,setvar:tx.runs=+1""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b"x=attackTAIL").unwrap();
    tx.process_request_body().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1"]);
    assert_eq!(tx.tx().get("runs"), Some(vec!["1"]));
}

#[test]
fn an_early_body_call_cannot_run_phase_two_before_headers_or_twice() {
    let engine = coraza(
        r#"SecRequestBodyAccess On
SecAction "id:1,phase:1,pass,setvar:tx.header=1"
SecAction "id:2,phase:2,pass,setvar:tx.runs=+1,setvar:tx.saw_header=%{tx.header}""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.append_request_body(b"x=attack").unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.matched_rules().is_empty());
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2"]);
    assert_eq!(tx.tx().get("runs"), Some(vec!["1"]));
    assert_eq!(tx.tx().get("saw_header"), Some(vec!["1"]));
}

#[test]
fn detection_only_from_config_or_ctl_never_rejects_a_body_limit() {
    for mode in [
        "SecRuleEngine DetectionOnly",
        "SecRuleEngine On\nSecAction \"id:9,phase:1,pass,ctl:ruleEngine=DetectionOnly\"",
    ] {
        let engine = coraza(&format!(
            r#"{mode}
SecRequestBodyAccess On
SecRequestBodyLimit 4
SecRequestBodyLimitAction Reject
SecRule INBOUND_DATA_ERROR "@streq 1" "id:1,phase:2,pass,setvar:tx.runs=+1""#
        ))
        .unwrap();
        let mut tx = engine.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let written = tx.write_request_body(b"abcdef").unwrap();
        assert_eq!(written.consumed, 4);
        assert!(written.limit_reached && written.inspection_complete);
        assert!(tx.intervention().is_none());
        tx.process_request_body().unwrap();
        assert_eq!(tx.tx().get("runs"), Some(vec!["1"]));
    }
}

#[test]
fn a_preheader_limit_prefix_is_provisional_until_ctl_policy_runs() {
    for (control, retained, rejected) in [
        ("ctl:ruleEngine=DetectionOnly", 4, false),
        ("ctl:requestBodyAccess=Off", 0, false),
        ("pass", 0, true),
    ] {
        let engine = coraza(&format!(
            r#"SecRequestBodyAccess On
SecRequestBodyLimit 4
SecRequestBodyLimitAction Reject
SecAction "id:9,phase:1,pass,{control}"
SecRule INBOUND_DATA_ERROR "@streq 1" "id:1,phase:2,pass,setvar:tx.runs=+1""#
        ))
        .unwrap();
        let mut tx = engine.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        let written = tx.write_request_body(b"abcdef").unwrap();
        assert_eq!(written.consumed, 4);
        assert!(written.pending_headers && written.limit_reached);
        assert!(!written.inspection_complete);
        assert!(tx.intervention().is_none());
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(tx.request_body_buffered_len(), retained);
        assert_eq!(tx.intervention().is_some(), rejected);
    }
}

#[test]
fn streaming_reports_prefix_counts_and_never_processes_the_tail_again() {
    let engine = coraza(
        r#"SecRequestBodyAccess On
SecRequestBodyLimit 4
SecRequestBodyLimitAction ProcessPartial
SecAction "id:1,phase:2,pass,setvar:tx.runs=+1""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.write_request_body(b"ab").unwrap().consumed, 2);
    let full = tx.write_request_body(b"cdef").unwrap();
    assert_eq!(full.consumed, 2);
    assert!(full.inspection_complete && full.limit_reached);
    assert_eq!(tx.write_request_body(b"tail").unwrap().consumed, 0);
    tx.process_request_body().unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.request_body_buffered_len(), 4);
    assert_eq!(tx.tx().get("runs"), Some(vec!["1"]));
}

#[test]
fn late_writes_after_an_explicit_body_end_fail_visibly() {
    let engine = coraza("SecRequestBodyAccess On").unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b"small").unwrap();
    tx.process_request_body().unwrap();
    assert!(matches!(
        tx.write_request_body(b"late"),
        Err(zentinel_modsec::Error::BodyAlreadyProcessed { .. })
    ));
    assert_eq!(tx.write_request_body(b"").unwrap().consumed, 0);
}

#[test]
fn body_access_defaults_off_without_disabling_query_rules() {
    let engine = coraza(
        r#"SecRuleEngine DetectionOnly
SecRule ARGS_POST:x "@contains attack" "id:1,phase:2,pass"
SecRule RESPONSE_BODY "@contains attack" "id:2,phase:4,pass"
SecRule ARGS_GET:x "@contains attack" "id:3,phase:2,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/?x=attack", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b"x=attack").unwrap();
    tx.process_request_body().unwrap();
    tx.add_response_header("Content-Type", "text/plain")
        .unwrap();
    tx.process_response_headers_with_status(200, "HTTP/1.1")
        .unwrap();
    tx.append_response_body(b"attack").unwrap();
    tx.process_response_body().unwrap();
    assert_eq!(tx.matched_rules(), ["3"]);
}

#[test]
fn response_reject_uses_status_500() {
    let engine = coraza(
        r#"SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 4
SecResponseBodyLimitAction Reject"#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.add_response_header("Content-Type", "text/plain")
        .unwrap();
    tx.process_response_headers_with_status(200, "HTTP/1.1")
        .unwrap();
    tx.append_response_body(b"abcd").unwrap();
    assert_eq!(tx.intervention().map(|it| it.status), Some(500));
}

#[test]
fn response_access_and_mime_replacement_control_visible_body_bytes() {
    for (policy, content_type, matches) in [
        ("", "text/plain", false),
        (
            "SecResponseBodyMimeType text/plain",
            "text/plain; charset=utf-8",
            true,
        ),
        (
            "SecResponseBodyMimeType text/plain\nSecResponseBodyMimeType text/html",
            "text/plain",
            false,
        ),
        (
            "SecResponseBodyMimeType text/plain\nSecResponseBodyMimeTypesClear",
            "text/plain",
            false,
        ),
    ] {
        let engine = coraza(&format!(
            r#"SecRuleEngine DetectionOnly
SecResponseBodyAccess On
{policy}
SecRule RESPONSE_BODY "@streq attack" "id:1,phase:4,pass""#
        ))
        .unwrap();
        let mut tx = engine.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.add_response_header("Content-Type", content_type)
            .unwrap();
        tx.process_response_headers_with_status(200, "HTTP/1.1")
            .unwrap();
        tx.append_response_body(b"attack").unwrap();
        tx.process_response_body().unwrap();
        tx.process_response_body().unwrap();
        assert_eq!(tx.matched_rules().iter().any(|id| id == "1"), matches);
    }
}

#[test]
fn response_partial_observes_outbound_error_and_phase_four_once() {
    let engine = coraza(
        r#"SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 4
SecResponseBodyLimitAction ProcessPartial
SecRule RESPONSE_BODY "@streq evil" "id:1,phase:4,pass,setvar:tx.runs=+1"
SecRule OUTBOUND_DATA_ERROR "@streq 1" "id:2,phase:4,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.add_response_header("Content-Type", "text/plain")
        .unwrap();
    tx.process_response_headers_with_status(200, "HTTP/1.1")
        .unwrap();
    assert_eq!(tx.write_response_body(b"evilTAIL").unwrap().consumed, 4);
    assert_eq!(tx.write_response_body(b"tail").unwrap().consumed, 0);
    tx.process_response_body().unwrap();
    assert_eq!(tx.tx().get("runs"), Some(vec!["1"]));
    assert_eq!(tx.matched_rules(), ["1", "2"]);
}

#[test]
fn duplicate_response_headers_do_not_rerun_or_replace_the_phase_metadata() {
    let engine = coraza(
        r#"SecAction "id:1,phase:3,pass,setvar:tx.headers=+1"
SecRule RESPONSE_STATUS "@eq 200" "id:2,phase:4,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.process_response_headers_with_status(200, "HTTP/1.1")
        .unwrap();
    tx.process_response_headers_with_status(403, "HTTP/2.0")
        .unwrap();
    tx.process_response_body().unwrap();
    assert_eq!(tx.tx().get("headers"), Some(vec!["1"]));
    assert_eq!(tx.matched_rules(), ["1", "2"]);
}

#[test]
fn response_media_types_accumulate_and_none_inspects_every_body_by_default() {
    for (policy, content_type, matches) in [
        ("", "application/octet-stream", true),
        ("SecResponseBodyMimeType text/plain", "text/html", false),
        (
            "SecResponseBodyMimeType text/plain\nSecResponseBodyMimeType text/html",
            "text/plain; charset=utf-8",
            true,
        ),
        (
            "SecResponseBodyMimeType text/plain\nSecResponseBodyMimeTypesClear",
            "text/plain",
            true,
        ),
    ] {
        let engine = ModSecurity::from_string(&format!(
            "{policy}\nSecRule RESPONSE_BODY \"@streq attack\" \"id:1,phase:4,pass\""
        ))
        .unwrap();
        let mut tx = engine.new_transaction();
        tx.add_response_header("Content-Type", content_type)
            .unwrap();
        tx.process_response_headers_with_status(200, "HTTP/1.1")
            .unwrap();
        assert_eq!(tx.response_body_processable(), matches, "{policy}");
        tx.append_response_body(b"attack").unwrap();
        tx.process_response_body().unwrap();
        assert_eq!(tx.matched_rules().len(), usize::from(matches), "{policy}");
    }
}
