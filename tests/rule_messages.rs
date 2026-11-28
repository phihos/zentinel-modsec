//! A matched rule's message, its `msg` and `logdata` expanded at the match,
//! as ModSecurity v3 records and logs it (`Transaction::messages`,
//! `RuleMessage::log_line`).

use zentinel_modsec::ModSecurity;

const RULES: &str = r#"SecRuleEngine On
SecRule ARGS:q "@contains attack" "id:10,phase:2,pass,msg:'Attack in %{MATCHED_VAR_NAME}',logdata:'Matched Data: %{MATCHED_VAR}',severity:'CRITICAL',ver:'test/1',tag:'attack-generic',setvar:'tx.score=+5'"
SecRule ARGS:q "@contains attack" "id:11,phase:2,pass,nolog,msg:'Never logged'"
SecRule ARGS:q "@contains benign" "id:12,phase:2,pass,msg:'Not matched'"
SecRule ARGS:q "@contains attack" "id:13,phase:2,pass"
SecRule TX:score "@ge 5" "id:20,phase:2,deny,status:403,msg:'Score exceeded (Total: %{TX.score})'"
"#;

const NOLOG_DENY: &str = r#"SecRuleEngine On
SecRule ARGS:q "@contains attack" "id:30,phase:2,deny,status:403,nolog,msg:'Denied quietly: %{MATCHED_VAR}'"
"#;

fn transaction(uri: &str) -> zentinel_modsec::Transaction {
    let m = ModSecurity::from_string(RULES).expect("rules should load");
    let mut tx = m.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx
}

#[test]
fn each_logging_match_leaves_its_message_expanded() {
    let tx = transaction("/?q=an%20attack%20%22here%22");
    let lines: Vec<String> = tx.messages().iter().map(|m| m.log_line()).collect();
    assert_eq!(
        lines,
        [
            r#"[id "10"] [rev ""] [msg "Attack in ARGS:q"] [data "Matched Data: an attack \x22here\x22"] [severity "2"] [ver "test/1"] [maturity "0"] [accuracy "0"] [tag "attack-generic"]"#,
            r#"[id "13"] [rev ""] [msg ""] [data ""] [severity "0"] [ver ""] [maturity "0"] [accuracy "0"]"#,
            r#"[id "20"] [rev ""] [msg "Score exceeded (Total: 5)"] [data ""] [severity "0"] [ver ""] [maturity "0"] [accuracy "0"]"#,
        ],
        "nolog (11) and a rule that did not match (12) leave none; one without \
         msg or logdata (13) leaves one, as in v3"
    );
}

#[test]
fn the_intervention_carries_the_expanded_message() {
    let tx = transaction("/?q=attack");
    let intervention = tx.intervention().expect("20 denies");
    assert_eq!(intervention.status, 403);
    assert_eq!(
        intervention.metadata[0].msg.as_deref(),
        Some("Score exceeded (Total: 5)"),
        "the intervention's message is expanded too"
    );
    assert!(
        tx.messages()
            .iter()
            .any(|m| m.msg.as_deref() == Some("Score exceeded (Total: 5)")),
        "{:?}",
        tx.messages()
    );
}

#[test]
fn a_clean_request_leaves_no_message() {
    assert!(transaction("/?q=hello").messages().is_empty());
}

#[test]
fn a_nolog_rule_that_denies_logs_nothing_and_still_reports_its_intervention() {
    let m = ModSecurity::from_string(NOLOG_DENY).expect("rules should load");
    let mut tx = m.new_transaction();
    tx.process_uri("/?q=attack", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.messages().is_empty(), "{:?}", tx.messages());
    let intervention = tx.intervention().expect("30 denies");
    assert_eq!(
        intervention.metadata[0].msg.as_deref(),
        Some("Denied quietly: attack")
    );
}

#[test]
fn reading_between_phases_preserves_match_order_and_the_block_report() {
    let rules = r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,msg:'initial'"
SecRule ARGS:q "@streq tea" "id:2,phase:1,pass,msg:'header %{MATCHED_VAR}'"
SecRule ARGS:r "@streq milk" "id:3,phase:2,deny,status:418,msg:'blocked %{MATCHED_VAR}',chain"
SecRule ARGS:r "@streq milk" "t:none"
"#;
    let engine = ModSecurity::from_string(rules).unwrap();
    for read_ids in [false, true] {
        for read_messages in [false, true] {
            let mut tx = engine.new_transaction();
            tx.process_uri("/?q=tea&r=milk", "GET", "HTTP/1.1").unwrap();
            tx.process_request_headers().unwrap();
            assert!(tx.intervention().is_none());
            if read_ids {
                assert_eq!(tx.matched_rules(), ["1", "2"]);
            }
            if read_messages {
                assert_eq!(tx.messages().len(), 2);
                assert_eq!(tx.messages()[1].msg.as_deref(), Some("header tea"));
            }
            tx.process_request_body().unwrap();
            let block = tx.intervention().expect("the chain denies");
            assert_eq!(block.rule_ids, ["3"]);
            assert_eq!(block.log.as_deref(), Some("blocked milk"));
            assert_eq!(tx.matched_rules(), ["1", "2", "3"]);
            let messages: Vec<_> = tx.messages().iter().map(|msg| msg.msg.as_deref()).collect();
            assert_eq!(
                messages,
                [Some("initial"), Some("header tea"), Some("blocked milk")]
            );
        }
    }
}

/// The message of rule `id` among those recorded for the application.
fn recorded<'a>(
    tx: &'a zentinel_modsec::Transaction,
    id: &str,
) -> &'a zentinel_modsec::engine::RuleMessage {
    tx.rule_messages()
        .iter()
        .find(|m| m.rule_id.as_deref() == Some(id))
        .unwrap_or_else(|| panic!("no message of rule {id}: {:?}", tx.rule_messages()))
}

#[test]
fn recorded_messages_capture_match_time_values_before_later_rules_mutate_tx() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecAction "id:1,phase:1,pass,nolog,setvar:tx.score=0"
SecRule ARGS:q "@rx ^evil$" "id:100,phase:2,pass,capture,msg:'score=%{tx.score}',logdata:'%{MATCHED_VAR_NAME}=%{tx.0}',setvar:tx.score=+5"
SecAction "id:101,phase:2,pass,setvar:tx.score=99,setvar:tx.0=changed""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.set_record_rule_messages(true);
    tx.process_uri("/?q=evil", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    let message = recorded(&tx, "100");
    assert_eq!(message.msg.as_deref(), Some("score=5"));
    assert_eq!(message.data.as_deref(), Some("ARGS:q=evil"));
    let ids: Vec<_> = tx
        .rule_messages()
        .iter()
        .map(|m| m.rule_id.as_deref())
        .collect();
    assert_eq!(
        ids,
        [Some("1"), Some("100"), Some("101")],
        "a nolog rule is recorded too: the application applies its own policy"
    );
    assert_eq!(tx.messages().len(), 2, "{:?}", tx.messages());
}

#[test]
fn failed_chains_record_no_message_and_completed_chains_use_starter_metadata() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecRule ARGS:first "@streq evil" "id:200,phase:2,pass,chain,msg:'completed chain: %{MATCHED_VAR}'"
SecRule ARGS:last "@streq complete" "t:none""#,
    )
    .unwrap();
    for (last, completes) in [("incomplete", false), ("complete", true)] {
        let mut tx = engine.new_transaction();
        tx.set_record_rule_messages(true);
        tx.process_uri(&format!("/?first=evil&last={last}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(tx.rule_messages().len(), usize::from(completes));
        if completes {
            assert_eq!(tx.rule_messages()[0].rule_id.as_deref(), Some("200"));
            assert_eq!(
                tx.rule_messages()[0].msg.as_deref(),
                Some("completed chain: complete")
            );
        }
    }
}

#[test]
fn messages_are_not_recorded_unless_asked_for_and_detection_goes_on() {
    let engine = ModSecurity::from_string(
        r#"SecRule REQUEST_METHOD "@streq GET" "id:400,phase:1,pass,msg:'request'""#,
    )
    .unwrap();
    for record in [None, Some(false), Some(true)] {
        let mut tx = engine.new_transaction();
        if let Some(record) = record {
            tx.set_record_rule_messages(true);
            tx.set_record_rule_messages(record);
        }
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), ["400"]);
        assert_eq!(tx.rule_messages().len(), usize::from(record == Some(true)));
    }
}

#[test]
fn a_recorded_message_keeps_the_captures_and_score_of_the_first_matching_value() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecAction "id:1,phase:1,pass,setvar:tx.score=0"
SecRule ARGS:q "@rx ^evil(.)$" "id:500,phase:2,pass,capture,msg:'score=%{tx.score}',logdata:'%{MATCHED_VAR} capture=%{tx.1}',setvar:tx.score=+5""#,
    ).unwrap();
    let mut tx = engine.new_transaction();
    tx.set_record_rule_messages(true);
    tx.process_uri("/?q=evil1&q=evil2", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    let message = recorded(&tx, "500");
    assert_eq!(message.msg.as_deref(), Some("score=5"));
    assert_eq!(message.data.as_deref(), Some("evil1 capture=1"));
    assert_eq!(tx.anomaly_score(), 0);
}

#[test]
fn recorded_messages_read_between_phases_keep_their_order() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,msg:'initial'"
SecRule &TX:missing "@eq 0" "id:2,phase:1,pass,nolog,msg:'%{MATCHED_VAR_NAME}'"
SecRule ARGS:q "@streq tea" "id:3,phase:1,pass,msg:'header %{MATCHED_VAR}'"
SecRule ARGS:q "@streq tea" "phase:1,pass,msg:'no id'"
SecRule ARGS:q "@streq tea" "id:4,phase:2,pass,msg:'body %{MATCHED_VAR}'"
"#,
    )
    .unwrap();
    for read_between in [false, true] {
        let mut tx = engine.new_transaction();
        tx.set_record_rule_messages(true);
        tx.process_uri("/?q=tea", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if read_between {
            assert_eq!(tx.rule_messages().len(), 3);
        }
        tx.process_request_body().unwrap();
        let messages: Vec<_> = tx
            .rule_messages()
            .iter()
            .map(|m| (m.rule_id.as_deref().unwrap(), m.msg.as_deref().unwrap()))
            .collect();
        assert_eq!(
            messages,
            [
                ("1", "initial"),
                ("2", "TX:missing"),
                ("3", "header tea"),
                ("4", "body tea")
            ]
        );
    }
}

#[test]
fn message_macro_values_retain_original_binary_bytes() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecRule ARGS:q "@rx \xff" "id:300,phase:2,pass,capture,msg:'binary',logdata:'%{MATCHED_VAR_NAME}=%{tx.0}'""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.set_record_rule_messages(true);
    tx.process_uri_bytes(b"/?q=%ff", b"GET", b"HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(
        tx.rule_messages()[0].data_bytes().as_deref(),
        Some(b"ARGS:q=\xff".as_slice())
    );
    // The text shows the byte as its stand-in character.
    assert_eq!(
        tx.rule_messages()[0].data.as_deref(),
        Some("ARGS:q=\u{f7ff}")
    );
}
