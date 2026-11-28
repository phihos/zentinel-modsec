//! The messages of every matching value of a rule, for an embedding
//! application that writes an audit record
//! (`Transaction::set_record_audit_messages`, `Transaction::audit_messages`).

use zentinel_modsec::ModSecurity;

type Texts<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>);

/// The id, `msg` and `logdata` of every message, by rule.
fn groups(tx: &zentinel_modsec::Transaction) -> Vec<Vec<Texts<'_>>> {
    tx.audit_messages()
        .iter()
        .map(|group| {
            group
                .iter()
                .map(|m| (m.rule_id.as_deref(), m.msg.as_deref(), m.data.as_deref()))
                .collect()
        })
        .collect()
}

#[test]
fn audit_records_each_field_only_when_the_entire_rule_matches() {
    let engine = ModSecurity::from_string(
        r#"
SecRule ARGS "@streq blue" "id:10,phase:2,pass,msg:'%{MATCHED_VAR_NAME}'"
SecRule ARGS:first "@streq blue" "id:11,phase:2,pass,chain,msg:'%{MATCHED_VAR_NAME}'"
 SecRule ARGS:second "@streq blue" "logdata:'%{MATCHED_VAR}'"
SecRule ARGS:first "@streq blue" "id:12,phase:2,pass,chain"
 SecRule ARGS:second "@streq red"
SecAction "id:13,phase:2,pass"
SecRule ARGS:first "@streq blue" "phase:2,pass,msg:'no id'"
"#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.set_record_audit_messages(true);
    tx.process_uri("/?first=blue&second=blue", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(
        groups(&tx),
        [
            vec![
                (Some("10"), Some("ARGS:first"), None),
                (Some("10"), Some("ARGS:second"), None),
            ],
            vec![
                (Some("11"), Some("ARGS:second"), None),
                (Some("11"), None, Some("blue")),
            ],
            vec![(Some("13"), None, None)],
        ]
    );
    assert!(tx.rule_messages().is_empty());
}

#[test]
fn each_value_keeps_what_its_own_capture_and_setvar_left() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecAction "id:1,phase:1,pass,setvar:tx.score=0"
SecRule &TX:score "@eq 1" "id:2,phase:1,pass,msg:'%{MATCHED_VAR}'"
SecRule ARGS:q "@rx ^evil(.)$" "id:500,phase:2,pass,capture,msg:'score=%{tx.score}',logdata:'%{MATCHED_VAR} capture=%{tx.1}',setvar:tx.score=+5"
SecRule TX:score "@gt 5" "id:501,phase:2,pass,msg:'total %{MATCHED_VAR}'""#,
    )
    .unwrap();
    for read_between in [false, true] {
        let mut tx = engine.new_transaction();
        tx.set_record_audit_messages(true);
        tx.process_uri("/?q=evil1&q=evil2", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if read_between {
            assert_eq!(tx.audit_messages().len(), 2);
        }
        tx.process_request_body().unwrap();
        assert_eq!(
            groups(&tx),
            [
                vec![(Some("1"), None, None)],
                vec![(Some("2"), Some("1"), None)],
                vec![
                    (Some("500"), Some("score=5"), Some("evil1 capture=1")),
                    (Some("500"), Some("score=10"), Some("evil2 capture=2")),
                ],
                vec![(Some("501"), Some("total 10"), None)],
            ]
        );
    }
}

#[test]
fn nothing_is_recorded_unless_asked_for() {
    let engine = ModSecurity::from_string(
        r#"SecRule REQUEST_METHOD "@streq GET" "id:400,phase:1,pass,msg:'request'""#,
    )
    .unwrap();
    for record in [None, Some(false), Some(true)] {
        let mut tx = engine.new_transaction();
        if let Some(record) = record {
            tx.set_record_audit_messages(true);
            tx.set_record_audit_messages(record);
        }
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), ["400"]);
        assert_eq!(tx.audit_messages().len(), usize::from(record == Some(true)));
    }
}
