//! What a match on a name or a value that is not UTF-8 leaves behind: the
//! record, `MATCHED_VAR`, the captures, the message and the `setvar` effects
//! give the bytes, and their text shows each such byte as its stand-in
//! character (U+F780 to U+F7FF).

use zentinel_modsec::engine::SetVarChange;
use zentinel_modsec::variables::ByteCollection;
use zentinel_modsec::ModSecurity;

const RULES: &str = r#"SecRuleEngine DetectionOnly
SecRule ARGS "@rx (\xfe)b" "id:1,phase:1,pass,capture,msg:'in %{MATCHED_VAR_NAME}',logdata:'%{MATCHED_VAR}/%{TX.1}',setvar:tx.name=%{MATCHED_VAR_NAME},setvar:tx.value=%{MATCHED_VAR}"
SecRule MATCHED_VAR "@rx ^a\xfeb$" "id:2,phase:1,pass"
SecRule MATCHED_VARS "@rx ^a\xfeb$" "id:3,phase:1,pass"
SecRule TX:name "@rx ^ARGS:\xff$" "id:4,phase:1,pass"
SecRule ARGS_NAMES "@streq plain" "id:5,phase:1,pass,msg:'text %{MATCHED_VAR}'"
"#;

#[test]
fn a_match_keeps_the_bytes_of_its_name_its_value_and_its_portion() {
    let engine = ModSecurity::from_string(RULES).unwrap();
    let mut tx = engine.new_transaction();
    tx.set_record_setvar_effects(true);
    tx.process_uri("/?%FF=a%FEb&plain=1", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4", "5"]);

    let data = tx.matched_data();
    assert_eq!(&*data[0].variable_bytes(), b"ARGS:\xff");
    assert_eq!(data[0].variable, "ARGS:\u{f7ff}");
    assert_eq!(&*data[0].value_bytes(), b"a\xfeb");
    assert_eq!(data[0].value, "a\u{f7fe}b");
    assert_eq!(
        data[0].matched_portion_bytes().as_deref(),
        Some(&b"\xfeb"[..])
    );
    assert_eq!(data[0].matched_portion.as_deref(), Some("\u{f7fe}b"));
    // MATCHED_VAR and MATCHED_VARS are the bytes, under a name that is text.
    for record in &data[1..3] {
        assert_eq!(&*record.value_bytes(), b"a\xfeb");
        assert_eq!(&*record.variable_bytes(), record.variable.as_bytes());
    }
    assert_eq!(data[1].variable, "MATCHED_VAR");
    assert_eq!(data[2].variable, "MATCHED_VARS:MATCHED_VAR");
    // A match on text has the bytes of its text.
    assert_eq!(&*data[4].variable_bytes(), b"ARGS_NAMES:plain");
    assert_eq!(&*data[4].value_bytes(), b"plain");
    assert_eq!(
        data[4].matched_portion_bytes().as_deref(),
        Some(&b"plain"[..])
    );

    assert_eq!(tx.tx().get_bytes(b"1").unwrap(), [&b"\xfe"[..]]);
    assert_eq!(tx.tx().get_bytes(b"name").unwrap(), [&b"ARGS:\xff"[..]]);
    assert_eq!(tx.tx().get_bytes(b"value").unwrap(), [&b"a\xfeb"[..]]);
    let effects: Vec<_> = tx.setvar_effects().iter().map(|e| &e.op).collect();
    assert_eq!(
        effects,
        [
            &SetVarChange::Set("ARGS:\u{f7ff}".into()),
            &SetVarChange::Set("a\u{f7fe}b".into()),
        ]
    );
    assert_eq!(effects[0].set_bytes().as_deref(), Some(&b"ARGS:\xff"[..]));
    assert_eq!(effects[1].set_bytes().as_deref(), Some(&b"a\xfeb"[..]));

    let messages = tx.messages();
    assert_eq!(
        messages[0].msg_bytes().as_deref(),
        Some(&b"in ARGS:\xff"[..])
    );
    assert_eq!(messages[0].msg.as_deref(), Some("in ARGS:\u{f7ff}"));
    assert_eq!(
        messages[0].data_bytes().as_deref(),
        Some(&b"a\xfeb/\xfe"[..])
    );
    assert_eq!(messages[0].data.as_deref(), Some("a\u{f7fe}b/\u{f7fe}"));
    // The log line escapes each byte once.
    let line = messages[0].log_line();
    assert!(line.contains(r#"[msg "in ARGS:\xff"]"#), "{line}");
    assert!(line.contains(r#"[data "a\xfeb/\xfe"]"#), "{line}");
    // The bytes of a message that is text are those of its text.
    let text = messages.last().unwrap();
    assert_eq!(text.msg.as_deref(), Some("text plain"));
    assert_eq!(text.msg_bytes().as_deref(), Some(&b"text plain"[..]));
    assert_eq!(text.data_bytes(), None);
}

#[test]
fn records_added_after_a_read_are_complete() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass"
SecRule ARGS:x "@rx \xff" "id:2,phase:2,pass,chain"
SecRule REQUEST_METHOD "@rx E" ""
SecRule REQUEST_URI "@contains x=" "id:3,phase:2,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/?x=a%FF", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(&*tx.matched_data()[0].value_bytes(), b"GET");
    tx.process_request_body().unwrap();
    let data = tx.matched_data();
    let seen: Vec<_> = data
        .iter()
        .map(|d| (d.variable_bytes(), d.value_bytes()))
        .collect();
    let seen: Vec<_> = seen.iter().map(|(k, v)| (&**k, &**v)).collect();
    assert_eq!(
        seen,
        [
            (&b"REQUEST_METHOD"[..], &b"GET"[..]),
            (b"ARGS:x", b"a\xff"),
            (b"REQUEST_METHOD", b"GET"),
            // REQUEST_URI is the decoded target
            (b"REQUEST_URI", b"/?x=a\xff"),
        ]
    );
    assert_eq!(data[1].value, "a\u{f7ff}");
    assert_eq!(
        data[1].matched_portion_bytes().as_deref(),
        Some(&b"\xff"[..])
    );
    assert_eq!(data[2].matched_portion_bytes().as_deref(), Some(&b"E"[..]));
    assert_eq!(data[3].matched_portion_bytes().as_deref(), Some(&b"x="[..]));
}
