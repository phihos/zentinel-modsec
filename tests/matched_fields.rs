//! The names of the variables each rule matched, as the embedding
//! application selects them (`Transaction::record_matched_fields`,
//! `Transaction::matched_fields`).

use zentinel_modsec::{ModSecurity, Transaction};

const RULES: &str = r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,setvar:tx.limit=5,setvar:tx.level=2"
SecRule TX:limit|TX:level "@gt 1" "id:2,phase:1,pass"
SecRule TX:level "@lt 3" "id:3,phase:1,pass"
SecRule ARGS|REQUEST_HEADERS:Host "@contains green" "id:4,phase:1,pass"
SecRule ARGS:a "@streq green" "phase:1,pass"
SecRule ARGS:a "@streq green" "id:5,phase:1,pass,chain"
SecRule ARGS:b "@streq red" "t:none"
SecRule ARGS_NAMES "@rx ^[ab]$" "id:6,phase:2,pass"
"#;

fn run(configure: impl FnOnce(&mut Transaction)) -> Transaction {
    let engine = ModSecurity::from_string(RULES).unwrap();
    let mut tx = engine.new_transaction();
    configure(&mut tx);
    tx.process_uri("/?a=green&b=green&a=green", "GET", "HTTP/1.1")
        .unwrap();
    tx.add_request_header("Host", "green.example").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx
}

fn fields(tx: &Transaction) -> Vec<(Option<&str>, &str)> {
    tx.matched_fields().collect()
}

#[test]
fn every_matched_rule_reports_its_distinct_names_in_order() {
    let tx = run(|tx| tx.record_matched_fields(8, |name| Some(name)));
    assert_eq!(
        fields(&tx),
        [
            (Some("2"), "TX:limit"),
            (Some("2"), "TX:level"),
            (Some("3"), "TX:level"),
            (Some("4"), "ARGS:a"),
            (Some("4"), "ARGS:b"),
            (Some("4"), "REQUEST_HEADERS:Host"),
            (None, "ARGS:a"),
            (Some("6"), "ARGS_NAMES:a"),
            (Some("6"), "ARGS_NAMES:b"),
        ],
        "a rule without a variable (1) and a chain that failed (5) report none"
    );
}

#[test]
fn the_limit_counts_the_names_of_one_rule() {
    let tx = run(|tx| tx.record_matched_fields(1, |name| Some(name)));
    assert_eq!(
        fields(&tx),
        [
            (Some("2"), "TX:limit"),
            (Some("3"), "TX:level"),
            (Some("4"), "ARGS:a"),
            (None, "ARGS:a"),
            (Some("6"), "ARGS_NAMES:a"),
        ]
    );
    assert!(fields(&run(|tx| tx.record_matched_fields(0, |name| Some(name)))).is_empty());
}

#[test]
fn names_are_filtered_by_their_bytes_then_selected_and_told_apart_as_selected() {
    let tx = run(|tx| {
        tx.record_filtered_matched_fields(
            8,
            |name| name.starts_with(b"ARGS") || name.starts_with(b"REQUEST_HEADERS"),
            |name| {
                if name.starts_with("REQUEST_HEADERS") {
                    None
                } else {
                    name.split(':').next()
                }
            },
        )
    });
    assert_eq!(
        fields(&tx),
        [
            (Some("4"), "ARGS"),
            (None, "ARGS"),
            (Some("6"), "ARGS_NAMES")
        ]
    );
}

#[test]
fn nothing_is_recorded_unless_asked_for_and_reading_between_phases_goes_on() {
    assert!(fields(&run(|_| ())).is_empty());

    let engine = ModSecurity::from_string(RULES).unwrap();
    let mut tx = engine.new_transaction();
    tx.record_matched_fields(8, |name| name.strip_prefix("ARGS_NAMES:"));
    tx.process_uri("/?a=green", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_fields().count(), 0);
    tx.process_request_body().unwrap();
    assert_eq!(fields(&tx), [(Some("6"), "a")]);
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4", "6"]);
}

/// A name that is not UTF-8 is text with stand-ins; its bytes are what the
/// request carried.
#[test]
fn a_name_that_is_not_utf8_is_given_as_the_bytes_the_request_carried() {
    let engine = ModSecurity::from_string(
        "SecRuleEngine On\nSecRule ARGS \"@streq green\" \"id:1,phase:1,pass\"\n",
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.record_matched_fields(8, |name| Some(name));
    tx.process_uri_bytes(b"/?k%ff=green&plain=green", b"GET", b"HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    let names: Vec<_> = tx
        .matched_fields_bytes()
        .map(|(id, name)| (id, name.into_owned()))
        .collect();
    assert_eq!(
        names,
        [
            (Some("1"), b"ARGS:k\xff".to_vec()),
            (Some("1"), b"ARGS:plain".to_vec())
        ]
    );
    // The text shows the byte as its stand-in.
    assert_eq!(tx.matched_fields().next().unwrap().1, "ARGS:k\u{f7ff}");
}
