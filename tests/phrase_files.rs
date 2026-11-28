use std::fs;
use zentinel_modsec::engine::ruleset::CompileOptions;
use zentinel_modsec::parser::Parser;
use zentinel_modsec::variables::ByteCollection;
use zentinel_modsec::{CompiledRuleset, ModSecurity};

/// An engine whose phrase matches report the text they found in the value.
fn reporting_input(parser: Parser) -> ModSecurity {
    let options = CompileOptions {
        phrase_match_reports_input: true,
        ..CompileOptions::default()
    };
    ModSecurity::new(
        CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap(),
    )
}

#[test]
fn nested_includes_resolve_each_list_at_its_declaring_rule_and_load_it_once() {
    let dir = tempfile::tempdir().unwrap();
    let child = dir.path().join("child");
    fs::create_dir(&child).unwrap();
    fs::write(child.join("empty.data"), "# ordinary empty list\n").unwrap();
    fs::write(child.join("list.data"), "short\nshort blue\n").unwrap();
    fs::write(
        child.join("rules.conf"),
        r#"SecRule ARGS:q "@pMf list.data" "id:1,phase:1,pass,capture""#,
    )
    .unwrap();
    let list = dir.path().join("addresses.data");
    fs::write(&list, "# internal addresses\n192.0.2.8\n2001:db8::/64\n").unwrap();
    let conf = dir.path().join("root.conf");
    fs::write(
        &conf,
        r#"Include child/rules.conf
SecRule REMOTE_ADDR "@IpMatchF addresses.data" "id:2,phase:1,pass"
SecRule ARGS:q "@pmFromFile child/list.data" "id:3,phase:1,pass"
SecRule REMOTE_ADDR "@ipMatchFromFile addresses.data" "id:4,phase:1,pass"
SecRule ARGS:q "@pmf child/empty.data" "id:5,phase:1,pass"
"#,
    )
    .unwrap();
    let engine = ModSecurity::from_file(conf.to_str().unwrap()).unwrap();
    let mut parser = Parser::new();
    parser.parse_file(&conf).unwrap();
    let reporting = reporting_input(parser);
    fs::remove_file(list).unwrap();
    fs::remove_file(child.join("list.data")).unwrap();
    for addr in ["192.0.2.8", "2001:db8::a"] {
        let mut tx = engine.new_transaction();
        tx.set_client_addr(addr, 1234);
        tx.process_uri("/?q=SHORT+Blue%FFsHoRt", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
        // The phrase as the list holds it, and no further matches.
        assert_eq!(tx.tx().get_bytes(b"0").unwrap(), [b"short".as_slice()]);
        assert!(tx.tx().get_bytes(b"1").is_none());

        let mut tx = reporting.new_transaction();
        tx.set_client_addr(addr, 1234);
        tx.process_uri("/?q=SHORT+Blue%FFsHoRt", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
        assert_eq!(tx.tx().get_bytes(b"0").unwrap(), [b"SHORT Blue".as_slice()]);
        assert_eq!(tx.tx().get_bytes(b"1").unwrap(), [b"sHoRt".as_slice()]);
        assert_eq!(
            tx.matched_data()[0].matched_portion_bytes().as_deref(),
            Some(b"SHORT Blue".as_slice())
        );
    }
}

#[test]
fn missing_data_files_reject_the_load() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rules.conf");
    for directive in [
        r#"SecRule ARGS "@pmf missing.data" "id:1,pass""#,
        r#"SecRule ARGS "@ipMatchF missing.data" "id:1,pass""#,
    ] {
        fs::write(&conf, directive).unwrap();
        let error = ModSecurity::from_file(conf.to_str().unwrap())
            .err()
            .unwrap();
        assert!(error.to_string().contains("missing.data"), "{error}");
    }
}

#[test]
fn capture_uses_the_leftmost_longest_occurrences_and_limits_slots_to_ten() {
    let mut parser = Parser::new();
    parser
        .parse(r#"SecRule ARGS:q "@pm b abc" "id:1,phase:1,pass,capture""#)
        .unwrap();
    let mut tx = reporting_input(parser).new_transaction();
    tx.process_uri("/?q=aBcbbBbbbbbbb", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.tx().get_bytes(b"0").unwrap(), [b"aBc".as_slice()]);
    assert_eq!(tx.tx().get_bytes(b"4").unwrap(), [b"B".as_slice()]);
    assert_eq!(tx.tx().get_bytes(b"9").unwrap(), [b"b".as_slice()]);
    assert!(tx.tx().get_bytes(b"10").is_none());
}

#[test]
fn binary_macro_operand_uses_the_same_phrase_order_and_capture_bytes() {
    let mut parser = Parser::new();
    parser
        .parse(r#"SecRule ARGS:q "@pm %{ARGS.words}" "id:1,phase:1,pass,capture""#)
        .unwrap();
    let mut tx = reporting_input(parser).new_transaction();
    tx.process_uri("/?q=%FEaBC%80&words=b+abc+%80", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.tx().get_bytes(b"0").unwrap(), [b"aBC".as_slice()]);
    assert_eq!(tx.tx().get_bytes(b"1").unwrap(), [b"B".as_slice()]);
    assert_eq!(tx.tx().get_bytes(b"2").unwrap(), [&[0x80u8][..]]);
}
