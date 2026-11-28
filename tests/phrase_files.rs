use std::fs;
use zentinel_modsec::ModSecurity;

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
    fs::remove_file(list).unwrap();
    fs::remove_file(child.join("list.data")).unwrap();
    for addr in ["192.0.2.8", "2001:db8::a"] {
        let mut tx = engine.new_transaction();
        tx.set_client_addr(addr, 1234);
        tx.process_uri("/?q=SHORT+Blue%FFsHoRt", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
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
