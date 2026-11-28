use std::io::Write;
use std::process::Command;

#[test]
fn cli_checks_phase_two_on_bodyless_requests() {
    let mut rules = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        rules,
        r#"SecRule REQUEST_METHOD "@streq GET" "id:12,phase:2,deny,status:403""#
    )
    .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_zentinel-modsec"))
        .args(["test", "--uri", "/", "--rules"])
        .arg(rules.path())
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result);
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("BLOCKED (Phase 2)"));
}
