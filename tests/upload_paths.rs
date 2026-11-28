use zentinel_modsec::ModSecurity;

#[test]
fn missing_upload_directory_fails_loading() {
    let dir = tempfile::tempdir().unwrap();
    let directive = format!("SecUploadDir {}", dir.path().display());
    let engine = ModSecurity::from_string(&directive).unwrap();
    assert_eq!(
        engine.ruleset().body_config().upload_dir.as_deref(),
        Some(dir.path())
    );
    assert!(ModSecurity::from_string(&format!("{directive}/missing")).is_err());
}
