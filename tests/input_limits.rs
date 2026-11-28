use zentinel_modsec::ModSecurity;

#[test]
fn directives_reject_invalid_values() {
    for name in [
        "SecArgumentsLimit",
        "SecRequestBodyJsonDepthLimit",
        "SecResponseBodyJsonDepthLimit",
    ] {
        for bad in ["", "-1", "0", "unknown", "2 3", "9000000000000000000000000"] {
            assert!(ModSecurity::from_string(&format!("{name} {bad}")).is_err());
        }
    }
}

#[test]
fn configured_limits_are_exposed() {
    let engine = ModSecurity::from_string(
        "SecArgumentsLimit 5\nSecRequestBodyJsonDepthLimit 20000\nSecResponseBodyJsonDepthLimit 7",
    )
    .unwrap();
    let config = engine.ruleset().body_config();
    assert_eq!(config.argument_limit, 5);
    assert_eq!(config.request_json_depth_limit, 20000);
    assert_eq!(config.response_json_depth_limit, 7);
}
