//! What an embedding application reads of a transaction after inspection to
//! report on it: the engine mode in force, the request and the response.

use zentinel_modsec::engine::ruleset::RuleEngineMode;
use zentinel_modsec::variables::Collection;
use zentinel_modsec::ModSecurity;

#[test]
fn the_engine_mode_in_force_follows_ctl_rule_engine() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine On
SecRule ARGS:mode "@streq quiet" "id:1,phase:1,pass,ctl:ruleEngine=DetectionOnly"
SecRule ARGS:q "@streq attack" "id:2,phase:2,deny""#,
    )
    .unwrap();
    for (uri, mode, blocked) in [
        ("/?q=attack", RuleEngineMode::On, true),
        (
            "/?q=attack&mode=quiet",
            RuleEngineMode::DetectionOnly,
            false,
        ),
    ] {
        let mut tx = engine.new_transaction();
        assert_eq!(tx.engine_mode(), RuleEngineMode::On);
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(tx.engine_mode(), mode);
        assert_eq!(tx.has_intervention(), blocked);
    }
}

#[test]
fn the_request_and_response_are_readable_as_the_rules_saw_them() {
    let engine = ModSecurity::from_string("SecRuleEngine On").unwrap();
    let mut tx = engine.new_transaction_with_id("request-1");
    tx.set_client_addr("192.0.2.7", 40000);
    tx.set_server_addr("198.51.100.1", 443);
    tx.process_uri("/shop?item=tea", "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "shop.example").unwrap();
    tx.add_request_header("Accept", "text/html").unwrap();
    tx.process_request_headers().unwrap();
    tx.add_response_header("Content-Type", "text/plain")
        .unwrap();
    tx.process_response_headers_with_status(404, "HTTP/1.1")
        .unwrap();

    let request = tx.request_data();
    assert_eq!(
        (request.method.as_str(), request.uri.as_str()),
        ("GET", "/shop?item=tea")
    );
    assert_eq!(
        (request.client_ip.as_str(), request.client_port),
        ("192.0.2.7", 40000)
    );
    assert_eq!(
        (request.server_addr.as_str(), request.server_port),
        ("198.51.100.1", 443)
    );
    assert_eq!(request.unique_id, "request-1");
    assert_eq!(
        request.headers.all(),
        [("host", "shop.example"), ("accept", "text/html")]
    );
    let response = tx.response_data();
    assert_eq!(response.status, 404);
    assert_eq!(response.headers.all(), [("content-type", "text/plain")]);
}
