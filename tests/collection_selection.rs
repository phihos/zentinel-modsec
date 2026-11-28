//! How collection members are keyed, selected and named with Coraza's
//! options: arguments, cookies and headers are found whatever case a rule
//! names them in and reported as they were received.
use zentinel_modsec::engine::ruleset::CompileOptions;
use zentinel_modsec::parser::{Parser, TargetExclusion};
use zentinel_modsec::variables::HashMapCollection;
use zentinel_modsec::{CompiledRuleset, ModSecurity};

fn coraza(rules: &str) -> ModSecurity {
    let mut parser = Parser::new();
    parser.parse(rules).unwrap();
    let options = CompileOptions::CORAZA;
    ModSecurity::new(
        CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap(),
    )
}

#[test]
fn named_argument_selection_matches_the_pinned_reference() {
    // Coraza 3.8.1 default named maps, including its direct literal lookup for
    // ARGS_NAMES and folded exception matching. Preserve duplicate arrival order.
    let engine = coraza(
        r#"SecRuleEngine DetectionOnly
SecRule &ARGS:NaMe "@eq 3" "id:101,phase:1,pass,log"
SecRule &ARGS_NAMES:NaMe "@eq 3" "id:102,phase:1,pass,log"
SecRule &ARGS_NAMES:name "@eq 3" "id:103,phase:1,pass,log"
SecRule &ARGS:/^NAME$/ "@eq 0" "id:104,phase:1,pass,log"
SecRule &ARGS:/^name$/ "@eq 3" "id:105,phase:1,pass,log"
SecRule &ARGS|!ARGS:/^name$/ "@eq 1" "id:106,phase:1,pass,log"
SecRule &ARGS|!ARGS:NAME "@eq 1" "id:107,phase:1,pass,log"
SecAction "id:108,phase:1,pass,setvar:tx.first=%{ARGS.NAME}"
SecRule TX:first "@streq one" "id:109,phase:1,pass,log"
SecAction "id:110,phase:1,pass,ctl:ruleRemoveTargetByTag=example;ARGS:/^name$/"
SecRule &ARGS "@eq 1" "id:111,phase:1,pass,log,tag:example"
SecRule ARGS_NAMES:name "@streq NaMe" "id:112,phase:1,pass,log""#,
    );
    let mut tx = engine.new_transaction();
    tx.process_uri(
        "/?Name=one&other=four&name=two&NaMe=three",
        "GET",
        "HTTP/1.1",
    )
    .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.matched_rules(),
        ["101", "103", "104", "105", "106", "107", "108", "109", "110", "111", "112"]
    );
}

#[test]
fn named_values_keep_unicode_spelling_and_lookup_order_in_text_and_bytes() {
    use zentinel_modsec::parser::{Selection, VariableName, VariableSpec};
    use zentinel_modsec::variables::{RequestData, ResponseData, TxCollection, VariableResolver};
    let mut req = RequestData::new();
    req.args_get = HashMapCollection::named();
    req.set_uri("/?Ärger=first&ärger=second");
    let response = ResponseData::new();
    let tx = TxCollection::new();
    let resolver = VariableResolver::new(&req, &response, &tx, None, &[], &[]);
    let spec = VariableSpec {
        name: VariableName::Args,
        selection: Some(Selection::Key("ÄRGER".into())),
        count_mode: false,
        exclusions: vec![],
    };
    assert_eq!(
        resolver.resolve(&spec),
        vec![
            ("ARGS:Ärger".into(), "first".into()),
            ("ARGS:ärger".into(), "second".into())
        ]
    );
    let mut excluded = spec.clone();
    excluded
        .exclusions
        .push(TargetExclusion::parse("ARGS:Ärger"));
    excluded.fold_excluded_keys();
    assert!(resolver.resolve(&excluded).is_empty());
}

#[test]
fn nonargument_maps_and_json_count_metadata_match_the_pinned_reference() {
    let engine = coraza(
        r#"SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecAction "id:200,phase:1,pass,ctl:requestBodyProcessor=JSON"
SecRule &REQUEST_COOKIES:THEME "@eq 2" "id:203,phase:1,pass,log,setvar:'tx.observed=%{MATCHED_VAR_NAME}'"
SecRule TX:observed "@streq REQUEST_COOKIES:theme" "id:204,phase:1,pass,log"
SecRule REQUEST_COOKIES_NAMES:THEME "@streq ThEmE" "id:205,phase:1,pass,log"
SecRule REQUEST_HEADERS:/^X-PROBE$/ "@streq green" "id:206,phase:1,pass,log"
SecRule REQUEST_HEADERS_NAMES:X-Probe "@streq X-Probe" "id:207,phase:1,pass,log"
SecRule ARGS:json.TITLE "@streq Bee" "id:208,phase:2,pass,log"
SecRule ARGS_POST:json.title "@streq Orange" "id:209,phase:2,pass,log"
SecRule ARGS_POST:json.title "@streq one" "id:210,phase:2,pass,log"
SecRule ARGS_NAMES:json.title "@streq json.TiTlE" "id:211,phase:2,pass,log"
SecRule &ARGS_POST:json.TITLE "@eq 2" "id:212,phase:2,pass,log,setvar:'tx.post_count_name=%{MATCHED_VAR_NAME}'"
SecRule TX:post_count_name "@streq ARGS_POST:json.TITLE" "id:213,phase:2,pass,log"
SecRule &ARGS_GET "@eq 0" "id:214,phase:2,pass,log,setvar:'tx.get_count_name=%{MATCHED_VAR_NAME}'"
SecRule TX:get_count_name "@streq ARGS_GET" "id:215,phase:2,pass,log"
SecRule RESPONSE_HEADERS_NAMES:X-Color "@streq X-Color" "id:216,phase:3,pass,log"
SecRule &REQUEST_HEADERS:/^X-PROBE$/ "@eq 1" "id:218,phase:1,pass,log,setvar:'tx.rx_name=%{MATCHED_VAR_NAME}'"
SecRule TX:rx_name "@streq REQUEST_HEADERS:/^x-probe$/" "id:219,phase:1,pass,log"
"#,
    );
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/json")
        .unwrap();
    tx.add_request_header("X-Probe", "green").unwrap();
    tx.add_request_header("Cookie", "ThEmE=light; theme=dark")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(br#"{"Title":"Bee","TiTlE":"Orange"}"#)
        .unwrap();
    tx.process_request_body().unwrap();
    tx.add_response_header("X-Color", "green").unwrap();
    tx.add_response_header("Content-Type", "text/plain; charset=utf-8")
        .unwrap();
    tx.process_response_headers_with_status(200, "HTTP/1.1")
        .unwrap();
    assert_eq!(
        tx.matched_rules(),
        [
            // The count of ARGS_GET is taken in the phase the query string
            // arrives in.
            "200", "203", "204", "205", "206", "207", "214", "218", "219", "208", "209", "211",
            "212", "213", "215", "216"
        ]
    );
}

#[test]
fn processor_error_alias_exclusions_use_the_emitted_variable_name() {
    use zentinel_modsec::parser::{VariableName, VariableSpec};
    use zentinel_modsec::variables::{RequestData, ResponseData, TxCollection, VariableResolver};

    let mut request = RequestData::new();
    request.body_error = Some("fixture".into());
    let response = ResponseData::default();
    let tx = TxCollection::new();
    let resolver = VariableResolver::new(&request, &response, &tx, None, &[], &[]);
    for (alias, emitted, value) in [
        ("REQBODY_PROCESSOR_ERROR", "REQBODY_ERROR", "1"),
        (
            "REQBODY_PROCESSOR_ERROR_MSG",
            "REQBODY_ERROR_MSG",
            "fixture",
        ),
    ] {
        let mut spec = VariableSpec {
            name: VariableName::from_str(alias).unwrap(),
            selection: None,
            count_mode: false,
            exclusions: vec![TargetExclusion::parse(alias)],
        };
        assert_eq!(
            resolver.resolve(&spec),
            [(emitted.to_owned(), value.to_owned())]
        );
        spec.exclusions = vec![TargetExclusion::parse(emitted)];
        assert!(resolver.resolve(&spec).is_empty());
    }
}

#[test]
fn header_bucket_filter_keeps_duplicate_observed_names_and_counts() {
    let engine = coraza(
        r#"
SecRule &REQUEST_HEADERS:/^x-item$/|!ARGS:/^x-item$/ "@eq 3" "id:1,phase:1,pass"
SecRule &REQUEST_HEADERS:/^x-/|!REQUEST_HEADERS:/^x-hide$/ "@eq 3" "id:2,phase:1,pass"
SecRule REQUEST_HEADERS_NAMES:/^x-item$/ "@streq X-iTEM" "id:3,phase:1,pass"
"#,
    );
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    for name in ["x-item", "X-Hide", "X-iTEM", "x-Item"] {
        tx.add_request_header(name, "value").unwrap();
    }
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "3"]);
    assert_eq!(tx.matched_data().last().unwrap().value, "X-iTEM");
}

#[test]
fn an_xml_path_keeps_the_case_the_body_wrote_it_in() {
    let mut parser = Parser::new();
    parser
        .parse(
            r#"SecRuleEngine DetectionOnly
SecRule XML:/* "@streq tea" "id:1,phase:2,pass"
SecRule ARGS:xml.order.item "@streq tea" "id:2,phase:2,pass""#,
        )
        .unwrap();
    let options = CompileOptions {
        caseless_member_keys: true,
        ..CompileOptions::default()
    };
    let engine = ModSecurity::new(
        CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap(),
    );
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/xml")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b"<Order><Item>tea</Item></Order>")
        .unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2"]);
    let names: Vec<_> = tx
        .matched_data()
        .iter()
        .map(|data| data.variable.as_str())
        .collect();
    assert_eq!(names, ["XML:/Order/Item", "ARGS:xml.Order.Item"]);
}
