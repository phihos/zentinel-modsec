//! The request target as Coraza reads it (`CompileOptions::coraza_rule_semantics`):
//! cut at its first `?` or `#`, and the path it is left with decoded as Go's
//! `net/url` decodes it.
use zentinel_modsec::engine::ruleset::CompileOptions;
use zentinel_modsec::parser::Parser;
use zentinel_modsec::variables::RequestData;
use zentinel_modsec::{CompiledRuleset, ModSecurity};

fn coraza(config: &str) -> ModSecurity {
    let mut parser = Parser::new();
    parser.parse(config).unwrap();
    let options = CompileOptions {
        coraza_rule_semantics: true,
        ..CompileOptions::default()
    };
    ModSecurity::new(
        CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap(),
    )
}

fn coraza_request() -> RequestData {
    let mut request = RequestData::new();
    request.coraza_request_uri = true;
    request
}

#[test]
fn both_readings_cut_the_target_before_they_decode_its_path() {
    let uri = "/a%3Fb%2Fc?arg=1#f";
    for mut request in [RequestData::new(), coraza_request()] {
        request.set_uri(uri);
        assert_eq!(request.path, "/a?b/c");
        assert_eq!(request.query_string, "arg=1");
    }
}

#[test]
fn only_coraza_keeps_a_malformed_path_and_drops_the_authority() {
    let mut request = RequestData::new();
    request.set_uri("/bad%zz%2Fpath");
    assert_eq!(request.path, "/bad%zz/path");
    request.set_uri("http://example.test/a%20b?q=1");
    assert_eq!(request.path, "http://example.test/a b");
}

#[test]
fn filename_decodes_once_after_query_split_and_preserves_raw_uri() {
    let uri = "/a%3Fb%2Fc%252F+z?arg=a%2Bb";
    let mut request = coraza_request();
    request.set_uri(uri);
    assert_eq!(request.path, "/a?b/c%2F+z");
    assert_eq!(request.uri, uri);
    assert_eq!(request.uri_raw, uri);
    assert_eq!(request.query_string, "arg=a%2Bb");
}

#[test]
fn absolute_form_and_malformed_paths_have_consistent_fallbacks() {
    let mut request = coraza_request();
    request.set_uri("http://example.test/a%20b?q=1");
    assert_eq!(request.path, "/a b");
    request.set_uri("/bad%zz%2Fpath");
    assert_eq!(request.path, "/bad%zz%2Fpath");
    request.set_uri("/bad%FF");
    // The decoded byte is kept, and shown as its stand-in, never replaced.
    assert_eq!(&*request.path_bytes(), b"/bad\xff");
    assert_eq!(request.path, "/bad\u{f7ff}");
}

#[test]
fn crs_php_uri_cases_expose_decoded_filename_and_basename() {
    let engine = coraza(
        r#"SecRuleEngine DetectionOnly
SecRule REQUEST_FILENAME "@rx (?i)\b(?:substr|eval|unpack|array_diff|pg_enter_pipeline_mode|sodium_crypto_aead_chacha20poly1305_ietf_keygen)[\s\x0b]*\(" "id:933160,phase:2,pass,t:none"
SecRule REQUEST_URI_RAW "@contains %28" "id:2,phase:2,pass"
SecRule REQUEST_BASENAME "@contains (" "id:3,phase:2,pass""#,
    );
    for uri in [
        "/post/subSTR%28%24x%29",
        "/get/eval%28gzinflate%28str_rot13%28base64_decode%28%22%22%29",
        "/get/eval%28base64_decode%28%27cGFwYWRhcHVwaSwK%27%29",
        "/post/unPACK%28%24x%29",
        "/get/array_diff%20%28",
        "/get/pg_enter_pipeline_mode%20%28",
        "/get/sodium_crypto_aead_chacha20poly1305_ietf_keygen%20%28",
    ] {
        let mut tx = engine.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        for id in ["933160", "2", "3"] {
            assert!(
                tx.matched_rules().iter().any(|actual| actual == id),
                "{uri}: missing {id}"
            );
        }
    }
}

#[test]
fn query_bytes_do_not_change_a_text_path_or_previous_query() {
    use zentinel_modsec::variables::ByteCollection;
    let mut request = coraza_request();
    request.set_uri("/before?old=1");
    let mut target = "/café?label=".as_bytes().to_vec();
    target.push(0xff);
    request.set_uri_bytes(&target);
    assert_eq!(&*request.path_bytes(), "/café".as_bytes());
    assert_eq!(&*request.uri_bytes(), target);
    assert_eq!(
        request.args_get.get_bytes(b"label").unwrap(),
        [b"\xff".as_slice()]
    );
    assert!(request.args_get.get_bytes(b"old").is_none());
    request.set_uri_bytes(b"/%ff?label=caf\xc3\xa9#fragment");
    assert_eq!(&*request.path_bytes(), b"/\xff");
    assert_eq!(&*request.query_bytes(), "label=café".as_bytes());
}

#[test]
fn basename_retains_the_decoded_path_when_it_ends_in_a_separator() {
    use zentinel_modsec::variables::Collection;

    let engine = coraza(
        r#"SecRule REQUEST_BASENAME "@rx ^.*$" "id:1,phase:1,pass,setvar:tx.base=%{MATCHED_VAR}""#,
    );
    for (uri, expected) in [
        ("/", "/"),
        ("/catalog/", "/catalog/"),
        ("/shelf/caf%C3%A9%2F?sort=name", "/shelf/café/"),
        ("/shelf%5C", "/shelf\\"),
        ("/shelf%5Cbook", "book"),
        ("/shelf/book", "book"),
        ("*", "*"),
    ] {
        let mut tx = engine.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.tx().get("base"), Some(vec![expected]), "{uri}");
    }
}

#[test]
fn target_delimiters_and_scheme_validation_precede_path_decoding() {
    let mut request = coraza_request();
    for (uri, path, query) in [
        ("x+v.2://example/a%20b#f?q", "/a b", ""),
        ("x+v.2://example?empty", "", "empty"),
        ("x+v.2://example/%2f%#f?q", "x+v.2://example/%2f%", ""),
        ("9x://example/a%2Fb?q#f", "9x://example/a/b", "q"),
        // Go's `net/url` finds no path in a target that is opaque.
        ("foo:bar://host/a%2f?q??#f", "", "q??"),
        ("/%41%42%43", "/ABC", ""),
    ] {
        request.set_uri(uri);
        assert_eq!(
            (request.path.as_str(), request.query_string.as_str()),
            (path, query)
        );
        assert_eq!(&*request.uri_bytes(), uri.as_bytes());
    }
}
