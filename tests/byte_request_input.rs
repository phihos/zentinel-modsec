//! A request line, header or form field that is not UTF-8 keeps the bytes
//! the request carried. The byte accessors return them; the text accessors
//! show a byte that is not UTF-8 as its stand-in character (U+F780 to
//! U+F7FF).

use zentinel_modsec::variables::{ByteCollection, Collection, RequestData, ResponseData};
use zentinel_modsec::ModSecurity;

/// The pairs of a collection as owned bytes.
fn pairs(collection: &impl ByteCollection) -> Vec<(Vec<u8>, Vec<u8>)> {
    collection
        .all_bytes()
        .into_iter()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

#[test]
fn a_request_target_keeps_its_bytes_and_those_its_escapes_decode_to() {
    let mut request = RequestData::new();
    request.set_uri("/before?old=1");
    request.set_uri_bytes(b"/caf\xc3\xa9/%ff?label=\xff&%FE=caf%C3%A9");
    assert_eq!(
        &*request.uri_bytes(),
        b"/caf\xc3\xa9/%ff?label=\xff&%FE=caf%C3%A9"
    );
    assert_eq!(&*request.path_bytes(), b"/caf\xc3\xa9/\xff");
    assert_eq!(&*request.query_bytes(), b"label=\xff&%FE=caf%C3%A9");
    assert_eq!(
        pairs(&request.args_get),
        [
            (b"label".to_vec(), b"\xff".to_vec()),
            (b"\xfe".to_vec(), "caf\u{e9}".as_bytes().to_vec())
        ]
    );
    // The text fields show UTF-8 as it is and any other byte as its
    // stand-in, never replaced.
    assert_eq!(
        request.uri_raw,
        "/caf\u{e9}/%ff?label=\u{f7ff}&%FE=caf%C3%A9"
    );
    assert_eq!(request.path, "/caf\u{e9}/\u{f7ff}");
    assert_eq!(request.query_string, "label=\u{f7ff}&%FE=caf%C3%A9");
    assert_eq!(request.args_get.get("label"), Some(vec!["\u{f7ff}"]));

    // Text stays text, and replaces what the bytes left.
    request.set_uri("/caf\u{e9}?q=a+b%2B");
    assert_eq!(request.path, "/caf\u{e9}");
    assert_eq!(&*request.path_bytes(), "/caf\u{e9}".as_bytes());
    assert_eq!(&*request.uri_bytes(), "/caf\u{e9}?q=a+b%2B".as_bytes());
    assert_eq!(&*request.query_bytes(), b"q=a+b%2B");
    assert_eq!(request.args_get.all(), [("q", "a b+")]);
}

#[test]
fn a_method_and_a_protocol_keep_their_bytes() {
    let mut request = RequestData::new();
    request.set_method_bytes(b"G\xffT");
    request.set_protocol_bytes(b"HTTP/\xfe");
    assert_eq!(&*request.method_bytes(), b"G\xffT");
    assert_eq!(request.method, "G\u{f7ff}T");
    assert_eq!(&*request.protocol_bytes(), b"HTTP/\xfe");
    assert_eq!(request.protocol, "HTTP/\u{f7fe}");
    request.set_method("GET");
    request.set_protocol("HTTP/1.1");
    assert_eq!(&*request.method_bytes(), b"GET");
    assert_eq!(&*request.protocol_bytes(), b"HTTP/1.1");
}

#[test]
fn a_form_body_keeps_the_bytes_of_its_fields() {
    for body in [
        &b"a=%FF&%fe=1&plain=caf%C3%A9+au+lait&bare"[..],
        b"a=\xff&\xfe=1&plain=caf\xc3\xa9 au lait&bare",
    ] {
        let mut request = RequestData::new();
        request.append_body(body);
        request.parse_form_body();
        assert_eq!(
            pairs(&request.args_post),
            [
                (b"a".to_vec(), b"\xff".to_vec()),
                (b"\xfe".to_vec(), b"1".to_vec()),
                (b"plain".to_vec(), "caf\u{e9} au lait".as_bytes().to_vec()),
                (b"bare".to_vec(), b"".to_vec()),
            ]
        );
    }
}

#[test]
fn request_headers_and_cookies_keep_their_bytes() {
    let mut request = RequestData::new();
    request.add_header_bytes(b"X-\x80", b"\xff");
    request.add_header_bytes(b"Cookie", b"a=\xfe; \xfd = b ;bare\xfc");
    request.add_header_bytes(b"Content-Type", b" multipart/form-data; boundary=\xff");
    request.add_header_bytes(b"X-Text", "caf\u{e9}".as_bytes());
    assert_eq!(
        request.headers.get_bytes(b"x-\x80").unwrap(),
        [&b"\xff"[..]]
    );
    assert_eq!(request.headers.get("x-text"), Some(vec!["caf\u{e9}"]));
    assert_eq!(
        pairs(&request.cookies),
        [
            (b"a".to_vec(), b"\xfe".to_vec()),
            (b"\xfd".to_vec(), b"b".to_vec()),
            (b"bare\xfc".to_vec(), b"".to_vec()),
        ]
    );
    assert_eq!(request.body_processor, "MULTIPART");
}

#[test]
fn response_headers_keep_their_bytes() {
    let mut response = ResponseData::new();
    response.add_header_bytes(b"Content-TYPE", b"text/plain");
    response.add_header_bytes(b"X-\x80", b"\xff");
    assert_eq!(response.content_type, "text/plain");
    assert_eq!(
        response.headers.get("content-type"),
        Some(vec!["text/plain"])
    );
    assert_eq!(
        response.headers.get_bytes(b"x-\x80").unwrap(),
        [&b"\xff"[..]]
    );
}

#[test]
fn a_transaction_takes_the_request_line_and_headers_as_bytes() {
    let engine = ModSecurity::from_string("SecRuleEngine On").unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri_bytes(b"/\xfe?x=%FF", b"P\xffST", b"HTTP/1.1")
        .unwrap();
    tx.add_request_header_bytes(b"X-\x80", b"\xff").unwrap();
    tx.add_response_header_bytes(b"X-\x81", b"\xfd").unwrap();
    let request = tx.request_data();
    assert_eq!(&*request.uri_bytes(), b"/\xfe?x=%FF");
    assert_eq!(&*request.method_bytes(), b"P\xffST");
    assert_eq!(&*request.protocol_bytes(), b"HTTP/1.1");
    assert_eq!(request.args_get.get_bytes(b"x").unwrap(), [&b"\xff"[..]]);
    assert_eq!(
        request.headers.get_bytes(b"x-\x80").unwrap(),
        [&b"\xff"[..]]
    );
    let response = tx.response_data();
    assert_eq!(
        response.headers.get_bytes(b"x-\x81").unwrap(),
        [&b"\xfd"[..]]
    );
}
