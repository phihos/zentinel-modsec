//! Request data for variable resolution.

use super::collection::{Collection, HashMapCollection};
use super::json::JsonNode;
use std::borrow::Cow;

/// Request data container.
#[derive(Debug, Clone, Default)]
pub struct RequestData {
    /// HTTP method.
    pub method: String,
    /// Request URI (with query string).
    pub uri: String,
    /// Raw URI.
    pub uri_raw: String,
    /// Request path (without query string).
    pub path: String,
    /// Query string.
    pub query_string: String,
    /// HTTP protocol version.
    pub protocol: String,
    /// Request headers.
    pub headers: HashMapCollection,
    /// GET arguments.
    pub args_get: HashMapCollection,
    /// The parameters of the route (`ARGS_PATH`), once there is one.
    args_path: Option<Box<HashMapCollection>>,
    /// POST arguments.
    pub args_post: HashMapCollection,
    /// Cookies.
    pub cookies: HashMapCollection,
    /// Multipart part headers (key = part name, value = full header line),
    /// populated by the multipart body processor. Mirrors ModSecurity's
    /// `MULTIPART_PART_HEADERS` collection.
    pub multipart_part_headers: HashMapCollection,
    /// Uploaded files (key = part name, value = client-supplied filename),
    /// populated by the multipart body processor. Backs `FILES`/`FILES_NAMES`.
    /// With [`Self::unkeyed_files`], every filename under the empty key.
    pub files: HashMapCollection,
    /// Size in bytes of each uploaded file (key = part name), populated by
    /// the multipart body processor. Backs `FILES_SIZES`.
    pub files_sizes: HashMapCollection,
    /// Total size in bytes of all uploaded files. Backs `FILES_COMBINED_SIZE`.
    pub files_combined_size: u64,
    /// Part name of each uploaded file under the empty key, where
    /// [`Self::unkeyed_files`] is set, and empty otherwise. Backs `FILES_NAMES`
    /// there.
    pub files_names: HashMapCollection,
    /// `files` and `files_names` hold their values under the empty key, as
    /// Coraza stores them ([`Self::parse_coraza_multipart_body`]).
    pub(crate) unkeyed_files: bool,
    /// Name of every multipart part (key = value = part name). Backs
    /// `MULTIPART_NAME`.
    pub multipart_names: HashMapCollection,
    /// Filename of every multipart part that has one (key = part name).
    /// Backs `MULTIPART_FILENAME`.
    pub multipart_filenames: HashMapCollection,
    /// What the multipart processor's strict checks found, backing the
    /// `MULTIPART_*` flag variables; `None` when it did not run.
    pub multipart: Option<super::MultipartFlags>,
    /// Identifier unique to this transaction. Backs `UNIQUE_ID`.
    pub unique_id: String,
    /// The name `MATCHED_VAR_NAME` has, with an empty `MATCHED_VAR`, while
    /// they are not those of a variable that matched: `UNKNOWN` after a
    /// match without a variable and the empty name before any match. Only
    /// with `CompileOptions::unknown_matched_var`; `None` otherwise and
    /// once a variable matched.
    pub(crate) unmatched_name: Option<&'static str>,
    /// When the transaction was created, as the time since the Unix epoch.
    /// `DURATION` counts from here.
    pub(crate) started: std::time::Duration,
    /// Name of the body processor that handled the request body
    /// (`MULTIPART`, `URLENCODED`, `JSON`, or empty when none ran). Backs
    /// `REQBODY_PROCESSOR`.
    pub body_processor: String,
    /// Whether `REQBODY_PROCESSOR` has a value, the empty one, while no
    /// processor is selected (`CompileOptions::coraza_body_policy`).
    pub unselected_body_processor_is_empty: bool,
    /// Why the body processor could not process the body, if it failed.
    ///
    /// Backs `REQBODY_ERROR` (1 when set, 0 otherwise) and
    /// `REQBODY_ERROR_MSG`. CRS rule 200002 blocks on this, which only works
    /// if a failed parse is observable: a strict parser rejecting a payload
    /// that the origin application happily accepts is a bypass when it
    /// happens quietly.
    pub body_error: Option<String>,
    /// Whether the body reached the request body limit. Backs
    /// `INBOUND_DATA_ERROR`.
    pub inbound_data_error: bool,
    /// Whether the body is kept from `REQUEST_BODY` and
    /// `REQUEST_BODY_LENGTH`: no body processor that publishes it has run.
    pub body_withheld: bool,
    /// Whether a match on a member of `ARGS` or `ARGS_NAMES` is reported
    /// under the collection the member came from (`ARGS_GET:id`).
    pub source_qualified_arguments: bool,
    /// Request body.
    pub body: Vec<u8>,
    /// Whether a parsed body is exposed as Coraza exposes it
    /// (`CompileOptions::coraza_body_variables`): an XML body is flattened
    /// into [`Self::xml`] and not into `args_post`, `REQUEST_BODY` is
    /// empty once the XML, JSON or multipart processor has read the body,
    /// and a JSON array has its length as an argument.
    pub coraza_body_variables: bool,
    /// Whether `REQUEST_URI` is the request target as Coraza normalizes it
    /// (`CompileOptions::coraza_rule_semantics`), not as it was received.
    pub coraza_request_uri: bool,
    /// The text and attributes of an XML body, named as the XML processor
    /// names them in `args_post`, when they are kept out of the arguments.
    pub xml: HashMapCollection,
    /// Client IP address.
    pub client_ip: String,
    /// Client port.
    pub client_port: u16,
    /// Server name.
    pub server_name: String,
    /// Local address the connection was accepted on. Backs `SERVER_ADDR`.
    pub server_addr: String,
    /// Server port.
    pub server_port: u16,
}

impl RequestData {
    /// Create new request data.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the URI and parse path/query string.
    ///
    /// As libmodsecurity v3's `Transaction::processURI`: `REQUEST_URI_RAW`
    /// (and `REQUEST_LINE`) keep the URI as it arrived. A fragment is dropped
    /// from everything else. `REQUEST_FILENAME` (and `REQUEST_BASENAME`) is
    /// the path before the first `?`, and `REQUEST_URI` the whole URI, both
    /// `%XX`-decoded by `uri_decode` (a `+` and an invalid escape kept);
    /// `REQUEST_URI` of an absolute-form URI starts at its path.
    /// `QUERY_STRING` stays raw; its arguments are form-decoded.
    pub fn set_uri(&mut self, uri: &str) {
        self.uri_raw = uri.to_string();
        let received = uri;
        let uri = uri.split_once('#').map_or(uri, |(before, _)| before);
        self.uri = if self.coraza_request_uri {
            // Not decoded: the target as Go's net/url writes it back
            coraza_request_uri(received).unwrap_or_else(|| received.to_string())
        } else {
            request_uri(&uri_decode(uri))
        };

        // The arguments of a target set before are not those of this one
        self.args_get.clear();
        // Both engines cut the target at its first `?` and decode the path
        // it is left with. Coraza reads that path as Go's net/url does.
        let decode_path = if self.coraza_request_uri {
            coraza_target_path
        } else {
            uri_decode
        };
        if let Some((path, query)) = uri.split_once('?') {
            self.path = decode_path(path);
            self.query_string = query.to_string();
            self.parse_query_string(&self.query_string.clone());
        } else {
            self.path = decode_path(uri);
            self.query_string.clear();
        }
    }

    /// Set the request target from the bytes the request carried, which
    /// need not be UTF-8. No byte is replaced: one that is not UTF-8 is kept
    /// as its stand-in character (crate::bytes), which the text fields show
    /// and the byte accessors read back.
    pub fn set_uri_bytes(&mut self, uri: &[u8]) {
        self.set_uri(&crate::bytes::text_cow(uri));
    }

    /// The request target as it arrived.
    pub fn uri_bytes(&self) -> Cow<'_, [u8]> {
        crate::bytes::request_bytes(&self.uri_raw)
    }

    /// The decoded path of the request target, as bytes.
    pub fn path_bytes(&self) -> Cow<'_, [u8]> {
        crate::bytes::request_bytes(&self.path)
    }

    /// The query string as it arrived.
    pub fn query_bytes(&self) -> Cow<'_, [u8]> {
        crate::bytes::request_bytes(&self.query_string)
    }

    /// Set the HTTP method from the bytes the request carried.
    pub fn set_method_bytes(&mut self, method: &[u8]) {
        self.method = crate::bytes::text(method);
    }

    /// The HTTP method as it arrived.
    pub fn method_bytes(&self) -> Cow<'_, [u8]> {
        crate::bytes::request_bytes(&self.method)
    }

    /// Set the protocol from the bytes the request carried.
    pub fn set_protocol_bytes(&mut self, protocol: &[u8]) {
        self.protocol = crate::bytes::text(protocol);
    }

    /// The protocol as it arrived.
    pub fn protocol_bytes(&self) -> Cow<'_, [u8]> {
        crate::bytes::request_bytes(&self.protocol)
    }

    /// Add a request header from the bytes the request carried, which need
    /// not be UTF-8.
    pub fn add_header_bytes(&mut self, name: &[u8], value: &[u8]) {
        self.add_header(
            &crate::bytes::text_cow(name),
            &crate::bytes::text_cow(value),
        );
    }

    /// Set the HTTP method.
    pub fn set_method(&mut self, method: &str) {
        self.method = method.to_string();
    }

    /// Set the protocol.
    pub fn set_protocol(&mut self, protocol: &str) {
        self.protocol = protocol.to_string();
    }

    /// Add a request header.
    pub fn add_header(&mut self, name: &str, value: &str) {
        let lower = name.to_lowercase();
        if lower == "cookie" {
            self.parse_cookie_header(value);
        }
        // The first Content-Type selects the form processors, so that phase 1
        // already reads the choice in REQBODY_PROCESSOR.
        if lower == "content-type" && self.headers.values("content-type").is_empty() {
            let media_type = value.trim_start().as_bytes();
            let is = |name: &str| {
                media_type
                    .get(..name.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(name.as_bytes()))
            };
            if is("application/x-www-form-urlencoded") {
                self.body_processor = "URLENCODED".to_string();
            } else if is("multipart/form-data") {
                self.body_processor = "MULTIPART".to_string();
            }
        }
        if self.headers.is_named() {
            // The collection folds the name itself and keeps it.
            self.headers.add(name.to_string(), value.to_string());
        } else {
            self.headers.add(lower, value.to_string());
        }
    }

    /// Parse a `Cookie` request header into the cookies collection.
    fn parse_cookie_header(&mut self, value: &str) {
        for pair in value.split(';') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            match pair.split_once('=') {
                Some((k, v)) => self.cookies.add(k.trim().to_string(), v.trim().to_string()),
                None => self.cookies.add(pair.to_string(), String::new()),
            }
        }
    }

    /// Append to request body.
    pub fn append_body(&mut self, data: &[u8]) {
        self.body.extend_from_slice(data);
    }

    /// Get body as string.
    pub fn body_str(&self) -> String {
        // Bytes that are not UTF-8 kept as themselves (crate::bytes)
        crate::bytes::text(&self.body)
    }

    /// Get body length.
    pub fn body_length(&self) -> usize {
        self.body.len()
    }

    /// The body `REQUEST_BODY` and `REQUEST_BODY_LENGTH` describe: the body
    /// as received, or none where Coraza's body variables are selected and a
    /// processor exposed the body through variables of its own.
    pub fn inspected_body(&self) -> &[u8] {
        let parsed = matches!(self.body_processor.as_str(), "XML" | "JSON" | "MULTIPART");
        if self.body_withheld || (self.coraza_body_variables && parsed) {
            &[]
        } else {
            &self.body
        }
    }

    /// The flattened XML body: the collection the XML processor filled, and
    /// nothing when another processor read the body, whose arguments may
    /// carry the same names.
    pub fn xml_values(&self) -> Option<&HashMapCollection> {
        if self.coraza_body_variables {
            Some(&self.xml)
        } else {
            (self.body_processor == "XML").then_some(&self.args_post)
        }
    }

    /// Parse query string into args_get.
    fn parse_query_string(&mut self, qs: &str) {
        for pair in qs.split('&') {
            if let Some(pos) = pair.find('=') {
                let key = &pair[..pos];
                let value = &pair[pos + 1..];
                // URL decode
                let key = form_decode(key);
                let value = form_decode(value);
                self.args_get.add(key, value);
            } else if !pair.is_empty() {
                let key = form_decode(pair);
                self.args_get.add(key, String::new());
            }
        }
    }

    /// Parse a `multipart/form-data` body with libmodsecurity v3's processor
    /// (`super::multipart`).
    ///
    /// Populates `args_post` from form fields, `files` and `files_sizes` from
    /// file parts, `multipart_part_headers` with every part header line keyed
    /// by the part name (ModSecurity `MULTIPART_PART_HEADERS` semantics),
    /// `multipart_names` and `multipart_filenames` with the name of every
    /// part and the filename of every file part (`MULTIPART_NAME`,
    /// `MULTIPART_FILENAME`), and
    /// `multipart` with what the strict checks found (the `MULTIPART_*`
    /// variables). An error is recorded in `body_error`, as v3 records it
    /// (`REQBODY_ERROR`); the arguments read before it are kept. Returns
    /// `false` when parsing stopped on an error.
    ///
    /// The body is split as bytes, not as text: an uploaded file is usually
    /// not valid UTF-8, and a lossy conversion would change its length,
    /// which `FILES_SIZES` and `FILES_COMBINED_SIZE` must report exactly.
    pub fn parse_multipart_body(&mut self, content_type: &str) -> bool {
        let mp = super::multipart::parse(content_type, &self.body);
        for (name, line) in mp.part_headers {
            self.multipart_part_headers.add(name, line);
        }
        for part in mp.parts {
            self.multipart_names
                .add(part.name.clone(), part.name.clone());
            match part.filename {
                Some(filename) => {
                    let size = part.value.len() as u64;
                    self.files_sizes.add(part.name.clone(), size.to_string());
                    self.files_combined_size += size;
                    self.multipart_filenames
                        .add(part.name.clone(), filename.clone());
                    self.files.add(part.name, filename);
                }
                None => self
                    .args_post
                    .add(part.name, crate::bytes::text_from_vec(part.value)),
            }
        }
        self.body_processor = "MULTIPART".to_string();
        if let Some(e) = mp.error {
            self.body_error
                .get_or_insert_with(|| format!("Multipart parsing error: {e}"));
        }
        let parsed = !mp.flags.fatal;
        self.multipart = Some(mp.flags);
        parsed
    }

    /// [`parse_multipart_body`](Self::parse_multipart_body) for a Content-Type
    /// value given as bytes. A byte that is not UTF-8 is no boundary
    /// character, as in ModSecurity.
    pub fn parse_multipart_body_bytes(&mut self, content_type: &[u8]) -> bool {
        self.parse_multipart_body(&crate::bytes::text_cow(content_type))
    }

    /// Parse a `multipart/form-data` body into what Coraza extracts from it
    /// (`super::multipart_coraza`), where that differs from ModSecurity:
    /// `files` and `files_names` hold their values under the empty key,
    /// `files_sizes` is keyed by filename, `files_combined_size` includes
    /// form fields, part header names are in canonical capitalization,
    /// parameters are read as quoted strings and RFC 2231 extended values, a
    /// part without a name is kept under the empty name and quoted-printable
    /// content is decoded.
    ///
    /// A body that is malformed or truncated is inspected as far as it can be
    /// read, and reported through `multipart` (`MULTIPART_STRICT_ERROR`,
    /// `MULTIPART_DUPLICATE_PART_HEADER`, `MULTIPART_INVALID_QUOTING`; the
    /// other flags are not set) and `body_error`. Returns `false` when the
    /// Content-Type names no usable boundary.
    pub fn parse_coraza_multipart_body(&mut self, content_type: &[u8]) -> bool {
        let parsed = super::multipart_coraza::parse(&self.body, content_type);
        self.unkeyed_files = true;
        self.multipart = Some(super::MultipartFlags {
            // The one condition this reading reports: malformed, truncated
            // or open to more than one reading
            fatal: parsed.strict,
            duplicate_part_header: parsed.duplicate,
            invalid_quoting: parsed.invalid_quoting,
            ..Default::default()
        });
        self.body_error = parsed.error;
        if !parsed.has_boundary {
            return false;
        }
        self.body_processor = "MULTIPART".to_string();
        if self.args_post.is_named() {
            self.args_post.clear();
            for (name, value) in parsed.fields.iter() {
                self.args_post.add(name.to_owned(), value.to_owned());
            }
        } else {
            self.args_post = parsed.fields;
        }
        self.files = parsed.files;
        self.files_names = parsed.file_names;
        self.files_sizes = parsed.file_sizes;
        self.files_combined_size = parsed.combined_size;
        self.multipart_part_headers = parsed.headers;
        self.multipart_names = parsed.names;
        self.multipart_filenames = parsed.filenames;
        true
    }

    /// Parse form body into args_post.
    pub fn parse_form_body(&mut self) {
        let body_str = self.body_str();
        for pair in body_str.split('&') {
            if let Some(pos) = pair.find('=') {
                let key = &pair[..pos];
                let value = &pair[pos + 1..];
                let key = form_decode(key);
                let value = form_decode(value);
                self.args_post.add(key, value);
            } else if !pair.is_empty() {
                // A parameter with no `=` is a name with an empty value, which
                // is how application frameworks parse it. Dropping it here was
                // a bypass: percent-encoding the `=` leaves a body with no
                // literal separator, so the whole body became invisible to
                // ARGS and ARGS_NAMES while the origin still saw a parameter.
                // The query-string parser has always handled this shape.
                self.args_post.add(form_decode(pair), String::new());
            }
        }
    }

    /// Parse a JSON body into `args_post`, mirroring ModSecurity's JSON
    /// request body processor.
    ///
    /// Every scalar in the document becomes one argument named by its path,
    /// prefixed with `json.` and joined with `.`, with array indices as path
    /// segments — the naming libmodsecurity uses, so CRS exclusions written as
    /// `ARGS:json.user.name` keep working:
    ///
    /// ```text
    /// {"user": {"name": "bob"}, "tags": ["a", "b"]}
    ///   -> json.user.name = bob
    ///      json.tags.0    = a
    ///      json.tags.1    = b
    /// ```
    ///
    /// Returns `Ok(())` on success, or the reason the body could not be
    /// processed. The caller must surface that reason rather than treating it
    /// as an empty body: a strict parser rejecting a payload that the origin
    /// application accepts is a bypass if it happens quietly.
    pub fn parse_json_body(&mut self) -> Result<(), String> {
        self.body_processor = "JSON".to_string();

        // A body that is empty or only whitespace has nothing to inspect, and
        // is not a parse failure. Clients legitimately send an empty body with
        // `Content-Type: application/json` on POST and DELETE; reporting that
        // as an error would make CRS rule 200002 block them.
        if self.body.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(());
        }

        let value: JsonNode = match serde_json::from_slice(&self.body) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("JSON parsing error: {e}");
                self.body_error = Some(msg.clone());
                return Err(msg);
            }
        };

        let mut path = String::from("json");
        let mut flattener = JsonFlattener {
            args: &mut self.args_post,
            count: 0,
            lengths: self.coraza_body_variables.then_some(0),
        };
        let truncated = match value {
            // Coraza reads a document that is one scalar as an array of it.
            JsonNode::Object(_) | JsonNode::Array(_) => flattener.flatten(&value, &mut path, 0),
            scalar if self.coraza_body_variables => {
                flattener.flatten(&JsonNode::Array(vec![scalar]), &mut path, 0)
            }
            scalar => flattener.flatten(&scalar, &mut path, 0),
        };

        if truncated {
            let msg = format!(
                "JSON body exceeded processing limits ({MAX_JSON_ARGS} arguments or \
                 {MAX_JSON_DEPTH} levels of nesting); only part of the body was inspected"
            );
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        Ok(())
    }

    /// The raw body, once the JSON processor has accepted all of it.
    pub fn json_body(&self) -> Option<&str> {
        if self.body_processor != "JSON" || self.body_error.is_some() {
            return None;
        }
        std::str::from_utf8(&self.body)
            .ok()
            .filter(|body| !body.trim_ascii().is_empty())
    }

    /// Parse an XML body, flattening element text and attributes into
    /// `args_post`.
    ///
    /// ModSecurity exposes XML through an XPath-selected `XML:` variable. That
    /// needs an XPath engine, which this does not have — so instead each text
    /// node and attribute becomes an argument named by its element path,
    /// prefixed `xml.`:
    ///
    /// ```text
    /// <order><item id="7">widget</item></order>
    ///   -> xml.order.item      = widget
    ///      xml.order.item.@id  = 7
    /// ```
    ///
    /// That is not ModSecurity-compatible naming, and rules written against
    /// `XML:/order/item` will not match it. It is chosen because the
    /// alternative was leaving XML bodies uninspected entirely: with this,
    /// `SecRule ARGS "@detectSQLi"` covers XML payloads the same way it covers
    /// form and JSON ones, which is what the common rulesets actually do.
    ///
    /// The whole document's text is also available as `REQUEST_BODY`.
    ///
    /// With [`Self::coraza_body_variables`] the values go to [`Self::xml`]
    /// under the same names, for `XML:` alone to read, and a namespace
    /// declaration is kept as an attribute: it cannot reach `ARGS_NAMES`
    /// from there, and `REQUEST_BODY` no longer shows it.
    pub fn parse_xml_body(&mut self) -> Result<(), String> {
        use quick_xml::events::Event;

        self.body_processor = "XML".to_string();
        let apart = self.coraza_body_variables;

        if self.body.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(());
        }

        let mut reader = quick_xml::Reader::from_reader(self.body.as_slice());
        reader.config_mut().check_end_names = true;
        // `<item/>` arrives as an opening and a closing tag, so that it is
        // closed like any other element.
        reader.config_mut().expand_empty_elements = true;

        let mut path: Vec<String> = Vec::new();
        // Text arrives in fragments, split around entity references. Buffering
        // per element and flushing on the closing tag keeps a value whole: a
        // payload written as `UNION&#32;SELECT` would otherwise be split into
        // pieces small enough for every rule to miss.
        let mut text: Vec<String> = Vec::new();
        let mut count = 0usize;
        let mut unresolved_entity: Option<String> = None;
        let mut buf = Vec::new();

        macro_rules! cap {
            ($name:expr, $value:expr) => {
                let values = if apart {
                    &mut self.xml
                } else {
                    &mut self.args_post
                };
                if push_xml_arg(&$name, $value, values, &mut count) {
                    let msg = xml_limit_message();
                    self.body_error = Some(msg.clone());
                    return Err(msg);
                }
            };
        }

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e)) => {
                    if path.len() >= MAX_XML_DEPTH {
                        let msg = format!(
                            "XML body exceeded {MAX_XML_DEPTH} levels of nesting; \
                             only part of the body was inspected"
                        );
                        self.body_error = Some(msg.clone());
                        return Err(msg);
                    }
                    path.push(decode_name(e.name().as_ref()));
                    text.push(String::new());

                    // An attribute that is not well-formed makes a document
                    // libxml2 does not read. Go's `encoding/xml`, not strict,
                    // reads more: a value of name characters without quotes,
                    // an attribute without a value, which is read as an
                    // empty one here, and an attribute twice.
                    let mut attributes = if apart {
                        e.html_attributes()
                    } else {
                        e.attributes()
                    };
                    attributes.with_checks(!apart);
                    for attr in attributes {
                        let attr = match attr {
                            Ok(attr) if lenient_value(e.attributes_raw(), &attr.value) => attr,
                            Ok(_) => {
                                let msg = "XML parsing error: an attribute value without \
                                           quotes is not a name"
                                    .to_string();
                                self.body_error = Some(msg.clone());
                                return Err(msg);
                            }
                            Err(error) => {
                                let msg = format!("XML parsing error: {error}");
                                self.body_error = Some(msg.clone());
                                return Err(msg);
                            }
                        };
                        let attr_name = decode_name(attr.key.as_ref());
                        // A namespace declaration (`xmlns`, `xmlns:p`) is
                        // document structure, not data (Namespaces in XML
                        // 1.0, section 3). Flattening it put `xmlns` into
                        // ARGS_NAMES, which CRS 941130 reads as an XSS
                        // attribute vector, blocking any namespaced document.
                        // The declaration stays visible in REQUEST_BODY.
                        if !apart && is_namespace_declaration(&attr_name) {
                            continue;
                        }
                        let value = attr
                            .decoded_and_normalized_value(
                                quick_xml::XmlVersion::Implicit1_0,
                                reader.decoder(),
                            )
                            .map(|v| v.into_owned())
                            .unwrap_or_default();
                        let name = format!("xml.{}.@{}", path.join("."), attr_name);
                        cap!(name, value);
                    }
                }
                Ok(Event::End(_)) => {
                    if let Some(collected) = text.pop() {
                        let trimmed = collected.trim();
                        if !trimmed.is_empty() && !path.is_empty() {
                            let name = format!("xml.{}", path.join("."));
                            cap!(name, trimmed.to_string());
                        }
                    }
                    path.pop();
                }
                Ok(Event::Text(e)) => {
                    if let (Some(current), Ok(t)) = (text.last_mut(), e.decode()) {
                        current.push_str(t.as_ref());
                    }
                }
                Ok(Event::CData(e)) => {
                    // CDATA is text that is deliberately not markup, and a
                    // classic place to hide a payload.
                    if let Some(current) = text.last_mut() {
                        current.push_str(&crate::bytes::text_cow(e.as_ref()));
                    }
                }
                Ok(Event::GeneralRef(e)) => {
                    let name = e.decode().map(|n| n.into_owned()).unwrap_or_default();
                    match resolve_entity(&name) {
                        Some(resolved) => {
                            if let Some(current) = text.last_mut() {
                                current.push_str(&resolved);
                            }
                        }
                        None => {
                            // A custom entity. Expanding it is how XXE and
                            // billion-laughs work, so this deliberately does
                            // not. But the origin application may expand it,
                            // and content this engine cannot see is content it
                            // cannot inspect -- so say so rather than treat
                            // the document as fully examined.
                            unresolved_entity.get_or_insert(name);
                        }
                    }
                }
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => {
                    let msg = format!("XML parsing error: {e}");
                    self.body_error = Some(msg.clone());
                    return Err(msg);
                }
            }
            buf.clear();
        }

        // Elements left open at end of input mean the document was cut short.
        // quick-xml reports EOF rather than an error for this, so a truncated
        // body would otherwise look like a complete one that simply had less
        // in it.
        if !path.is_empty() {
            let msg = format!(
                "XML body ended with {} element(s) still open; the document is truncated \
                 and was only partly inspected",
                path.len()
            );
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        if let Some(name) = unresolved_entity {
            let msg = format!(
                "XML body references the undeclared or custom entity '&{name};', which is \
                 not expanded (expanding it is how XXE and entity-expansion attacks work). \
                 Any content it carries was not inspected."
            );
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        Ok(())
    }

    /// Get all arguments (GET + POST combined, then those of the route).
    pub fn all_args(&self) -> Vec<(&str, &str)> {
        let mut all = self.args_get.all();
        all.extend(self.args_post.all());
        if let Some(path) = self.path_arguments() {
            all.extend(path.all());
        }
        all
    }

    /// The parameters of the route (`ARGS_PATH`), if it has any.
    pub fn path_arguments(&self) -> Option<&HashMapCollection> {
        self.args_path.as_deref()
    }

    /// The parameters of the route, found whatever case a rule names them
    /// in and reported as they were given.
    fn path_arguments_mut(&mut self) -> &mut HashMapCollection {
        self.args_path
            .get_or_insert_with(|| Box::new(HashMapCollection::named()))
    }

    /// Add a parameter of the route the request was matched to.
    pub fn add_path_argument(&mut self, name: &[u8], value: &[u8]) {
        self.path_arguments_mut().add_bytes(name, value);
    }

    /// Set a parameter a route template found: it replaces the first value
    /// of its name, as a second match of a route does.
    pub(crate) fn set_route_parameter(&mut self, name: &str, value: &[u8]) {
        self.path_arguments_mut()
            .replace_first_or_add(name, &crate::bytes::text_cow(value));
    }
}

/// Most arguments extracted from a single XML body.
const MAX_XML_ARGS: usize = 4096;

/// Deepest element nesting the XML processor will descend.
///
/// quick-xml is a pull parser and does not recurse, so this bounds work and
/// argument-name length rather than stack depth.
const MAX_XML_DEPTH: usize = 64;

fn xml_limit_message() -> String {
    format!(
        "XML body exceeded {MAX_XML_ARGS} extracted values; only part of the \
         body was inspected"
    )
}

/// Resolve an entity reference this engine is willing to expand.
///
/// The five predefined XML entities and numeric character references only.
/// Custom entities declared in an internal DTD subset are deliberately not
/// resolved: expanding those is precisely the mechanism behind XXE and
/// billion-laughs, and no amount of care makes expanding attacker-supplied
/// entity definitions safe.
fn resolve_entity(name: &str) -> Option<String> {
    if let Some(predefined) = quick_xml::escape::resolve_predefined_entity(name) {
        return Some(predefined.to_string());
    }
    // Numeric character references: &#65; and &#x41;.
    let digits = name.strip_prefix('#')?;
    let code = match digits.strip_prefix(['x', 'X']) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => digits.parse::<u32>().ok()?,
    };
    char::from_u32(code).map(|c| c.to_string())
}

/// Element and attribute names are ASCII in practice; a malformed name is kept
/// (its bytes that are not UTF-8 as themselves, crate::bytes) rather than
/// rejecting a document over it when the payload is elsewhere.
fn decode_name(raw: &[u8]) -> String {
    crate::bytes::text(raw)
}

/// Whether `value`, the value of an attribute among the attributes `tag` of
/// a start tag, is one the reader that takes attributes without quotes
/// accepts: in quotes, or of name characters alone, as `encoding/xml` reads
/// an HTML attribute.
fn lenient_value(tag: &[u8], value: &[u8]) -> bool {
    // Where the value begins within the tag, which it borrows from. The
    // value of an attribute that has none lies outside it.
    let start = (value.as_ptr() as usize).wrapping_sub(tag.as_ptr() as usize);
    let quote = start.checked_sub(1).and_then(|before| tag.get(before));
    quote.is_some_and(|before| matches!(before, b'"' | b'\''))
        || value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-'))
}

/// Whether an attribute's qualified name declares a namespace: `xmlns` itself
/// or an `xmlns:<prefix>`.
fn is_namespace_declaration(name: &str) -> bool {
    name == "xmlns" || name.starts_with("xmlns:")
}

/// libmodsecurity v3's `utils::uri_decode`: each `%XX` decoded to its byte,
/// anything else (a `+`, an invalid or truncated escape) kept. Decoded bytes
/// that are not UTF-8 are kept as themselves (crate::bytes).
fn uri_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    crate::bytes::text_from_vec(out)
}

/// `REQUEST_URI` from the decoded URI, as `processURI` derives it: an
/// absolute-form URI (`scheme://host/path`) starts at its path.
fn request_uri(decoded: &str) -> String {
    if decoded.is_empty() || decoded.starts_with('/') {
        return decoded.to_string();
    }
    let Some(colon) = decoded.find(':') else {
        return decoded.to_string();
    };
    let netloc = colon + 1;
    if !decoded[netloc..].starts_with("//") {
        return decoded.to_string();
    }
    match decoded[netloc + 2..].find('/') {
        Some(path) => decoded[netloc + 2 + path..].to_string(),
        None => decoded.to_string(),
    }
}

/// Decode one component of `application/x-www-form-urlencoded` input.
///
/// In that encoding `+` denotes a space -- it is what a browser emits for a
/// space in a submitted form -- so decoding only percent-escapes leaves the
/// argument holding a literal `+` where the origin application will see a
/// space. Any rule matching a payload that contains whitespace then misses,
/// which is a bypass rather than a coverage gap: the same request reaches the
/// application as spaces either way.
///
/// The `+` substitution happens *before* percent-decoding, so a plus that was
/// genuinely sent as `%2B` survives as a plus instead of becoming a space.
fn form_decode(component: &str) -> String {
    let plus_decoded: Cow<'_, str> = if component.as_bytes().contains(&b'+') {
        Cow::Owned(component.replace('+', " "))
    } else {
        Cow::Borrowed(component)
    };
    // Decoded on the request's bytes, and bytes that are not UTF-8 kept as
    // themselves (crate::bytes)
    let raw = crate::bytes::request_bytes(&plus_decoded);
    crate::bytes::text_from_vec(percent_encoding::percent_decode(&raw).collect())
}

/// Record one extracted XML value. Returns `true` once the cap is hit.
fn push_xml_arg(
    name: &str,
    value: String,
    args: &mut HashMapCollection,
    count: &mut usize,
) -> bool {
    if *count >= MAX_XML_ARGS {
        return true;
    }
    *count += 1;
    args.add(name.to_string(), value);
    false
}

/// Most arguments extracted from a single JSON body.
///
/// A hostile body can be small on the wire and still expand into an enormous
/// number of arguments — `[[[...]]]` or a long array of scalars — each of
/// which would then be run through every rule's operator. The cap bounds that
/// work; exceeding it is reported as a body-processor error rather than
/// silently truncating, since a partially inspected body is not a safe body.
const MAX_JSON_ARGS: usize = 4096;

/// Deepest JSON nesting the flattener will descend.
///
/// `serde_json` already refuses to *parse* beyond its own recursion limit;
/// this bounds the separate recursion done here.
const MAX_JSON_DEPTH: usize = 64;

/// The end of the scheme a request target starts with, if it starts with one.
fn scheme_end(input: &[u8]) -> Option<usize> {
    if !input.first().is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let colon = memchr::memchr(b':', input)?;
    (input[..colon]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b)))
    .then_some(colon)
}

/// Whether Go's `net/url` writes a path byte as it is.
fn path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&b)
}

/// The percent-decoded path of a request target without its query: the
/// path after the authority of an absolute target, and nothing for one
/// without a path. `None` for a malformed escape.
fn decoded_target_path(input: &[u8]) -> Option<Vec<u8>> {
    let path = match scheme_end(input).map(|colon| &input[colon + 1..]) {
        Some(rest) if rest.starts_with(b"//") => {
            let authority = &rest[2..];
            &authority[memchr::memchr(b'/', authority).unwrap_or(authority.len())..]
        }
        Some(rest) if rest.starts_with(b"/") => rest,
        Some(_) => &[],
        None => input,
    };
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            decoded.push(((high << 4) | low) as u8);
        } else {
            decoded.push(byte);
        }
    }
    Some(decoded)
}

/// The path of a request target without its query as Coraza decodes it:
/// the path after the authority of an absolute target, nothing for a target
/// without a path, and the target as received for a malformed escape.
fn coraza_target_path(raw_path: &str) -> String {
    match decoded_target_path(&crate::bytes::request_bytes(raw_path)) {
        Some(decoded) => crate::bytes::text_from_vec(decoded),
        None => raw_path.to_string(),
    }
}

/// `REQUEST_URI` as Coraza exposes it: the request target parsed and
/// written again by Go's `net/url`, which drops a fragment, writes the
/// scheme in lower case and, for a path it would not write as received,
/// escapes the decoded path. `None` when that is the target as received,
/// and for a target `net/url` does not parse, which Coraza keeps.
fn coraza_request_uri(raw: &str) -> Option<String> {
    // The bytes of the target: one that was not UTF-8 is escaped as itself
    let raw = crate::bytes::request_bytes(raw);
    let raw = &*raw;
    let target = &raw[..memchr::memchr(b'#', raw).unwrap_or(raw.len())];
    let raw_path = &raw[..memchr::memchr2(b'?', b'#', raw).unwrap_or(raw.len())];
    let written = |bytes: &[u8]| Some(crate::bytes::text(bytes));
    let fallback = || {
        (target.len() != raw.len())
            .then(|| written(target))
            .flatten()
    };
    let (prefix, path) = if raw_path.starts_with(b"/") {
        (&[][..], raw_path)
    } else {
        let Some(scheme_end) = scheme_end(raw_path) else {
            return fallback();
        };
        let after_scheme = &raw_path[scheme_end + 1..];
        let prefix_len = if let Some(authority) = after_scheme.strip_prefix(b"//") {
            scheme_end + 3 + memchr::memchr(b'/', authority).unwrap_or(authority.len())
        } else if after_scheme.starts_with(b"/") {
            scheme_end + 1
        } else {
            // A rootless absolute request target is opaque to net/url.
            raw_path.len()
        };
        raw_path.split_at(prefix_len)
    };
    let escape = path
        .iter()
        .any(|b| !(path_byte(*b) || b"!%'()*[]".contains(b)));
    let lower_scheme = prefix
        .split(|&b| b == b':')
        .next()
        .is_some_and(|p| p.iter().any(u8::is_ascii_uppercase));
    if !escape && !lower_scheme {
        return fallback();
    }
    let decoded = decoded_target_path(raw_path);
    let Some(decoded) = decoded.filter(|_| !target.iter().any(u8::is_ascii_control)) else {
        return fallback();
    };
    let mut out = Vec::with_capacity(target.len());
    out.extend_from_slice(prefix);
    if lower_scheme {
        let end = memchr::memchr(b':', prefix).unwrap_or(prefix.len());
        out[..end].make_ascii_lowercase();
    }
    if escape {
        const HEX: &[u8] = b"0123456789ABCDEF";
        for b in decoded {
            if path_byte(b) {
                out.push(b);
            } else {
                out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
            }
        }
    } else {
        out.extend_from_slice(path);
    }
    out.extend_from_slice(&target[raw_path.len()..]);
    written(&out)
}

/// Flattens a JSON document into arguments, naming each scalar by its path.
struct JsonFlattener<'a> {
    args: &'a mut HashMapCollection,
    /// The scalars recorded so far.
    count: usize,
    /// The array lengths recorded so far, where an array has its length as
    /// an argument under its own path, as in Coraza
    /// (`CompileOptions::coraza_body_variables`).
    lengths: Option<usize>,
}

impl JsonFlattener<'_> {
    /// Flatten `value`, found at `path`.
    ///
    /// `path` is the prefix built so far and is restored before returning,
    /// so one buffer is reused for the whole document. Returns `true` if a
    /// limit was hit and the result is therefore incomplete.
    fn flatten(&mut self, value: &JsonNode, path: &mut String, depth: usize) -> bool {
        if depth > MAX_JSON_DEPTH {
            return true;
        }

        match value {
            JsonNode::Object(entries) => {
                // Duplicate keys produce repeated entries under the same
                // argument name, so every value a client sent is inspected.
                // Keeping only one would let a parser differential hide a
                // payload.
                for (key, child) in entries {
                    let restore = path.len();
                    path.push('.');
                    path.push_str(key);
                    let truncated = self.flatten(child, path, depth + 1);
                    path.truncate(restore);
                    if truncated {
                        return true;
                    }
                }
                false
            }
            JsonNode::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    let restore = path.len();
                    path.push('.');
                    path.push_str(&index.to_string());
                    let truncated = self.flatten(child, path, depth + 1);
                    path.truncate(restore);
                    if truncated {
                        return true;
                    }
                }
                // An empty array has no length, as it has no members.
                let Some(lengths) = self.lengths.as_mut().filter(|_| !items.is_empty()) else {
                    return false;
                };
                // Nested arrays hold more lengths than scalars, so the
                // lengths have a cap of their own.
                if *lengths >= MAX_JSON_ARGS {
                    return true;
                }
                *lengths += 1;
                self.args.add(path.clone(), items.len().to_string());
                false
            }
            // Scalars are the leaves that become arguments. `null`
            // contributes an empty value rather than being skipped, so a
            // rule testing for the presence of a key still sees it.
            JsonNode::String(s) => self.push(path, s.clone()),
            JsonNode::Number(n) => self.push(path, n.clone()),
            JsonNode::Bool(b) => self.push(path, b.to_string()),
            JsonNode::Null => self.push(path, String::new()),
        }
    }

    /// Record one flattened scalar. Returns `true` once the argument cap is
    /// hit.
    fn push(&mut self, path: &str, value: String) -> bool {
        if self.count >= MAX_JSON_ARGS {
            return true;
        }
        self.count += 1;
        self.args.add(path.to_string(), value);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cookie_header() {
        let mut req = RequestData::new();
        req.add_header("Cookie", "session=abc123; theme=dark; bare");
        assert_eq!(req.cookies.get("session"), Some(vec!["abc123"]));
        assert_eq!(req.cookies.get("theme"), Some(vec!["dark"]));
        assert_eq!(req.cookies.get("bare"), Some(vec![""]));
    }

    #[test]
    fn test_parse_multipart_body_fields_and_headers() {
        let mut req = RequestData::new();
        let body = "--XyZ\r\n\
                    Content-Disposition: form-data; name=\"field1\"\r\n\
                    \r\n\
                    value1\r\n\
                    --XyZ\r\n\
                    Content-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n\
                    Content-Type: text/plain\r\n\
                    \r\n\
                    file contents\r\n\
                    --XyZ--\r\n";
        req.append_body(body.as_bytes());
        assert!(req.parse_multipart_body("multipart/form-data; boundary=XyZ"));

        // Form field lands in ARGS_POST.
        assert_eq!(req.args_post.get("field1"), Some(vec!["value1"]));
        // File part does NOT land in ARGS_POST but in FILES.
        assert_eq!(req.args_post.get("upload"), None);
        assert_eq!(req.files.get("upload"), Some(vec!["a.txt"]));

        // Every part header line is recorded under the part name.
        let field1_headers = req.multipart_part_headers.get("field1").unwrap();
        assert_eq!(
            field1_headers,
            vec!["Content-Disposition: form-data; name=\"field1\""]
        );
        let upload_headers = req.multipart_part_headers.get("upload").unwrap();
        assert!(upload_headers.contains(&"Content-Type: text/plain"));
        assert_eq!(req.body_processor, "MULTIPART");
    }

    #[test]
    fn test_parse_multipart_body_quoted_boundary_and_lf_only() {
        let mut req = RequestData::new();
        let body = "--b1\nContent-Disposition: form-data; name=\"k\"\n\nv\n--b1--\n";
        req.append_body(body.as_bytes());
        assert!(req.parse_multipart_body("multipart/form-data; boundary=\"b1\""));
        assert_eq!(req.args_post.get("k"), Some(vec!["v"]));
        let flags = req.multipart.as_ref().unwrap();
        assert!(flags.boundary_quoted && flags.lf_line && flags.strict_error());
    }

    #[test]
    fn test_parse_multipart_body_missing_boundary() {
        let mut req = RequestData::new();
        req.append_body(b"irrelevant");
        assert!(!req.parse_multipart_body("multipart/form-data"));
        assert_eq!(req.body_processor, "MULTIPART");
        assert_eq!(
            req.body_error.as_deref(),
            Some("Multipart parsing error: Multipart: Boundary not found in C-T.")
        );
        assert!(req.multipart.as_ref().is_some_and(|f| f.strict_error()));
    }
}
