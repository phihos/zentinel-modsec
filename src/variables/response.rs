//! Response data for variable resolution.

use super::collection::HashMapCollection;

/// Response data container.
#[derive(Debug, Clone, Default)]
pub struct ResponseData {
    /// HTTP status code.
    pub status: u16,
    /// Response protocol.
    pub protocol: String,
    /// Response headers.
    pub headers: HashMapCollection,
    /// Response body.
    pub body: Vec<u8>,
    /// Whether the body reached the response body limit. Backs
    /// `OUTBOUND_DATA_ERROR`.
    pub outbound_data_error: bool,
    /// Whether the body is kept from `RESPONSE_BODY` and
    /// `RESPONSE_CONTENT_LENGTH`: its phase has not selected it for
    /// inspection.
    pub body_withheld: bool,
    /// Content type.
    pub content_type: String,
}

impl ResponseData {
    /// Create new response data.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the status code.
    pub fn set_status(&mut self, status: u16) {
        self.status = status;
    }

    /// Set the protocol.
    pub fn set_protocol(&mut self, protocol: &str) {
        self.protocol = protocol.to_string();
    }

    /// Add a response header.
    pub fn add_header(&mut self, name: &str, value: &str) {
        if self.headers.is_named() {
            // The collection folds the name itself and keeps it.
            self.headers.add(name.to_string(), value.to_string());
        } else {
            self.headers.add(name.to_lowercase(), value.to_string());
        }

        // Track content-type
        if name.eq_ignore_ascii_case("content-type") {
            self.content_type = value.to_string();
        }
    }

    /// Add a response header from the bytes the response carried, which
    /// need not be UTF-8. No byte is replaced: one that is not UTF-8 is kept
    /// as its stand-in character (crate::bytes).
    pub fn add_header_bytes(&mut self, name: &[u8], value: &[u8]) {
        self.add_header(
            &crate::bytes::text_cow(name),
            &crate::bytes::text_cow(value),
        );
    }

    /// Append to response body.
    pub fn append_body(&mut self, data: &[u8]) {
        self.body.extend_from_slice(data);
    }

    /// Get body as string.
    pub fn body_str(&self) -> String {
        crate::bytes::text(&self.body)
    }

    /// Get body length.
    pub fn body_length(&self) -> usize {
        self.body.len()
    }

    /// The media type of the response: its last `Content-Type` without the
    /// parameters.
    pub fn media_type(&self) -> &str {
        self.content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
    }
}
