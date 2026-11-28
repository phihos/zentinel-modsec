//! Body policy compiled from the configuration.

use crate::error::{Error, Result};
pub use crate::parser::BodyLimitAction;
use std::io::{Read, Seek, SeekFrom, Write};

/// The body policy a ruleset was configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyConfig {
    /// `SecUploadDir`: where uploaded files are stored. The system's
    /// temporary directory when not set.
    pub upload_dir: Option<std::path::PathBuf>,
    /// `SecArgumentsLimit`: the most arguments one collection holds.
    pub argument_limit: usize,
    /// `SecRequestBodyJsonDepthLimit`: how deeply a JSON request body nests.
    pub request_json_depth_limit: usize,
    /// `SecResponseBodyJsonDepthLimit`: how deeply a JSON response body nests.
    pub response_json_depth_limit: usize,
    /// `SecRequestBodyAccess`: whether request bodies are inspected.
    pub request_access: bool,
    /// `SecRequestBodyInMemoryLimit`: the size above which a request body is
    /// kept in a temporary file.
    pub request_in_memory_limit: Option<usize>,
    /// `SecRequestBodyLimit`: the most request body bytes kept for inspection.
    pub request_limit: usize,
    /// `SecRequestBodyLimitAction`.
    pub request_limit_action: BodyLimitAction,
    /// `SecResponseBodyAccess`: whether response bodies are inspected.
    pub response_access: bool,
    /// `SecResponseBodyLimit`: the most response body bytes kept for inspection.
    pub response_limit: usize,
    /// `SecResponseBodyLimitAction`.
    pub response_limit_action: BodyLimitAction,
    /// `SecResponseBodyMimeType`: the response media types to inspect.
    pub response_mime_types: Vec<String>,
}

impl Default for BodyConfig {
    /// What ModSecurity v3 does with nothing configured: bodies are
    /// inspected, whatever their size.
    fn default() -> Self {
        Self {
            upload_dir: None,
            argument_limit: 1000,
            request_json_depth_limit: 1024,
            response_json_depth_limit: 1024,
            request_access: true,
            request_in_memory_limit: None,
            request_limit: usize::MAX,
            request_limit_action: BodyLimitAction::Reject,
            response_access: true,
            response_limit: usize::MAX,
            response_limit_action: BodyLimitAction::ProcessPartial,
            response_mime_types: Vec::new(),
        }
    }
}

impl BodyConfig {
    /// What Coraza does with nothing configured: no body is inspected, and
    /// one that is stays within Coraza's default limits.
    pub(crate) fn coraza() -> Self {
        Self {
            request_access: false,
            request_limit: 134_217_728,
            response_access: false,
            response_limit: 524_288,
            ..Self::default()
        }
    }

    /// Check the settings that depend on each other.
    pub(crate) fn validate(&self) -> Result<()> {
        if self
            .request_in_memory_limit
            .is_some_and(|limit| limit > self.request_limit)
        {
            return Err(Error::Config {
                message: "SecRequestBodyInMemoryLimit must not exceed SecRequestBodyLimit".into(),
            });
        }
        Ok(())
    }
}

/// What became of a chunk offered for inspection. The connector keeps and
/// forwards the chunk itself, whatever part of it was kept here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyWriteResult {
    /// How many bytes of the chunk were kept for inspection.
    pub consumed: usize,
    /// Whether the body has reached its limit, with this chunk or before.
    pub limit_reached: bool,
    /// Whether the header rules have yet to run, so that what was kept may
    /// still be dropped by the policy they select.
    pub pending_headers: bool,
    /// Whether the body's phase has run and will not run again.
    pub inspection_complete: bool,
}

/// A request body kept in a private temporary file. Only its first `len`
/// bytes count: a failed write or a body cut back after the header rules
/// can leave more than that in the file.
pub(crate) struct RequestSpool {
    file: std::fs::File,
    len: usize,
    needs_seek: bool,
}

impl RequestSpool {
    /// Start a file with what was kept in memory so far.
    pub fn new(prefix: &[u8]) -> std::io::Result<Self> {
        let mut file = tempfile::tempfile()?;
        file.write_all(prefix)?;
        Ok(Self {
            file,
            len: prefix.len(),
            needs_seek: false,
        })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            self.len = len;
            self.needs_seek = true;
        }
    }

    pub fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if self.needs_seek {
            self.file.seek(SeekFrom::Start(self.len as u64))?;
        }
        // A write that fails part-way leaves the cursor past the bytes that
        // count; the next one starts over from there.
        self.needs_seek = true;
        self.file.write_all(bytes)?;
        self.needs_seek = false;
        self.len += bytes.len();
        Ok(())
    }

    /// Read the body back into memory.
    pub fn read(&mut self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(self.len)
            .map_err(|source| Error::BodyBufferAllocation { source })?;
        bytes.resize(self.len, 0);
        self.needs_seek = true;
        self.file
            .rewind()
            .and_then(|_| self.file.read_exact(&mut bytes))
            .map_err(Error::BodySpoolIo)?;
        Ok(bytes)
    }
}

/// Append `data` to `body`, growing it geometrically but never past `limit`.
pub(crate) fn append_memory(body: &mut Vec<u8>, data: &[u8], limit: usize) -> Result<()> {
    let current = body.len();
    let required = current + data.len();
    if required > body.capacity() {
        let capacity = required.max(body.capacity().saturating_mul(2).min(limit));
        body.try_reserve_exact(capacity - current)
            .or_else(|error| {
                if capacity > required {
                    body.try_reserve_exact(data.len())
                } else {
                    Err(error)
                }
            })
            .map_err(|source| Error::BodyBufferAllocation { source })?;
    }
    body.extend_from_slice(data);
    Ok(())
}

/// How far one direction's body has come.
#[derive(Debug, Default)]
pub(crate) struct BodyState {
    /// The header phase has run.
    pub headers_processed: bool,
    /// The body phase has run.
    pub processed: bool,
    /// Why a callback failed, kept so that it is not run a second time.
    pub failure: Option<String>,
    /// The body reached its limit.
    pub limit_reached: bool,
    /// How much was kept before the chunk that reached the limit ahead of
    /// the header rules, to go back to if the limit turns out to reject.
    pub pending_reject_length: Option<usize>,
    /// Bytes were offered ahead of the header rules and not kept.
    pub pending_discarded: bool,
}

#[cfg(test)]
mod tests {
    use super::RequestSpool;

    #[test]
    fn writes_after_truncation_overwrite_the_discarded_suffix() {
        let mut spool = RequestSpool::new(b"first").unwrap();
        spool.append(b"-old").unwrap();
        spool.truncate(5);
        spool.append(b"!").unwrap();
        assert_eq!(spool.read().unwrap(), b"first!");
        spool.append(b"?").unwrap();
        assert_eq!(spool.read().unwrap(), b"first!?");
    }
}
