//! Body policy compiled from the configuration.

use crate::error::{Error, Result};
pub use crate::parser::BodyLimitAction;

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
