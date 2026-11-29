//! Variable system for ModSecurity.
//!
//! This module handles variable resolution and collection management.

mod collection;
mod json;
mod key_regex;
mod multipart;
mod multipart_coraza;
mod request;
mod resolver;
mod response;
mod tx;

pub(crate) use collection::folded_key;
pub use collection::{
    ByteCollection, BytePair, Collection, HashMapCollection, MutableCollection, NamedBytes,
};
pub use key_regex::KeyRegex;
pub use multipart::MultipartFlags;
pub use request::RequestData;
pub(crate) use resolver::since_epoch;
pub use resolver::{ResolvedName, ResolvedValue, VariableResolver};
pub use response::ResponseData;
pub use tx::TxCollection;
pub(crate) use tx::CAPTURE_KEYS;
