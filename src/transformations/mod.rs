//! Transformation functions for ModSecurity.

mod coraza;
mod decode;
mod encode;
mod normalize;
mod pipeline;
mod unicode_bestfit;

pub use decode::*;
pub use encode::*;
pub use normalize::*;
pub use pipeline::TransformationPipeline;

use crate::error::{Error, Result};
use std::borrow::Cow;
use std::sync::Arc;

/// Trait for transformations.
pub trait Transformation: Send + Sync {
    /// Apply the transformation.
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str>;

    /// Apply the transformation to the bytes of a value.
    ///
    /// The one implementation of a transformation is
    /// [`transform`](Self::transform), on text in which a byte that is not
    /// UTF-8 is a stand-in character. This converts the bytes to that text,
    /// runs it, and converts the result back, so a decoder hands on the
    /// bytes it decoded and a transformation written against the text
    /// method transforms binary input unchanged.
    fn transform_bytes<'a>(&self, input: &'a [u8]) -> Result<Cow<'a, [u8]>> {
        Ok(crate::bytes::through_text(input, |text| {
            self.transform(text)
        }))
    }

    /// Whether [`transform`](Self::transform) is known, without running it,
    /// to return `input` as it is.
    ///
    /// `true` is a promise that `transform(input) == input`; the pipeline
    /// then skips the transformation. `false` promises nothing, and is the
    /// default: the transformation runs. An implementation is a cheap scan
    /// for the bytes the transformation reacts to, so that the usual value
    /// with none of them costs no allocation and no copy.
    fn leaves_unchanged(&self, _input: &str) -> bool {
        false
    }

    /// Get the transformation name.
    fn name(&self) -> &'static str;
}

/// Create a transformation from a name.
pub fn create_transformation(name: &str) -> Result<Arc<dyn Transformation>> {
    match name.to_lowercase().as_str() {
        // Decoding
        "urldecode" => Ok(Arc::new(UrlDecode)),
        "urldecodeuni" => Ok(Arc::new(UrlDecodeUni)),
        "base64decode" => Ok(Arc::new(Base64Decode)),
        "base64decodeext" => Ok(Arc::new(Base64DecodeExt)),
        "hexdecode" => Ok(Arc::new(HexDecode)),
        "htmlentitydecode" => Ok(Arc::new(HtmlEntityDecode)),
        "jsdecode" => Ok(Arc::new(JsDecode)),
        "cssdecode" => Ok(Arc::new(CssDecode)),

        // Encoding
        "base64encode" => Ok(Arc::new(Base64Encode)),
        "hexencode" => Ok(Arc::new(HexEncode)),
        "urlencode" => Ok(Arc::new(UrlEncode)),

        // Normalization
        "lowercase" => Ok(Arc::new(Lowercase)),
        "uppercase" => Ok(Arc::new(Uppercase)),
        "compresswhitespace" => Ok(Arc::new(CompressWhitespace)),
        "removewhitespace" => Ok(Arc::new(RemoveWhitespace)),
        "removenulls" => Ok(Arc::new(RemoveNulls)),
        "replacenulls" => Ok(Arc::new(ReplaceNulls)),
        "trim" => Ok(Arc::new(Trim)),
        "trimleft" => Ok(Arc::new(TrimLeft)),
        "trimright" => Ok(Arc::new(TrimRight)),
        // CRS uses the British spelling (normalise*); accept both.
        "normalizepath" | "normalisepath" => Ok(Arc::new(NormalizePath)),
        "normalizepathwin" | "normalisepathwin" => Ok(Arc::new(NormalizePathWin)),
        "removecomments" => Ok(Arc::new(RemoveComments)),
        "replacecomments" => Ok(Arc::new(ReplaceComments)),
        "cmdline" => Ok(Arc::new(CmdLine)),
        "removecommentschar" => Ok(Arc::new(RemoveCommentsChar)),

        // Hashing
        "md5" => Ok(Arc::new(Md5)),
        "sha1" => Ok(Arc::new(Sha1)),

        // Special
        "length" => Ok(Arc::new(Length)),
        "none" => Ok(Arc::new(None_)),

        // Additional CRS transformations
        "sqlhexdecode" => Ok(Arc::new(SqlHexDecode)),
        "utf8tounicode" => Ok(Arc::new(Utf8ToUnicode)),
        "escapeseqdecode" => Ok(Arc::new(EscapeSeqDecode)),
        "parityeven7bit" | "parityodd7bit" | "parityzero7bit" => {
            Ok(Arc::new(None_)) // Placeholder - pass through
        }
        "sha256" => Ok(Arc::new(Sha256)),

        _ => Err(Error::UnknownTransformation {
            name: name.to_string(),
        }),
    }
}

/// Create the transformation Coraza has under a name.
///
/// It is the one [`create_transformation`] gives, except for
///
/// - `urlDecodeUni`: a `%uHHHH` escape is one byte, the ASCII character
///   Coraza's best-fit table (code page 20127) maps the code point to, or
///   else its low byte (`%u2018` is `'`, `%u4e00` is a NUL), where the code
///   point otherwise stays the character it names;
/// - `base64Decode`: what decodes up to the first byte that is no base64
///   digit is kept, digits that do not fill a group included (`YQ` is `a`),
///   where a value that is not base64 throughout otherwise stays as it is;
/// - `base64DecodeExt`: decoding ends at the first padding character,
///   where the digits after it are otherwise decoded too;
/// - `cssDecode`: an escape is its character in UTF-8 (`\ff` is the two
///   bytes of `ÿ`, not the byte 0xFF), and U+FFFD for `\0` or a number that
///   is no character;
/// - `jsDecode`: `\uHHHH` is one byte, the low byte of the code point, and
///   so is `\u{H...}`, which is otherwise no escape;
/// - `md5`, `sha1`, `sha256`: the digest as its bytes, not written in
///   hexadecimal;
/// - `compressWhitespace`: whitespace is the ASCII whitespace, U+0085 and
///   U+00A0, and a byte 0xA0 outside a character, but no other Unicode
///   space (U+2003 stays);
/// - `normalizePath`, `normalizePathWin`: the path as Go's `filepath.Clean`
///   leaves it, with the separator the value ended in, so `/` is `//`.
///
/// Each reads the bytes of a value and gives Coraza's bytes: as text, a
/// byte that is not UTF-8 is its stand-in character, which the next
/// transformation and the operator read back as the byte.
pub fn create_coraza_transformation(name: &str) -> Result<Arc<dyn Transformation>> {
    match coraza::create(name) {
        Some(transformation) => Ok(transformation),
        None => create_transformation(name),
    }
}

/// None transformation (clears the transformation chain).
pub struct None_;

impl Transformation for None_ {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        Cow::Borrowed(input)
    }

    fn leaves_unchanged(&self, _input: &str) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        "none"
    }
}

/// Length transformation (returns the length of the input).
pub struct Length;

impl Transformation for Length {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        // The length in the request's bytes: a byte that was not UTF-8 counts
        // as one (crate::bytes)
        Cow::Owned(crate::bytes::request_bytes(input).len().to_string())
    }

    fn name(&self) -> &'static str {
        "length"
    }
}
