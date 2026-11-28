//! Operator implementations for ModSecurity.

mod byte_argument;
mod byte_regex;
mod comparison;
mod detection;
mod national_id;
mod network;
mod pattern;
mod requirements;
mod restpath;
pub(crate) use requirements::{is_dotted, is_token};
pub(crate) mod schema;
mod traits;
mod validation;

pub use byte_argument::compile_operator_bytes;
pub use byte_regex::ByteRxOperator;
pub use comparison::{BeginsWithOperator, ContainsOperator, EndsWithOperator, StreqOperator};
pub use comparison::{
    EqOperator, GeOperator, GtOperator, LeOperator, LtOperator, WholeIntegerOperator,
};
pub use detection::{
    DetectSqliOperator, DetectXssOperator, DetectXssUnreportedOperator,
    DetectXssWholeNamespaceNamesOperator,
};
pub use national_id::ValidateNidOperator;
pub use network::IpMatchOperator;
pub(crate) use pattern::{literal_braces, RegexOptions};
pub use pattern::{PmOperator, RxOperator};
pub use restpath::RestPathOperator;
pub use traits::{ByteOperatorResult, Operator, OperatorResult};
pub use validation::{ValidateUrlEncodingOperator, ValidateUtf8EncodingOperator};

use crate::error::Result;
use crate::parser::{OperatorName, OperatorSpec};
use std::path::Path;
use std::sync::Arc;

/// Type alias for a compiled operator.
pub type CompiledOperator = dyn Operator;

/// Create an operator from a name and argument string.
/// This is a convenience function for testing and benchmarking.
pub fn create_operator(name: OperatorName, argument: &str) -> Result<Arc<dyn Operator>> {
    let spec = OperatorSpec {
        negated: false,
        name,
        argument: argument.to_string(),
    };
    compile_operator(&spec)
}

/// Create a compiled operator from a specification.
pub fn compile_operator(spec: &OperatorSpec) -> Result<Arc<dyn Operator>> {
    compile_with_dataset(spec, None, RegexOptions::default())
}

/// Create a compiled operator, giving a dataset operator the records
/// declared under the name in its argument and `@rx` what `regex` selects.
pub(crate) fn compile_with_dataset(
    spec: &OperatorSpec,
    dataset: Option<&[String]>,
    regex: RegexOptions,
) -> Result<Arc<dyn Operator>> {
    let name = &spec.name;
    let argument = &spec.argument;
    match name {
        OperatorName::PmFromDataset | OperatorName::IpMatchFromDataset => {
            // A phrase dataset may be empty and then matches nothing; an
            // address dataset has to hold at least one record.
            let records = dataset
                .filter(|rows| *name == OperatorName::PmFromDataset || !rows.is_empty())
                .ok_or_else(|| crate::Error::Config {
                    message: format!("dataset {argument:?} not found"),
                })?;
            if *name == OperatorName::PmFromDataset {
                Ok(Arc::new(PmOperator::from_dataset(records)?))
            } else {
                Ok(Arc::new(IpMatchOperator::from_dataset(records)))
            }
        }
        OperatorName::Rx if regex.bytes => {
            Ok(Arc::new(ByteRxOperator::with_options(argument, regex)?))
        }
        OperatorName::Rx => Ok(Arc::new(RxOperator::with_multi_line(
            argument,
            regex.multi_line,
        )?)),
        OperatorName::Pm => Ok(Arc::new(PmOperator::new(argument)?)),
        OperatorName::PmFromFile | OperatorName::Pmf => {
            Ok(Arc::new(PmOperator::from_file(argument)?))
        }
        OperatorName::Contains => Ok(Arc::new(ContainsOperator::new(argument))),
        OperatorName::BeginsWith => Ok(Arc::new(BeginsWithOperator::new(argument))),
        OperatorName::EndsWith => Ok(Arc::new(EndsWithOperator::new(argument))),
        OperatorName::StreQ => Ok(Arc::new(StreqOperator::new(argument))),
        OperatorName::Eq => Ok(Arc::new(EqOperator::new(argument))),
        OperatorName::Gt => Ok(Arc::new(GtOperator::new(argument))),
        OperatorName::Lt => Ok(Arc::new(LtOperator::new(argument))),
        OperatorName::Ge => Ok(Arc::new(GeOperator::new(argument))),
        OperatorName::Le => Ok(Arc::new(LeOperator::new(argument))),
        OperatorName::DetectSqli => Ok(Arc::new(DetectSqliOperator)),
        OperatorName::DetectXss => Ok(Arc::new(DetectXssOperator)),
        OperatorName::ValidateUrlEncoding => Ok(Arc::new(ValidateUrlEncodingOperator)),
        OperatorName::ValidateUtf8Encoding => Ok(Arc::new(ValidateUtf8EncodingOperator)),
        OperatorName::IpMatch => Ok(Arc::new(IpMatchOperator::new(argument)?)),
        OperatorName::IpMatchFromFile | OperatorName::IpMatchF => {
            Ok(Arc::new(IpMatchOperator::from_file(argument)?))
        }
        OperatorName::ValidateNid => Ok(Arc::new(ValidateNidOperator::new(argument)?)),
        OperatorName::RestPath => Ok(Arc::new(RestPathOperator::new(argument)?)),
        OperatorName::NoMatch => Ok(Arc::new(NoMatchOperator)),
        OperatorName::UnconditionalMatch => Ok(Arc::new(UnconditionalMatchOperator)),
        OperatorName::ValidateByteRange => {
            Ok(Arc::new(ValidateByteRangeOperator::try_new(argument)?))
        }
        // Inline rules have no file, so their schemas resolve from the working
        // directory. An XML schema stays a placeholder below.
        OperatorName::ValidateSchema if schema::SchemaOperator::is_json_file(argument) => Ok(
            Arc::new(schema::SchemaOperator::load(argument, Path::new("."))?),
        ),
        // Placeholder operators - acknowledge but don't match
        OperatorName::VerifyCc | OperatorName::VerifySsn | OperatorName::VerifyCpf => {
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::ValidateHash | OperatorName::ValidateDtd | OperatorName::ValidateSchema => {
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::Rbl | OperatorName::GeoLookup | OperatorName::GsbLookup => {
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::InspectFile | OperatorName::FuzzyHash | OperatorName::Rsub => {
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::ContainsWord => Ok(Arc::new(comparison::ContainsWordOperator::new(argument))),
        OperatorName::Within => Ok(Arc::new(WithinOperator::new(argument))),
        OperatorName::StrMatch => Ok(Arc::new(ContainsOperator::new(argument))),
        OperatorName::Ne => Ok(Arc::new(NeOperator::new(argument))),
    }
}

/// Operator that never matches.
pub struct NoMatchOperator;

impl Operator for NoMatchOperator {
    fn execute(&self, _value: &str) -> OperatorResult {
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "noMatch"
    }
}

/// Operator that always matches.
pub struct UnconditionalMatchOperator;

impl Operator for UnconditionalMatchOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        OperatorResult::matched(value.to_string())
    }

    fn name(&self) -> &'static str {
        "unconditionalMatch"
    }
}

/// Validates that all bytes are within specified ranges.
pub struct ValidateByteRangeOperator {
    ranges: Vec<(u8, u8)>,
}

impl ValidateByteRangeOperator {
    /// Create a new byte range validator. An entry that is not a byte or a
    /// range of bytes is skipped.
    pub fn new(spec: &str) -> Self {
        // Parse ranges like "9,10,13,32-126"
        Self {
            ranges: spec.split(',').filter_map(Self::parse_entry).collect(),
        }
    }

    /// Create a byte range validator, rejecting an entry that is not a
    /// decimal byte or two of them separated by `-`.
    pub fn try_new(spec: &str) -> Result<Self> {
        let ranges = spec
            .split(',')
            .filter(|_| !spec.is_empty())
            .map(|part| {
                Self::parse_entry(part).ok_or_else(|| crate::Error::Config {
                    message: format!(
                        "invalid @validateByteRange entry '{}' in '{spec}': \
                         expected a decimal byte or two bytes separated by '-'",
                        part.trim()
                    ),
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self { ranges })
    }

    fn parse_entry(part: &str) -> Option<(u8, u8)> {
        let part = part.trim();
        match part.split_once('-') {
            Some((start, end)) => Some((start.parse().ok()?, end.parse().ok()?)),
            None => part.parse().ok().map(|byte| (byte, byte)),
        }
    }
}

impl Operator for ValidateByteRangeOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        // Check if all bytes are within the allowed ranges. A byte that was
        // not UTF-8 is judged as itself, not as its stand-in (crate::bytes).
        for &byte in crate::bytes::request_bytes(value).iter() {
            let valid = self
                .ranges
                .iter()
                .any(|(start, end)| byte >= *start && byte <= *end);
            if !valid {
                // Invalid byte found - this is a match (rule should trigger)
                return OperatorResult::matched(format!("invalid byte: {}", byte));
            }
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "validateByteRange"
    }
}

/// `@validateByteRange` as Coraza answers it: a match reports the value it
/// was found in, not the byte, and without an argument every value matches,
/// the empty one included.
pub struct ValidateByteRangeValueOperator {
    ranges: ValidateByteRangeOperator,
    without_argument: bool,
}

impl ValidateByteRangeValueOperator {
    /// Create the validator, rejecting an entry that is not a decimal byte
    /// or two of them separated by `-`.
    pub fn try_new(spec: &str) -> Result<Self> {
        Ok(Self {
            ranges: ValidateByteRangeOperator::try_new(spec)?,
            without_argument: spec.is_empty(),
        })
    }
}

impl Operator for ValidateByteRangeValueOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if self.without_argument || self.ranges.execute(value).matched {
            OperatorResult::matched(value.to_owned())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "validateByteRange"
    }
}

/// A dynamic `@within` whose list is already held by the transaction.
pub(crate) struct WithinWords<'a> {
    words: Vec<&'a str>,
}

impl<'a> WithinWords<'a> {
    pub(crate) fn new(words: &'a str) -> Self {
        Self {
            words: words.split_whitespace().collect(),
        }
    }
}

impl Operator for WithinWords<'_> {
    fn execute(&self, value: &str) -> OperatorResult {
        if self.words.contains(&value) {
            OperatorResult::matched(value.to_owned())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "within"
    }
}

/// Within operator - checks if value is within a list of values.
pub struct WithinOperator {
    values: Vec<String>,
}

impl WithinOperator {
    /// Create a new within operator.
    pub fn new(values: &str) -> Self {
        Self {
            values: values.split_whitespace().map(|s| s.to_string()).collect(),
        }
    }
}

impl Operator for WithinOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if self.values.iter().any(|v| v == value) {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "within"
    }
}

/// `@within` as Coraza reads it: the value matches when the argument, taken
/// as one string, contains it. An empty value is within any argument.
pub struct WithinSubstringOperator {
    haystack: String,
}

impl WithinSubstringOperator {
    /// Create the operator for an argument.
    pub fn new(argument: &str) -> Self {
        Self {
            haystack: argument.to_owned(),
        }
    }
}

impl Operator for WithinSubstringOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if self.haystack.contains(value) {
            OperatorResult::matched(value.to_owned())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "within"
    }
}

/// Not equal operator.
pub struct NeOperator {
    expected: String,
}

impl NeOperator {
    /// Create a new not-equal operator.
    pub fn new(expected: &str) -> Self {
        Self {
            expected: expected.to_string(),
        }
    }
}

impl Operator for NeOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        // Try numeric comparison first
        if let (Ok(a), Ok(b)) = (value.parse::<i64>(), self.expected.parse::<i64>()) {
            if a != b {
                return OperatorResult::matched(value.to_string());
            }
        } else if value != self.expected {
            // String comparison
            return OperatorResult::matched(value.to_string());
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "ne"
    }
}
