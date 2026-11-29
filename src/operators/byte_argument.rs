//! Operators whose argument is bytes: a macro can expand to a captured value
//! that is not UTF-8.

use super::{compile_operator, Operator};
use crate::error::Result;
use crate::parser::{OperatorName, OperatorSpec};
use std::fmt::Write;
use std::sync::Arc;

/// Compile `spec` with `argument` in place of its own. A UTF-8 argument
/// compiles as [`compile_operator`] compiles it. In any other, a byte that
/// is not UTF-8 names that byte of a value: `@rx` reads it as a byte of its
/// pattern, and every other operator as the stand-in character such a byte
/// is in a value (crate::bytes).
pub fn compile_operator_bytes(spec: &OperatorSpec, argument: &[u8]) -> Result<Arc<dyn Operator>> {
    let argument = match std::str::from_utf8(argument) {
        Ok(text) => text.to_owned(),
        Err(_) if spec.name == OperatorName::Rx => {
            // A pattern is matched over bytes, and a literal character in it
            // is its UTF-8; an escape names one byte.
            let mut pattern = String::with_capacity(argument.len());
            for &byte in argument {
                if byte.is_ascii() {
                    pattern.push(char::from(byte));
                } else {
                    let _ = write!(pattern, "\\x{byte:02x}");
                }
            }
            pattern
        }
        Err(_) => crate::bytes::text(argument),
    };
    compile_operator(&OperatorSpec {
        name: spec.name,
        negated: spec.negated,
        argument,
    })
}
