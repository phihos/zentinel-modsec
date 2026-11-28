//! Operator trait definition.

/// Result of operator execution.
#[derive(Debug, Clone, Default)]
pub struct OperatorResult {
    /// Whether the operator matched.
    pub matched: bool,
    /// Captured groups from regex.
    pub captures: Vec<String>,
    /// The matched value.
    pub matched_value: Option<String>,
}

impl OperatorResult {
    /// Create a result indicating no match.
    pub fn no_match() -> Self {
        Self {
            matched: false,
            captures: Vec::new(),
            matched_value: None,
        }
    }

    /// Create a result indicating a match.
    pub fn matched(value: String) -> Self {
        Self {
            matched: true,
            captures: Vec::new(),
            matched_value: Some(value),
        }
    }

    /// Create a result with captures.
    pub fn matched_with_captures(value: String, captures: Vec<String>) -> Self {
        Self {
            matched: true,
            captures,
            matched_value: Some(value),
        }
    }
}

/// An operator result with its matched portion and captures as bytes.
///
/// An operator works on text in which a byte that is not UTF-8 is a stand-in
/// character; this is its result with each stand-in read back as its byte.
#[derive(Debug, Clone, Default)]
pub struct ByteOperatorResult {
    /// Whether the operator matched.
    pub matched: bool,
    /// The captured groups, as the bytes of the value.
    pub captures: Vec<Vec<u8>>,
    /// The matched portion, when the operator supplies one.
    pub matched_value: Option<Vec<u8>>,
}

impl ByteOperatorResult {
    /// A positive match with its matched portion.
    pub fn matched(value: impl Into<Vec<u8>>) -> Self {
        Self {
            matched: true,
            captures: Vec::new(),
            matched_value: Some(value.into()),
        }
    }

    /// A negative match.
    pub fn no_match() -> Self {
        Self::default()
    }

    /// The result a rule without `capture` takes: the groups left out.
    pub(crate) fn for_rule(mut self, capture: bool) -> Self {
        if !capture {
            self.captures.clear();
        }
        self
    }

    /// The result as the text interface gives it: a byte that is not UTF-8
    /// as its stand-in character.
    pub fn into_text(self) -> OperatorResult {
        OperatorResult {
            matched: self.matched,
            captures: self
                .captures
                .into_iter()
                .map(crate::bytes::text_from_vec)
                .collect(),
            matched_value: self.matched_value.map(crate::bytes::text_from_vec),
        }
    }
}

impl From<OperatorResult> for ByteOperatorResult {
    fn from(value: OperatorResult) -> Self {
        let bytes = crate::bytes::into_request_bytes;
        Self {
            matched: value.matched,
            captures: value.captures.into_iter().map(bytes).collect(),
            matched_value: value.matched_value.map(bytes),
        }
    }
}

/// Trait for all operators.
pub trait Operator: Send + Sync {
    /// Execute the operator against a value.
    fn execute(&self, value: &str) -> OperatorResult;

    /// Execute against the bytes of a value.
    ///
    /// The one implementation of an operator is [`execute`](Self::execute),
    /// on text in which a byte that is not UTF-8 is a stand-in character.
    /// This converts the bytes to that text, runs it, and converts the
    /// matched portion and captures back, so an operator written against
    /// the text method inspects binary input unchanged.
    fn execute_bytes(&self, value: &[u8]) -> crate::Result<ByteOperatorResult> {
        Ok(self.execute(&crate::bytes::text_cow(value)).into())
    }

    /// Execute against the bytes of a value within a rule that may not
    /// capture. The decision and the matched portion are those of
    /// [`execute_bytes`](Self::execute_bytes).
    fn execute_rule_bytes(
        &self,
        value: &[u8],
        _capture: bool,
    ) -> crate::Result<ByteOperatorResult> {
        self.execute_bytes(value)
    }

    /// Execute within a rule. A positive result in a negated rule is
    /// discarded, so operators can omit its match text and capture groups.
    fn execute_for_rule(&self, value: &str, _negated: bool) -> OperatorResult {
        self.execute(value)
    }

    /// Lower bounds on match length for three ASCII alphabets. The first allows
    /// letters, digits and `-./:_`, the second adds only dots to letters and digits,
    /// and the third allows only letters and digits.
    /// `usize::MAX` denotes an impossible match within that alphabet.
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        None
    }

    /// Match `value` as a route and hand each parameter the route names to
    /// `write`, with the bytes it stands for in `value`. Only `@restpath`
    /// has parameters; the engine keeps them as `ARGS_PATH`.
    fn route_parameters(&self, _value: &[u8], _write: &mut dyn FnMut(&str, &[u8])) -> bool {
        false
    }

    /// Get the operator name.
    fn name(&self) -> &'static str;

    /// Whether this operator supports capture groups.
    fn supports_capture(&self) -> bool {
        false
    }
}
