//! Transaction engine for ModSecurity rule processing.

mod body;
pub mod chain;
pub mod control;
mod diagnostics;
pub mod intervention;
mod operand_macro;
pub mod phase;
mod plan;
mod rule_edits;
pub mod ruleset;
pub mod scoring;
pub mod transaction;

pub use body::{BodyConfig, BodyLimitAction, BodyWriteResult};
pub use control::{CtlDirective, TransactionControls};
pub use diagnostics::LoadDiagnostic;
pub use intervention::{Intervention, RuleMessage};
pub use ruleset::{CompileOptions, CompiledRuleset, Rules};
pub use transaction::{SetVarChange, SetVarEffect, Transaction};

use crate::error::Result;
use std::sync::Arc;

/// Main ModSecurity engine.
pub struct ModSecurity {
    /// Compiled ruleset.
    ruleset: Arc<CompiledRuleset>,
    /// Default block status code.
    default_status: u16,
    /// Whether a JSON or XML Content-Type selects that body processor.
    autodetect_structured_bodies: bool,
}

impl ModSecurity {
    /// Create a new ModSecurity instance with the given ruleset.
    pub fn new(ruleset: CompiledRuleset) -> Self {
        Self {
            ruleset: Arc::new(ruleset),
            default_status: 403,
            autodetect_structured_bodies: true,
        }
    }

    /// Load rules from a file.
    pub fn from_file(path: &str) -> Result<Self> {
        let ruleset = CompiledRuleset::from_file(path)?;
        Ok(Self::new(ruleset))
    }

    /// Load rules from a string.
    pub fn from_string(rules: &str) -> Result<Self> {
        let ruleset = CompiledRuleset::from_string(rules)?;
        Ok(Self::new(ruleset))
    }

    /// Set the default block status code.
    pub fn set_default_status(&mut self, status: u16) {
        self.default_status = status;
    }

    /// Select the JSON and XML request body processors from the
    /// Content-Type. On by default.
    ///
    /// Turned off, a JSON or XML body is processed as such only when a rule
    /// asks for it with `ctl:requestBodyProcessor`, as in Coraza. Form and
    /// multipart bodies are recognised either way.
    pub fn set_autodetect_structured_request_bodies(&mut self, enabled: bool) {
        self.autodetect_structured_bodies = enabled;
    }

    /// Create a new transaction for processing a request.
    pub fn new_transaction(&self) -> Transaction {
        let mut tx = Transaction::new(Arc::clone(&self.ruleset), self.default_status);
        tx.autodetect_structured_bodies = self.autodetect_structured_bodies;
        tx
    }

    /// Create a new transaction identified by the embedding application's
    /// own request ID, which backs `UNIQUE_ID` in place of a generated one.
    ///
    /// Surrounding whitespace is not part of the ID, and a blank `id` leaves
    /// the generated one. See [`Transaction::set_unique_id`] for what the ID
    /// must not be.
    pub fn new_transaction_with_id(&self, id: &str) -> Transaction {
        let mut tx = self.new_transaction();
        tx.set_unique_id(id.trim());
        tx
    }

    /// Get the ruleset.
    pub fn ruleset(&self) -> &CompiledRuleset {
        &self.ruleset
    }

    /// Get the number of rules.
    pub fn rule_count(&self) -> usize {
        self.ruleset.rule_count()
    }
}

impl std::fmt::Debug for ModSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModSecurity")
            .field("rule_count", &self.ruleset.rule_count())
            .field("default_status", &self.default_status)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_modsec_from_string() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let modsec = ModSecurity::from_string(rules).unwrap();
        assert_eq!(modsec.rule_count(), 1);
    }

    #[test]
    fn test_new_transaction() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let modsec = ModSecurity::from_string(rules).unwrap();
        let _tx = modsec.new_transaction();
    }
}
