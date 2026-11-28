//! Body acquisition within the configured limits, and the order in which the
//! header and body callbacks run.

use super::{is_json_content_type, is_xml_content_type, Transaction};
use crate::engine::body::{
    append_memory, BodyLimitAction, BodyState, BodyWriteResult, RequestSpool,
};
use crate::engine::intervention::Intervention;
use crate::engine::phase::Phase;
use crate::engine::ruleset::RuleEngineMode;
use crate::error::{Error, Result};

/// The direction a body travels in.
#[derive(Clone, Copy)]
pub(super) enum BodySide {
    Request,
    Response,
}

impl BodySide {
    fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }

    fn header_phase(self) -> Phase {
        match self {
            Self::Request => Phase::RequestHeaders,
            Self::Response => Phase::ResponseHeaders,
        }
    }

    fn body_phase(self) -> Phase {
        match self {
            Self::Request => Phase::RequestBody,
            Self::Response => Phase::ResponseBody,
        }
    }

    fn state(self, tx: &Transaction) -> &BodyState {
        match self {
            Self::Request => &tx.request_body_state,
            Self::Response => &tx.response_body_state,
        }
    }

    fn state_mut(self, tx: &mut Transaction) -> &mut BodyState {
        match self {
            Self::Request => &mut tx.request_body_state,
            Self::Response => &mut tx.response_body_state,
        }
    }

    fn check_failure(self, state: &BodyState) -> Result<()> {
        match &state.failure {
            Some(message) => Err(Error::BodyCallbackFailed {
                direction: self.name(),
                message: message.clone(),
            }),
            None => Ok(()),
        }
    }

    fn data_error_mut(self, tx: &mut Transaction) -> &mut bool {
        match self {
            Self::Request => &mut tx.request.inbound_data_error,
            Self::Response => &mut tx.response.outbound_data_error,
        }
    }

    fn buffered_len(self, tx: &Transaction) -> usize {
        match self {
            Self::Request => tx.request_body_buffered_len(),
            Self::Response => tx.response_body_buffered_len(),
        }
    }

    fn truncate(self, tx: &mut Transaction, len: usize) {
        let body = match self {
            Self::Request => {
                if let Some(spool) = tx.request_spool.as_mut().filter(|_| len > 0) {
                    return spool.truncate(len);
                }
                tx.request_spool = None;
                &mut tx.request.body
            }
            Self::Response => &mut tx.response.body,
        };
        if len == 0 {
            *body = Vec::new();
        } else {
            body.truncate(len);
        }
    }
}

/// The policy in force for one direction's body.
struct BodyPolicy {
    accessible: bool,
    /// How much of the body this transaction keeps.
    limit: usize,
    /// How much of a body the configuration allows to keep.
    storage: usize,
    action: BodyLimitAction,
}

impl Transaction {
    /// Whether the callbacks follow Coraza's order: each phase runs once, a
    /// body phase only after its headers, and a body that arrives ahead of
    /// its headers is kept provisionally until the header rules have settled
    /// the policy for it.
    fn ordered_callbacks(&self) -> bool {
        self.ruleset.options().coraza_body_policy
    }

    /// Offer a chunk of the request body for inspection and learn how much
    /// of it was kept.
    ///
    /// A chunk that takes the body to `SecRequestBodyLimit` is cut there or
    /// rejected, as `SecRequestBodyLimitAction` says; a rejection is reported
    /// through [`intervention`](Self::intervention), which the caller checks
    /// before forwarding the chunk.
    pub fn write_request_body(&mut self, data: &[u8]) -> Result<BodyWriteResult> {
        self.write_body(BodySide::Request, data)
    }

    /// Offer a chunk of the response body for inspection and learn how much
    /// of it was kept. `SecResponseBodyLimit` bounds it as
    /// [`write_request_body`](Self::write_request_body) describes for the
    /// request.
    pub fn write_response_body(&mut self, data: &[u8]) -> Result<BodyWriteResult> {
        self.write_body(BodySide::Response, data)
    }

    /// Whether the request body is inspected in this transaction.
    pub fn request_body_accessible(&self) -> bool {
        self.controls
            .request_body_access_or(self.ruleset.body_config().request_access)
    }

    /// Whether the response body is inspected in this transaction.
    pub fn response_body_accessible(&self) -> bool {
        self.controls
            .response_body_access_or(self.ruleset.body_config().response_access)
    }

    /// Whether the response is of a media type whose body is inspected:
    /// one `SecResponseBodyMimeType` names, or any once a rule has set
    /// `ctl:forceResponseBodyVariable=On`. With no type configured
    /// ModSecurity inspects every response body and Coraza none.
    ///
    /// Valid once the response headers are in. A connector can skip
    /// [`write_response_body`](Self::write_response_body) for a response
    /// this says no to.
    pub fn response_body_processable(&self) -> bool {
        if self.controls.force_response_body_variable() {
            return true;
        }
        let types = &self.ruleset.body_config().response_mime_types;
        if types.is_empty() {
            return !self.ruleset.options().coraza_body_policy;
        }
        let media_type = self.response.media_type();
        types.iter().any(|allowed| allowed == media_type)
    }

    /// How many bytes of the request body are kept for inspection.
    pub fn request_body_buffered_len(&self) -> usize {
        self.request_spool
            .as_ref()
            .map_or(self.request.body.len(), |spool| spool.len())
    }

    /// How many bytes of the response body are kept for inspection.
    pub fn response_body_buffered_len(&self) -> usize {
        self.response.body.len()
    }

    /// Run the header phase of `side`, after `set_metadata` has stored what
    /// the caller knows about the message.
    pub(super) fn process_headers(
        &mut self,
        side: BodySide,
        set_metadata: impl FnOnce(&mut Self),
    ) -> Result<()> {
        let ordered = self.ordered_callbacks();
        let phase = side.header_phase();
        if ordered {
            let state = side.state(self);
            side.check_failure(state)?;
            if state.headers_processed || self.phase > phase {
                return Ok(());
            }
        }
        set_metadata(self);
        side.state_mut(self).headers_processed = true;
        self.phase = phase;
        self.run_callback(side)?;
        if ordered {
            self.finalize_pending_body(side)?;
        }
        Ok(())
    }

    /// Run the body phase of `side`.
    pub(super) fn process_body(&mut self, side: BodySide) -> Result<()> {
        let phase = side.body_phase();
        if self.ordered_callbacks() {
            let state = side.state(self);
            side.check_failure(state)?;
            if !state.headers_processed
                || state.processed
                || self.phase > phase
                || self.intervention.is_some()
            {
                return Ok(());
            }
        }
        side.state_mut(self).processed = true;
        self.phase = phase;
        match side {
            BodySide::Request if self.ordered_callbacks() => {
                self.inspect_selected_request_body()?;
            }
            BodySide::Request => {
                self.read_request_spool()?;
                self.inspect_request_body();
            }
            BodySide::Response => {
                self.response.body_withheld =
                    !(self.response_body_accessible() && self.response_body_processable());
            }
        }
        self.run_callback(side)
    }

    /// Run the body processor Coraza selects over a request body: the one a
    /// rule named, the form processor the first Content-Type named, JSON or
    /// XML by Content-Type unless that is turned off, and URLENCODED for any
    /// other body under `ctl:forceRequestBodyVariable=On`. A body without a
    /// processor is not inspected and stays where it is kept.
    fn inspect_selected_request_body(&mut self) -> Result<()> {
        if self.request_body_buffered_len() == 0
            || !self.request_body_accessible()
            || self.engine_mode() == RuleEngineMode::Off
        {
            return Ok(());
        }
        let content_type = self
            .request
            .headers
            .values("content-type")
            .first()
            .map_or("", String::as_str)
            .to_string();
        let media_type = content_type.trim_start().to_ascii_lowercase();
        let header_processor = self.request.body_processor.as_str();
        let processor = if let Some(forced) = self.forced_body_processor() {
            forced
        } else if header_processor == "MULTIPART" {
            "MULTIPART"
        } else if self.autodetect_structured_bodies && is_xml_content_type(&media_type) {
            "XML"
        } else if self.autodetect_structured_bodies && is_json_content_type(&media_type) {
            "JSON"
        } else if header_processor == "URLENCODED" || self.controls.force_request_body_variable() {
            "URLENCODED"
        } else {
            return Ok(());
        };
        self.read_request_spool()?;
        self.run_body_processor(processor, &content_type);
        // Coraza fills REQUEST_BODY from these two processors only.
        self.request.body_withheld = !matches!(processor, "URLENCODED" | "RAW");
        Ok(())
    }

    /// Bring a request body kept in a temporary file back into memory, for
    /// its processor and the rules of its phase.
    fn read_request_spool(&mut self) -> Result<()> {
        if let Some(mut spool) = self.request_spool.take() {
            match spool.read() {
                Ok(body) => self.request.body = body,
                Err(error) => {
                    self.request_body_state.failure = Some(error.to_string());
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Keep `data`, a part of the request body within `limit`, in memory up
    /// to `SecRequestBodyInMemoryLimit` and in a temporary file beyond it.
    fn append_request_body_within(&mut self, data: &[u8], limit: usize) -> Result<()> {
        if let Some(spool) = &mut self.request_spool {
            return spool.append(data).map_err(Error::BodySpoolIo);
        }
        let in_memory = self
            .ruleset
            .body_config()
            .request_in_memory_limit
            .map_or(limit, |configured| configured.min(limit));
        if self.request.body.len() + data.len() <= in_memory {
            return append_memory(&mut self.request.body, data, in_memory);
        }
        let mut spool = RequestSpool::new(&self.request.body).map_err(Error::BodySpoolIo)?;
        spool.append(data).map_err(Error::BodySpoolIo)?;
        self.request_spool = Some(Box::new(spool));
        self.request.body = Vec::new();
        Ok(())
    }

    /// Run the rules of the current phase, keeping a failure.
    fn run_callback(&mut self, side: BodySide) -> Result<()> {
        self.run_phase(self.phase).inspect_err(|error| {
            side.state_mut(self).failure = Some(error.to_string());
        })
    }

    fn body_policy(&self, side: BodySide) -> BodyPolicy {
        let config = self.ruleset.body_config();
        let (accessible, local, storage, action) = match side {
            BodySide::Request => (
                self.request_body_accessible(),
                self.controls.request_body_limit(),
                config.request_limit,
                config.request_limit_action,
            ),
            BodySide::Response => (
                self.response_body_accessible(),
                self.controls.response_body_limit(),
                config.response_limit,
                config.response_limit_action,
            ),
        };
        let mode = self.engine_mode();
        BodyPolicy {
            accessible: accessible && mode != RuleEngineMode::Off,
            limit: local.unwrap_or(storage),
            storage,
            // A rule may have switched the transaction to detection only.
            action: if mode == RuleEngineMode::DetectionOnly {
                BodyLimitAction::ProcessPartial
            } else {
                action
            },
        }
    }

    fn write_body(&mut self, side: BodySide, data: &[u8]) -> Result<BodyWriteResult> {
        let ordered = self.ordered_callbacks();
        let state = side.state(self);
        if ordered {
            side.check_failure(state)?;
        }
        let processed = ordered && (state.processed || self.phase > side.body_phase());
        let pending_headers = ordered && !state.headers_processed;
        let limit_reached = state.limit_reached;
        let mut result = BodyWriteResult {
            consumed: 0,
            limit_reached,
            pending_headers,
            inspection_complete: processed,
        };
        let policy = self.body_policy(side);
        if !policy.accessible {
            return Ok(result);
        }
        if processed && !limit_reached && !data.is_empty() {
            return Err(Error::BodyAlreadyProcessed {
                direction: side.name(),
            });
        }
        if processed || self.intervention.is_some() || limit_reached || policy.limit == 0 {
            // A limit of zero keeps nothing and is no error.
            result.limit_reached |= policy.limit == 0;
            if pending_headers && result.limit_reached && !data.is_empty() {
                side.state_mut(self).pending_discarded = true;
            }
            return Ok(result);
        }
        let current = side.buffered_len(self);
        let remaining = policy.limit.saturating_sub(current);
        // ModSecurity lets a body fill its limit exactly; for Coraza a body
        // of that size has reached it.
        result.limit_reached = if ordered {
            data.len() >= remaining
        } else {
            data.len() > remaining
        };
        let reject =
            result.limit_reached && !pending_headers && policy.action == BodyLimitAction::Reject;
        if !reject {
            let consumed = data.len().min(remaining);
            if consumed > policy.storage.saturating_sub(current) {
                if result.limit_reached {
                    *side.data_error_mut(self) = true;
                }
                return Err(Error::BodyStorageLimit {
                    direction: side.name(),
                    limit: policy.storage,
                });
            }
            let bytes = &data[..consumed];
            let capacity = policy.limit.min(policy.storage);
            match side {
                BodySide::Request => self.append_request_body_within(bytes, capacity)?,
                BodySide::Response => append_memory(&mut self.response.body, bytes, capacity)?,
            }
            result.consumed = consumed;
        }
        if result.limit_reached {
            *side.data_error_mut(self) = true;
            let state = side.state_mut(self);
            state.limit_reached = true;
            if pending_headers {
                state.pending_reject_length = Some(current);
                state.pending_discarded = result.consumed < data.len();
            } else {
                self.finish_at_limit(side, policy)?;
                result.inspection_complete = ordered && side.state(self).processed;
            }
        }
        Ok(result)
    }

    /// Act on a body that has reached its limit: reject the transaction, or
    /// inspect what was kept.
    fn finish_at_limit(&mut self, side: BodySide, policy: BodyPolicy) -> Result<()> {
        tracing::warn!(
            direction = side.name(),
            limit = policy.limit,
            action = ?policy.action,
            "body reached its configured inspection limit"
        );
        let ordered = self.ordered_callbacks();
        if policy.action == BodyLimitAction::Reject {
            if self.intervention.is_none() {
                // ModSecurity answers 403 in either direction.
                let status = match side {
                    _ if !ordered => 403,
                    BodySide::Request => 413,
                    BodySide::Response => 500,
                };
                self.intervention = Some(Intervention::deny(status, side.body_phase(), None));
            }
            Ok(())
        } else if ordered {
            // Nothing more of the body will be kept, so its phase can run.
            self.process_body(side)
        } else {
            Ok(())
        }
    }

    /// Apply the policy the header rules settled to the part of the body
    /// that arrived ahead of them.
    fn finalize_pending_body(&mut self, side: BodySide) -> Result<()> {
        let policy = self.body_policy(side);
        let length = side.buffered_len(self);
        let state = side.state_mut(self);
        let previous = state.pending_reject_length.take();
        let discarded = std::mem::take(&mut state.pending_discarded);
        if !policy.accessible || policy.limit == 0 {
            state.limit_reached = false;
            *side.data_error_mut(self) = false;
            side.truncate(self, 0);
            return Ok(());
        }
        if length < policy.limit {
            // The header rules raised the limit. What was offered and not
            // kept meanwhile cannot be had back.
            if discarded && self.intervention.is_none() {
                let state = side.state_mut(self);
                state.failure = Some(
                    "header rules raised the limit after provisional body bytes were discarded"
                        .into(),
                );
                return side.check_failure(state);
            }
            if previous.is_some() {
                side.state_mut(self).limit_reached = false;
                *side.data_error_mut(self) = false;
            }
            return Ok(());
        }
        let state = side.state_mut(self);
        state.limit_reached = true;
        *side.data_error_mut(self) = true;
        let retained = if policy.action == BodyLimitAction::Reject {
            // The chunk that reached the limit is not kept.
            previous.filter(|len| *len < policy.limit).unwrap_or(0)
        } else {
            policy.limit
        };
        side.truncate(self, retained);
        self.finish_at_limit(side, policy)
    }
}

#[cfg(test)]
mod tests {
    use crate::parser::Parser;
    use crate::{CompileOptions, CompiledRuleset, ModSecurity};

    /// Load `rules` with Coraza's body policy.
    fn coraza(rules: &str) -> ModSecurity {
        let mut parser = Parser::new();
        parser.parse(rules).unwrap();
        let options = CompileOptions {
            coraza_body_policy: true,
            ..CompileOptions::default()
        };
        ModSecurity::new(
            CompiledRuleset::compile_with_options(parser.into_directives(), options).unwrap(),
        )
    }

    #[test]
    fn spilled_and_resident_forms_publish_the_same_prefix_in_phase_two() {
        for threshold in [3, 8] {
            let engine = coraza(&format!(
                r#"
SecRequestBodyAccess On
SecRequestBodyLimit 8
SecRequestBodyInMemoryLimit {threshold}
SecRequestBodyLimitAction ProcessPartial
SecRule REQUEST_BODY "@streq x=abcdef" "id:2,phase:2,pass"
SecRule ARGS_POST:x "@streq abcdef" "id:3,phase:2,pass""#
            ));
            let mut tx = engine.new_transaction();
            tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
                .unwrap();
            tx.write_request_body(b"x=a").unwrap();
            assert!(tx.request_spool.is_none());
            tx.write_request_body(b"bc").unwrap();
            assert_eq!(tx.request_body_buffered_len(), 5);
            assert_eq!(tx.request_spool.is_some(), threshold == 3);
            if threshold == 3 {
                assert_eq!(tx.request.body.capacity(), 0);
            }
            tx.process_request_headers().unwrap();
            assert_eq!(tx.write_request_body(b"defghi").unwrap().consumed, 3);
            assert_eq!(tx.matched_rules(), ["2", "3"]);
            assert_eq!(tx.request_body_buffered_len(), 8);
        }
    }

    #[test]
    fn spooled_provisional_bytes_are_discarded_when_headers_disable_access() {
        let engine = coraza(
            r#"SecRequestBodyAccess On
SecRequestBodyInMemoryLimit 2
SecAction "id:1,phase:1,pass,ctl:requestBodyAccess=Off""#,
        );
        let mut tx = engine.new_transaction();
        tx.write_request_body(b"sample").unwrap();
        assert!(tx.request_spool.is_some());
        tx.process_request_headers().unwrap();
        assert!(tx.request_spool.is_none());
        assert_eq!(tx.request_body_buffered_len(), 0);
    }

    #[test]
    fn a_spooled_body_is_inspected_like_one_in_memory_by_default() {
        let engine = ModSecurity::from_string(
            r#"SecRequestBodyInMemoryLimit 2
SecRule REQUEST_BODY "@streq x=attack" "id:1,phase:2,pass"
SecRule ARGS_POST:x "@streq attack" "id:2,phase:2,pass""#,
        )
        .unwrap();
        let mut tx = engine.new_transaction();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
        tx.process_request_headers().unwrap();
        for chunk in [b"x=".as_slice(), b"att", b"ack"] {
            assert_eq!(tx.write_request_body(chunk).unwrap().consumed, chunk.len());
        }
        assert!(tx.request_spool.is_some() && tx.request.body.is_empty());
        assert_eq!(tx.request_body_buffered_len(), 8);
        tx.process_request_body().unwrap();
        assert_eq!(tx.matched_rules(), ["1", "2"]);
    }

    #[test]
    fn a_body_without_a_processor_stays_in_its_file_and_raw_reads_it_in_full() {
        for raw in [false, true] {
            let rule = if raw {
                r#"SecAction "id:1,phase:1,pass,ctl:requestBodyProcessor=RAW""#
            } else {
                ""
            };
            let engine = coraza(&format!(
                "SecRequestBodyAccess On\nSecRequestBodyInMemoryLimit 2\n{rule}"
            ));
            let mut tx = engine.new_transaction();
            tx.process_request_headers().unwrap();
            for chunk in [b"one".as_slice(), &[255, 0, 128], b"two"] {
                tx.write_request_body(chunk).unwrap();
            }
            tx.process_request_body().unwrap();
            assert_eq!(tx.request_body_buffered_len(), 9);
            assert_eq!(tx.request_spool.is_some(), !raw);
            assert_eq!(tx.request.body_withheld, !raw);
            assert_eq!(tx.request.body.len(), if raw { 9 } else { 0 });
        }
    }

    #[test]
    fn partial_body_reserves_only_its_bounded_prefix() {
        let engine = coraza(
            "SecRequestBodyAccess On\nSecRequestBodyLimit 4\nSecRequestBodyLimitAction ProcessPartial",
        );
        let mut tx = engine.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.write_request_body(&vec![b'x'; 65536]).unwrap().consumed,
            4
        );
        assert_eq!(tx.request.body.len(), 4);
        assert!(tx.request.body.capacity() <= 4);
        assert!(tx.request.inbound_data_error);
    }

    #[test]
    fn small_writes_grow_amortized_and_respect_a_non_power_of_two_limit() {
        let engine = coraza(
            "SecRequestBodyAccess On\nSecRequestBodyLimit 100\nSecRequestBodyLimitAction ProcessPartial",
        );
        let mut tx = engine.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let mut growths = 0;
        for _ in 0..100 {
            let previous = tx.request.body.capacity();
            assert_eq!(tx.write_request_body(b"x").unwrap().consumed, 1);
            growths += usize::from(tx.request.body.capacity() > previous);
            assert!(tx.request.body.capacity() <= 100);
        }
        assert!(growths <= 8);
        assert_eq!(tx.request_body_buffered_len(), 100);
    }

    #[test]
    fn reject_does_not_reserve_or_copy_the_over_limit_chunk() {
        let engine = coraza(
            "SecRequestBodyAccess On\nSecRequestBodyLimit 4\nSecRequestBodyLimitAction Reject",
        );
        let mut tx = engine.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.write_request_body(&vec![b'x'; 65536]).unwrap().consumed,
            0
        );
        assert_eq!(tx.request.body.capacity(), 0);
        assert_eq!(tx.intervention().unwrap().status, 413);
    }

    #[test]
    fn engine_off_never_acquires_body_bytes_even_after_the_body_callback() {
        let engine = coraza("SecRuleEngine Off\nSecRequestBodyAccess On");
        let mut tx = engine.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(tx.write_request_body(b"ignored").unwrap().consumed, 0);
        assert_eq!(tx.request.body.capacity(), 0);
        assert!(!tx.request.inbound_data_error);
    }
}
