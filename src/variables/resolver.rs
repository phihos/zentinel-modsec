//! Variable resolution engine.

use super::collection::{folded_key, HashMapCollection, MemberName, ReceivedName};
use super::{RequestData, ResponseData, TxCollection};
use crate::parser::{Selection, VariableName, VariableSpec, XmlTarget};
use std::borrow::Cow;
use std::fmt;

/// The name of one resolved value, kept in parts until someone needs the text.
///
/// Most values a rule resolves never match, so their names are never read.
/// `Display` renders the same text the resolver used to build eagerly:
/// `REQUEST_URI` for a scalar, `ARGS:id` for a collection member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedName<'a> {
    collection: &'static str,
    member: Option<Member<'a>>,
    /// The collection the member came from, for a transaction that reports
    /// it in place of the one the rule named (`ARGS_GET` for `ARGS`).
    source: Option<&'static str>,
}

/// The member of a collection a value was found as.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Member<'a> {
    /// Under the key the rule wrote or the collection holds.
    Key(Cow<'a, str>),
    /// Under a key of a collection that folds its keys, having arrived
    /// under another name.
    Received(&'a ReceivedName),
}

impl Member<'_> {
    /// The key the member is found by.
    fn key(&self) -> &str {
        match self {
            Self::Key(key) => key,
            Self::Received(received) => MemberName::Received(received).key(),
        }
    }

    /// The name the member is reported under: the one it arrived under,
    /// where that is not its key.
    fn reported(&self) -> &str {
        match self {
            Self::Key(key) => key,
            Self::Received(received) => MemberName::Received(received).name(),
        }
    }
}

impl<'a> ResolvedName<'a> {
    /// The name as the rule's target gives it, which a target exclusion is
    /// compared with.
    pub(crate) fn rendered(&self) -> String {
        Self::joined(self.collection, self.member_key())
    }

    /// The name reported in match data: [`rendered`](Self::rendered), with
    /// the collection the member came from where the transaction reports
    /// that, and the name the member arrived under where its collection
    /// keeps one.
    pub(crate) fn reported(&self) -> String {
        Self::joined(
            self.source.unwrap_or(self.collection),
            self.member.as_ref().map(Member::reported),
        )
    }

    /// The member's key, which selections and exclusions compare.
    fn member_key(&self) -> Option<&str> {
        self.member.as_ref().map(Member::key)
    }

    fn joined(collection: &str, member: Option<&str>) -> String {
        let Some(member) = member else {
            return collection.to_owned();
        };
        let mut name = String::with_capacity(collection.len() + 1 + member.len());
        name.push_str(collection);
        name.push(':');
        name.push_str(member);
        name
    }

    fn scalar(name: &'static str) -> Self {
        Self {
            collection: name,
            member: None,
            source: None,
        }
    }

    fn member(collection: &'static str, member: impl Into<Cow<'a, str>>) -> Self {
        Self {
            collection,
            member: Some(Member::Key(member.into())),
            source: None,
        }
    }

    /// A member of a collection that folds its keys.
    fn named(collection: &'static str, name: MemberName<'a>) -> Self {
        Self {
            collection,
            member: Some(match name {
                MemberName::Key(key) => Member::Key(Cow::Borrowed(key)),
                MemberName::Received(received) => Member::Received(received),
            }),
            source: None,
        }
    }
}

impl fmt::Display for ResolvedName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.collection)?;
        if let Some(member) = self.member.as_ref().map(Member::reported) {
            f.write_str(":")?;
            f.write_str(member)?;
        }
        Ok(())
    }
}

/// One resolved value: its name and its text, borrowed where the request,
/// the response or TX already hold it.
pub type ResolvedValue<'a> = (ResolvedName<'a>, Cow<'a, str>);

/// Hand a scalar variable's single value to `visit`.
fn scalar<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    name: &'static str,
    value: impl Into<Cow<'s, str>>,
) {
    visit(ResolvedName::scalar(name), value.into());
}

/// The local time in a `strftime` format, as ModSecurity's `TIME` variables
/// give it: each reads the clock when a rule asks for it.
fn clock(format: &str) -> String {
    chrono::Local::now().format(format).to_string()
}

/// The time since the Unix epoch.
pub(crate) fn since_epoch() -> std::time::Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// One `MULTIPART_*` flag: absent when the multipart processor did not run.
fn multipart_flag<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    request: &RequestData,
    name: &'static str,
    get: impl Fn(&super::MultipartFlags) -> u8,
) {
    if let Some(flags) = &request.multipart {
        scalar(visit, name, get(flags).to_string());
    }
}

/// Variable resolver for transaction context.
pub struct VariableResolver<'a> {
    request: &'a RequestData,
    response: &'a ResponseData,
    tx: &'a TxCollection,
    matched_var: Option<&'a str>,
    matched_vars: &'a [(String, String)],
    /// Carried alongside the other resolver inputs for symmetry; no variable
    /// reads it yet (`TX:0`..`TX:9` are served from the TX collection).
    #[allow(dead_code)]
    captures: &'a [String],
}

impl<'a> VariableResolver<'a> {
    /// Create a new resolver.
    pub fn new(
        request: &'a RequestData,
        response: &'a ResponseData,
        tx: &'a TxCollection,
        matched_var: Option<&'a str>,
        matched_vars: &'a [(String, String)],
        captures: &'a [String],
    ) -> Self {
        Self {
            request,
            response,
            tx,
            matched_var,
            matched_vars,
            captures,
        }
    }

    /// Resolve a variable specification to owned name and value pairs.
    pub fn resolve(&self, spec: &VariableSpec) -> Vec<(String, String)> {
        self.resolve_borrowed(spec)
            .into_iter()
            .map(|(name, value)| (name.to_string(), value.into_owned()))
            .collect()
    }

    /// Resolve a variable specification to values without copying them.
    ///
    /// The values borrow from the request, the response and TX; the names
    /// borrow member keys from those and from `spec`. Nothing is formatted or
    /// cloned for a value until a caller asks for it.
    pub fn resolve_borrowed<'s>(&self, spec: &'s VariableSpec) -> Vec<ResolvedValue<'s>>
    where
        'a: 's,
    {
        let mut values = Vec::new();
        self.visit(spec, |name, value| values.push((name, value)));
        values
    }

    /// Hand every value of a variable specification to `visit`, in the order
    /// [`resolve_borrowed`](Self::resolve_borrowed) lists them, without
    /// gathering them first.
    ///
    /// Rule evaluation tests each value as it arrives, so a rule allocates
    /// nothing for the values it only looks at.
    pub fn visit<'s>(
        &self,
        spec: &'s VariableSpec,
        mut visit: impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        if spec.exclusions.is_empty() {
            self.visit_variable(spec.name, &spec.selection, &mut visit);
        } else {
            self.visit_variable(spec.name, &spec.selection, &mut |name, value| {
                let excluded = spec
                    .exclusions
                    .iter()
                    .any(|e| e.matches(name.collection, name.member_key()));
                if !excluded {
                    visit(name, value);
                }
            });
        }
    }

    /// Visit `TX:key` for a rule whose plan holds the key as `TX` stores it
    /// and its position among the shared variables (see
    /// [`TxCollection::values_at`]). Names the values as
    /// [`visit`](Self::visit) does.
    pub(crate) fn visit_tx_key<'s>(
        &self,
        key: &'s str,
        lowered: &str,
        position: Option<usize>,
        mut visit: impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        let tx: &'a TxCollection = self.tx;
        keyed(&mut visit, "TX", key, tx.values_at(lowered, position));
    }

    /// Positions refer to this ruleset's defaults. A caller can replace TX
    /// through `tx_mut`, in which case the ordinary resolver checks every key.
    /// Keep both scans out of the per-target dispatch loop.
    #[inline(never)]
    pub(crate) fn visit_tx_regex<'s>(
        &self,
        spec: &'s VariableSpec,
        pattern: &super::KeyRegex,
        positions: &[usize],
        defaults: Option<&HashMapCollection>,
        mut visit: impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        if defaults.is_some_and(|shared| self.tx.shares(shared)) {
            members(
                &mut visit,
                "TX",
                self.tx.iter_prepared_regex(pattern, positions),
            );
        } else {
            self.visit(spec, visit);
        }
    }

    /// Visit `REQUEST_HEADERS:key` for a rule whose plan holds the key as
    /// the headers store it.
    pub(crate) fn visit_header_key<'s>(
        &self,
        key: &'s str,
        lowered: &str,
        mut visit: impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        let request: &'a RequestData = self.request;
        let headers = &request.headers;
        if headers.is_named() {
            let entries = headers.named_values(&folded_key(lowered));
            named_members(&mut visit, "REQUEST_HEADERS", entries);
        } else {
            let values = headers.keyed_values(lowered);
            keyed(&mut visit, "REQUEST_HEADERS", key, values);
        }
    }

    /// Visit a variable's values by name.
    fn visit_variable<'s>(
        &self,
        name: VariableName,
        selection: &'s Option<Selection>,
        visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        let request: &'a RequestData = self.request;
        let response: &'a ResponseData = self.response;
        match name {
            // Request variables
            VariableName::RequestUri => scalar(visit, "REQUEST_URI", &request.uri),
            VariableName::RequestUriRaw => scalar(visit, "REQUEST_URI_RAW", &request.uri_raw),
            VariableName::RequestMethod => scalar(visit, "REQUEST_METHOD", &request.method),
            VariableName::RequestProtocol => scalar(visit, "REQUEST_PROTOCOL", &request.protocol),
            VariableName::QueryString => scalar(visit, "QUERY_STRING", &request.query_string),
            VariableName::RequestFilename => scalar(visit, "REQUEST_FILENAME", &request.path),
            VariableName::RequestLine => {
                // The request line as it arrived. CRS 920100 tests this with a
                // negated regex, so leaving it unresolved made that rule match
                // every request rather than none.
                let uri = if request.uri_raw.is_empty() {
                    &request.uri
                } else {
                    &request.uri_raw
                };
                scalar(
                    visit,
                    "REQUEST_LINE",
                    format!("{} {} {}", request.method, uri, request.protocol),
                )
            }
            VariableName::RequestBasename => {
                // Final path segment. ModSecurity splits on both separators, so
                // a Windows-style path does not hide the basename.
                let path = self.request.path.as_str();
                let basename = path.rsplit(['/', '\\']).next().unwrap_or("");
                // Coraza keeps the whole path of a target that ends in a
                // separator.
                let whole = basename.is_empty() && request.coraza_request_uri;
                scalar(
                    visit,
                    "REQUEST_BASENAME",
                    if whole { path } else { basename },
                )
            }
            VariableName::ArgsCombinedSize => {
                let size: usize = [&request.args_get, &request.args_post]
                    .iter()
                    .flat_map(|c| c.iter())
                    .map(|(name, value)| name.len() + value.len())
                    .sum();
                scalar(visit, "ARGS_COMBINED_SIZE", size.to_string())
            }
            // The raw body, whichever body processor ran or none, unless the
            // ruleset follows Coraza and withholds it.
            VariableName::RequestBody => scalar(
                visit,
                "REQUEST_BODY",
                crate::bytes::text(request.inspected_body()),
            ),
            VariableName::RequestBodyLength => scalar(
                visit,
                "REQUEST_BODY_LENGTH",
                request.inspected_body().len().to_string(),
            ),

            // Collections
            VariableName::Args => {
                for (collection, source) in [
                    (&request.args_get, "ARGS_GET"),
                    (&request.args_post, "ARGS_POST"),
                ] {
                    let source = request.source_qualified_arguments.then_some(source);
                    let mut visit = |mut name: ResolvedName<'s>, value| {
                        name.source = source;
                        visit(name, value)
                    };
                    visit_collection(&mut visit, collection, "ARGS", selection, false);
                }
                if let Some(path) = request.path_arguments() {
                    visit_path_arguments(visit, request, path, selection, false);
                }
            }
            VariableName::ArgsPath => {
                if let Some(path) = request.path_arguments() {
                    visit_named_collection(visit, path, "ARGS_PATH", selection);
                }
            }
            VariableName::ArgsGet => {
                visit_collection(visit, &request.args_get, "ARGS_GET", selection, false)
            }
            VariableName::ArgsPost => {
                visit_collection(visit, &request.args_post, "ARGS_POST", selection, false)
            }
            VariableName::ArgsNames => {
                for (collection, source) in [
                    (&request.args_get, "ARGS_GET_NAMES"),
                    (&request.args_post, "ARGS_POST_NAMES"),
                ] {
                    let source = request.source_qualified_arguments.then_some(source);
                    let mut visit = |mut name: ResolvedName<'s>, value| {
                        name.source = source;
                        visit(name, value)
                    };
                    visit_names(&mut visit, &[collection], "ARGS_NAMES", selection, true);
                }
                if let Some(path) = request.path_arguments() {
                    visit_path_arguments(visit, request, path, selection, true);
                }
            }
            VariableName::ArgsGetNames => visit_names(
                visit,
                &[&request.args_get],
                "ARGS_GET_NAMES",
                selection,
                true,
            ),
            VariableName::ArgsPostNames => visit_names(
                visit,
                &[&request.args_post],
                "ARGS_POST_NAMES",
                selection,
                true,
            ),
            VariableName::RequestHeaders => {
                visit_collection(visit, &request.headers, "REQUEST_HEADERS", selection, true)
            }
            VariableName::RequestHeadersNames => visit_names(
                visit,
                &[&request.headers],
                "REQUEST_HEADERS_NAMES",
                selection,
                false,
            ),
            VariableName::RequestCookies => {
                visit_collection(visit, &request.cookies, "REQUEST_COOKIES", selection, false)
            }
            VariableName::RequestCookiesNames => visit_names(
                visit,
                &[&request.cookies],
                "REQUEST_COOKIES_NAMES",
                selection,
                false,
            ),

            // Multipart body processor results
            VariableName::MultipartPartHeaders => visit_collection(
                visit,
                &request.multipart_part_headers,
                "MULTIPART_PART_HEADERS",
                selection,
                false,
            ),
            VariableName::MultipartName => visit_collection(
                visit,
                &request.multipart_names,
                "MULTIPART_NAME",
                selection,
                false,
            ),
            VariableName::MultipartFilename => visit_collection(
                visit,
                &request.multipart_filenames,
                "MULTIPART_FILENAME",
                selection,
                false,
            ),
            // Coraza stores these without a key, and names a match after the
            // collection alone.
            VariableName::Files | VariableName::FilesNames
                if request.unkeyed_files && selection.is_none() =>
            {
                let (collection, name) = if name == VariableName::Files {
                    (&request.files, "FILES")
                } else {
                    (&request.files_names, "FILES_NAMES")
                };
                for value in collection.values("") {
                    scalar(visit, name, value.as_str());
                }
            }
            VariableName::Files => {
                visit_collection(visit, &request.files, "FILES", selection, false)
            }
            VariableName::FilesNames => {
                visit_names(visit, &[&request.files], "FILES_NAMES", selection, false)
            }
            VariableName::FilesSizes => {
                visit_collection(visit, &request.files_sizes, "FILES_SIZES", selection, false)
            }
            // Always present -- "0" without uploads -- so a rule comparing the
            // total against a limit, or against 0, finds a value, as in
            // ModSecurity.
            VariableName::FilesCombinedSize => scalar(
                visit,
                "FILES_COMBINED_SIZE",
                request.files_combined_size.to_string(),
            ),
            // The multipart processor's findings (variables::multipart): 0 or
            // 1 once it ran (MULTIPART_UNMATCHED_BOUNDARY can be 2), absent
            // when it did not.
            VariableName::MultipartStrictError | VariableName::MultipartStrictCheck => {
                multipart_flag(visit, request, "MULTIPART_STRICT_ERROR", |f| {
                    f.strict_error().into()
                })
            }
            VariableName::MultipartBoundaryQuoted => {
                multipart_flag(visit, request, "MULTIPART_BOUNDARY_QUOTED", |f| {
                    f.boundary_quoted.into()
                })
            }
            VariableName::MultipartBoundaryWhitespace => {
                multipart_flag(visit, request, "MULTIPART_BOUNDARY_WHITESPACE", |f| {
                    f.boundary_whitespace.into()
                })
            }
            VariableName::MultipartDataBefore => {
                multipart_flag(visit, request, "MULTIPART_DATA_BEFORE", |f| {
                    f.data_before.into()
                })
            }
            VariableName::MultipartDataAfter => {
                multipart_flag(visit, request, "MULTIPART_DATA_AFTER", |f| {
                    f.data_after.into()
                })
            }
            VariableName::MultipartHeaderFolding => {
                multipart_flag(visit, request, "MULTIPART_HEADER_FOLDING", |f| {
                    f.header_folding.into()
                })
            }
            VariableName::MultipartInvalidHeaderFolding => {
                multipart_flag(visit, request, "MULTIPART_INVALID_HEADER_FOLDING", |f| {
                    f.invalid_header_folding.into()
                })
            }
            VariableName::MultipartLfLine => {
                multipart_flag(visit, request, "MULTIPART_LF_LINE", |f| f.lf_line.into())
            }
            VariableName::MultipartCrlfLfLines => {
                multipart_flag(visit, request, "MULTIPART_CRLF_LF_LINES", |f| {
                    (f.crlf_line && f.lf_line).into()
                })
            }
            VariableName::MultipartMissingSemicolon => {
                multipart_flag(visit, request, "MULTIPART_MISSING_SEMICOLON", |f| {
                    f.missing_semicolon.into()
                })
            }
            VariableName::MultipartDuplicatePartHeader => {
                multipart_flag(visit, request, "MULTIPART_DUPLICATE_PART_HEADER", |f| {
                    f.duplicate_part_header.into()
                })
            }
            VariableName::MultipartInvalidQuoting => {
                multipart_flag(visit, request, "MULTIPART_INVALID_QUOTING", |f| {
                    f.invalid_quoting.into()
                })
            }
            VariableName::MultipartInvalidPart => {
                multipart_flag(visit, request, "MULTIPART_INVALID_PART", |f| {
                    f.invalid_part.into()
                })
            }
            VariableName::MultipartFileLimitExceeded => {
                multipart_flag(visit, request, "MULTIPART_FILE_LIMIT_EXCEEDED", |f| {
                    f.file_limit_exceeded.into()
                })
            }
            VariableName::MultipartUnmatchedBoundary => {
                multipart_flag(visit, request, "MULTIPART_UNMATCHED_BOUNDARY", |f| {
                    f.unmatched_boundary
                })
            }
            // The clock, read when a rule asks for it, as ModSecurity does.
            VariableName::Time => scalar(visit, "TIME", clock("%H:%M:%S")),
            VariableName::TimeDay => scalar(visit, "TIME_DAY", clock("%d")),
            VariableName::TimeHour => scalar(visit, "TIME_HOUR", clock("%H")),
            VariableName::TimeMin => scalar(visit, "TIME_MIN", clock("%M")),
            VariableName::TimeSec => scalar(visit, "TIME_SEC", clock("%S")),
            VariableName::TimeWday => scalar(visit, "TIME_WDAY", clock("%u")),
            VariableName::TimeMon => scalar(visit, "TIME_MON", clock("%-m")),
            VariableName::TimeYear => scalar(visit, "TIME_YEAR", clock("%Y")),
            VariableName::TimeEpoch => {
                scalar(visit, "TIME_EPOCH", since_epoch().as_secs().to_string())
            }
            VariableName::Duration => {
                let elapsed = since_epoch().saturating_sub(request.started);
                scalar(visit, "DURATION", format!("{:.6}", elapsed.as_secs_f64()))
            }
            // Absent while empty, like the default arm.
            VariableName::UniqueId if !request.unique_id.is_empty() => {
                scalar(visit, "UNIQUE_ID", &request.unique_id)
            }
            VariableName::ReqBodyProcessor
                if !request.body_processor.is_empty()
                    || request.unselected_body_processor_is_empty =>
            {
                scalar(visit, "REQBODY_PROCESSOR", &request.body_processor)
            }

            // A body the processor could not handle. These resolved to nothing
            // before, so CRS rule 200002 (`SecRule REQBODY_ERROR "!@eq 0"`)
            // could never fire and a rejected body passed unexamined and
            // unreported.
            //
            // REQBODY_ERROR always has a value -- "0" when the body processed
            // cleanly -- because a rule comparing it against 0 must be able to
            // find it. REQBODY_ERROR_MSG is absent unless there is a message,
            // matching ModSecurity.
            VariableName::InboundDataError => scalar(
                visit,
                "INBOUND_DATA_ERROR",
                if request.inbound_data_error { "1" } else { "0" },
            ),
            VariableName::OutboundDataError => scalar(
                visit,
                "OUTBOUND_DATA_ERROR",
                if response.outbound_data_error {
                    "1"
                } else {
                    "0"
                },
            ),
            VariableName::ReqBodyError | VariableName::ReqBodyProcessorError => {
                let flag = if request.body_error.is_some() {
                    "1"
                } else {
                    "0"
                };
                scalar(visit, "REQBODY_ERROR", flag)
            }
            VariableName::ReqBodyErrorMsg | VariableName::ReqBodyProcessorErrorMsg => {
                if let Some(msg) = &request.body_error {
                    scalar(visit, "REQBODY_ERROR_MSG", msg)
                }
            }

            // Response variables
            VariableName::ResponseStatus => {
                scalar(visit, "RESPONSE_STATUS", response.status.to_string())
            }
            VariableName::ResponseProtocol => {
                scalar(visit, "RESPONSE_PROTOCOL", &response.protocol)
            }
            VariableName::ResponseBody if response.body_withheld => {
                scalar(visit, "RESPONSE_BODY", "")
            }
            VariableName::ResponseBody => scalar(visit, "RESPONSE_BODY", response.body_str()),
            VariableName::ResponseContentLength if response.body_withheld => {
                scalar(visit, "RESPONSE_CONTENT_LENGTH", "")
            }
            VariableName::ResponseContentLength => scalar(
                visit,
                "RESPONSE_CONTENT_LENGTH",
                response.body_length().to_string(),
            ),
            VariableName::ResponseContentType => {
                scalar(visit, "RESPONSE_CONTENT_TYPE", &response.content_type)
            }
            VariableName::ResponseHeaders => visit_collection(
                visit,
                &response.headers,
                "RESPONSE_HEADERS",
                selection,
                true,
            ),
            VariableName::ResponseHeadersNames => visit_names(
                visit,
                &[&response.headers],
                "RESPONSE_HEADERS_NAMES",
                selection,
                false,
            ),

            // TX collection
            VariableName::Xml => self.visit_xml(selection, visit),

            VariableName::Tx => {
                let tx: &'a TxCollection = self.tx;
                match selection {
                    Some(Selection::Key(key)) => keyed(visit, "TX", key, tx.values(key)),
                    Some(Selection::Regex(pattern)) => members(visit, "TX", tx.iter_regex(pattern)),
                    None => members(visit, "TX", tx.iter()),
                }
            }

            // Client/Server info
            VariableName::RemoteAddr => scalar(visit, "REMOTE_ADDR", &request.client_ip),
            VariableName::RemotePort => {
                scalar(visit, "REMOTE_PORT", request.client_port.to_string())
            }
            VariableName::ServerName => scalar(visit, "SERVER_NAME", &request.server_name),
            VariableName::ServerAddr => scalar(visit, "SERVER_ADDR", &request.server_addr),
            VariableName::ServerPort => {
                scalar(visit, "SERVER_PORT", request.server_port.to_string())
            }

            // Matched variables
            VariableName::MatchedVar => {
                if request.unmatched_name.is_some() {
                    scalar(visit, "MATCHED_VAR", "")
                } else if let Some(v) = self.matched_var {
                    scalar(visit, "MATCHED_VAR", v)
                }
            }
            VariableName::MatchedVars => {
                let matched_vars: &'a [(String, String)] = self.matched_vars;
                members(
                    visit,
                    "MATCHED_VARS",
                    matched_vars.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                );
            }
            VariableName::MatchedVarName => {
                if let Some(name) = request.unmatched_name {
                    scalar(visit, "MATCHED_VAR_NAME", name)
                } else if let Some((name, _)) = self.matched_vars.last() {
                    scalar(visit, "MATCHED_VAR_NAME", name)
                }
            }
            VariableName::MatchedVarsNames => {
                let matched_vars: &'a [(String, String)] = self.matched_vars;
                members(
                    visit,
                    "MATCHED_VARS_NAMES",
                    matched_vars.iter().map(|(k, _)| (k.as_str(), k.as_str())),
                );
            }

            // Default - empty
            _ => {}
        }
    }

    /// Visit an `XML:` target against the flattened XML body.
    ///
    /// The XML body processor flattens element text to `xml.<path>` and
    /// attributes to `xml.<path>.@<name>` in `ARGS`. `XML:/*` and `XML://@*`
    /// are exactly those two sets, so they are answered from the flattening
    /// rather than by evaluating XPath.
    ///
    /// Values are reported under their XPath-style name -- `xml.order.item.@id`
    /// is reported as `XML:/order/item/@id` -- so `%{MATCHED_VAR_NAME}` in a
    /// rule's `logdata` names the node the way the rule addressed it.
    fn visit_xml<'s>(
        &self,
        selection: &Option<Selection>,
        visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        let Some(target) = XmlTarget::from_selection(selection.as_ref()) else {
            // An XPath expression this engine cannot express. Reported when the
            // rules load, so there is nothing to say per request.
            return;
        };

        let request: &'a RequestData = self.request;
        let Some(values) = request.xml_values() else {
            return;
        };
        // The path as the body wrote it, not the key it is folded to.
        for (name, value) in values.named_entries() {
            let Some(path) = name.name().strip_prefix("xml.") else {
                continue;
            };
            // An XML element name cannot begin with `@`, so `.@` only ever
            // marks the attribute segment this processor appends.
            let is_attribute = path.contains(".@");
            let wanted = match target {
                XmlTarget::Elements => !is_attribute,
                XmlTarget::Attributes => is_attribute,
                XmlTarget::All => true,
            };
            if wanted {
                visit(
                    ResolvedName::member("XML", format!("/{}", path.replace('.', "/"))),
                    Cow::Borrowed(value),
                );
            }
        }
    }
}

/// Visit the parameters of the route as `ARGS` reads them, or their names
/// as `ARGS_NAMES` does, reported under `ARGS_PATH` where the transaction
/// qualifies argument names by source.
#[cold]
#[inline(never)]
fn visit_path_arguments<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    request: &RequestData,
    path: &'s HashMapCollection,
    selection: &'s Option<Selection>,
    names: bool,
) {
    let source = request.source_qualified_arguments.then_some("ARGS_PATH");
    let mut visit = |mut name: ResolvedName<'s>, value| {
        name.source = source;
        visit(name, value)
    };
    if names {
        visit_received_names(&mut visit, path, "ARGS_NAMES", selection, true);
    } else {
        visit_named_collection(&mut visit, path, "ARGS", selection);
    }
}

/// Visit a collection's selected values, straight from the collection.
/// `lowercase_key` looks a key selection up case-insensitively (HTTP headers).
fn visit_collection<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    collection: &'s HashMapCollection,
    prefix: &'static str,
    selection: &'s Option<Selection>,
    lowercase_key: bool,
) {
    if collection.is_named() {
        return visit_named_collection(visit, collection, prefix, selection);
    }
    match selection {
        Some(Selection::Key(key)) => {
            let lookup = if lowercase_key && key.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(key.to_ascii_lowercase())
            } else {
                Cow::Borrowed(key.as_str())
            };
            keyed(visit, prefix, key, collection.keyed_values(&lookup));
        }
        Some(Selection::Regex(pattern)) => members(visit, prefix, collection.iter_regex(pattern)),
        None => members(visit, prefix, collection.iter()),
    }
}

/// [`visit_collection`] for a collection that folds its keys: each value
/// is named as it arrived.
#[cold]
#[inline(never)]
fn visit_named_collection<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    collection: &'s HashMapCollection,
    prefix: &'static str,
    selection: &'s Option<Selection>,
) {
    match selection {
        Some(Selection::Key(key)) => {
            named_members(visit, prefix, collection.named_values(&folded_key(key)))
        }
        Some(Selection::Regex(pattern)) => {
            named_members(visit, prefix, collection.named_entries_regex(pattern))
        }
        None => named_members(visit, prefix, collection.named_entries()),
    }
}

/// Visit a `*_NAMES` collection: the values are the keys of the backing
/// collection(s), one entry per stored value (duplicates preserved,
/// matching ModSecurity).
///
/// In a collection that folds its keys the values are the names as they
/// arrived, and a key selects the names stored under it: under the key as
/// written with `exact_key`, as Coraza reads the names of arguments, under
/// the key folded otherwise.
fn visit_names<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    collections: &[&'s HashMapCollection],
    prefix: &'static str,
    selection: &Option<Selection>,
    exact_key: bool,
) {
    for collection in collections {
        if collection.is_named() {
            visit_received_names(visit, collection, prefix, selection, exact_key);
            continue;
        }
        for (key, _) in collection.iter() {
            if selects_name(selection, key) {
                visit(ResolvedName::member(prefix, key), Cow::Borrowed(key));
            }
        }
    }
}

/// Whether a `*_NAMES` selection takes the name stored under `key`.
#[inline]
fn selects_name(selection: &Option<Selection>, key: &str) -> bool {
    match selection {
        Some(Selection::Key(sel)) => key.eq_ignore_ascii_case(sel),
        Some(Selection::Regex(pattern)) => pattern.is_match(key),
        None => true,
    }
}

/// [`visit_names`] for a collection that folds its keys: the values are
/// the names as they arrived.
#[cold]
#[inline(never)]
fn visit_received_names<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    collection: &'s HashMapCollection,
    prefix: &'static str,
    selection: &Option<Selection>,
    exact_key: bool,
) {
    let mut names = |entries: &mut dyn Iterator<Item = (MemberName<'s>, &'s str)>| {
        for (name, _) in entries {
            visit(
                ResolvedName::named(prefix, name),
                Cow::Borrowed(name.name()),
            );
        }
    };
    match selection {
        Some(Selection::Key(key)) if exact_key => names(&mut collection.named_values(key)),
        Some(Selection::Key(key)) => names(&mut collection.named_values(&folded_key(key))),
        Some(Selection::Regex(pattern)) => names(&mut collection.named_entries_regex(pattern)),
        None => names(&mut collection.named_entries()),
    }
}

/// Visit every `(key, value)` of a collection, named `PREFIX:key`.
fn members<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    prefix: &'static str,
    entries: impl Iterator<Item = (&'s str, &'s str)>,
) {
    for (k, v) in entries {
        visit(ResolvedName::member(prefix, k), Cow::Borrowed(v));
    }
}

/// Visit values of a collection that folds its keys, each named as it
/// arrived.
fn named_members<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    prefix: &'static str,
    entries: impl Iterator<Item = (MemberName<'s>, &'s str)>,
) {
    for (name, value) in entries {
        visit(ResolvedName::named(prefix, name), Cow::Borrowed(value));
    }
}

/// Visit every value a `PREFIX:key` selection found, named as the rule wrote
/// the key.
fn keyed<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    prefix: &'static str,
    key: &'s str,
    values: &'s [String],
) {
    for v in values {
        visit(ResolvedName::member(prefix, key), Cow::Borrowed(v.as_str()));
    }
}

#[cfg(test)]
mod tests {
    use crate::parser::TargetExclusion;

    /// Whether `exclusion` leaves out a value named `key` in its rendered form.
    fn exclusion_matches(key: &str, exclusion: &str) -> bool {
        let e = TargetExclusion::parse(exclusion);
        match key.split_once(':') {
            Some((collection, member)) => e.matches(collection, Some(member)),
            None => e.matches(key, None),
        }
    }

    #[test]
    fn a_name_is_no_larger_for_keeping_the_name_a_member_arrived_under() {
        use super::ResolvedName;
        use std::mem::size_of;
        // Every value a rule looks at is handed over with its name.
        assert_eq!(
            size_of::<ResolvedName<'_>>(),
            size_of::<(&str, Option<std::borrow::Cow<'_, str>>, Option<&str>)>()
        );
    }

    #[test]
    fn test_invalid_exclusion_regex_excludes_nothing() {
        assert!(!exclusion_matches("ARGS:x", "ARGS:/(unclosed/"));
        assert!(!exclusion_matches("ARGS:(unclosed", "ARGS:/(unclosed/"));
    }

    #[test]
    fn test_exclusion_exact_key() {
        assert!(exclusion_matches("ARGS:password", "ARGS:password"));
        assert!(exclusion_matches("ARGS:Password", "ARGS:password"));
        // Must NOT be a prefix/substring match.
        assert!(!exclusion_matches("ARGS:password2", "ARGS:password"));
        assert!(!exclusion_matches("ARGS:xpassword", "ARGS:password"));
        // Different collection.
        assert!(!exclusion_matches(
            "REQUEST_COOKIES:password",
            "ARGS:password"
        ));
        // A keyed exclusion cannot select a scalar variable.
        assert!(!exclusion_matches("ARGS", "ARGS:password"));
    }

    #[test]
    fn test_exclusion_regex_key() {
        // CRS pattern: SecRuleUpdateTargetById 941100 "!REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        assert!(exclusion_matches(
            "REQUEST_COOKIES:_ga_ABC123",
            r"REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        ));
        assert!(exclusion_matches(
            "REQUEST_COOKIES:_GA",
            r"REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        ));
        assert!(!exclusion_matches(
            "REQUEST_COOKIES:session",
            r"REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        ));
    }

    #[test]
    fn test_exclusion_whole_collection() {
        assert!(exclusion_matches("ARGS:anything", "ARGS"));
        assert!(exclusion_matches("ARGS", "ARGS"));
        assert!(!exclusion_matches("ARGS_NAMES:anything", "ARGS"));
    }
}
