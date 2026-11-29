# Changelog

Notable changes to `zentinel-modsec`. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate uses
[Semantic Versioning](https://semver.org/).

CRS figures are passing cases of the regression corpus at the CRS commit CI
pins (see [`docs/conformance.md`](docs/conformance.md)).

## [Unreleased]

### Added

- `Transaction::matched_fields_bytes`: the names `matched_fields` gives, as
  the bytes the request carried, for a name that is not UTF-8.
- `CompileOptions::unknown_matched_var`, which `CORAZA` selects: a match that
  has no variable gives `MATCHED_VAR` and `MATCHED_VAR_NAME` their values, as
  in Coraza, which runs a `SecAction` and a `SecMarker` as rules that match
  without reading anything. After a `SecAction`, and after a `SecMarker` the
  rules pass, `MATCHED_VAR` is empty and `MATCHED_VAR_NAME` is `UNKNOWN`
  until a variable matches; a marker a `skipAfter` jumps to or over is not
  passed. Both also have a value before any match, the empty one. Without
  the option nothing changes.
- `TIME`, `TIME_EPOCH`, `TIME_DAY`, `TIME_HOUR`, `TIME_MIN`, `TIME_SEC`,
  `TIME_WDAY`, `TIME_MON`, `TIME_YEAR` and `DURATION`, which were reported as
  not implemented. As in ModSecurity v3 each reads the clock when a rule asks
  for it, in the local time zone: `TIME` is `hh:mm:ss`, the day, hour, minute
  and second have two digits, `TIME_WDAY` counts from Monday as 1 to Sunday
  as 7, `TIME_MON` is not padded, and `DURATION` is the seconds since the
  transaction was created, with six decimals (of the wall clock, where
  ModSecurity counts the CPU time of the process). The local time zone comes
  from the new dependency `chrono`.
- With `CompileOptions::coraza_rule_semantics`, a disruptive action answers
  the status Coraza would: `status:0` names no status, so `deny,status:0`
  answers 403 and `block,status:0` the default status; `redirect` keeps only
  301, 302, 303 and 307; and `drop` without a status answers 0.
- `SecDataset`, `@pmFromDataset` and `@ipMatchFromDataset`, as in Coraza. A
  dataset is a named list of records, given on the directive's line or one per
  line between backticks, and an operator reads the dataset declared under
  that name before the rule. `@pmFromDataset` takes each record as one phrase
  and captures the text it matched; `@ipMatchFromDataset` skips records that
  are not an address or network and captures nothing.
- `@restpath` and `ARGS_PATH`, as in Coraza. `@restpath /orders/{id}` matches
  a value the route template is found in and names the segment each
  placeholder stands for as a member of `ARGS_PATH`, which the rules after it
  read; `Transaction::add_path_argument` supplies the parameters of a route
  the embedding application matched itself. `ARGS` and `ARGS_NAMES` read the
  path arguments after the query string and the body, and a rule finds one
  whatever case it names it in.
- `@validateNid`, as in Coraza: `@validateNid cl <regex>` and
  `@validateNid us <regex>` validate the first ten values the expression
  finds as Chilean RUTs or US social security numbers. With `capture`, each
  valid candidate is stored in the `TX` slot of its position.
- With `CompileOptions::coraza_rule_semantics`, `SecRuleUpdateActionById` is
  applied as in Coraza. It takes rule IDs and ID ranges and merges its actions
  into the matching rules declared before it: a single-valued action replaces
  the rule's own, so the last disruptive action and the last `status` win
  independently, and `id` and `phase` rekey or move the rule. A single ID that
  names no earlier rule, an action the updater does not know and a malformed
  argument are load errors. With the same option a `SecRuleRemoveBy*` removes
  only the rules declared before it, and a `SecAction` can start or continue
  a chain. Without it the directive is still skipped, now with a warning from
  the compiler instead of the parser.
- `MULTIPART_NAME` and `MULTIPART_FILENAME`, collections keyed by part name
  as in ModSecurity v3: the name of every part the multipart processor kept,
  and the filename of every file part. `MULTIPART_DUPLICATE_PART_HEADER` is 1
  when a part repeated a header or a Content-Disposition parameter, which
  `MULTIPART_STRICT_ERROR` already counted. `RequestData` gains
  `multipart_names` and `multipart_filenames`.
- `CompileOptions::coraza_multipart` extracts from a multipart body what
  Coraza does, with a processor of its own (`src/variables/multipart_coraza.rs`)
  in place of the one that follows ModSecurity v3. `FILES` and `FILES_NAMES`
  hold their values without a key and name a match `FILES` or `FILES_NAMES`
  alone, `FILES_SIZES` is keyed by filename, `FILES_COMBINED_SIZE` includes
  the content of form fields, and part header names in
  `MULTIPART_PART_HEADERS` are in canonical capitalization. A boundary counts
  only at the start of a line; Content-Disposition parameters are read as
  tokens and quoted strings, with RFC 2231 extended and continued parameters
  (`filename*=`, `name*0=`) resolved and both readings of a filename listed;
  a part without a name is kept under the empty name; a truncated body is
  inspected as far as it goes; and a part with
  `Content-Transfer-Encoding: quoted-printable` is decoded and loses that
  header, as Go's `mime/multipart` reads it. Content that cannot be decoded
  and a malformed part header set `REQBODY_ERROR`. Of the `MULTIPART_*` flags
  this reading sets `MULTIPART_STRICT_ERROR`,
  `MULTIPART_DUPLICATE_PART_HEADER` and `MULTIPART_INVALID_QUOTING`.
  `RequestData::parse_coraza_multipart_body` does the same without a ruleset,
  and `RequestData::parse_multipart_body_bytes` takes the Content-Type of the
  default processor as bytes.
  Coraza does. `FILES` and `FILES_NAMES` hold their values without a key and
  name a match `FILES` or `FILES_NAMES` alone, `FILES_SIZES` is keyed by
  filename, `FILES_COMBINED_SIZE` includes the content of form fields, part
  header names in `MULTIPART_PART_HEADERS` are in canonical capitalization,
  and a part with `Content-Transfer-Encoding: quoted-printable` is decoded
  and loses that header, as Go's `mime/multipart` reads it; content that
  cannot be decoded sets `REQBODY_ERROR`.
  `RequestData::parse_coraza_multipart_body` does the same without a ruleset.
- `CompiledRuleset::body_config()` exposes the body policy of a
  configuration as a `BodyConfig`. `SecRequestBodyLimit`,
  `SecResponseBodyLimit`, `SecRequestBodyLimitAction`,
  `SecResponseBodyLimitAction`, `SecRequestBodyInMemoryLimit`,
  `SecResponseBodyMimeType`, `SecResponseBodyMimeTypesClear`,
  `SecArgumentsLimit`, `SecRequestBodyJsonDepthLimit`,
  `SecResponseBodyJsonDepthLimit` and `SecUploadDir` are parsed and validated
  for it instead of being skipped. With nothing configured the policy is
  ModSecurity's, bodies inspected and unbounded;
  `CompileOptions::coraza_body_policy` starts from Coraza's defaults, where
  body access is off, and lets a `SecResponseBodyMimeType` replace the types
  configured before it. `SecArgumentsLimit`, the JSON depth limits and
  `SecUploadDir` are exposed and not applied yet.
- `Transaction::write_request_body` and `write_response_body` keep a body
  within `SecRequestBodyLimit` and `SecResponseBodyLimit` and return a
  `BodyWriteResult`: how much of the chunk was kept, whether the limit was
  reached and whether the body's phase has run. `append_request_body` and
  `append_response_body` are the same calls without the result. At the limit
  `Reject` raises an intervention with status 403 and keeps nothing of the
  chunk, `ProcessPartial` keeps the part within the limit, and
  `INBOUND_DATA_ERROR` or `OUTBOUND_DATA_ERROR` is 1. An engine that only
  detects never rejects. `request_body_accessible()`,
  `response_body_accessible()`, `request_body_buffered_len()` and
  `response_body_buffered_len()` tell a connector what is inspected and kept.
- With `CompileOptions::coraza_body_policy` the header and body callbacks
  follow Coraza: a body of exactly its limit has reached it, a rejected
  request answers 413 and a response 500, each phase runs once and a body
  phase only after its headers, a body cut at its limit is inspected at once,
  and bytes written ahead of the header rules are provisional until those
  rules have settled the policy. A write after the body's phase fails with
  `Error::BodyAlreadyProcessed`.
- `SecRequestBodyInMemoryLimit`: a request body that outgrows it is kept in
  a private temporary file and read back when phase 2 inspects it. `tempfile`
  is a regular dependency for this.
- `SecResponseBodyMimeType` selects the responses whose body phase 4
  inspects: `RESPONSE_BODY` holds the body only when response body access is
  on and the media type is a configured one, or none is configured.
  `Transaction::response_body_processable()` tells a connector the answer
  once the response headers are in. With `CompileOptions::coraza_body_policy`
  no response body is inspected unless a type is configured.
- `Transaction::process_response_headers_with_status` stores the response
  status and protocol and runs phase 3 in one call. `RESPONSE_PROTOCOL` and
  `RESPONSE_CONTENT_LENGTH`, the number of body bytes under inspection, are
  resolved.
- `ctl:responseBodyAccess`, `ctl:requestBodyLimit`, `ctl:responseBodyLimit`
  and `ctl:forceResponseBodyVariable` set the body policy of the transaction
  they run in. A limit applies when set before the body's own phase; zero
  keeps nothing, and a limit above the configured one does not enlarge the
  buffer (`Error::BodyStorageLimit`). `forceResponseBodyVariable=On` has the
  response body inspected whatever its media type.
- `REQBODY_PROCESSOR` names `URLENCODED` or `MULTIPART` from the first
  `Content-Type` header on, and the processor of a `ctl:requestBodyProcessor`
  from the rule that sets it, so that phase 1 rules can read the choice (CRS
  901340). `ctl:requestBodyProcessor=RAW` publishes the body without parsing
  it. CRS conformance: 5,060 to 5,061 of 5,184.
- `ModSecurity::set_autodetect_structured_request_bodies(false)` leaves the
  JSON and XML body processors to `ctl:requestBodyProcessor`, as in Coraza.
- With `CompileOptions::coraza_body_policy` a request body is inspected only
  by a processor that was selected for it: a body of an unknown type is not
  read as a form, `REQUEST_BODY` and `REQUEST_BODY_LENGTH` hold the body only
  after `URLENCODED` or `RAW`, and `ctl:forceRequestBodyVariable=On` selects
  `URLENCODED` for a body without a processor.
- `Operator::execute_bytes` and `execute_rule_bytes` run an operator on the bytes of a value and return a `ByteOperatorResult` whose matched portion and captures are bytes. They are conversions around the text method: the bytes become text in which a byte that is not UTF-8 is its stand-in character, the operator runs once, and the result is read back as bytes. An operator written against the text method therefore inspects binary input unchanged.
- `compile_operator_bytes` compiles an operator whose expanded argument is
  bytes. A UTF-8 argument compiles as `compile_operator` compiles it; a byte
  that is not UTF-8 is a byte of an `@rx` pattern and, for every other
  operator, the stand-in character such a byte is in a value.
  `execute_rule_bytes` of `@rx` and `@pm` leaves the groups out for a rule
  without `capture`.
- `ValidateByteRangeOperator::try_new` rejects an entry that is not a decimal
  byte or two of them separated by `-`; rule loading keeps the lenient `new`,
  which skips it.
- `libinjection::detect_sqli_bytes`, `detect_xss_bytes`, `is_xss_bytes` and
  `is_xss_bytes_with_whole_namespace_names` take the bytes of a value, so a
  payload behind an embedded NUL or a byte that is not UTF-8 is inspected as
  it arrived. The text entry points call them.
- `Transformation::transform_bytes`, `TransformationPipeline::apply_bytes` and
  `stages_bytes` transform the bytes of a value. They are conversions around
  the text method: the bytes become text in which a byte that is not UTF-8 is
  its stand-in character, the transformation runs once, and the result is
  read back as bytes, so a decoder hands on the bytes it decoded (`%FF`,
  `\xff`, a base64 payload).
- `CompileOptions::regex_dotall_multiline` compiles `@rx` patterns with `m`
  on top of the `s` every pattern has, as libmodsecurity's DOTALL and
  MULTILINE do: `^` and `$` also match at the line feeds within a value.
  `literal_regex_arguments` reads an `@rx` operand as Coraza does, without
  expanding `%{...}` and with a `{` that opens no counted repetition as a
  literal brace. `CompileOptions::CORAZA` selects the second and keeps the
  default flags, which are those of a Coraza built without multiline
  matching; `CompileOptions::no_regex_multiline` is gone, as it would select
  the default. An operand that holds a macro is compiled per evaluation,
  without the flag.
  `URLENCODED` for a body without a processor. `REQBODY_PROCESSOR` is empty,
  not absent, while no processor is selected, so that CRS 901340 matches.
- `SecRule::explicit_actions` holds the actions a rule declares itself, beside the list merged with `SecDefaultAction`. With `CompileOptions::coraza_rule_semantics`, a link of a chain that a `SecRuleUpdateActionById` created may inherit a disruptive action but not declare one, as in Coraza.
- `UpdateActionById::actions` parses the action list of a `SecRuleUpdateActionById` directive, as the compiler reads it with Coraza rule semantics.
- `CompiledRuleset::diagnostics` lists what a configuration uses that the engine accepts and does not honour, as `LoadDiagnostic` values: the feature (`action`, `ctl`, `directive`, `macro`, `operator`, `transformation`, `variable`, `variable-regex`), its name, the reason, and the IDs of the rules that use it, a chain link under the ID of its chain. It covers what the compiler warns about at load and what it accepted silently: placeholder operators and transformations, actions that are not executed, unknown directives, macros on collections that are not resolved, and every target that is not implemented. Nothing more is logged.
- `RESPONSE_HEADERS_NAMES` is resolved: the name of each response header, once per value.
- `CompileOptions::received_header_names` reports a request or response header under the name it was received with (`REQUEST_HEADERS:User-Agent`) in `MATCHED_VAR_NAME`, in match data and as the value of `REQUEST_HEADERS_NAMES` and `RESPONSE_HEADERS_NAMES`, as ModSecurity v3 and Coraza do. `HashMapCollection::named()` builds a collection that folds its keys and keeps the name each value arrived under, and `ByteCollection::all_bytes_with_names()` lists key, name and value.
- `CompileOptions::caseless_member_keys` finds an argument or a cookie whatever case a rule names it in and reports it under the name it was received with, as Coraza does, and names a count the way Coraza names it (`REQUEST_COOKIES:theme` for `&REQUEST_COOKIES:THEME`). `CompileOptions::CORAZA` selects both options.
- With `CompileOptions::coraza_rule_semantics`, a macro of a collection named alone (`%{ARGS}`) is its member with the empty key, and a member of a collection of names (`%{ARGS_NAMES.id}`) is the value of that member.
- `VariableName::seclang_name` gives the name a rule writes a variable with.
- With `CompileOptions::coraza_body_variables` a JSON array that is not empty has its length as an argument under its own path (`json.tags` = 2 after `json.tags.0` and `json.tags.1`), and a JSON body that is one scalar is read as an array of it, as in Coraza.
- `CompileOptions::chain_scoped_matched_vars` scopes `MATCHED_VARS` and `MATCHED_VARS_NAMES` to the logical rule, as in Coraza: a link of a chain reads the matches of every link before it, and a rule or a chain begins with none. `CompileOptions::CORAZA` selects it.
- `CompileOptions::multi_match_every_stage` has a `multiMatch` rule match at every stage of its transformations the operator matches, as in Coraza, where the first such stage is otherwise the one match of a value: `capture` and `setvar` run for each, and `MATCHED_VARS` holds each. `CompileOptions::CORAZA` selects it.

### Performance

- Match reporting allocates the complete collection member name once,
  including its collection prefix.
- Rules in the same phase reuse the buffer holding their matching values
  while preserving the order of match actions.
- When only some targets of a rule can be present, rule evaluation also
  skips the individual targets whose request collection or named header is
  absent.
- A rule with a single TX macro as its `@within` operand can borrow the list
  entries from the transaction while evaluating its targets.
- Use the request path length and alphabet to skip regex checks that cannot match `REQUEST_FILENAME`.
- Prepare sparse TX regex selections over shared defaults when the ruleset loads. Each request checks transaction-local keys and reads current values in insertion order.
- Scan literal runs of URL-encoded text directly in `@validateUrlEncoding` and validate adjacent percent escapes together.
- Skip evaluating a rule when the request width bounds exclude every target.
- Reuse numeric comparison results for unchanged shared TX defaults and materialize their audit records on first read.
- Avoid collecting capture groups for a regex match discarded by a negated rule, and find the matched span directly for patterns without groups.
- Borrow a single TX, header or matched-variable macro until its consumer needs owned text.
- Keep the first value of each collection key in the map entry and allocate a list only when a duplicate arrives.

### Changed

- An XML request body with an attribute that is not well-formed is a request
  body error (`REQBODY_ERROR`), as it is for libxml2: a value without quotes
  (`<a x=1>`), an attribute without a value, an attribute given twice, or a
  quote that is not closed. Such an attribute was left out and the rest of
  the body read. With `CompileOptions::coraza_body_variables` a value of name
  characters without quotes, an attribute without a value and a repeated
  attribute are read, as Go's `encoding/xml` reads them when it is not
  strict.
- **A count is reported under its target, not under `&Args`.** A match on `&ARGS` or `&TX:score` named the variable by the engine's own variant behind an ampersand (`&Args`, `&Tx`, `&MatchedVars`) in `MATCHED_VAR_NAME`, match data and matched fields. It is named as ModSecurity v3 names it: `ARGS`, `TX:score`, and `TX:regex(^score)` for a key selected with a regular expression.
- `CompileOptions::case_sensitive_key_regex` compares only the keys of the argument collections case-sensitively, as Coraza does. It applied to every collection but `TX`, so `REQUEST_HEADERS:/^X-Probe$/` selected nothing from headers stored in lower case.
- `setsid`, `setuid`, `deprecatevar`, `exec`, `append` and `prepend` parse to their own `DataAction`, and `proxy`, `pause` and `xmlns` to the new `Action::Unsupported`. They were parsed as `noauditlog`, which replaced an `auditlog` of the same rule in the action list an application reads. None of them is executed, as before.
- **`status` sets the response status of a rule that redirects or drops.**
  As in ModSecurity v3 (`actions/disruptive/redirect.cc`, `drop.cc`),
  `redirect` answers a status from 301 to 307 that the rule names and 302
  otherwise, and `drop` answers the status the rule names. Both ignored it:
  `redirect` always answered 302 and `drop` 444, which `drop` still answers
  without a status. `ActionResult::status` carries the named status.
- Skip impossible phrase searches on short ASCII targets and recognize dotted argument names when ruling out phrase and regex matches.
- `t:urlDecodeUni` copies only the `%u` of an invalid or truncated `%uXXXX` escape and goes on decoding at the character after it, as v3 does. It copied up to four characters after the `%u` as they were, so a `+` or a valid escape among them stayed encoded.
- `SecRuleUpdateTargetByTag` is implemented: it appends, excludes or replaces targets of every rule carrying the tag, compared exactly, and is applied in directive order with `SecRuleUpdateTargetById`. It was skipped as an unknown directive.
- A `ctl:ruleRemoveTargetById` or `ctl:ruleRemoveTargetByTag` whose target is no known variable, a count (`&ARGS`) or a list (`ARGS:a|ARGS:b`) is reported when the rules load, as a `ctl:` that has no effect.
- `XML:/*` and `XML://@*` read only a body the XML processor parsed. Arguments of a form body named like flattened XML (`xml.a`, `xml.a.@id`) were visible through them.
- **`SecRequestBodyAccess Off` and `SecResponseBodyAccess Off` take
  effect.** Both were parsed and ignored. A body is no longer kept once
  access to it is off, whether by the directive or by
  `ctl:requestBodyAccess=Off`, so `REQUEST_BODY` and `RESPONSE_BODY` are
  empty for it.
- `zentinel-modsec test` runs phase 2 for a request without `--body` too.
- `t:jsDecode`, `t:cssDecode` and `t:sqlHexDecode` decode an escape below 256
  (`\xff`, `\u00e9`, `\ff`, `0xff`) to the byte of that value, as ModSecurity
  does, where they wrote the Latin-1 character of the same number. Decoded
  bytes that form UTF-8 are that text; any other is kept as a byte.
- `t:base64Encode`, `t:hexEncode`, `t:urlEncode`, `t:md5`, `t:sha1` and
  `t:sha256` read the bytes of a value: a byte that was not UTF-8 is encoded
  and hashed as itself. `t:utf8ToUnicode` leaves such a byte as it is.
- A transformation pipeline takes the part of a value a custom transformation
  returned borrowed; it kept the previous stage, and `multiMatch` skipped it.
### Fixed

- **A self-closing XML element is closed.** `<item/>` was read as an opening
  tag alone, so it stayed open: every element after it was named as its
  child (`xml.order.item.note` for a sibling `note`), and the document ended
  with an element open, which set `REQBODY_ERROR` as for a truncated body.
  A rule on `REQBODY_ERROR`, as CRS 200002 is, therefore denied any XML
  request with a self-closing element.

## [0.14.0] - 2026-11-28

CRS conformance: 5,060 of 5,184 runnable cases, up from 4,979. Request data
is now handled as libmodsecurity v3 handles it in five places (#151), based
on fixes by PQCrypta in their vendored copy. The API changes below make this
a minor release.

### Fixed

- **Bytes that are not UTF-8 are kept, so `@validateUtf8Encoding` sees
  them.** Decoders (form arguments, `t:base64Decode`, `t:hexDecode`,
  `t:escapeSeqDecode`, request and response bodies) replaced such bytes with
  U+FFFD, so an overlong `%c0%af` or a truncated sequence reached
  `@validateUtf8Encoding` as valid text and CRS 920250 never matched. Each
  byte of an invalid sequence is now kept as one private-use stand-in
  character (U+F780..U+F7FF, U+F700 plus the byte), and the operators that
  judge bytes (`@validateUtf8Encoding`, `@validateByteRange`, `t:length`)
  read it back as that byte. `@validateUtf8Encoding` applies libmodsecurity
  v3's checks to those bytes, and no longer reports a NUL, which is valid
  UTF-8.
- **`t:urlDecode` and `t:urlDecodeUni` decode as ModSecurity does.** When
  the decoded bytes were not UTF-8, `t:urlDecode` returned its input
  unchanged, so one `%ff` left the whole value encoded for every rule that
  decodes it; it now decodes, keeping such bytes as above. Both turn `+` into
  a space, as v3's `urldecode_nonstrict_inplace` and `UrlDecodeUni` do (CRS
  932200 reads a command's arguments after `t:urlDecodeUni`), and
  `t:urlDecodeUni` decodes `%XX` to a byte rather than to the Latin-1
  character of that number.
- **`REQUEST_FILENAME`, `REQUEST_BASENAME` and `REQUEST_URI` are
  URI-decoded**, as libmodsecurity v3's `Transaction::processURI` sets them
  (`utils::uri_decode`: `%XX` decoded, `+` and invalid escapes kept). They
  held the raw path, and CRS rules that read the path apply no URL decoding
  of their own (932130: `t:cmdLine` alone), so `/%24%28id%29` was not seen
  as `/$(id)`. The path ends at the first `?` of the raw URI, a fragment is
  dropped from all but `REQUEST_URI_RAW` and `REQUEST_LINE`, and the
  `REQUEST_URI` of an absolute-form URI starts at its path, as there.
  `REQUEST_URI_RAW` and `QUERY_STRING` stay raw.
- **`@rx` matches bytes, with DOTALL, as ModSecurity compiles it** (PCRE
  without UTF). Patterns ran in Unicode mode over text, so `\xe2\x80\x99`
  and `\x{e2}\x80[\x98\x99]` in CRS patterns (942430 and its siblings)
  meant U+00E2 and two control characters instead of the bytes of `’`, and
  `.` did not match a newline. Patterns now run over the value's bytes (a
  byte kept because it was not UTF-8 as itself); `\w`, `\d`, `\s`, `\b`
  and `(?i)` are ASCII; `\x{HH}` is a byte; `.` matches any byte. A pattern
  only Unicode mode can express (`\p{Greek}`, a class of non-ASCII
  characters) is compiled in Unicode mode, still over bytes and with DOTALL.
  Compiled programs are cached per rule as before.
- **`MULTIPART_STRICT_ERROR` and the `MULTIPART_*` flags are set.** They
  were classified as unimplemented, so the recommended rule 200003
  (`MULTIPART_STRICT_ERROR "!@eq 0"`) could never fire. The multipart
  processor now follows libmodsecurity v3's
  (`request_body_processor/multipart.cc`): the boundary is checked in the
  Content-Type, the body is read line by line as bytes, and part headers
  and `Content-Disposition` are parsed as strictly. It sets
  `MULTIPART_BOUNDARY_QUOTED`, `MULTIPART_BOUNDARY_WHITESPACE`,
  `MULTIPART_MISSING_SEMICOLON`, `MULTIPART_DATA_BEFORE`,
  `MULTIPART_DATA_AFTER`, `MULTIPART_HEADER_FOLDING`,
  `MULTIPART_INVALID_HEADER_FOLDING`, `MULTIPART_LF_LINE`,
  `MULTIPART_CRLF_LF_LINES`, `MULTIPART_INVALID_QUOTING`,
  `MULTIPART_INVALID_PART` and `MULTIPART_UNMATCHED_BOUNDARY`, and
  `MULTIPART_STRICT_ERROR` as v3's OR of them (with a duplicate part header
  and a parse error). `MULTIPART_FILE_LIMIT_EXCEEDED` is always 0: v3 sets
  it only while writing uploads to disk, which this engine does not do. A
  malformed body now sets `REQBODY_ERROR` and `REQBODY_ERROR_MSG`
  (`Multipart parsing error: ...`, as v3 words it) instead of being parsed
  leniently, so CRS 200002 sees it; the arguments read before the error are
  kept. A body processor failure is logged at debug level, not as a warning.

### API changes

- `VariableName::MultipartCrlfLfLines` is new (`MULTIPART_CRLF_LF_LINES`),
  and `MULTIPART_STRICT_ERROR` now parses as
  `VariableName::MultipartStrictError`; `MultipartStrictCheck` is kept and
  resolves the same way.
- `RequestData` gains `multipart: Option<MultipartFlags>`, and
  `variables::MultipartFlags` is exported.

## [0.13.3] - 2026-11-26

CRS conformance: 4,979 of 5,184 runnable cases, unchanged. Performance only: matched rules and matched data are identical to 0.13.2 on the CRS regression corpus.

### Performance

- The matched-data records that the phase 1 rules prepared at load are shared
  with each transaction until the caller reads them, instead of being copied
  into every transaction; the transaction copies only the last record when it
  still needs its variable and value. (#132)
- A `multiMatch` rule tests the original value and then each changed
  transformation stage as it is produced, and stops at the first qualifying
  match, instead of building every changed stage first. (#133)
- A rule whose request targets all need a collection or header that is absent
  from the request is handled as a miss without resolving its targets. Count
  targets, rules without targets, and targets outside the plan are evaluated as
  before. (#134)

## [0.13.2] - 2026-11-26

CRS conformance: 4,979 of 5,184 runnable cases, unchanged. Performance only: matched rules and matched data are identical to 0.13.1 on the CRS regression corpus.

### Performance

- Rules with `multiMatch` test successive transformation stages as needed
  and stop at the first qualifying stage.
- A target of an `@rx` rule is skipped when no value of the request
  collections it reads can match: the arguments, their names, the cookies
  and their names are measured once per rule run (longest text, and whether
  all are letters and digits or those and `-./:_`), and a target whose
  collections are all too short for the rule's shortest match is not
  resolved at all. The bounds are those of #128, so the same rules qualify;
  a counting target and any other variable are resolved as before. (#130)
- Skip evaluation when every target of a rule requires a request collection
  or a named header that is absent.
- Transactions build matched rule ID strings and rule messages when a caller
  first reads the corresponding list. Message macros still expand when the
  rule matches, and a blocking intervention immediately reports its rule IDs
  and log. (#131)
- Transactions share completed phase 1 match-data records with the ruleset
  until the caller first reads `matched_data()`.

## [0.13.1] - 2026-11-25

CRS conformance: 4,979 of 5,184 runnable cases, unchanged. Performance only: matched rules and matched data are identical to 0.13.0 on the CRS regression corpus.

### Performance

- A transaction that takes over the state prepared at load shares its `TX`
  variables with the ruleset instead of copying them, and keeps only what it
  sets or deletes itself. Every prepared variable was a copy of its key and
  value per transaction before. Reads, order and the `TX` API are unchanged.
  (#126)
- Every rule gets a plan when the ruleset loads, kept beside the compiled
  rules by phase and position. For a `TX:key` or `REQUEST_HEADERS:key` target
  it holds the key as the collection stores it and, for `TX`, where the
  variables a transaction shares hold it. A key is no longer lowercased for
  every evaluation, and a shared `TX` variable is read by position rather
  than by hashing its name. Any other target, and a rule that leaves a target
  out, is resolved as before. (#127)
- A value that is too short for a rule's regex is ruled out before the
  rule's transformations run, not after: a value made only of letters and
  digits, or only of those and `-./:_`, that is shorter than the shortest
  such match. This applies where every transformation of the rule keeps such
  a value in its alphabet and no longer (case folding, the URL, HTML, JS and
  CSS decoders, whitespace and null removal, and for letters and digits also
  comment removal, `cmdLine` and path normalization); a rule with any other
  transformation, a negated operator or a macro in its operand tests every
  value as before. (#128)

## [0.13.0] - 2026-11-23

CRS conformance: 4,979 of 5,184 runnable cases, unchanged.

### Behavior changes

- **`status` sets the response status of a rule that denies.** It was parsed
  and ignored, so `deny,status:429` answered 403. As in ModSecurity v3
  (`actions/data/status.cc`, `actions/disruptive/deny.cc`), `deny` now answers
  the status the rule names and 403 only when it names none. `block`, which
  denies here, takes the rule's status too and keeps the default status
  without one. A rule set that names a status other than 403 now answers
  that status. (#124)

### Performance

- `@rx` rules a value out before running the regex when the pattern's syntax
  shows it cannot match: the value is shorter than the shortest match, it is
  made only of letters, digits and `-./:_` while every match that short needs
  another byte, or it lacks a byte every match contains. Each check is a
  necessary condition read off the parsed pattern, so no result changes. A
  pattern that passes validation but cannot be built is now reported at the
  first value that reaches the regex. (#119)
- A `ctl:ruleRemoveTargetById` or `ctl:ruleRemoveTargetByTag` exclusion no
  longer makes a rule render the name of every value it inspects. The names
  are compared only for a target whose variable an exclusion names. CRS
  941010 excludes `REQUEST_FILENAME` from the rules tagged
  `xss-perf-disable` on almost every request, so those rules paid for a name
  per argument, cookie and header value without anything to compare. (#120)
- The rules phase 1 starts with are run once, when the ruleset loads, for as
  long as they read only `TX`: CRS opens with `SecAction`s and
  `SecRule &TX:x "@eq 0"` defaults, 25 rules before the first that reads
  the request. A transaction takes over what they leave behind (the `TX`
  variables, matched rules, matched data and messages) and goes on with the
  rule after them. The rules are run by the interpreter that runs them for a
  request, so no result changes. A transaction whose `TX` the caller took
  with `tx_mut()` before phase 1, or that records `setvar` effects, runs
  them itself as before. (#121)

## [0.12.0] - 2026-11-22

CRS conformance: 4,975 to 4,979 of 5,184 runnable cases.

### Behavior changes

- **An intervention's `msg` and `logdata` have their macros expanded** at
  the match, as ModSecurity logs them: `Inbound Anomaly Score Exceeded (Total
  Score: %{TX.BLOCKING_INBOUND_ANOMALY_SCORE})` reads with its score.
  `nolog` is recorded (`RuleMetadata::nolog`). (#108)

- **`t:normalizePath`, `t:normalizePathWin` and `t:escapeSeqDecode` are
  libmodsecurity v3's** (`normalise_path.cc`, `escape_seq_decode.cc`), ported
  step for step on bytes:
  - A relative path keeps the back-references it cannot resolve:
    `../.history` stays as it is, where it lost its `../`.
  - A path ending on a back-reference is normalized as v3 leaves it:
    `/a/b/..` is `/a`, and `/foo/..` and `a/..` are empty.
  - Only `normalizePathWin` treats a backslash as a separator;
    `normalizePath` leaves `a\b\c` as it is.
  - `escapeSeqDecode` decodes `\a \b \f \n \r \t \v \\ \? \' \"`, `\xHH` and
    up to three octal digits; any other escaped byte becomes that byte, its
    backslash dropped; a lone trailing backslash stays. `\u` is not an
    escape there, as in v3. (#106)

- **A `%{...}` macro expands any variable the engine resolves**, as
  libmodsecurity does: a member of any collection (`%{ARGS._method}`, which
  CRS 920650 compares with the request's method) and a bare variable name
  (`%{REQUEST_METHOD}`, `%{REMOTE_PORT}`), in operator arguments and in
  `msg`/`logdata`. Only TX, request headers and `MATCHED_VAR*` expanded; any
  other collection was empty, and a bare name read TX. A bare name that is no
  variable still reads TX outside numeric operators, and still leaves a
  numeric operator unable to match, with its load-time warning. (#109)

### Added

- A key selection whose regular expression does not compile is reported at
  load, naming the rule and the expression: a rule's target (`ARGS:/bad(/`,
  which then inspects nothing) or exclusion (`!ARGS:/bad(/`, which then leaves
  nothing out), a `SecRuleUpdateTargetById` target, or a
  `ctl:ruleRemoveTargetById` / `ctl:ruleRemoveTargetByTag` target (once per
  distinct directive). It still matches no key, as in ModSecurity v3.
  `KeyRegex::error` gives the reason. (#115)

- `Transaction::messages()`: a `RuleMessage` for each matched rule that logs
  (every rule but a `nolog` one, as v3's `m_saveMessage`), with its id, `rev`,
  `msg`, `logdata`, severity, `ver`, maturity, accuracy and tags, its macros
  expanded at the match. `RuleMessage::log_line()` renders it as v3's
  `RuleMessage::_details` does (`rule_message.cc`): `msg` as written, `data`
  cut at 200 bytes (`limitTo`) and, with `rev`, `ver` and the tags, escaped
  by `toHexIfNeeded` with `"` and `\` as `\xHH`; then the line through
  `toHexIfNeeded` as `RuleMessage::log` does. The file, line, hostname, URI,
  unique id and reference fields are the embedding application's. (#108)

- `Transaction::request_body_error()`: `REQBODY_ERROR_MSG`. (#108)

- `Transaction::set_response_status(status, protocol)`: `RESPONSE_STATUS` and
  `RESPONSE_PROTOCOL`, for an application that runs the response phases.
  (#108)

### Performance

- Evaluating a rule no longer copies the values of its targets into one list
  before testing them. Each target's values are tested from the list the
  resolver returned, which removes an allocation, its regrowth and a copy of
  every value for each rule evaluated. (#111)
- Evaluating a rule no longer builds a list of each target's values. The
  resolver hands every value to the rule as it finds it
  (`VariableResolver::visit`), so a rule allocates nothing for the values it
  only looks at, and an operand with macros is expanded only once a rule has
  a value to test. (#116)
- A match is recorded with fewer copies. The variable and value a rule
  matched on are moved into `MATCHED_VARS` and from there into the rule's
  `matched_data()` entry when the next match replaces them, where each was
  copied twice before; a rule matching on one value no longer allocates a
  list for it; and a rule's message is built once, not copied from a copy of
  its metadata. (#117)

### API changes

- `CompiledRule` gains a public `metadata` field (what a match reports,
  prepared at load), which breaks code that builds one with a struct literal.
  (#108)

- `RuleMetadata` gains a public `nolog` field. (#108)

## [0.11.0] - 2026-11-22

CRS conformance: 4,969 to 4,975 of 5,184 runnable cases.

### Behavior changes

- **`multiMatch` runs the operator at every stage of the transformation
  pipeline**, as ModSecurity does: on the value before any transformation and
  after each transformation that changed it. It was parsed and ignored, so the
  operator saw only the last stage. CRS 930110 finds `..\` before `t:cmdLine`
  removes the backslash, and 934100 finds `new Function (` before
  `t:base64Decode` turns it into bytes. The flag is
  collected at load (`CompiledRule::multi_match`, a new public field).

- **`@detectXSS` gives libinjection's verdict.** It used to be a set of
  regular expressions and keyword lists. Those flagged text that libinjection
  clears, such as `online=1`, `javascript:alert(1)` without a tag, or
  `document.cookie`, and missed what libinjection flags, such as
  `<div style=...>`, `<!DOCTYPE`, `xmlns:` attributes or `<x:script>`. It is
  now a port of libinjection v4.0.2's XSS detector and the HTML5 tokenizer it
  runs on, so the verdict matches C libinjection. Some inputs that matched
  before no longer do, and some that did not now do. A match reports the whole
  input (`TX:0` with `capture`), as ModSecurity v3 does, rather than a label.
  CRS 941100 tests 2 and 3 now pass. (#105)

### Performance

- `@detectXSS` takes about a third of the time per call on a mixed corpus of
  CRS payloads, libinjection test data and ordinary values (about 230 ns
  against 660 ns). Input with neither `<` nor `=` cannot be XSS for
  libinjection and returns at once. (#105)

- A transformation no longer runs on a value it cannot change. `lowercase`
  built a lowercased copy and `urlDecodeUni`, `jsDecode`, `cssDecode`,
  `cmdLine` and others rebuilt the value character by character, then found
  the result equal and dropped it. Each now first scans for the bytes it
  reacts to (`%`, `\`, `&`, an uppercase letter, ...) and the pipeline skips
  it when there are none. (#110)

### API changes

- `Transformation` gains `leaves_unchanged`, the scan described above. It has
  a default that returns `false`, so an existing implementation compiles and
  runs as before. (#110)

### Fixed

- **An operator argument with a macro that does not compile after expansion
  no longer ends the phase.** `@rx %{request_headers.x}` with a value that is
  not a valid pattern returned an error, and the rules after it in the phase
  did not run. As in ModSecurity v3 (`operators/rx.cc`), it is now neither a
  match nor a mismatch: the rule does not fire, negated or not, and evaluation
  continues.
- **`!@rx %{...}` keeps its negation.** The argument was also compiled once as
  written at load; `%{...}` is often not a valid pattern, so the rule was
  treated like an invalid fixed pattern, which drops the negation and logs an
  error. The expanded pattern then ran without it. Arguments with a macro are
  no longer judged at load.

## [0.10.0] - 2026-11-21

### Behavior changes

- **Regex key selections fold ASCII only and match keys as bytes**, as
  ModSecurity v3 compiles them (PCRE caseless, without UTF): `!ARGS:/^session/`
  still leaves `SESSION`, and no longer leaves `ſession` (U+017F). `\w`, `\d`
  and `.` are ASCII and single bytes there too.

### Performance

- A regex selection or exclusion (`ARGS:/^user/`, `!REQUEST_COOKIES:/__utm/`)
  is compiled once, as the rule is read, and one compiled program serves every
  rule and thread naming it. `cached_regex` handed out a clone per use, and a
  cloned `Regex` starts with an empty cache pool, so each match allocated the
  matcher's scratch space again: once per cookie for each CRS rule excluding
  `/__utm/`, and once per argument for each regex exclusion.

- What a match does (`setvar`, `ctl:`, flow and disruptive action) is
  worked out per rule at load and read in place, and a `setvar` no longer
  copies its collection, name and operation before it is applied. (#103)

### API changes

- `Selection::Regex` holds a `KeyRegex` (compiled), not the pattern text;
  `KeyRegex::as_str` gives the text.
- `VariableSpec::exclusions` is a `Vec<TargetExclusion>` (parsed), not
  `Vec<String>`; `TargetExclusion::text` gives the text.
- `Collection::get_regex`, `HashMapCollection::iter_regex` and
  `TxCollection::iter_regex` take a `&KeyRegex`.
- `CompiledRule` gains a public `on_match` field (the prepared result of its
  actions), which breaks code that builds one with a struct literal. (#103)

## [0.9.0] - 2026-11-21

No change to what rules match. `CompiledRule` gains two public fields
(`tags`, `skip_after_index`), which breaks code that builds one with a struct
literal; hence the minor version.

### Performance

- Rule targets and `%{...}` macros read collections in place:
  `HashMapCollection` and `TxCollection` gain `iter`, `values` and
  `iter_regex`, which hand out what `all`, `get` and `get_regex` used to
  collect into a list first. (#98)
- A rule's tags and the position its `skipAfter` resumes at are prepared
  at load, so `ctl:ruleRemoveTargetByTag` no longer scans the actions of
  every later rule and a jump no longer looks its marker up by name. (#100)

## [0.8.1] - 2026-11-21

A security fix: with the OWASP CRS at blocking paranoia level 3, attacks were
not blocked. Upgrade if you run level 3; levels 1, 2 and 4 are not affected.

### Fixed

- **`skipAfter` to a marker directly after the rule skips nothing.** It used
  to skip the rest of the phase, as for a marker that is not ahead. CRS rule
  files end with their paranoia-level gates directly before the file's end
  marker, and at paranoia level 3 those gates fire in the files without
  level-4 rules, so from `REQUEST-911` on nothing was evaluated, including
  the blocking evaluation: a level-3 deployment did not block. Levels 1, 2
  and 4 were not affected. (#97)

## [0.8.0] - 2026-11-21

CRS conformance: 4,949 to 4,969 of 5,184 runnable cases.

### Behavior changes

- **Regex key selections compare keys case-insensitively**, as in ModSecurity
  v3: `ARGS:/^user/`, `TX:/.../` and `!ARGS:/.../` now match keys in any
  case. CRS 922110 now sees the multipart Content-Type keys 922150 sets. Unlike
  v3, which folds ASCII only, non-ASCII letters fold too. (#83, by PQCrypta)

- **`@detectSQLi` gives libinjection's verdict.** It used to be a set of
  regular expressions and a small fingerprint list, which matched ordinary
  crawler User-Agents (AhrefsBot, PetalBot, `meta-externalagent`, ...) under
  CRS 942100 and missed some injections. It is now a port of libinjection
  v4.0.2's SQLi detector: the same tokenizer, folding, fingerprint list and
  false-positive filter, so the verdict and the reported fingerprint (`TX:0`)
  match C libinjection. Some inputs that matched before no longer do, and some
  that did not now do. (#84)
- **Rules after a form feed, vertical tab or Unicode space are loaded.** Any
  whitespace character other than space, tab or carriage return between
  directives used to end the configuration silently, dropping every directive
  after it. Those characters now separate tokens, and U+0085, U+2028 and
  U+2029 end a line or a comment. v3 accepts none of them, so the load logs
  one warning per distinct character with its position. Content that used to
  be dropped is now parsed, so an error in it surfaces at load. (#79)
- **An unquoted argument keeps a leading backslash.** `SecRule REQUEST_URI
  \.php$` compiled `.php$` and now compiles `\.php$`; `Include
  \\server\share\rules.conf` and `SecMarker \name` keep theirs too. A stray
  backslash outside a word is still ignored, now with a warning. (#79)
- **A numeric operator with a bare macro name never matches.** `@gt
  %{REMOTE_PORT}` was expanded as `tx.REMOTE_PORT` and compared against 0. v3
  reads a bare name as the variable, which the engine cannot resolve in an
  operand, so `@eq`, `@gt`, `@lt`, `@ge` and `@le` with a bare name other than
  `MATCHED_VAR` or `MATCHED_VAR_NAME` are handled like a macro on an
  unresolvable collection: no match, and one load warning per macro. Other
  operators and `setvar` still read a bare name from TX. (#87)

### Performance

- `@rx` answers a value that does not match without allocating capture
  slots. (#91)
- A rule's message, tags and other metadata are collected when it
  intervenes, not copied on every match. (#92)
- `%{...}` macros in operands and `setvar` are expanded without running a
  regex, and whether an operand holds one is decided at load. (#93)
- Rule targets are resolved without copying each variable's name and
  value; a name is rendered only for a value that matches. (#94)

## [0.7.0] - 2026-11-21

CRS conformance: 4,900 to 4,949 of 5,184 runnable cases.

### Behavior changes

Changes that alter what loads or what rules match. Read these before
upgrading.

- **A missing literal `Include` is a load error.** It used to be skipped
  silently. A glob with no matches is still allowed. A relative path is now
  tried as given (relative to the working directory) first and beside the
  declaring file second, as in ModSecurity v3; 0.6.0 tried the other order, so
  a config where both files exist can now load the other one. The limit of 100
  `Include` directives is replaced by a nesting limit of 100 levels, and a file
  that includes itself is reported as a cycle. A glob match that cannot be
  inspected, such as a dangling symlink, is skipped with a warning.
  Configuration includes load atomically: a failed load leaves the previous
  configuration in place. (#76)
- **`SecRuleRemoveByTag` and `SecRuleRemoveByMsg` are supported.** They were
  previously logged and skipped, so the rules they name ran. Like
  `SecRuleRemoveById`, they apply to the whole ruleset wherever they are
  declared, and remove a chain with its starter. Tags and messages are
  compared exactly against the rule text. (#77)
- **The engine no longer writes TX score variables.** At the end of every
  phase it used to overwrite `tx.anomaly_score` and seven per-category scores
  (`tx.sql_injection_score`, `tx.xss_score`, ...) from an internal tracker, so
  a score a rule set in one phase read 0 in the next, and those variables
  existed even when no rule had set them. TX is now left to the rules, and
  `Transaction::anomaly_score()` reads `TX:anomaly_score`. The public
  `AnomalyScore` type remains but the engine no longer uses it. (#81)
- **Literal TX assignments keep their spelling.** `setvar:tx.code=007` stored
  `7`; it now stores `007`, so a later string comparison sees what the rule
  wrote. (#78)
- **`setvar` into a collection other than TX is skipped, with a warning.**
  Writes to `ip.`, `session.`, `user.`, `global.` or `resource.` used to land in
  TX under the same member name, so `setvar:ip.score=1` overwrote `TX:score`.
  They are now removed when the rules load, with one warning per collection,
  and the rest of the rule still runs. (#78)
- **CRS rules gated on `ctl:ruleRemoveByTag` take effect.** CRS sampling mode
  (901410, 901450) and the 905110 exception for Apache's internal dummy
  connection now work. Embedders must pass the real client address
  (`Transaction::set_client_addr`); a loopback `REMOTE_ADDR` with a matching
  request skips the CRS. 905100 stays inert (see
  [`docs/v3-compatibility.md`](docs/v3-compatibility.md)). (#67)
- **`setvar` arithmetic saturates** at `i64::MIN` and `i64::MAX`. An operand
  outside the range, including one expanded from request data
  (`=+%{tx.1}`), used to panic in builds with overflow checks; it can no
  longer crash a transaction or wrap a score below a blocking threshold. (#82)
- **Numeric operators compare empty and non-numeric operands as 0.** `@eq`,
  `@gt`, `@lt`, `@ge` and `@le` read both sides as v3 does (`atoll`/`stoi`):
  leading whitespace skipped, an optional sign, digits up to the first other
  byte, 0 if there are none. Previously such an operand was a no-match, and a
  negated rule (`!@eq 0`) then matched: the recommended configuration's
  request body checks (200002, 200003) denied requests whose value was empty.
  An argument using a macro on a collection the engine cannot resolve
  (`%{env.MAX_LEN}`) is the exception: the rule never matches, and the load
  logs one warning per macro with the number of rules affected. (#80)
- **`t:urlDecodeUni` folds full-width ASCII escapes** (`%uFF01`..`%uFF5E`) to
  the ASCII characters they stand for, so `%uFF1C` decodes to `<`. Literal
  full-width characters in the input are left as they are. (#71)

### Added

- `ctl:ruleRemoveByTag` and `ctl:ruleRemoveTargetByTag`. Tags match exactly
  and case-sensitively; removals accumulate and affect rules evaluated
  afterwards. (#67)
- `UNIQUE_ID`: each transaction gets a distinct, unpredictable identifier.
  `Transaction::set_unique_id` replaces it with the application's own request
  ID, which must not be client-controlled. (#67)
- `FILES_SIZES` and `FILES_COMBINED_SIZE`, measured in bytes by the multipart
  processor, which now splits the body as bytes. CRS 920410's upload limit is
  enforced. (#67)
- `ctl:forceRequestBodyVariable` is accepted. It has nothing to do:
  `REQUEST_BODY` always holds the raw body. (#67)
- A benchmark of request latency against the full OWASP CRS 4.25.0, with
  setup in `benches/README.md`. (#69)

### Fixed

- `t:normalizePathWin` emits forward slashes, and converts backslashes before
  resolving path components. (#70)
- `t:utf8toUnicode` encodes non-ASCII code points in the IIS `%u` form. (#72)
- Rule IDs in balanced quotes (`id:'942100'`) parse, with the same range checks
  as unquoted IDs. (#73)
- `@ipMatch` matches IPv4-mapped IPv6 addresses against the masked network
  number, for inline and file-based lists. (#74)
- A single-quoted `SecRuleRemoveByTag` or `SecRuleRemoveByMsg` value is
  unquoted, and a trailing `\` followed by a blank line no longer pulls the
  next directive into the value. (#77)
- When an unknown directive is skipped, the line after it is no longer
  swallowed if the directive ends in a comment. (#76)

### Performance

- Phase rules are borrowed from the compiled ruleset instead of copied for
  every request. (#75)
- Multipart bodies are split with `memchr::memmem`. (#67)

## Earlier releases

0.1.2 through 0.6.0 are tagged in Git (`v0.1.2` ... `v0.6.0`); see the tags
and the commit history for what each contains.

[Unreleased]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.14.0...HEAD
[0.14.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.13.3...v0.14.0
[0.13.3]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.6.0...v0.7.0
