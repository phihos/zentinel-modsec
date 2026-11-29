//! Outcome of every stage of the OWASP CRS regression corpus with
//! [`CompileOptions::CORAZA`], against outcomes pinned per stage.
//!
//! `crs_conformance` counts the stages whose expectation holds. This compares
//! what each stage answers — `pass`, or which expected rule ID is missing and
//! which rejected one fired — with `fixtures/crs-coraza-stage-outcomes.tsv`,
//! the outcomes of a reference that answers as Coraza does. A stage that
//! fails the corpus the way the reference fails it agrees; one that passes
//! where the reference does not, does not.
//!
//! The ruleset is loaded as the reference loads it: the recommended phase 1
//! rules that select the XML and JSON body processors, the rule engine and
//! request body access on, `crs-setup.conf`, the corpus's own setup rule and
//! the CRS rules. `CompileOptions::CORAZA` is the one thing selected on top;
//! the Content-Type selects the JSON and XML processors too, as it does by
//! default.
//!
//! The fixture names the CRS commit it was recorded on (30cb436, the commit
//! `crs_conformance` runs on too), and holds one section per YAML file below
//! `tests/regression/tests`: `test_id.stage`, a tab, and the outcome.
//!
//! `CRS_DIR` names the checkout and `SKIP_CRS_CONFORMANCE=1` skips the test,
//! as for `crs_conformance`. `CRS_STAGE_OUTCOMES=<file>` writes every stage
//! with its outcome and the rule IDs that matched.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zentinel_modsec::engine::ruleset::{CompileOptions, CompiledRuleset};
use zentinel_modsec::parser::Parser;
use zentinel_modsec::ModSecurity;

/// Stages whose outcome is the pinned one — exactly, so that a gain is
/// acknowledged in the commit that causes it and a loss cannot pass.
///
/// 4093: the corpus as `CompileOptions::CORAZA` first ran it.
/// 5182: `REQBODY_PROCESSOR` is empty, not absent, while no processor is
/// selected, so CRS 901340 asks for the body of a request without a
/// Content-Type (1089 stages).
/// 5185: the byte regex keeps a repeated repetition, `(?:\d+)?` (920200, 3
/// stages).
/// 5186: a JSON array has its length as an argument (934210, 1 stage).
///
/// The one stage left is `920540.yaml#5.1`. The reference was recorded with
/// every rule in its declared phase. With `multiphase`, 920540 reads
/// `ARGS_GET` in phase 1, before the phase 2 rule that removes it for a JSON
/// body runs, and the reference answers the same when it evaluates that way.
const MATCHING: usize = 5186;

// --- corpus schema (only the fields this harness uses) ---------------------

#[derive(Deserialize)]
struct TestFile {
    tests: Vec<Test>,
}
#[derive(Deserialize)]
struct Test {
    test_id: u64,
    stages: Vec<Stage>,
}
#[derive(Deserialize)]
struct Stage {
    input: Input,
    #[serde(default)]
    output: Output,
}
#[derive(Deserialize, Default)]
struct Input {
    #[serde(default)]
    dest_addr: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, Scalar>,
    #[serde(default)]
    data: Option<Scalar>,
    #[serde(default)]
    encoded_request: Option<String>,
    #[serde(default)]
    autocomplete_headers: Option<bool>,
}
#[derive(Deserialize, Default)]
struct Output {
    #[serde(default)]
    log: Option<Log>,
}
#[derive(Deserialize, Default)]
struct Log {
    #[serde(default)]
    expect_ids: Vec<Scalar>,
    #[serde(default)]
    no_expect_ids: Vec<Scalar>,
}

/// YAML scalars appear as strings or numbers; `data` may be a block sequence.
#[derive(Deserialize)]
#[serde(untagged)]
enum Scalar {
    Text(String),
    Number(serde_yaml::Number),
    Bool(bool),
    Parts(Vec<Scalar>),
}

fn scalar(value: &Scalar) -> String {
    match value {
        Scalar::Text(s) => s.clone(),
        Scalar::Number(n) => n.to_string(),
        Scalar::Bool(b) => b.to_string(),
        Scalar::Parts(items) => items.iter().map(scalar).collect(),
    }
}

// --- fixture ---------------------------------------------------------------

fn crs_dir() -> Option<PathBuf> {
    if std::env::var_os("SKIP_CRS_CONFORMANCE").is_some() {
        return None;
    }
    let dir = std::env::var("CRS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("test-rules/crs"));
    assert!(
        dir.join("crs-setup.conf").is_file(),
        "OWASP CRS checkout not found at {}. CRS_DIR overrides the location; \
         SKIP_CRS_CONFORMANCE=1 skips this test locally.",
        dir.display()
    );
    Some(dir)
}

// Recommended phase-1 selectors, installed before CRS reads REQBODY_PROCESSOR.
const REQUEST_PROCESSORS: &str = r#"SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
     "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
     "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^application/[a-z0-9.-]+[+]json" \
     "id:'200006',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON""#;

/// The configuration the corpus documents for itself: detection-only, paranoia
/// 4, and the size limits its tests assume.
const FTW_SETUP: &str = r#"SecAction "id:900005,phase:1,nolog,pass,\
    ctl:ruleEngine=DetectionOnly,\
    ctl:ruleRemoveById=910000,\
    setvar:tx.blocking_paranoia_level=4,\
    setvar:tx.crs_validate_utf8_encoding=1,\
    setvar:tx.arg_name_length=100,\
    setvar:tx.arg_length=400,\
    setvar:tx.total_arg_length=64000,\
    setvar:tx.max_num_args=255,\
    setvar:tx.max_file_size=64100,\
    setvar:tx.combined_file_sizes=65535""#;

fn load(dir: &Path) -> ModSecurity {
    let dir = std::fs::canonicalize(dir).expect("CRS dir");
    let d = dir.display();
    // Include directives rather than spliced file contents: CRS `.data` paths
    // are relative to the rule file naming them.
    let cfg = format!(
        "{REQUEST_PROCESSORS}\nSecRuleEngine On\nSecRequestBodyAccess On\n\
         Include \"{d}/crs-setup.conf\"\n{FTW_SETUP}\nInclude \"{d}/rules/*.conf\"\n"
    );
    let mut parser = Parser::new();
    parser.parse(&cfg).expect("CRS should parse");
    let rules = CompiledRuleset::compile_with_options(parser.into_directives(), options())
        .expect("CRS should load");
    ModSecurity::new(rules)
}

/// What the corpus is compiled with.
fn options() -> CompileOptions {
    CompileOptions::CORAZA
}

/// Drive one corpus stage and return the rule IDs that matched.
fn run_stage(m: &ModSecurity, input: &Input) -> Result<Vec<String>, String> {
    let mut tx = m.new_transaction();
    let uri = input.uri.clone().unwrap_or_else(|| "/".into());
    let method = input.method.clone().unwrap_or_else(|| "GET".into());
    let version = input.version.clone().unwrap_or_else(|| "HTTP/1.1".into());
    tx.process_uri(&uri, &method, &version)
        .map_err(|e| format!("URI: {e}"))?;

    let has = |n: &str| input.headers.keys().any(|k| k.eq_ignore_ascii_case(n));
    for (k, v) in &input.headers {
        tx.add_request_header(k, &scalar(v))
            .map_err(|e| format!("request header: {e}"))?;
    }
    let body = input.data.as_ref().map(scalar).unwrap_or_default();
    // go-ftw fills these in unless a test opts out.
    if input.autocomplete_headers.unwrap_or(true) {
        if !has("Host") {
            let host = input
                .dest_addr
                .clone()
                .unwrap_or_else(|| "localhost".into());
            tx.add_request_header("Host", &host)
                .map_err(|e| format!("auto header: {e}"))?;
        }
        if !has("User-Agent") {
            tx.add_request_header("User-Agent", "go-ftw")
                .map_err(|e| format!("auto header: {e}"))?;
        }
        if !has("Accept") {
            tx.add_request_header("Accept", "*/*")
                .map_err(|e| format!("auto header: {e}"))?;
        }
        if !body.is_empty() && !has("Content-Length") {
            tx.add_request_header("Content-Length", &body.len().to_string())
                .map_err(|e| format!("auto header: {e}"))?;
        }
    }
    tx.process_request_headers()
        .map_err(|e| format!("phase 1: {e}"))?;
    if !body.is_empty() {
        tx.append_request_body(body.as_bytes())
            .map_err(|e| format!("body write: {e}"))?;
    }
    tx.process_request_body()
        .map_err(|e| format!("phase 2: {e}"))?;
    Ok(tx.matched_rules().to_vec())
}

/// The outcome of a stage the engine was driven through, and what matched.
fn outcome(m: &ModSecurity, stage: &Stage, log: &Log) -> (String, String) {
    let ids = match run_stage(m, &stage.input) {
        Ok(ids) => ids,
        Err(error) => return (format!("error:{error}"), String::new()),
    };
    let mut differences = Vec::new();
    for wanted in log.expect_ids.iter().map(scalar) {
        if !ids.contains(&wanted) {
            differences.push(format!("missing:{wanted}"));
        }
    }
    for rejected in log.no_expect_ids.iter().map(scalar) {
        if ids.contains(&rejected) {
            differences.push(format!("unexpected:{rejected}"));
        }
    }
    let outcome = if differences.is_empty() {
        "pass".into()
    } else {
        differences.join(",")
    };
    (outcome, ids.join(","))
}

// --- the gate --------------------------------------------------------------

#[test]
fn stage_outcomes_with_coraza_options() {
    let Some(dir) = crs_dir() else { return };
    let m = load(&dir);

    let root = dir.join("tests/regression/tests");
    // Stage, to its outcome and the rule IDs that matched.
    let mut report = BTreeMap::new();
    for entry in walkdir::WalkDir::new(&root) {
        let entry = entry.expect("walk pinned corpus");
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "yaml" && e != "yml") {
            continue;
        }
        let file = path.strip_prefix(&root).unwrap().to_str().unwrap();
        let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {file}: {e}"));
        if text
            .lines()
            .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
        {
            report.insert(format!("{file}#-"), ("comment-only".into(), String::new()));
            continue;
        }
        let parsed = serde_yaml::from_str::<TestFile>(&text)
            .unwrap_or_else(|e| panic!("decode {file}: {e}"));
        for test in parsed.tests {
            for (index, stage) in test.stages.iter().enumerate() {
                let id = format!("{file}#{}.{}", test.test_id, index + 1);
                let status = if stage.input.encoded_request.is_some() {
                    ("skip-encoded".into(), String::new())
                } else if let Some(log) = stage
                    .output
                    .log
                    .as_ref()
                    .filter(|log| !(log.expect_ids.is_empty() && log.no_expect_ids.is_empty()))
                {
                    outcome(&m, stage, log)
                } else {
                    ("skip-no-rule-ids".into(), String::new())
                };
                assert!(
                    report.insert(id.clone(), status).is_none(),
                    "duplicate stage {id}"
                );
            }
        }
    }
    if let Some(path) = std::env::var_os("CRS_STAGE_OUTCOMES") {
        let text = report
            .iter()
            .map(|(id, (outcome, ids))| format!("{id}\t{outcome}\t{ids}\n"))
            .collect::<String>();
        std::fs::write(path, text).expect("write stage outcomes");
    }

    let expected = expected_outcomes();
    assert!(
        expected.keys().eq(report.keys()),
        "the corpus at {} is not the one the fixture was recorded on",
        dir.display()
    );
    let evaluated = |outcome: &str| !outcome.starts_with("skip-") && outcome != "comment-only";
    let stages = expected.values().filter(|o| evaluated(o)).count();
    let differing: Vec<String> = expected
        .iter()
        .filter(|(_, pinned)| evaluated(pinned))
        .filter_map(|(id, pinned)| {
            let (actual, _) = &report[id];
            (pinned != actual).then(|| format!("{id}: {pinned} -> {actual}"))
        })
        .collect();
    let matching = stages - differing.len();
    println!(
        "{stages} stages evaluated, {matching} with the pinned outcome, {} differing:\n{}",
        differing.len(),
        differing.join("\n")
    );
    assert_eq!(
        matching, MATCHING,
        "stages with the pinned outcome changed; set MATCHING to {matching} in the commit \
         that gains them, or see the list above for the ones lost"
    );
}

/// The fixture groups the pinned outcomes by path.
fn expected_outcomes() -> BTreeMap<String, String> {
    let mut expected = BTreeMap::new();
    let mut file = "";
    for line in include_str!("fixtures/crs-coraza-stage-outcomes.tsv").lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some(path) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            file = path;
            continue;
        }
        let (stage, outcome) = line.split_once('\t').expect("stage and outcome");
        let id = format!("{file}#{stage}");
        assert!(
            expected.insert(id.clone(), outcome.to_owned()).is_none(),
            "duplicate expected stage {id}"
        );
    }
    expected
}
