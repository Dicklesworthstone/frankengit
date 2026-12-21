//! Read retained producer bytes once. A duplicate producer never supersedes
//! a failed first attempt. The ledger owns row status and claim evaluation.
use super::{Check, digest, read};
use fgit_evidence::compat_ledger::{
    ProducerVerdict, ReleaseProfile, TargetMatrix, TierABinding, VerdictKind,
};
use fgit_schema::json::{self, Object, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

const TIERS: &str = include_str!("../../../../registries/compatibility_tiers.tsv");
const STOCK_TRANSPORT: &str = "scripts/e2e/suites/transport/stock_transport_capabilities.sh";
const MAX_INPUT: usize = 64 * 1024 * 1024;
const MAX_JSON_INPUT: usize = 1024 * 1024;
pub(super) const MAX_RUNS: usize = 256;

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn text<'a>(obj: &'a Object, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::text)
        .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control))
        .ok_or_else(|| format!("invalid {key}"))
}
fn object<'a>(obj: &'a Object, key: &str) -> Result<&'a Object, String> {
    obj.get(key)
        .and_then(Value::object)
        .ok_or_else(|| format!("missing {key}"))
}
fn number(obj: &Object, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(Value::unsigned)
        .ok_or_else(|| format!("invalid {key}"))
}
fn array<'a>(obj: &'a Object, key: &str) -> Result<&'a [Value], String> {
    match obj.get(key) {
        Some(Value::Array(items)) => Ok(items),
        _ => Err(format!("invalid {key}")),
    }
}
fn parse(bytes: &[u8]) -> Result<Object, String> {
    match json::parse_with(
        bytes,
        json::Limits {
            input: MAX_JSON_INPUT,
            nodes: 65536,
            items: 16384,
            string: 65536,
            ..json::REQUEST_LIMITS
        },
    )? {
        Value::Object(o) => Ok(o),
        _ => Err("expected JSON object".into()),
    }
}
fn unique_strings(obj: &Object, key: &str) -> Result<BTreeSet<String>, String> {
    let mut values = BTreeSet::new();
    for item in array(obj, key)? {
        let s = item.text().ok_or("invalid array item")?;
        if s.is_empty() || s.len() > 1024 || !values.insert(s.to_owned()) {
            return Err(format!("invalid or duplicate {key}"));
        }
    }
    Ok(values)
}

#[derive(Clone)]
pub(super) struct Run {
    verdict: ProducerVerdict,
    id: String,
    fg_sha256: Option<String>,
    passed: BTreeSet<String>,
}

pub(super) fn parse_run(bytes: &[u8], path: &str, check: &Check<'_>) -> Result<Run, String> {
    parse_events(bytes, path, check, None)
}

// The stock transport helper also supports focused diagnostics. Those paths
// return before the full clone check, even though their terminal can pass.
// Require this check for each client, object format and transport so changing
// the focus label alone cannot make a diagnostic run release evidence.
fn require_full_transport(fields: &Object, passed: &BTreeSet<String>) -> Result<(), String> {
    if fields.get("focus").and_then(Value::text) != Some("all") {
        return Err("stock transport terminal requires focus=all".into());
    }
    for id in [
        "TCAP-host-campaign",
        "TCAP-pinned-campaign",
        "TCAP-pinned-identity",
    ] {
        if !passed.contains(id) {
            return Err(format!("stock transport missing {id}"));
        }
    }
    for client in ["host", "pinned"] {
        for fmt in ["sha1", "sha256"] {
            for protocol in ["git", "http", "ssh"] {
                let id = format!("TCAP-{client}-{fmt}-{protocol}-clone");
                if !passed.contains(&id) {
                    return Err(format!("stock transport missing {id}"));
                }
            }
        }
    }
    Ok(())
}

fn parse_events(
    bytes: &[u8],
    path: &str,
    check: &Check<'_>,
    parent: Option<&Object>,
) -> Result<Run, String> {
    let Some(content) = bytes.strip_suffix(b"\n") else {
        return Err("truncated NDJSON".into());
    };
    let mut identity = None;
    let mut assertions = BTreeSet::new();
    let mut passed = BTreeSet::new();
    let mut divergences = BTreeSet::new();
    let mut pin = None;
    let mut client = None;
    let mut declared = None;
    let mut binary: Option<String> = None;
    let mut binary_suite = false;
    let mut failed = false;
    let mut lines = content.split(|b| *b == b'\n').enumerate().peekable();
    while let Some((idx, line)) = lines.next() {
        check()?;
        let row = parse(line).map_err(|e| format!("line {}: {e}", idx + 1))?;
        let kind = text(&row, "kind")?;
        let seq = number(&row, "seq")?;
        if text(&row, "schema")? != "frankengit.e2e.v1"
            || number(&row, "schema_version")? != 1
            || seq != idx as u64 + 1
            || (idx == 0) != (kind == "run_begin")
        {
            return Err(format!("invalid event sequence at line {}", idx + 1));
        }
        let env = object(&row, "env")?;
        let fields = object(&row, "fields")?;
        if let Some(script) = parent {
            let expected = object(script, "env")?;
            if [
                "revision",
                "toolchain",
                "profile",
                "target",
                "features",
                "revision_dirty",
            ]
            .iter()
            .any(|key| env.get(*key) != expected.get(*key))
                || number(&row, "attempt")? != 1
            {
                return Err("child build or attempt differs from runner".into());
            }
            if kind == "terminal"
                && (number(script, "records")? != seq
                    || text(script, "evidence_kind")? != text(fields, "kind")?)
            {
                return Err("child terminal differs from runner".into());
            }
        }
        let current = (
            text(&row, "run_id")?.to_owned(),
            text(&row, "script")?.to_owned(),
            text(env, "revision")?.to_owned(),
            text(env, "toolchain")?.to_owned(),
        );
        if identity.get_or_insert_with(|| current.clone()) != &current {
            return Err("mixed runs or candidate pins".into());
        }
        if current.1 == STOCK_TRANSPORT
            && fields.get("focus").is_some_and(|v| v.text() != Some("all"))
        {
            return Err("stock transport release evidence requires focus=all".into());
        }
        failed |= number(&row, "attempt")? != 1
            || matches!(env.get("revision_dirty"), Some(Value::Bool(true)));
        for (map, key, slot) in [
            (fields, "oracle_pin", &mut pin),
            (fields, "git_version", &mut client),
            (fields, "release_profile", &mut declared),
        ] {
            if map.contains_key(key) {
                let value = text(map, key)?;
                if slot.get_or_insert_with(|| value.to_owned()).as_str() != value {
                    return Err(format!("conflicting {key}"));
                }
            }
        }
        // The launcher and older suite helpers use different names for the
        // same executable. Check all supplied labels, including the terminal.
        binary_suite |= fields.get("kind").and_then(Value::text) == Some("e2e-binary");
        for key in ["fg_sha256", "fg_digest", "binary_sha256"] {
            if fields.contains_key(key) {
                let value = text(fields, key)?;
                if !is_digest(value)
                    || binary.get_or_insert_with(|| value.to_owned()).as_str() != value
                {
                    return Err(format!("invalid or conflicting {key}"));
                }
            }
        }
        // env.profile usually describes the compiler (debug/release).
        // Keep any explicit release binding separate from that build label.
        if let Some(release) = env.get("release_profile").or_else(|| {
            env.get("profile")
                .filter(|v| v.text().and_then(ReleaseProfile::parse).is_some())
        }) {
            let release = release.text().ok_or("invalid release profile")?;
            if declared.get_or_insert_with(|| release.to_owned()).as_str() != release {
                return Err("conflicting release profile".into());
            }
        }
        if fields.contains_key("divergences") {
            divergences.extend(unique_strings(fields, "divergences")?);
        }
        if divergences.len() > 128 || assertions.len() > 16384 {
            return Err("receipt item limit".into());
        }
        if kind == "assert" {
            let id = text(&row, "acceptance_id")?;
            if !assertions.insert(id.to_owned()) {
                return Err("duplicate assertion".into());
            }
            if text(object(&row, "result")?, "status")? == "pass" {
                passed.insert(id.to_owned());
            }
        }
        if kind != "terminal" {
            continue;
        }
        if lines.peek().is_some() {
            return Err("trailing events after terminal".into());
        }
        let t = object(&row, "terminal")?;
        let result = object(&row, "result")?;
        if text(result, "status")? != text(t, "status")?
            || number(result, "exit_code")? != number(t, "exit_code")?
        {
            return Err("inconsistent terminal outcome".into());
        }
        for (count, ids) in [
            ("failed", "failed_ids"),
            ("errors", "error_ids"),
            ("skipped", "skipped_ids"),
            ("unsupported", "unsupported_ids"),
        ] {
            if unique_strings(t, ids)?.len() as u64 != number(t, count)? {
                return Err(format!("inconsistent terminal {count} inventory"));
            }
        }
        let total = number(t, "assertions_discovered")?;
        let success = number(t, "passed")?;
        let errors = number(t, "failed")?;
        let skipped = number(t, "skipped")?;
        let unsupported = number(t, "unsupported")?;
        if number(t, "record_count")? != seq
            || total != assertions.len() as u64
            || success != passed.len() as u64
            || unique_strings(t, "assertion_ids")? != assertions
            || unique_strings(t, "passed_ids")? != passed
        {
            return Err("terminal assertion inventory mismatch".into());
        }
        failed |= text(t, "status")? != "pass"
            || text(t, "first_attempt_status")? != "pass"
            || number(t, "exit_code")? != 0
            || errors != 0
            || number(t, "errors")? != 0
            || number(t, "timeouts")? != 0
            || number(t, "obligations_outstanding")? != 0
            || text(t, "containment")? != "ok"
            || !matches!(text(t, "cleanup_state")?, "ok" | "skipped")
            || !array(t, "cleanup_failures")?.is_empty()
            || !array(t, "orphans")?.is_empty()
            || !array(t, "duplicate_ids")?.is_empty();
        let verdict_kind = if total == 0 || t.get("zero_assertions") != Some(&Value::Bool(false)) {
            VerdictKind::ZeroRun
        } else if failed {
            VerdictKind::Fail
        } else if skipped > 0 {
            VerdictKind::Skipped
        } else if unsupported > 0 {
            VerdictKind::Unsupported
        } else if success != total {
            VerdictKind::Fail
        } else if divergences.is_empty() {
            VerdictKind::Pass
        } else {
            VerdictKind::PassWithAcceptedDivergence
        };
        let (id, producer_id, revision, toolchain) = current;
        if producer_id == STOCK_TRANSPORT
            && matches!(
                verdict_kind,
                VerdictKind::Pass | VerdictKind::PassWithAcceptedDivergence
            )
        {
            require_full_transport(fields, &passed)?;
        }
        if binary_suite && binary.is_none() && (declared.is_some() || parent.is_some()) {
            return Err("release binary receipt lacks executable digest".into());
        }
        return Ok(Run {
            id,
            fg_sha256: binary,
            passed,
            verdict: ProducerVerdict {
                row_id: String::new(),
                producer_id,
                verdict_kind,
                revision,
                toolchain,
                profile: declared.unwrap_or_else(|| "unbound".into()),
                oracle_pin: pin.unwrap_or_else(|| "unobserved".into()),
                client_version: client.unwrap_or_else(|| "unobserved".into()),
                artifact_path: path.into(),
                artifact_sha256: digest(bytes),
                assertions_total: total,
                assertions_passed: success,
                assertions_failed: errors,
                assertions_skipped: skipped,
                assertions_unsupported: unsupported,
                observed_divergences: divergences,
                bead_closed_hint: false,
            },
        });
    }
    Err("missing terminal".into())
}

// A Tier A summary has no toolchain field. Bind its exact set of registered
// assertion IDs to the *same* retained suite run before crediting a pass.
pub(super) struct Tier {
    suite: String,
    revision: String,
    fg_sha256: Option<String>,
    path: String,
    hash: String,
    surfaces: BTreeMap<String, Vec<(String, String, bool)>>,
}
fn tier(bytes: &[u8], path: &str) -> Result<Tier, String> {
    let doc = parse(bytes)?;
    if text(&doc, "schema")? != "frankengit.tier-a-receipt.v1"
        || text(&doc, "registry_sha256")? != digest(TIERS.as_bytes())
    {
        return Err("Tier A registry or schema mismatch".into());
    }
    let receipt_hash = |key: &str| {
        doc.get(key)
            .and_then(Value::text)
            .filter(|hash| is_digest(hash))
    };
    let fg_sha256 = receipt_hash("fg_sha256").map(str::to_owned);
    let tier_rows = array(&doc, "rows")?;
    let clean = doc.get("dirty") == Some(&Value::Bool(false))
        && text(&doc, "verdict")? == "pass"
        && fg_sha256.is_some()
        && receipt_hash("oracle_install_receipt_sha256").is_some()
        && object(&doc, "counts").is_ok_and(|counts| {
            counts.len() == 1 && number(counts, "pass").ok() == Some(tier_rows.len() as u64)
        });
    let mut rows = BTreeMap::new();
    for row in tier_rows {
        let row = row.object().ok_or("invalid Tier A row")?;
        if rows.insert(text(row, "id")?, row).is_some() {
            return Err("duplicate Tier A row".into());
        }
    }
    let mut surfaces = BTreeMap::<String, Vec<_>>::new();
    let mut suite = None;
    for line in TIERS.lines().filter(|s| s.starts_with("TA-")) {
        let fields: Vec<_> = line.split('\t').collect();
        if fields.len() != 11 {
            return Err("invalid Tier A registry".into());
        }
        let row = rows.remove(fields[0]).ok_or("missing Tier A row")?;
        for (key, value) in [
            "gcm_surfaces",
            "service",
            "transport",
            "protocol",
            "object_format",
            "operation",
            "oracle_pin",
            "owning_suite",
        ]
        .into_iter()
        .zip(&fields[2..10])
        {
            if text(row, key)? != *value {
                return Err(format!("Tier A {key} mismatch"));
            }
        }
        if suite.get_or_insert(fields[9]) != &fields[9] {
            return Err("multiple Tier A suites".into());
        }
        let ok = clean && text(row, "status")? == "pass";
        let run = row.get("run_id").and_then(Value::text).unwrap_or_default();
        for surface in fields[2].split(';') {
            surfaces.entry(surface.to_owned()).or_default().push((
                fields[0].to_owned(),
                run.to_owned(),
                ok,
            ));
        }
    }
    if !rows.is_empty() {
        return Err("unknown Tier A row".into());
    }
    Ok(Tier {
        suite: suite.ok_or("no Tier A suite")?.into(),
        revision: text(&doc, "revision")?.into(),
        fg_sha256,
        path: path.into(),
        hash: digest(bytes),
        surfaces,
    })
}

pub(super) fn bind(
    target: &TargetMatrix,
    runs: Vec<Run>,
    tier: Option<Tier>,
) -> Result<Vec<ProducerVerdict>, String> {
    let mut by_suite = BTreeMap::new();
    for run in runs {
        if by_suite
            .insert(run.verdict.producer_id.clone(), run)
            .is_some()
        {
            return Err("duplicate producer receipt".into());
        }
    }
    let mut verdicts = Vec::new();
    // Never combine passing evidence from two builds of one candidate. Failed
    // attempts (including the seeded wrapper) must still reach the evaluator.
    let mut candidates = BTreeMap::new();
    for row in target.rows() {
        let both = matches!(row.tier_a_binding, TierABinding::Both | TierABinding::TierA);
        for suite in &row.producer_suites {
            let Some(run) = by_suite.get(suite) else {
                continue;
            };
            let mut verdict = run.verdict.clone();
            verdict.row_id = row.id.clone();
            if both && suite.starts_with("scripts/e2e/suites/tier-a/") {
                let Some(tier) = &tier else { continue };
                let entries = tier
                    .surfaces
                    .get(&row.surface)
                    .ok_or("missing Tier A surface")?;
                if &tier.suite != suite
                    || tier.revision != verdict.revision
                    || tier.fg_sha256 != run.fg_sha256
                    || !entries
                        .iter()
                        .all(|(id, run_id, ok)| *ok && run_id == &run.id && run.passed.contains(id))
                {
                    verdict.verdict_kind = VerdictKind::Fail;
                }
                verdict.artifact_path = tier.path.clone();
                verdict.artifact_sha256 = tier.hash.clone();
            }
            if matches!(
                verdict.verdict_kind,
                VerdictKind::Pass | VerdictKind::PassWithAcceptedDivergence
            ) && let Some(hash) = run.fg_sha256.as_deref()
            {
                let v = &run.verdict;
                let key = (&v.revision, &v.toolchain, &v.profile);
                if *candidates.entry(key).or_insert(hash) != hash {
                    return Err("mixed producer binaries for the same release candidate".into());
                }
            }
            verdicts.push(verdict);
        }
    }
    Ok(verdicts)
}

// run_all.sh returns a successful aggregate only for an uninterrupted first
// attempt with complete assertion inventories. Never follow a log path named
// by a receipt. Resolve the known layout below the caller's directory instead.
pub(super) const NON_PASS_SETS: &[&str] = &[
    "failed",
    "skipped",
    "unsupported",
    "timed_out",
    "malformed_log",
    "truncated_log",
    "missing_terminal",
    "zero_assertion",
    "duplicate_id",
    "containment_failed",
    "exit_mismatch",
    "cleanup_failed",
    "not_run",
    "flaky",
    "manifest_missing",
    "manifest_unregistered",
    "manifest_required_not_passed",
    "manifest_wrong_terminal",
];

fn inventory(row: &Object, key: &str) -> Result<BTreeSet<String>, String> {
    let values = unique_strings(row, key)?;
    if number(row, &format!("{key}_count"))? != values.len() as u64 {
        return Err(format!("inconsistent runner {key} count"));
    }
    Ok(values)
}

fn runner_child(
    root: &Path,
    begin: &Object,
    script: &Object,
    budget: &mut usize,
    deadline: Instant,
    check: &Check<'_>,
) -> Result<Run, String> {
    let id = text(script, "script_id")?;
    if matches!(id, "." | "..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        || number(script, "attempts_run")? != 1
        || number(script, "exit_code")? != 0
        || text(script, "disposition")? != "ok"
        || text(script, "first_attempt_disposition")? != "ok"
    {
        return Err("invalid or unsuccessful runner attempt".into());
    }
    for key in [
        "failed_ids",
        "skipped_ids",
        "unsupported_ids",
        "error_ids",
        "duplicate_ids",
    ] {
        if !array(script, key)?.is_empty() {
            return Err(format!("nonempty runner {key}"));
        }
    }
    let mut dir = root.to_owned();
    for segment in ["scripts", id, "attempt-1"] {
        dir.push(segment);
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Err("invalid runner child directory".into());
        }
    }
    let log = dir.join("e2e.ndjson");
    let path = text(script, "log_path")?;
    if Path::new(path) != log || Path::new(text(script, "artifact_dir")?) != dir {
        return Err("runner child location mismatch".into());
    }
    let bytes = read(&log, *budget, deadline)?;
    *budget -= bytes.len();
    let run = parse_events(&bytes, path, check, Some(script))?;
    if text(script, "log_digest")?.strip_prefix("sha256:")
        != Some(run.verdict.artifact_sha256.as_str())
    {
        return Err("runner child log digest mismatch".into());
    }
    let producer = Path::new(&run.verdict.producer_id);
    let declared = Path::new(text(script, "script")?);
    // Explicit relative scripts get their basename from ra_script_id. The
    // repository discovery path uses a flattened, repo-relative script ID.
    let expected_id = if declared.is_absolute() {
        let suites = Path::new(text(begin, "suite_dir")?);
        let repository = suites.ancestors().nth(3).ok_or("invalid suite directory")?;
        if !suites.ends_with("scripts/e2e/suites")
            || declared.strip_prefix(repository).ok() != Some(producer)
        {
            return Err("runner producer location mismatch".into());
        }
        run.verdict
            .producer_id
            .strip_prefix("scripts/e2e/")
            .and_then(|p| p.strip_suffix(".sh"))
            .map(|p| p.replace('/', "-"))
    } else {
        if declared != producer {
            return Err("runner producer location mismatch".into());
        }
        producer
            .file_stem()
            .and_then(|p| p.to_str())
            .map(str::to_owned)
    };
    if expected_id.as_deref() != Some(id)
        || !matches!(
            run.verdict.verdict_kind,
            VerdictKind::Pass | VerdictKind::PassWithAcceptedDivergence
        )
        || run.passed != unique_strings(script, "passed_ids")?
        || run.passed != unique_strings(script, "assertion_ids")?
    {
        return Err("runner script disagrees with child".into());
    }
    Ok(run)
}

fn runner(
    bytes: &[u8],
    name: &str,
    budget: &mut usize,
    remaining_runs: usize,
    deadline: Instant,
    check: &Check<'_>,
) -> Result<Vec<Run>, String> {
    let path = Path::new(name);
    let root = path.parent().ok_or("missing runner root")?;
    let mut lines = bytes
        .strip_suffix(b"\n")
        .ok_or("truncated runner receipt")?
        .split(|b| *b == b'\n')
        .enumerate()
        .peekable();
    let mut runs = Vec::new();
    let mut scripts = BTreeSet::new();
    let mut assertions = BTreeSet::new();
    let mut begin = None;
    while let Some((index, line)) = lines.next() {
        check()?;
        let row = parse(line)?;
        let kind = text(&row, "kind")?;
        if text(&row, "schema")? != "frankengit.e2e.suite.v1"
            || number(&row, "schema_version")? != 1
            || number(&row, "seq")? != index as u64 + 1
        {
            return Err("invalid runner sequence".into());
        }
        let Some(first) = &begin else {
            if kind != "suite_begin" || Path::new(text(&row, "out_dir")?) != root {
                return Err("invalid runner root".into());
            }
            begin = Some(row);
            continue;
        };
        if text(&row, "run_id")? != text(first, "run_id")?
            || object(&row, "env")? != object(first, "env")?
        {
            return Err("mixed runner identities".into());
        }
        if kind == "suite_script" {
            if runs.len() >= remaining_runs || !scripts.insert(text(&row, "script_id")?.to_owned())
            {
                return Err("too many or duplicate runner scripts".into());
            }
            let run = runner_child(root, first, &row, budget, deadline, check)?;
            if !assertions.is_disjoint(&run.passed) {
                return Err("duplicate cross-script assertion".into());
            }
            assertions.extend(run.passed.iter().cloned());
            runs.push(run);
            continue;
        }
        if kind != "suite_terminal"
            || lines.peek().is_some()
            || runs.is_empty()
            || text(&row, "status")? != "pass"
            || Path::new(text(&row, "receipt_path")?) != path
            || Path::new(text(&row, "artifact_dir")?) != root
            || !array(&row, "cross_script_duplicate_ids")?.is_empty()
            || number(&row, "acceptance_id_count")? != assertions.len() as u64
            || unique_strings(&row, "acceptance_ids")? != assertions
        {
            return Err("incomplete runner terminal".into());
        }
        for key in NON_PASS_SETS {
            if !inventory(&row, key)?.is_empty() {
                return Err(format!("nonempty runner {key}"));
            }
        }
        for key in ["selected", "started", "passed"] {
            if inventory(&row, key)? != scripts {
                return Err(format!("runner {key} set mismatch"));
            }
        }
        let filtered = inventory(&row, "filtered")?;
        let discovered = inventory(first, "discovered")?;
        let required = inventory(&row, "manifest_required")?;
        let profile = first
            .get("suite_profile")
            .and_then(Value::text)
            .ok_or("missing suite_profile")?;
        // Uncovered areas are informational for a scoped profile. The
        // evaluator still requires every producer on each claimed row.
        inventory(&row, "manifest_uncovered_areas")?;
        let optional = inventory(&row, "manifest_optional")?;
        let profile_matches = if profile.is_empty() {
            required.is_empty() && optional.is_empty() && filtered.is_empty()
        } else {
            required == scripts
                && optional.is_disjoint(&scripts)
                && (ReleaseProfile::parse(profile).is_none()
                    || runs.iter().all(|run| run.verdict.profile == profile))
        };
        if !profile_matches
            || !filtered.is_disjoint(&scripts)
            || (&filtered | &scripts) != discovered
            || inventory(&row, "discovered")? != discovered
        {
            return Err("inconsistent runner selection".into());
        }
        // Commit to the original envelope, which itself names every child digest.
        let hash = digest(bytes);
        for run in &mut runs {
            run.verdict.artifact_path = name.to_owned();
            run.verdict.artifact_sha256.clone_from(&hash);
        }
        return Ok(runs);
    }
    Err("missing runner terminal".into())
}

pub(super) fn load(
    paths: &[&Path],
    target: &TargetMatrix,
    deadline: Instant,
    check: &Check<'_>,
) -> Result<Vec<ProducerVerdict>, String> {
    load_bounded(paths, target, deadline, check, MAX_INPUT)
}

pub(super) fn load_bounded(
    paths: &[&Path],
    target: &TargetMatrix,
    deadline: Instant,
    check: &Check<'_>,
    byte_limit: usize,
) -> Result<Vec<ProducerVerdict>, String> {
    if paths.len() > MAX_RUNS {
        return Err("receipt file limit".into());
    }
    // Only a file named explicitly may expand to a runner and its children.
    // A flat log directory cannot redirect reads into another directory.
    let mut files = Vec::new();
    for &path in paths {
        check()?;
        if !fs::symlink_metadata(path)
            .map_err(|e| e.to_string())?
            .is_dir()
        {
            if files.len() >= MAX_RUNS {
                return Err("receipt file limit".into());
            }
            files.push((path.to_owned(), true));
            continue;
        }
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            check()?;
            if files.len() >= MAX_RUNS {
                return Err("receipt file limit".into());
            }
            let file = entry.map_err(|e| e.to_string())?.path();
            if !matches!(
                file.extension().and_then(|s| s.to_str()),
                Some("ndjson" | "json")
            ) {
                return Err(format!(
                    "unexpected receipt directory entry {}",
                    file.display()
                ));
            }
            files.push((file, false));
        }
    }
    files.sort();
    let mut budget = byte_limit.min(MAX_INPUT);
    let mut runs = Vec::new();
    let mut summary = None;
    for (file, explicit) in files {
        check()?;
        let name = file
            .to_str()
            .filter(|s| s.len() <= 1024 && s.bytes().all(|b| (32..=126).contains(&b)))
            .ok_or("invalid artifact path")?;
        let is_summary = name.ends_with(".json");
        let limit = if is_summary && (!explicit || file.ends_with("tier_a_receipt.json")) {
            budget.min(MAX_JSON_INPUT)
        } else {
            budget
        };
        let bytes = read(&file, limit, deadline)?;
        budget -= bytes.len();
        if explicit
            && bytes
                .split(|b| *b == b'\n')
                .next()
                .and_then(|line| parse(line).ok())
                .is_some_and(|row| {
                    row.get("schema").and_then(Value::text) == Some("frankengit.e2e.suite.v1")
                })
        {
            runs.extend(runner(
                &bytes,
                name,
                &mut budget,
                MAX_RUNS - runs.len(),
                deadline,
                check,
            )?);
            check()?;
            let tier_path = file.with_file_name("tier_a_receipt.json");
            match fs::symlink_metadata(&tier_path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("{}: {error}", tier_path.display())),
                Ok(_) => {
                    if summary.is_some() {
                        return Err("duplicate Tier A receipt".into());
                    }
                    let tier_name = tier_path
                        .to_str()
                        .filter(|s| s.len() <= 1024 && s.bytes().all(|b| (32..=126).contains(&b)))
                        .ok_or("invalid Tier A receipt path")?;
                    let tier_bytes = read(&tier_path, budget.min(MAX_JSON_INPUT), deadline)?;
                    budget -= tier_bytes.len();
                    summary = Some(tier(&tier_bytes, tier_name)?);
                }
            }
        } else if is_summary {
            if summary.is_some() {
                return Err("duplicate Tier A receipt".into());
            }
            summary = Some(tier(&bytes, name)?);
        } else {
            if runs.len() >= MAX_RUNS {
                return Err("receipt run limit".into());
            }
            runs.push(parse_run(&bytes, name, check).map_err(|e| format!("{name}: {e}"))?);
        }
    }
    bind(target, runs, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat_ledger::{MATRIX, REGISTRY};

    #[test]
    fn tier_credit_requires_the_matching_binary_run_and_registered_tuples() {
        let target = TargetMatrix::parse_tsv_and_verify_matrix(REGISTRY, MATRIX).unwrap();
        let mut rows = Vec::new();
        let mut passed = BTreeSet::new();
        let mut suite = "";
        for line in TIERS.lines().filter(|s| s.starts_with("TA-")) {
            let f: Vec<_> = line.split('\t').collect();
            suite = f[9];
            passed.insert(f[0].to_owned());
            rows.push(json::object([
                ("id", json::text(f[0])),
                ("gcm_surfaces", json::text(f[2])),
                ("service", json::text(f[3])),
                ("transport", json::text(f[4])),
                ("protocol", json::text(f[5])),
                ("object_format", json::text(f[6])),
                ("operation", json::text(f[7])),
                ("oracle_pin", json::text(f[8])),
                ("owning_suite", json::text(suite)),
                ("status", json::text("pass")),
                ("run_id", json::text("first")),
            ]));
        }
        let revision = "a".repeat(40);
        let binary = digest(b"candidate");
        let summary = json::object([
            ("schema", json::text("frankengit.tier-a-receipt.v1")),
            ("registry_sha256", json::text(digest(TIERS.as_bytes()))),
            ("fg_sha256", json::text(&binary)),
            ("oracle_install_receipt_sha256", json::text(digest(b"pin"))),
            ("revision", json::text(&revision)),
            ("verdict", json::text("pass")),
            ("dirty", Value::Bool(false)),
            (
                "counts",
                json::object([("pass", json::number(rows.len() as u64))]),
            ),
            ("rows", Value::Array(rows)),
        ])
        .encode(1024 * 1024)
        .unwrap();
        let run = Run {
            id: "first".into(),
            fg_sha256: Some(binary.clone()),
            verdict: ProducerVerdict {
                row_id: String::new(),
                producer_id: suite.into(),
                verdict_kind: VerdictKind::Pass,
                revision,
                toolchain: "nightly-test".into(),
                profile: "single-node".into(),
                oracle_pin: "git-2.54.0".into(),
                client_version: "git-2.54.0".into(),
                artifact_path: "run.ndjson".into(),
                artifact_sha256: digest(b"run"),
                assertions_total: passed.len() as u64,
                assertions_passed: passed.len() as u64,
                assertions_failed: 0,
                assertions_skipped: 0,
                assertions_unsupported: 0,
                observed_divergences: BTreeSet::new(),
                bead_closed_hint: false,
            },
            passed,
        };
        let grade = |s: &str| {
            let tier = tier(s.as_bytes(), "tier.json").unwrap();
            let verdicts = bind(&target, vec![run.clone()], Some(tier)).unwrap();
            verdicts
                .into_iter()
                .find(|v| v.row_id == "GCM-008")
                .unwrap()
                .verdict_kind
        };
        assert_eq!(grade(&summary), VerdictKind::Pass);
        for changed in [
            summary.replace(&binary, &digest(b"different")),
            summary.replace("first", "second"),
            summary.replace("\"dirty\":false", "\"dirty\":true"),
            summary.replace("oracle_install_receipt_sha256", "other_digest"),
        ] {
            assert_eq!(grade(&changed), VerdictKind::Fail);
        }
        let swapped = summary.replace("\"object_format\":\"sha1\"", "\"object_format\":\"sha256\"");
        assert!(tier(swapped.as_bytes(), "tier.json").is_err());
    }
}
