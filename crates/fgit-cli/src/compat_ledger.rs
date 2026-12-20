//! FG-090 operator entrypoint. Only the evidence crate grades a matrix or emits claims.
mod receipts;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;
use std::time::Instant;

use fgit_evidence::compat_ledger::{
    CompatLedgerRefusal, CompatibilityLedger, GenerationContext, ReleaseProfile, TargetMatrix,
};
use fgit_schema::json::{self, Value};

use crate::verify_read::{hex, read_regular};

const USAGE:&str="fg compat-ledger generate|verify --profile single-node|v1-full --revision <candidate SHA> --receipts <file-or-directory> --registry <compatibility_ledger.tsv> --out <directory>
Generate writes a fresh directory. Verify recomputes and compares every output byte.
Supply the independent candidate revision. Record FGE_RELEASE_PROFILE on the producer run.
Use a complete run_all.sh receipt.ndjson with its original scripts directory, or individual .ndjson logs with tier_a_receipt.json for a Tier A run.
Repeat --receipts for disjoint producers or a separate Tier A summary. Each producer and the summary may appear only once.
Exit 0 for admissible claims, 1 for blocked rows, 2 for invalid input or a mismatched projection.";
const MATRIX: &str = include_str!("../../../docs/GIT_COMPATIBILITY_MATRIX.md");
const REGISTRY: &str = include_str!("../../../registries/compatibility_ledger.tsv");
const TOOLCHAIN: &str = include_str!("../../../rust-toolchain.toml");
const MAX_OUTPUT: usize = 16 * 1024 * 1024;
type Check<'a> = dyn Fn() -> Result<(), String> + 'a;

fn digest(bytes: &[u8]) -> String {
    hex(&fgit_crypto::sha256_digest(bytes))
}

fn read(path: &Path, limit: usize, deadline: Instant) -> Result<Vec<u8>, String> {
    read_regular(path, limit, "compat_input", false, deadline)
        .map_err(|e| format!("{}: {}", path.display(), e.detail))
}

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    if matches!(args,[flag] if flag=="--help"||flag=="-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    let Some((action, flags)) = args.split_first() else {
        return Err(USAGE.into());
    };
    if !matches!(action.as_str(), "generate" | "verify") || !flags.len().is_multiple_of(2) {
        return Err(USAGE.into());
    }
    let mut options = BTreeMap::new();
    let mut receipts = Vec::new();
    for pair in flags.chunks_exact(2) {
        let key = pair[0].as_str();
        if pair[1].is_empty() {
            return Err(USAGE.into());
        }
        if key == "--receipts" {
            if receipts.len() >= receipts::MAX_RUNS {
                return Err("receipt file limit".into());
            }
            receipts.push(Path::new(&pair[1]));
        } else if !matches!(key, "--profile" | "--revision" | "--registry" | "--out")
            || options.insert(key, pair[1].as_str()).is_some()
        {
            return Err(USAGE.into());
        }
    }
    if receipts.is_empty() {
        return Err("missing --receipts".into());
    }
    let get = |key: &str| {
        options
            .get(key)
            .copied()
            .ok_or_else(|| format!("missing {key}\n{USAGE}"))
    };
    let profile = ReleaseProfile::parse(get("--profile")?).ok_or("invalid release profile")?;
    let revision = get("--revision")?;
    if !matches!(revision.len(), 40 | 64)
        || !revision
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || revision.bytes().all(|b| b == b'0')
    {
        return Err("expected a full lowercase candidate revision".into());
    }
    let out = Path::new(get("--out")?);
    let registry = Path::new(get("--registry")?);
    let deadline = Instant::now()
        .checked_add(fgit_cli::command_timeout_duration())
        .ok_or("invalid deadline")?;
    let signals = fgit_node::TerminationSignals::install().map_err(|e| e.to_string())?;
    let check = || {
        if signals.requested() {
            Err("cancelled".into())
        } else if Instant::now() >= deadline {
            Err("deadline_exceeded".into())
        } else {
            Ok(())
        }
    };
    // A supplied copy cannot silently drop a release profile or producer.
    if read(registry, 1024 * 1024, deadline)? != REGISTRY.as_bytes() {
        return Err("registry differs from this executable's target bindings".into());
    }
    let target =
        TargetMatrix::parse_tsv_and_verify_matrix(REGISTRY, MATRIX).map_err(|e| e.to_string())?;
    let toolchain = TOOLCHAIN
        .lines()
        .find_map(|s| s.strip_prefix("channel = \"")?.strip_suffix('"'))
        .ok_or("missing dated toolchain")?;
    let context = GenerationContext {
        expected_revision: revision.into(),
        expected_toolchain: toolchain.into(),
        selected_profile: profile,
        matrix_sha256: digest(MATRIX.as_bytes()),
        default_client_version: "unobserved".into(),
        default_oracle_pin: "unobserved".into(),
    };
    let verdicts = receipts::load(&receipts, &target, deadline, &check)?;
    check()?;
    let ledger = CompatibilityLedger::generate(&target, &context, &verdicts, None)
        .map_err(|e| e.to_string())?;
    let output = render(&ledger)?;
    check()?;
    if action == "generate" {
        publish(out, &output, &check)?;
    } else {
        if !fs::symlink_metadata(out).is_ok_and(|m| m.is_dir()) {
            return Err("expected an existing ledger directory".into());
        }
        for (name, expected) in output.files() {
            check()?;
            if read(&out.join(name), MAX_OUTPUT, deadline)? != expected.as_bytes() {
                return Err(format!("projection_mismatch: {name}"));
            }
        }
    }
    println!(
        "{}",
        json::object([
            ("profile", json::text(profile.tag())),
            ("revision", json::text(revision)),
            ("rows", json::number(target.len() as u64)),
            (
                "blocking_rows",
                json::number(ledger.rows().filter(|r| r.blocking_release).count() as u64)
            ),
            (
                "result",
                json::text(if output.blocked {
                    "release_gate_blocked"
                } else {
                    "admissible"
                })
            ),
        ])
        .encode(1024)?
    );
    Ok(u8::from(output.blocked))
}

struct Output {
    tsv: String,
    json: String,
    markdown: String,
    blocked: bool,
}

impl Output {
    fn files(&self) -> [(&'static str, &str); 3] {
        [
            ("ledger.tsv", &self.tsv),
            ("claims.json", &self.json),
            ("claims.md", &self.markdown),
        ]
    }
}

fn render(ledger: &CompatibilityLedger) -> Result<Output, String> {
    let (blocked, claims) = match ledger.emit_release_claims() {
        Ok(bundle) if !bundle.claim_records.is_empty() => (false, bundle.claim_records),
        Ok(_) => return Err("empty release profile".into()),
        Err(CompatLedgerRefusal::ReleaseGateBlocked { .. }) => (true, vec![]),
        Err(e) => return Err(e.to_string()),
    };
    let records = claims
        .iter()
        .map(|record| {
            let record_id = record.id();
            let id = record_id.as_internal_object_id();
            json::object([
                ("claim_id", json::text(record.body().claim_id().as_str())),
                (
                    "id",
                    json::text(format!(
                        "alg:{}:{}",
                        id.algorithm().code_point(),
                        hex(id.digest().as_bytes())
                    )),
                ),
                ("frame_hex", json::text(hex(record.frame()))),
            ])
        })
        .collect();
    let context = ledger.context();
    let mut markdown = format!(
        "# Compatibility for {}\n\nCandidate \x60{}\x60 on \x60{}\x60.\n\n{}\n\n| Row | Observed status | Blocks release |\n| --- | --- | --- |\n",
        context.selected_profile,
        context.expected_revision,
        context.expected_toolchain,
        if blocked {
            "Release blocked. No claims emitted."
        } else {
            "All required rows have admissible evidence."
        }
    );
    let rows = ledger
        .rows()
        .map(|row| {
            let _ = writeln!(
                markdown,
                "| {} | {} | {} |",
                row.id,
                row.status.tag(),
                row.blocking_release
            );
            json::object([
                ("id", json::text(&row.id)),
                ("status", json::text(row.status.tag())),
                ("claimed", Value::Bool(row.claimed_by_selected_profile)),
                ("blocking", Value::Bool(row.blocking_release)),
                (
                    "demotions",
                    Value::Array(
                        row.demotion_reasons
                            .iter()
                            .map(|r| json::text(r.to_string()))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();
    let json = json::object([
        ("profile", json::text(context.selected_profile.tag())),
        ("revision", json::text(&context.expected_revision)),
        ("toolchain", json::text(&context.expected_toolchain)),
        ("matrix_sha256", json::text(&context.matrix_sha256)),
        (
            "target_digest",
            json::text(hex(ledger.target_digest().bytes().as_bytes())),
        ),
        (
            "generated_digest",
            json::text(hex(ledger.generated_digest().bytes().as_bytes())),
        ),
        ("blocked", Value::Bool(blocked)),
        ("claims", Value::Array(records)),
        ("rows", Value::Array(rows)),
    ])
    .encode(MAX_OUTPUT - 1)?
        + "\n";
    Ok(Output {
        tsv: ledger.canonical_tsv(),
        json,
        markdown,
        blocked,
    })
}

// Publish the three files as one directory. A signal before rename leaves
// no visible generation. After rename, finish the directory durability fence.
fn publish(out: &Path, output: &Output, check: &Check<'_>) -> Result<(), String> {
    let parent = out.parent().ok_or("output needs a directory name")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    if out.try_exists().map_err(|e| e.to_string())? {
        return Err("output already exists".into());
    }
    let stage = parent.join(format!(".fg-compat-{}.tmp", std::process::id()));
    check()?;
    fs::create_dir(&stage).map_err(|e| e.to_string())?;
    let result = (|| -> Result<(), String> {
        for (name, bytes) in output.files() {
            check()?;
            if bytes.len() > MAX_OUTPUT {
                return Err("output exceeds limit".into());
            }
            let mut file = File::create_new(stage.join(name)).map_err(|e| e.to_string())?;
            file.write_all(bytes.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| e.to_string())?;
        }
        File::open(&stage)
            .and_then(|d| d.sync_all())
            .map_err(|e| e.to_string())?;
        check()?;
        fs::rename(&stage, out).map_err(|e| e.to_string())
    })();
    if let Err(error) = result {
        fs::remove_dir_all(&stage).map_err(|e| format!("{error}. Cleanup failed: {e}"))?;
        return Err(error);
    }
    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("output visible, directory sync failed: {e}"))
}
