#![forbid(unsafe_code)]
//! Pure-Rust installation backup helpers used by
//! `ops/packaging/single-node/frankengit-backup.sh` so the shipped single-node
//! backup script requires zero `jq`/`python3` runtime dependencies and shares
//! the exact receipt parser and restore-drill rotation selector with `/metrics`
//! and `fg doctor --installation` (`frankengit-installation-backup-complete-utb5q`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fgit_schema::json as bounded_json;

use super::super::installation_receipt::{
    BackupCompleteness, DEFAULT_MAX_UNPROVEN_DAYS, MAX_INSTALLATION_RECEIPT_BYTES,
    ParsedBackupReceipt, ReceiptRepositoryEntry, RestoreDrillCandidate, RestoreDrillStatus,
    choose_next_restore_drill_target, parse_installation_backup_receipt,
};
use super::super::{emit, quote, sync_directory};

const MAX_HELPER_FILE_BYTES: usize = 256 * 1024;

pub(super) fn run_read_fields(args: &[String], output: &mut impl Write) -> Result<(), String> {
    if args.len() < 3 || args[0] != "installation-read-fields" {
        return Err(
            "usage: fg backup installation-read-fields <json-file> <key> [<key> ...]".into(),
        );
    }
    let path = Path::new(&args[1]);
    let bytes = crate::bounded_file::read_regular_bytes(path, MAX_HELPER_FILE_BYTES, "json input")
        .map_err(|e| e.to_string())?;
    let limits = bounded_json::Limits {
        input: MAX_HELPER_FILE_BYTES,
        ..bounded_json::REQUEST_LIMITS
    };
    let val = bounded_json::parse_with(&bytes, limits).map_err(|e| e.to_string())?;
    let obj = val.object().ok_or("expected JSON object")?;
    let mut parts = Vec::with_capacity(args.len() - 2);
    for key in &args[2..] {
        let Some(field) = obj.get(key.as_str()) else {
            return Err(format!("missing JSON field '{key}'"));
        };
        let rendered = match field {
            bounded_json::Value::String(s) => {
                if s.contains('\t') || s.contains('\n') || s.contains('\r') {
                    return Err(format!("field '{key}' contains control whitespace"));
                }
                s.clone()
            }
            bounded_json::Value::Number(n) => n.clone(),
            bounded_json::Value::Bool(b) => b.to_string(),
            bounded_json::Value::Null => "-".to_owned(),
            _ => return Err(format!("field '{key}' is not a scalar JSON value")),
        };
        parts.push(rendered);
    }
    emit(output, &parts.join("\t"))
}

fn read_kv_file(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let bytes = crate::bounded_file::read_regular_bytes(path, MAX_HELPER_FILE_BYTES, "state file")
        .map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "state file is not valid UTF-8")?;
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    Ok(map)
}

fn load_previous_receipt(path: &Path) -> Option<ParsedBackupReceipt> {
    let bytes = crate::bounded_file::read_regular_bytes(
        path,
        MAX_INSTALLATION_RECEIPT_BYTES,
        "previous backup receipt",
    )
    .ok()?;
    parse_installation_backup_receipt(&bytes).ok()
}

fn read_json_object(path: &Path) -> Option<bounded_json::Object> {
    let bytes =
        crate::bounded_file::read_regular_bytes(path, MAX_HELPER_FILE_BYTES, "step json").ok()?;
    let limits = bounded_json::Limits {
        input: MAX_HELPER_FILE_BYTES,
        ..bounded_json::REQUEST_LIMITS
    };
    let val = bounded_json::parse_with(&bytes, limits).ok()?;
    match val {
        bounded_json::Value::Object(obj) => Some(obj),
        _ => None,
    }
}

/// What `fg backup installation-files prove` printed.
#[derive(Debug, Default, Eq, PartialEq)]
struct FilesProof {
    covered: Vec<String>,
    missing: Vec<(String, String)>,
}

fn read_files_proof(path: &Path) -> Result<FilesProof, String> {
    let bytes = crate::bounded_file::read_regular_bytes(
        path,
        MAX_HELPER_FILE_BYTES,
        "result of installation-files prove",
    )?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "installation-files prove: not UTF-8")?;
    let mut proof = FilesProof::default();
    for line in text.lines() {
        let mut fields = line.splitn(3, '\t');
        match (fields.next(), fields.next(), fields.next()) {
            (Some("covered"), Some(item), None) => proof.covered.push(item.to_owned()),
            (Some("omitted" | "unmatched"), Some(item), Some(reason)) => {
                proof.missing.push((item.to_owned(), reason.to_owned()));
            }
            // The installation names a file that it does not need and does not have.
            (Some("absent"), Some(_), Some(_)) => {}
            _ => {
                return Err(format!(
                    "installation-files prove: unexpected line {line:?}"
                ));
            }
        }
    }
    // An empty file would otherwise pass as a backup without any loss.
    if proof.covered.is_empty() && proof.missing.is_empty() {
        return Err("installation-files prove: no result".into());
    }
    Ok(proof)
}

/// Writes every file and folder of a finished run to the disk, then the folders that hold it.
fn sync_run(run_dir: &Path) -> Result<(), String> {
    fn told(path: &Path) -> impl Fn(std::io::Error) -> String + '_ {
        move |e| format!("cannot write {} to the disk: {e}", path.display())
    }
    let mut folders = vec![run_dir.to_path_buf()];
    let mut next = 0;
    while let Some(folder) = folders.get(next).cloned() {
        next += 1;
        for entry in fs::read_dir(&folder).map_err(told(&folder))? {
            let path = entry.map_err(told(&folder))?.path();
            let kind = fs::symlink_metadata(&path).map_err(told(&path))?;
            if kind.is_dir() {
                folders.push(path);
            } else if kind.is_file() {
                File::open(&path)
                    .and_then(|file| file.sync_all())
                    .map_err(told(&path))?;
            }
        }
    }
    // A folder after everything in it: its own entry is written with the folder above.
    for folder in folders.iter().rev() {
        sync_directory(folder).map_err(told(folder))?;
    }
    // `runs/` got this folder by a rename; on the first run it is new itself, and so is the folder
    // above it.
    for (depth, folder) in run_dir.ancestors().skip(1).take(3).enumerate() {
        match sync_directory(folder) {
            Ok(()) => {}
            // The third one belongs to the machine; the service may not be allowed to open it.
            Err(e) if depth == 2 && e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(e) => return Err(told(folder)(e)),
        }
    }
    Ok(())
}

fn collect_repo_indices(repos_dir: &Path) -> Result<Vec<String>, String> {
    let mut indices = Vec::new();
    for entry in fs::read_dir(repos_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(stem) = name_str
            .strip_prefix("repo-")
            .and_then(|s| s.strip_suffix(".spec"))
        {
            indices.push(stem.to_owned());
        }
    }
    indices.sort();
    Ok(indices)
}

pub(super) fn run_plan_drill(args: &[String], output: &mut impl Write) -> Result<(), String> {
    let mut prev_path: Option<PathBuf> = None;
    let mut repos_dir: Option<PathBuf> = None;
    let mut run_dir: Option<PathBuf> = None;
    let mut cursor = 1;
    while let Some(flag) = args.get(cursor) {
        cursor += 1;
        let val = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag.as_str() {
            "--previous-receipt" => prev_path = Some(PathBuf::from(val)),
            "--repos-dir" => repos_dir = Some(PathBuf::from(val)),
            "--run-dir" => run_dir = Some(PathBuf::from(val)),
            "--max-unproven-days" => {
                let _ = val
                    .parse::<u64>()
                    .map_err(|_| "invalid --max-unproven-days")?;
            }
            _ => return Err(format!("unknown installation-plan-drill option: {flag}")),
        }
    }
    let repos_dir = repos_dir.ok_or("--repos-dir is required")?;
    let run_dir = run_dir.ok_or("--run-dir is required")?;
    let prev = prev_path.as_deref().and_then(load_previous_receipt);
    let prev_by_route: BTreeMap<String, &ReceiptRepositoryEntry> = prev
        .as_ref()
        .map(|p| {
            p.repositories
                .iter()
                .map(|r| (r.route.clone(), r))
                .collect()
        })
        .unwrap_or_default();

    struct TargetInfo {
        candidate: RestoreDrillCandidate,
        tenant: String,
        repo: String,
        format: String,
        archive_path: String,
        archive_sha256: String,
        archive_bytes: u64,
        head_generation: u64,
        objects: usize,
        max_archive: u64,
        max_blob: u64,
        max_objects: usize,
        lfs_path: String,
        lfs_sha: String,
        custody_dir: String,
        custody_sha: String,
        workflow_configured: bool,
    }

    let mut targets: Vec<TargetInfo> = Vec::new();
    for idx in collect_repo_indices(&repos_dir)? {
        let spec = read_kv_file(&repos_dir.join(format!("repo-{idx}.spec")))?;
        let Some(route) = spec.get("route").cloned() else {
            continue;
        };
        let Some(tenant) = spec.get("tenant").cloned() else {
            continue;
        };
        let Some(repo) = spec.get("repository").cloned() else {
            continue;
        };

        let prev_entry = prev_by_route.get(&route).copied();
        let prev_usable = prev_entry.and_then(|e| {
            let apath = e.archive_path.as_ref()?;
            let asha = e.archive_sha256.as_ref()?;
            let abytes = e.archive_bytes?;
            let hgen = e.head_generation?;
            let objs = e.objects?;
            if Path::new(apath).is_file() {
                Some((e, apath.clone(), asha.clone(), abytes, hgen, objs))
            } else {
                None
            }
        });

        if let Some((e, apath, asha, abytes, hgen, objs)) = prev_usable {
            // Prefer testing the previously written retained archive when still present
            // on disk so post-write archive damage is detected on the next rotation!
            let lfs_path = e
                .lfs_archive_path
                .clone()
                .filter(|p| Path::new(p).is_file())
                .unwrap_or_else(|| "-".to_owned());
            let lfs_sha = if lfs_path == "-" {
                "-".to_owned()
            } else {
                e.lfs_archive_sha256
                    .clone()
                    .unwrap_or_else(|| "-".to_owned())
            };
            let custody_dir = e
                .custody_dir
                .clone()
                .filter(|p| Path::new(p).is_dir())
                .unwrap_or_else(|| "-".to_owned());
            let custody_sha = if custody_dir == "-" {
                "-".to_owned()
            } else {
                e.custody_manifest_sha256
                    .clone()
                    .unwrap_or_else(|| "-".to_owned())
            };
            targets.push(TargetInfo {
                candidate: RestoreDrillCandidate {
                    route,
                    last_proven_restore_unix: e.last_proven_restore_unix,
                    has_retained_previous_archive: true,
                },
                tenant,
                repo,
                format: e
                    .object_format
                    .clone()
                    .or_else(|| spec.get("object_format").cloned())
                    .unwrap_or_else(|| "sha1".to_owned()),
                archive_path: apath,
                archive_sha256: asha,
                archive_bytes: abytes,
                head_generation: hgen,
                objects: objs,
                max_archive: e.derived_max_archive_bytes.unwrap_or(1_u64 << 30),
                max_blob: e.derived_max_blob_bytes.unwrap_or(32 * 1024 * 1024),
                max_objects: e.derived_max_objects.unwrap_or(100_000),
                lfs_path,
                lfs_sha,
                custody_dir,
                custody_sha,
                workflow_configured: e.workflow_artifacts_configured,
            });
            continue;
        }

        // First run or previous archive pruned: use the freshly written archive from this run.
        let Some(archive_sha) = spec.get("archive_sha256").cloned() else {
            continue;
        };
        let Some(archive_rel) = spec.get("archive_rel") else {
            continue;
        };
        let apath = run_dir.join(archive_rel).display().to_string();
        let abytes = spec
            .get("archive_bytes")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let hgen = spec
            .get("head_generation")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let objs = spec
            .get("objects")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let max_archive = spec
            .get("derived_max_archive_bytes")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1_u64 << 30);
        let max_blob = spec
            .get("derived_max_blob_bytes")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(32 * 1024 * 1024);
        let max_objects = spec
            .get("derived_max_objects")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(100_000);

        let export_obj = read_json_object(&repos_dir.join(format!("repo-{idx}.export.json")));
        let lfs_sha = export_obj
            .as_ref()
            .and_then(|o| o.get("lfs_companion"))
            .and_then(bounded_json::Value::object)
            .and_then(|c| c.get("sha256"))
            .and_then(bounded_json::Value::text)
            .map(ToOwned::to_owned);
        let (lfs_path, lfs_sha_str) = match (spec.get("lfs_rel"), lfs_sha) {
            (Some(rel), Some(sha)) if run_dir.join(rel).is_file() => {
                (run_dir.join(rel).display().to_string(), sha)
            }
            _ => ("-".to_owned(), "-".to_owned()),
        };

        let custody_obj = read_json_object(&repos_dir.join(format!("repo-{idx}.custody.json")));
        let custody_sha = custody_obj
            .as_ref()
            .and_then(|o| o.get("manifest_sha256"))
            .and_then(bounded_json::Value::text)
            .map(ToOwned::to_owned);
        let (custody_dir, custody_sha_str) = match (spec.get("custody_rel"), custody_sha) {
            (Some(rel), Some(sha)) if run_dir.join(rel).is_dir() => {
                (run_dir.join(rel).display().to_string(), sha)
            }
            _ => ("-".to_owned(), "-".to_owned()),
        };

        targets.push(TargetInfo {
            candidate: RestoreDrillCandidate {
                route,
                last_proven_restore_unix: prev_entry.and_then(|e| e.last_proven_restore_unix),
                has_retained_previous_archive: false,
            },
            tenant,
            repo,
            format: spec
                .get("object_format")
                .cloned()
                .unwrap_or_else(|| "sha1".to_owned()),
            archive_path: apath,
            archive_sha256: archive_sha,
            archive_bytes: abytes,
            head_generation: hgen,
            objects: objs,
            max_archive,
            max_blob,
            max_objects,
            lfs_path,
            lfs_sha: lfs_sha_str,
            custody_dir,
            custody_sha: custody_sha_str,
            workflow_configured: spec
                .get("workflow_artifacts_configured")
                .is_some_and(|v| v == "true"),
        });
    }

    let candidates: Vec<RestoreDrillCandidate> =
        targets.iter().map(|t| t.candidate.clone()).collect();
    let Some(chosen) = choose_next_restore_drill_target(&candidates) else {
        return Ok(());
    };
    let target = targets
        .iter()
        .find(|t| t.candidate.route == chosen.route)
        .ok_or("selected restore-drill target disappeared")?;

    emit(
        output,
        &format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            target.candidate.route,
            target.tenant,
            target.repo,
            target.format,
            target.archive_path,
            target.archive_sha256,
            target.archive_bytes,
            target.head_generation,
            target.objects,
            target.max_archive,
            target.max_blob,
            target.max_objects,
            target.lfs_path,
            target.lfs_sha,
            target.custody_dir,
            target.custody_sha,
            target.workflow_configured,
        ),
    )
}

pub(super) fn run_emit_receipt(args: &[String], output: &mut impl Write) -> Result<(), String> {
    let mut receipt_path: Option<PathBuf> = None;
    let mut prev_path: Option<PathBuf> = None;
    let mut run_id: Option<String> = None;
    let mut created_at: Option<u64> = None;
    let mut run_dir: Option<PathBuf> = None;
    let mut repos_dir: Option<PathBuf> = None;
    let mut metadata_file: Option<PathBuf> = None;
    let mut files_proof: Option<PathBuf> = None;
    let mut drill_file: Option<PathBuf> = None;
    let mut max_unproven_days = DEFAULT_MAX_UNPROVEN_DAYS;

    let mut cursor = 1;
    while let Some(flag) = args.get(cursor) {
        cursor += 1;
        let val = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag.as_str() {
            "--output" => receipt_path = Some(PathBuf::from(val)),
            "--previous-receipt" => prev_path = Some(PathBuf::from(val)),
            "--run-id" => run_id = Some(val.clone()),
            "--created-at" => {
                created_at = Some(val.parse::<u64>().map_err(|_| "invalid --created-at")?);
            }
            "--run-dir" => run_dir = Some(PathBuf::from(val)),
            "--repos-dir" => repos_dir = Some(PathBuf::from(val)),
            "--metadata-file" => metadata_file = Some(PathBuf::from(val)),
            "--files-proof" => files_proof = Some(PathBuf::from(val)),
            "--drill-file" => drill_file = Some(PathBuf::from(val)),
            "--max-unproven-days" => {
                max_unproven_days = val
                    .parse::<u64>()
                    .map_err(|_| "invalid --max-unproven-days")?;
            }
            _ => return Err(format!("unknown installation-emit-receipt option: {flag}")),
        }
    }

    let receipt_path = receipt_path.ok_or("--output is required")?;
    let run_id = run_id.ok_or("--run-id is required")?;
    let created_at = created_at.ok_or("--created-at is required")?;
    let run_dir = run_dir.ok_or("--run-dir is required")?;
    let repos_dir = repos_dir.ok_or("--repos-dir is required")?;
    let metadata_file = metadata_file.ok_or("--metadata-file is required")?;

    let prev = prev_path.as_deref().and_then(load_previous_receipt);
    let prev_complete_ts = prev.as_ref().and_then(|p| match p.completeness {
        BackupCompleteness::Complete => Some(p.created_at_unix),
        BackupCompleteness::Incomplete => p.last_complete_created_at_unix,
        BackupCompleteness::Unknown | BackupCompleteness::Missing => None,
    });
    let prev_by_route: BTreeMap<String, &ReceiptRepositoryEntry> = prev
        .as_ref()
        .map(|p| {
            p.repositories
                .iter()
                .map(|r| (r.route.clone(), r))
                .collect()
        })
        .unwrap_or_default();

    let drill_kv = drill_file
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| read_kv_file(p).ok());
    let drill_status = drill_kv
        .as_ref()
        .and_then(|m| m.get("status"))
        .map_or(RestoreDrillStatus::Unknown, |s| {
            RestoreDrillStatus::parse(s)
        });
    let drill_selected_route = drill_kv
        .as_ref()
        .and_then(|m| m.get("selected_route"))
        .cloned();
    let drill_detail = drill_kv.as_ref().and_then(|m| m.get("detail")).cloned();

    let installation_omits = |item: &str, reason: &str| {
        format!(
            "{{\"scope\":\"installation\",\"item\":{},\"reason\":{}}}",
            quote(item),
            quote(reason)
        )
    };
    let mut global_omitted_json: Vec<String> = Vec::new();
    let global_omitted_path = repos_dir.join("global.omitted");
    if global_omitted_path.is_file() {
        let bytes = crate::bounded_file::read_regular_bytes(
            &global_omitted_path,
            MAX_HELPER_FILE_BYTES,
            "list of omitted items",
        )?;
        for line in String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|l| !l.trim().is_empty())
        {
            let (item, reason) = line.split_once('\t').unwrap_or(("installation", line));
            global_omitted_json.push(installation_omits(item, reason));
        }
    }

    // Only what `installation-files prove` found in an unpacked copy of the archives is covered.
    let mut covered_exclusions: Vec<String> = Vec::new();
    match &files_proof {
        Some(path) => {
            let proof = read_files_proof(path)?;
            covered_exclusions.extend(proof.covered);
            for (item, reason) in &proof.missing {
                global_omitted_json.push(installation_omits(item, reason));
            }
        }
        None => global_omitted_json.push(installation_omits(
            "installation_files",
            "no unpacked copy of the archives was checked against this installation",
        )),
    }
    let mut any_lfs_backed_up = false;
    let mut any_custody_backed_up = false;
    let mut any_wf_backed_up = false;

    let mut repo_entries_json = Vec::new();
    let mut all_repos_complete = true;

    for idx in collect_repo_indices(&repos_dir)? {
        let spec = read_kv_file(&repos_dir.join(format!("repo-{idx}.spec")))?;
        let route = spec.get("route").cloned().unwrap_or_default();
        let tenant = spec.get("tenant").cloned().unwrap_or_default();
        let repo = spec.get("repository").cloned().unwrap_or_default();
        let incarnation = spec.get("incarnation").cloned().unwrap_or_default();
        let lfs_configured = spec.get("lfs_configured").is_some_and(|v| v == "true");
        let wf_configured = spec
            .get("workflow_artifacts_configured")
            .is_some_and(|v| v == "true");

        let mut repo_omitted_json = Vec::new();
        let omitted_path = repos_dir.join(format!("repo-{idx}.omitted"));
        if omitted_path.is_file()
            && let Ok(text) = fs::read_to_string(&omitted_path)
        {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let (item, reason) = line.split_once('\t').unwrap_or(("repository", line));
                let entry_json = format!(
                    "{{\"scope\":{},\"item\":{},\"reason\":{}}}",
                    quote(&route),
                    quote(item),
                    quote(reason)
                );
                repo_omitted_json.push(entry_json.clone());
                global_omitted_json.push(entry_json);
            }
        }

        let export_obj = read_json_object(&repos_dir.join(format!("repo-{idx}.export.json")));
        let custody_obj = read_json_object(&repos_dir.join(format!("repo-{idx}.custody.json")));

        let repo_complete =
            repo_omitted_json.is_empty() && export_obj.is_some() && custody_obj.is_some();
        if !repo_complete {
            all_repos_complete = false;
        }

        let archive_rel = spec.get("archive_rel").cloned().unwrap_or_default();
        let archive_path = run_dir.join(&archive_rel).display().to_string();
        let archive_sha = spec.get("archive_sha256").cloned();
        let archive_bytes = spec
            .get("archive_bytes")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let head_generation = spec
            .get("head_generation")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let objects = spec
            .get("objects")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let obj_format = spec
            .get("object_format")
            .cloned()
            .unwrap_or_else(|| "sha1".to_owned());
        let max_archive = spec
            .get("derived_max_archive_bytes")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1_u64 << 30);
        let max_blob = spec
            .get("derived_max_blob_bytes")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(32 * 1024 * 1024);
        let max_objects = spec
            .get("derived_max_objects")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(100_000);

        let lfs_comp = export_obj
            .as_ref()
            .and_then(|o| o.get("lfs_companion"))
            .and_then(bounded_json::Value::object);
        let lfs_sha = lfs_comp
            .and_then(|c| c.get("sha256"))
            .and_then(bounded_json::Value::text)
            .map(ToOwned::to_owned);
        let lfs_objects = lfs_comp
            .and_then(|c| c.get("objects"))
            .and_then(bounded_json::Value::unsigned)
            .unwrap_or(0);
        let lfs_payload_bytes = lfs_comp
            .and_then(|c| c.get("payload_bytes"))
            .and_then(bounded_json::Value::unsigned)
            .unwrap_or(0);
        let lfs_path = if lfs_sha.is_some() {
            any_lfs_backed_up = true;
            spec.get("lfs_rel")
                .map(|rel| run_dir.join(rel).display().to_string())
        } else {
            None
        };

        let custody_manifest_sha = custody_obj
            .as_ref()
            .and_then(|o| o.get("manifest_sha256"))
            .and_then(bounded_json::Value::text)
            .map(ToOwned::to_owned);
        let custody_payload_count = custody_obj
            .as_ref()
            .and_then(|o| o.get("payload_count"))
            .and_then(bounded_json::Value::unsigned)
            .unwrap_or(0);
        let custody_payload_bytes = custody_obj
            .as_ref()
            .and_then(|o| o.get("payload_bytes"))
            .and_then(bounded_json::Value::unsigned)
            .unwrap_or(0);
        let wf_count = custody_obj
            .as_ref()
            .and_then(|o| o.get("workflow_artifact_count"))
            .and_then(bounded_json::Value::unsigned)
            .unwrap_or(0);
        let wf_bytes = custody_obj
            .as_ref()
            .and_then(|o| o.get("workflow_artifact_bytes"))
            .and_then(bounded_json::Value::unsigned)
            .unwrap_or(0);
        let custody_dir = if custody_manifest_sha.is_some() {
            any_custody_backed_up = true;
            if wf_configured {
                any_wf_backed_up = true;
            }
            spec.get("custody_rel")
                .map(|rel| run_dir.join(rel).display().to_string())
        } else {
            None
        };

        // Carry forward or update this repository's restore-drill proof state.
        let prev_repo = prev_by_route.get(&route).copied();
        let selected_this_run = drill_selected_route.as_deref() == Some(route.as_str());
        let (last_proven_unix, repo_drill_status, repo_drill_detail) = if selected_this_run {
            match drill_status {
                RestoreDrillStatus::Passed => (
                    Some(created_at),
                    RestoreDrillStatus::Passed,
                    drill_detail.clone(),
                ),
                RestoreDrillStatus::Failed => (
                    prev_repo.and_then(|r| r.last_proven_restore_unix),
                    RestoreDrillStatus::Failed,
                    drill_detail.clone(),
                ),
                RestoreDrillStatus::SkippedScratchSpace => (
                    prev_repo.and_then(|r| r.last_proven_restore_unix),
                    prev_repo.map_or(RestoreDrillStatus::SkippedScratchSpace, |r| {
                        r.last_restore_drill_status
                    }),
                    drill_detail.clone(),
                ),
                RestoreDrillStatus::Unknown => (
                    prev_repo.and_then(|r| r.last_proven_restore_unix),
                    prev_repo.map_or(RestoreDrillStatus::Unknown, |r| r.last_restore_drill_status),
                    prev_repo.and_then(|r| r.last_restore_drill_detail.clone()),
                ),
            }
        } else {
            (
                prev_repo.and_then(|r| r.last_proven_restore_unix),
                prev_repo.map_or(RestoreDrillStatus::Unknown, |r| r.last_restore_drill_status),
                prev_repo.and_then(|r| r.last_restore_drill_detail.clone()),
            )
        };

        let opt_str = |s: Option<&str>| s.map_or_else(|| "null".to_owned(), quote);
        let opt_u64 = |v: Option<u64>| v.map_or_else(|| "null".to_owned(), |n| n.to_string());

        repo_entries_json.push(format!(
            concat!(
                "{{\"route\":{},\"tenant\":{},\"repository\":{},\"incarnation\":{},",
                "\"object_format\":{},\"head_generation\":{},\"objects\":{},",
                "\"archive_path\":{},\"archive_sha256\":{},\"archive_bytes\":{},",
                "\"derived_limits\":{{\"max_archive_bytes\":{},\"max_blob_bytes\":{},\"max_objects\":{}}},",
                "\"lfs_configured\":{},\"lfs_archive_path\":{},\"lfs_archive_sha256\":{},",
                "\"lfs_objects\":{},\"lfs_payload_bytes\":{},",
                "\"custody_dir\":{},\"custody_manifest_sha256\":{},",
                "\"custody_payload_count\":{},\"custody_payload_bytes\":{},",
                "\"workflow_artifacts_configured\":{},\"workflow_artifact_count\":{},\"workflow_artifact_bytes\":{},",
                "\"complete\":{},\"omitted\":[{}],",
                "\"last_proven_restore_unix\":{},\"last_restore_drill_status\":{},\"last_restore_drill_detail\":{}}}"
            ),
            quote(&route),
            quote(&tenant),
            quote(&repo),
            quote(&incarnation),
            quote(&obj_format),
            head_generation,
            objects,
            opt_str(archive_sha.as_deref().map(|_| archive_path.as_str())),
            opt_str(archive_sha.as_deref()),
            archive_bytes,
            max_archive,
            max_blob,
            max_objects,
            lfs_configured,
            opt_str(lfs_path.as_deref()),
            opt_str(lfs_sha.as_deref()),
            lfs_objects,
            lfs_payload_bytes,
            opt_str(custody_dir.as_deref()),
            opt_str(custody_manifest_sha.as_deref()),
            custody_payload_count,
            custody_payload_bytes,
            wf_configured,
            wf_count,
            wf_bytes,
            repo_complete,
            repo_omitted_json.join(","),
            opt_u64(last_proven_unix),
            quote(repo_drill_status.as_label()),
            opt_str(repo_drill_detail.as_deref()),
        ));
    }

    let meta_kv = read_kv_file(&metadata_file)?;
    let meta_archive = meta_kv.get("metadata_archive").cloned().unwrap_or_default();
    let meta_sha = meta_kv.get("metadata_sha256").cloned().unwrap_or_default();
    let meta_bytes = meta_kv
        .get("metadata_bytes")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);

    let mut extra_meta = String::new();
    if let (Some(acct_arc), Some(acct_sha)) = (
        meta_kv
            .get("account_state_archive")
            .filter(|v| !v.is_empty()),
        meta_kv
            .get("account_state_sha256")
            .filter(|v| !v.is_empty()),
    ) {
        extra_meta.push_str(&format!(
            ",\"account_state_archive\":{},\"account_state_sha256\":{}",
            quote(acct_arc),
            quote(acct_sha)
        ));
    }
    if let (Some(ssh_arc), Some(ssh_sha)) = (
        meta_kv
            .get("ssh_host_keys_archive")
            .filter(|v| !v.is_empty()),
        meta_kv
            .get("ssh_host_keys_sha256")
            .filter(|v| !v.is_empty()),
    ) {
        extra_meta.push_str(&format!(
            ",\"ssh_host_keys_archive\":{},\"ssh_host_keys_sha256\":{}",
            quote(ssh_arc),
            quote(ssh_sha)
        ));
    }
    if let (Some(files_arc), Some(files_sha)) = (
        meta_kv.get("files_archive").filter(|v| !v.is_empty()),
        meta_kv.get("files_sha256").filter(|v| !v.is_empty()),
    ) {
        extra_meta.push_str(&format!(
            ",\"files_archive\":{},\"files_sha256\":{},\"files_bytes\":{}",
            quote(files_arc),
            quote(files_sha),
            meta_kv
                .get("files_bytes")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        ));
    }
    if any_lfs_backed_up {
        covered_exclusions.push("lfs_custody".to_owned());
    }
    if any_custody_backed_up {
        covered_exclusions.push("forge_custody_releases_and_attachments".to_owned());
    }
    if any_wf_backed_up {
        covered_exclusions.push("workflow_artifacts".to_owned());
    }

    let complete =
        all_repos_complete && global_omitted_json.is_empty() && !repo_entries_json.is_empty();
    let last_complete_ts = if complete {
        Some(created_at)
    } else {
        prev_complete_ts
    };

    let drill_json = match &drill_kv {
        Some(m) => {
            let opt_str = |k: &str| {
                m.get(k)
                    .filter(|v| !v.is_empty())
                    .map_or_else(|| "null".to_owned(), |v| quote(v))
            };
            let parse_u64 = |k: &str| m.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            format!(
                concat!(
                    "{{\"status\":{},\"selected_route\":{},\"archive_path\":{},",
                    "\"tested_at_unix\":{},\"verified_head_generation\":{},",
                    "\"verified_objects\":{},\"max_unproven_days\":{},\"detail\":{}}}"
                ),
                quote(drill_status.as_label()),
                opt_str("selected_route"),
                opt_str("archive_path"),
                parse_u64("tested_at_unix"),
                parse_u64("verified_head_generation"),
                parse_u64("verified_objects"),
                max_unproven_days,
                opt_str("detail"),
            )
        }
        None => format!(
            "{{\"status\":\"unknown\",\"selected_route\":null,\"archive_path\":null,\"tested_at_unix\":{},\"verified_head_generation\":0,\"verified_objects\":0,\"max_unproven_days\":{},\"detail\":\"no restore drill target available\"}}",
            created_at, max_unproven_days
        ),
    };

    let covered_json: Vec<String> = covered_exclusions.iter().map(|item| quote(item)).collect();
    let last_complete_json = last_complete_ts.map_or_else(|| "null".to_owned(), |t| t.to_string());

    let receipt_json = format!(
        concat!(
            "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":2,",
            "\"created_at_unix\":{},\"run_id\":{},\"backup_dir\":{},",
            "\"complete\":{},\"last_complete_created_at_unix\":{},\"omitted\":[{}],",
            "\"repositories_count\":{},\"repositories\":[{}],",
            "\"restore_drill\":{},",
            "\"metadata_archive\":{},\"metadata_sha256\":{},\"metadata_bytes\":{}{},",
            "\"single_repo_backup_exclusions_covered\":[{}]}}\n"
        ),
        created_at,
        quote(&run_id),
        quote(&run_dir.display().to_string()),
        complete,
        last_complete_json,
        global_omitted_json.join(","),
        repo_entries_json.len(),
        repo_entries_json.join(","),
        drill_json,
        quote(&meta_archive),
        quote(&meta_sha),
        meta_bytes,
        extra_meta,
        covered_json.join(","),
    );

    // `/metrics`, `fg doctor` and the next run read the receipt through this parser.
    parse_installation_backup_receipt(receipt_json.as_bytes())
        .map_err(|cause| format!("the receipt would not be readable: {cause}"))?;
    // The receipt vouches for the archives, so they have to be on the disk before it.
    sync_run(&run_dir)?;

    if let Some(parent) = receipt_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let parent = receipt_path.parent().ok_or("receipt missing parent dir")?;
    let file_name = receipt_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid receipt file name")?;
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("failed to stage backup receipt {}: {e}", tmp.display()))?;
    if let Err(err) = f
        .write_all(receipt_json.as_bytes())
        .and_then(|()| f.sync_all())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write backup receipt: {err}"));
    }
    drop(f);
    fs::rename(&tmp, &receipt_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!(
            "failed to publish backup receipt {}: {e}",
            receipt_path.display()
        )
    })?;
    sync_directory(parent).map_err(|e| {
        format!(
            "backup receipt {} is in place, but a power cut may still undo it: {e}",
            receipt_path.display()
        )
    })?;

    output
        .write_all(receipt_json.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|e| e.to_string())?;

    if complete {
        Ok(())
    } else {
        Err("installation backup incomplete; published receipt with complete=false and omitted items".into())
    }
}

#[cfg(all(test, unix))]
mod tests;
