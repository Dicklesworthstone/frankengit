//! CLI handler for `fg index cold` (`frankengit-mfu9`): bounded-RAM
//! checkpointed sharded cold index ingestion with typed per-path exclusion
//! provenance (`SkippedOversizedBlob` / `SkippedDeclarationLimit`).

use std::path::PathBuf;
use std::process::ExitCode;

use fgit_node::{NodeConfig, OneNode, ShardConfig};
use fgit_types::{GitHashAlgorithm, RefName, RepositoryId, TenantId};

const USAGE: &str = "usage: fg index cold <storage-root> <tenant-id-hex> <repository-id-hex> <sha1|sha256> <full-ref> [--shard-files 1..512] [--max-file-bytes N] [--staging-dir DIR] [--json]";

/// Runs `fg index cold ...` against an existing local repository node.
#[must_use]
pub fn run_cold_index_cli(arguments: &[String]) -> ExitCode {
    if arguments.is_empty() || arguments.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let mut positional: Vec<&str> = Vec::new();
    let mut config = ShardConfig::default();
    let mut staging_dir: Option<PathBuf> = None;
    let mut as_json = false;

    let mut idx = 0usize;
    while idx < arguments.len() {
        let arg = arguments[idx].as_str();
        match arg {
            "--json" => {
                as_json = true;
                idx += 1;
            }
            "--shard-files" => {
                let Some(val) = arguments.get(idx + 1).and_then(|v| v.parse::<usize>().ok()) else {
                    eprintln!("fg: invalid --shard-files value\n{USAGE}");
                    return ExitCode::from(2);
                };
                config.max_files_per_shard = val;
                idx += 2;
            }
            "--max-file-bytes" => {
                let Some(val) = arguments.get(idx + 1).and_then(|v| v.parse::<usize>().ok()) else {
                    eprintln!("fg: invalid --max-file-bytes value\n{USAGE}");
                    return ExitCode::from(2);
                };
                config.max_file_bytes = val;
                idx += 2;
            }
            "--staging-dir" => {
                let Some(val) = arguments.get(idx + 1) else {
                    eprintln!("fg: missing value for --staging-dir\n{USAGE}");
                    return ExitCode::from(2);
                };
                staging_dir = Some(PathBuf::from(val));
                idx += 2;
            }
            other if other.starts_with('-') => {
                eprintln!("fg: unknown flag {other}\n{USAGE}");
                return ExitCode::from(2);
            }
            pos => {
                positional.push(pos);
                idx += 1;
            }
        }
    }

    if positional.len() != 5 {
        eprintln!("fg: expected 5 positional arguments\n{USAGE}");
        return ExitCode::from(2);
    }

    let root = PathBuf::from(positional[0]);
    let Ok(tenant) = TenantId::from_hex(positional[1]) else {
        eprintln!("fg: invalid tenant-id-hex");
        return ExitCode::from(2);
    };
    let Ok(repo) = RepositoryId::from_hex(positional[2]) else {
        eprintln!("fg: invalid repository-id-hex");
        return ExitCode::from(2);
    };
    let format = match positional[3] {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        other => {
            eprintln!("fg: invalid object format {other} (expected sha1 or sha256)");
            return ExitCode::from(2);
        }
    };
    let Ok(reference) = RefName::try_new(positional[4].as_bytes()) else {
        eprintln!("fg: invalid reference name");
        return ExitCode::from(2);
    };
    if !reference.as_bytes().starts_with(b"refs/") {
        eprintln!("fg: full reference starting with refs/ is required");
        return ExitCode::from(2);
    }

    let node_cfg = NodeConfig::new(root, tenant, repo)
        .with_object_format(format)
        .with_selected_pack_blob_limit(512 * 1024 * 1024)
        .with_worker_threads(2);
    let mut node = match OneNode::open_existing(node_cfg) {
        Ok(node) => node,
        Err(err) => {
            eprintln!("fg: open repository refused: {err}");
            return ExitCode::from(1);
        }
    };
    let head = match node.runtime().block_on(node.authenticate_authority_head()) {
        Ok(head) => head,
        Err(err) => {
            let _ = node.shutdown();
            eprintln!("fg: authenticate authority head refused: {err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = node.bring_into_service(head.receipt().generation()) {
        let _ = node.shutdown();
        eprintln!("fg: bring node into service refused: {err}");
        return ExitCode::from(1);
    }

    let request = crate::command_request_context(&node);
    let result = node.runtime().block_on(node.build_sharded_cold_index_in(
        &request,
        &reference,
        config,
        staging_dir.as_deref(),
    ));
    let _ = node.shutdown();

    match result {
        Ok(manifest) => {
            if as_json {
                println!("{}", manifest.to_json());
            } else {
                println!(
                    "cold_index: commit={} indexed_files={} indexed_rust_files={} total_symbols={} skipped_paths={} shards={} resumed={} fallback={} manifest_sha256={}",
                    manifest.commit_oid,
                    manifest.indexed_files,
                    manifest.indexed_rust_files,
                    manifest.total_symbols,
                    manifest.skipped_paths.len(),
                    manifest.shards_total,
                    manifest.shards_resumed_from_checkpoint,
                    manifest.corrupt_checkpoint_fallback,
                    manifest.manifest_sha256,
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("fg: cold index refused: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn cold_index_cli_help_and_usage_validation() {
        assert_eq!(run_cold_index_cli(&args(&[])), ExitCode::SUCCESS);
        assert_eq!(run_cold_index_cli(&args(&["--help"])), ExitCode::SUCCESS);
        assert_eq!(run_cold_index_cli(&args(&["--bogus"])), ExitCode::from(2));
        assert_eq!(
            run_cold_index_cli(&args(&[
                "/tmp/none",
                "bad",
                "bad",
                "sha1",
                "refs/heads/main"
            ])),
            ExitCode::from(2)
        );
        assert_eq!(
            run_cold_index_cli(&args(&[
                "/tmp/none",
                &"11".repeat(16),
                &"22".repeat(16),
                "sha1",
                "main"
            ])),
            ExitCode::from(2)
        );
    }
}
