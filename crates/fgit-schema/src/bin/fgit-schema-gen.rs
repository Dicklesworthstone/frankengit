#![forbid(unsafe_code)]
//! The repository-owned schema generator.
//!
//! Two modes, and the separation is the point:
//!
//! ```text
//! fgit-schema-gen generate [dir]                         write the artifacts
//! fgit-schema-gen check    [dir] [--workspace-root dir]  refuse if artifacts
//!                                                        or workspace body
//!                                                        descriptions fail
//! ```
//!
//! `check` never writes. A gate that repairs what it finds cannot fail, so the
//! fast lane runs `check` and a human runs `generate`. `dir` defaults to
//! `crates/fgit-schema/generated` resolved from the crate root, so the command
//! works from anywhere in the tree without arguments.
//!
//! Exit codes are part of the contract: `0` clean, `1` stale or missing, `2`
//! usage. A lane distinguishes "the artifacts drifted" from "the command was
//! called wrongly" without parsing text.

use std::path::PathBuf;
use std::process::ExitCode;

use fgit_schema::gate;
use fgit_schema::registry;
use fgit_schema::workspace_bodies;

/// Where the artifacts live when no directory is given.
fn default_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(fgit_schema::GENERATED_DIR)
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: fgit-schema-gen <generate|check> [directory] [--workspace-root directory] [--ts-sdk-dir directory]"
    );
    eprintln!();
    eprintln!("  generate   write the schema and TypeScript SDK artifacts");
    eprintln!("  check      refuse if any committed schema or TypeScript SDK artifact differs");
    eprintln!("             canonical-body descriptions are checked at the workspace root");
    eprintln!();
    eprintln!("exit 0 clean, 1 stale or missing, 2 usage");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let Some(mode) = arguments.next() else {
        return usage();
    };
    let mut explicit_directory = None;
    let mut explicit_workspace_root = None;
    let mut explicit_ts_sdk_dir = None;
    while let Some(argument) = arguments.next() {
        if argument == "--workspace-root" {
            let Some(root) = arguments.next() else {
                return usage();
            };
            if explicit_workspace_root
                .replace(PathBuf::from(root))
                .is_some()
            {
                return usage();
            }
        } else if argument == "--ts-sdk-dir" {
            let Some(dir) = arguments.next() else {
                return usage();
            };
            if explicit_ts_sdk_dir.replace(PathBuf::from(dir)).is_some() {
                return usage();
            }
        } else if explicit_directory
            .replace(PathBuf::from(argument))
            .is_some()
        {
            return usage();
        }
    }
    let custom_dir_only = explicit_directory.is_some()
        && explicit_workspace_root.is_none()
        && explicit_ts_sdk_dir.is_none();
    let directory = explicit_directory.unwrap_or_else(default_directory);

    // A duplicate family would make descriptor resolution depend on slice
    // order, so it is refused before anything is written or compared rather
    // than producing an artifact that is merely arbitrary.
    if let Err(refusal) = registry::check_families_unique() {
        eprintln!("fgit-schema-gen: {refusal}");
        return ExitCode::from(1);
    }

    // A reference to a name nothing defines produces a dangling type in every
    // artifact, and the staleness check cannot see it: committed and generated
    // bytes agree perfectly on a document no consumer can use. So it is
    // refused here, before anything is written or compared.
    if let Err(refusal) = registry::check_references_resolve() {
        eprintln!("fgit-schema-gen: {refusal}");
        return ExitCode::from(1);
    }
    let workspace_root =
        explicit_workspace_root.unwrap_or_else(workspace_bodies::default_workspace_root);
    if let Err(refusal) = workspace_bodies::check_workspace_descriptions(&workspace_root) {
        eprintln!("fgit-schema-gen: {refusal}");
        return ExitCode::from(1);
    }

    match mode.as_str() {
        "generate" => {
            let count = match gate::write(&directory) {
                Ok(count) => count,
                Err(error) => {
                    eprintln!(
                        "fgit-schema-gen: could not write to {}: {error}",
                        directory.display()
                    );
                    return ExitCode::from(1);
                }
            };
            println!(
                "fgit-schema-gen: wrote {count} artifact(s) to {}",
                directory.display()
            );
            if !custom_dir_only {
                let ts_dir = explicit_ts_sdk_dir.unwrap_or_else(|| {
                    workspace_root.join(fgit_schema::ts_sdk::TS_SDK_RELATIVE_DIR)
                });
                match gate::write_ts_sdk_dir(&ts_dir) {
                    Ok(ts_count) => {
                        println!(
                            "fgit-schema-gen: wrote {ts_count} TypeScript SDK artifact(s) to {}",
                            ts_dir.display()
                        );
                    }
                    Err(error) => {
                        eprintln!(
                            "fgit-schema-gen: could not write TypeScript SDK to {}: {error}",
                            ts_dir.display()
                        );
                        return ExitCode::from(1);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        "check" => {
            let count = match gate::check(&directory) {
                Ok(count) => count,
                Err(refusal) => {
                    eprintln!("fgit-schema-gen: {refusal}");
                    eprintln!(
                        "fgit-schema-gen: run `cargo run -p fgit-schema --bin fgit-schema-gen -- generate` and commit the result"
                    );
                    return ExitCode::from(1);
                }
            };
            let ts_dir = explicit_ts_sdk_dir
                .unwrap_or_else(|| workspace_root.join(fgit_schema::ts_sdk::TS_SDK_RELATIVE_DIR));
            let ts_count = match gate::check_ts_sdk_dir(&ts_dir) {
                Ok(ts_count) => ts_count,
                Err(refusal) => {
                    eprintln!("fgit-schema-gen: {refusal}");
                    eprintln!(
                        "fgit-schema-gen: run `cargo run -p fgit-schema --bin fgit-schema-gen -- generate` and commit the result"
                    );
                    return ExitCode::from(1);
                }
            };
            println!(
                "fgit-schema-gen: {count} artifact(s) and {ts_count} TypeScript SDK artifact(s) are byte-identical to the descriptors"
            );
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}
