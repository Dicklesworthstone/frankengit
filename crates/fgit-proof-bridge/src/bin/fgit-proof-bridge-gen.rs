#![forbid(unsafe_code)]

//! Generate or check the FG-041 Lean test vectors.
//!
//! ```text
//! fgit-proof-bridge-gen generate [goldens-dir] [out-dir]
//! fgit-proof-bridge-gen check    [goldens-dir] [out-dir]
//! ```
//!
//! Exit 0 clean, 1 stale or missing, 2 usage. The same three codes
//! `fgit-schema-gen` uses, because a second vocabulary for the same idea is a
//! second thing to remember.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

#[path = "fgit-proof-bridge-gen/race.rs"]
mod race;

const DEFAULT_GOLDENS: &str = "crates/fgit-reference/tests/goldens";
const DEFAULT_OUT: &str = "proofs/fg041/generated";
const DEFAULT_BEADS_JSONL: &str = ".beads/issues.jsonl";

fn usage() -> ExitCode {
    eprintln!("usage: fgit-proof-bridge-gen <generate|check> [goldens-dir] [out-dir]");
    eprintln!("       fgit-proof-bridge-gen capabilities");
    eprintln!(
        "       fgit-proof-bridge-gen <inventory|check-inventory> [goldens-dir] [out-dir] [--beads <issues.jsonl>] [--planted-planned-owner <bead-id>]"
    );
    eprintln!(
        "       fgit-proof-bridge-gen dpor [--disjoint-only] [competing-cas.fgtrace] > Vectors.lean"
    );
    eprintln!(
        "       fgit-proof-bridge-gen authority-diff [--planted-divergence <interrupted-advances-gen|retry-flips-outcome|lost-response-fabricates-duplicate-decision|split-ref-without-forge-event|combiner-swaps-tie-break|sigkill-rolls-back-durable-root|gc-reclaims-live-pinned-object>] > Vectors.lean"
    );
    eprintln!("  goldens-dir defaults to {DEFAULT_GOLDENS}");
    eprintln!("  out-dir     defaults to {DEFAULT_OUT}");
    eprintln!("  beads       defaults to {DEFAULT_BEADS_JSONL}");
    eprintln!("exit 0 clean, 1 stale/orphan/missing, 2 usage");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    let Some(command) = args.next() else {
        return usage();
    };
    if command == "capabilities" {
        if args.next().is_some() {
            return usage();
        }
        let mut out = std::io::stdout().lock();
        if let Err(err) = out
            .write_all(fgit_proof_bridge::BRIDGE_CAPABILITIES_STAMP.as_bytes())
            .and_then(|()| out.flush())
        {
            eprintln!("fgit-proof-bridge-gen: capability output: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    if command == "authority-diff" {
        let planted = if args.next_if(|arg| arg == "--planted-divergence").is_some() {
            let Some(kind) = args
                .next()
                .and_then(|value| fgit_proof_bridge::PlantedDivergence::parse_flag(&value))
            else {
                return usage();
            };
            Some(kind)
        } else {
            None
        };
        if args.next().is_some() {
            return usage();
        }
        let result = fgit_proof_bridge::record_memory_authority_diff_suite()
            .map_err(|err| format!("authority differential suite failed: {err}"))
            .and_then(|traces| {
                let emitted = match planted {
                    Some(kind) => fgit_proof_bridge::plant_divergence(&traces, kind),
                    None => traces,
                };
                let mut out = std::io::stdout().lock();
                out.write_all(fgit_proof_bridge::render_authority_diff(&emitted).as_bytes())
                    .and_then(|()| out.flush())
                    .map_err(|err| format!("vector output: {err}"))
            });
        if let Err(error) = result {
            eprintln!("fgit-proof-bridge-gen: {error}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    if command == "inventory" || command == "check-inventory" {
        let mut positional = Vec::new();
        let mut beads_jsonl: Option<PathBuf> = None;
        let mut planted_planned_owner: Option<String> = None;
        while let Some(arg) = args.next() {
            if arg == "--beads" {
                let Some(path) = args.next() else {
                    return usage();
                };
                beads_jsonl = Some(PathBuf::from(path));
            } else if arg == "--planted-planned-owner" {
                let Some(owner) = args.next() else {
                    return usage();
                };
                planted_planned_owner = Some(owner);
            } else if arg.starts_with("--") {
                return usage();
            } else {
                positional.push(arg);
            }
        }
        if positional.len() > 2 {
            return usage();
        }
        let goldens = PathBuf::from(
            positional
                .first()
                .cloned()
                .unwrap_or_else(|| DEFAULT_GOLDENS.to_owned()),
        );
        let out = PathBuf::from(
            positional
                .get(1)
                .cloned()
                .unwrap_or_else(|| DEFAULT_OUT.to_owned()),
        );
        let beads_path = beads_jsonl.unwrap_or_else(|| {
            let direct = PathBuf::from(DEFAULT_BEADS_JSONL);
            if direct.exists() {
                return direct;
            }
            for ancestor in out.ancestors() {
                let candidate = ancestor.join(DEFAULT_BEADS_JSONL);
                if candidate.exists() {
                    return candidate;
                }
            }
            direct
        });
        let projected = match fgit_proof_bridge::project_corpus(&goldens) {
            Ok(projected) => projected,
            Err(refusal) => {
                eprintln!("fgit-proof-bridge-gen: cannot project the corpus: {refusal:?}");
                return ExitCode::from(1);
            }
        };
        if projected.is_empty() {
            eprintln!(
                "fgit-proof-bridge-gen: no .fgtrace goldens under {}",
                goldens.display()
            );
            return ExitCode::from(1);
        }
        let authority_traces = match fgit_proof_bridge::record_memory_authority_diff_suite() {
            Ok(traces) => traces,
            Err(error) => {
                eprintln!("fgit-proof-bridge-gen: authority differential suite failed: {error}");
                return ExitCode::from(1);
            }
        };
        let rendered = fgit_proof_bridge::render_inventory(&projected, &authority_traces);
        return match command.as_str() {
            "inventory" => match fgit_proof_bridge::write_inventory(&out, &rendered) {
                Ok(bytes) => {
                    println!(
                        "fgit-proof-bridge-gen: wrote {}/{} ({bytes} bytes, {} ref traces, {} authority traces)",
                        out.display(),
                        fgit_proof_bridge::INVENTORY_ARTIFACT,
                        projected.len(),
                        authority_traces.len(),
                    );
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("fgit-proof-bridge-gen: cannot write inventory: {error}");
                    ExitCode::from(1)
                }
            },
            "check-inventory" => {
                match fgit_proof_bridge::check_inventory_with_beads_and_planted_owner(
                    &out,
                    &rendered,
                    &beads_path,
                    planted_planned_owner.as_deref(),
                ) {
                    Ok(bytes) => {
                        println!(
                            "fgit-proof-bridge-gen: {}/{} is current ({bytes} bytes, orphan-bead check clean against {})",
                            out.display(),
                            fgit_proof_bridge::INVENTORY_ARTIFACT,
                            beads_path.display(),
                        );
                        ExitCode::SUCCESS
                    }
                    Err(refusal) => {
                        eprintln!("fgit-proof-bridge-gen: {refusal:?}");
                        ExitCode::from(1)
                    }
                }
            }
            _ => unreachable!(),
        };
    }
    if command == "dpor" {
        let disjoint_only = args.next_if(|arg| arg == "--disjoint-only").is_some();
        let path = args
            .next()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_GOLDENS).join("cas_loss_retry.fgtrace"));
        if args.next().is_some() {
            return usage();
        }
        let result = std::fs::read(&path)
            .map_err(|e| format!("{}: {e}", path.display()))
            .and_then(|bytes| {
                fgit_reference::trace::decode(&bytes).map_err(|e| format!("invalid trace: {e:?}"))
            })
            .and_then(|seed| {
                if disjoint_only {
                    race::explore(&seed, race::BUDGET)
                } else {
                    race::explore_with_ref_conflict(&seed, race::BUDGET)
                }
            })
            .and_then(|traces| {
                let mut out = std::io::stdout().lock();
                out.write_all(fgit_proof_bridge::emit::render_dpor(&traces).as_bytes())
                    .and_then(|()| out.flush())
                    .map_err(|e| format!("vector output: {e}"))
            });
        if let Err(error) = result {
            eprintln!("fgit-proof-bridge-gen: {error}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    let goldens = PathBuf::from(args.next().unwrap_or_else(|| DEFAULT_GOLDENS.to_owned()));
    let out = PathBuf::from(args.next().unwrap_or_else(|| DEFAULT_OUT.to_owned()));
    if args.next().is_some() {
        return usage();
    }

    let projected = match fgit_proof_bridge::project_corpus(&goldens) {
        Ok(projected) => projected,
        Err(refusal) => {
            eprintln!("fgit-proof-bridge-gen: cannot project the corpus: {refusal:?}");
            return ExitCode::from(1);
        }
    };
    if projected.is_empty() {
        // An empty corpus renders a syntactically valid file that asserts
        // nothing, and a gate over it would pass forever. Refusing is the only
        // reading that cannot become a false green.
        eprintln!(
            "fgit-proof-bridge-gen: no .fgtrace goldens under {}",
            goldens.display()
        );
        return ExitCode::from(1);
    }
    let rendered = fgit_proof_bridge::render(&projected);

    match command.as_str() {
        "generate" => match fgit_proof_bridge::write(&out, &rendered) {
            Ok(bytes) => {
                println!(
                    "fgit-proof-bridge-gen: wrote {}/{} ({bytes} bytes, {} traces)",
                    out.display(),
                    fgit_proof_bridge::ARTIFACT,
                    projected.len()
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("fgit-proof-bridge-gen: cannot write: {error}");
                ExitCode::from(1)
            }
        },
        "check" => match fgit_proof_bridge::check(&out, &rendered) {
            Ok(bytes) => {
                println!(
                    "fgit-proof-bridge-gen: {}/{} is current ({bytes} bytes, {} traces)",
                    out.display(),
                    fgit_proof_bridge::ARTIFACT,
                    projected.len()
                );
                ExitCode::SUCCESS
            }
            Err(refusal) => {
                eprintln!("fgit-proof-bridge-gen: {refusal:?}");
                ExitCode::from(1)
            }
        },
        _ => usage(),
    }
}
