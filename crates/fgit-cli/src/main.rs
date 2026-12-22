#![forbid(unsafe_code)]

mod account_close_commands;
mod account_commands;
mod account_export_commands;
mod agent_credentials;
mod artifact_command;
mod bisect_command;
mod branches;
mod bundle;
mod checkpoint;
mod commit_replay;
mod compat_ledger;
mod dedup;
mod discussions;
mod estimate_command;
mod events;
mod evidence_commands;
mod fsck;
mod graph;
mod guarded_git_server;
mod identity_commands;
mod import_command;
mod issues;
mod maintenance;
mod merge_apply;
mod mfa_proof;
mod milestones;
mod notification_commands;
mod notification_dispatch_commands;
mod patch_command;
mod principal_commands;
mod protection;
mod publication_support;
mod pull_request;
mod queue;
mod quota_commands;
mod rebase;
mod rebase_apply;
mod reflog;
mod releases_attachments_command;
mod review_commands;
mod scrub;
mod service_stop;
mod smart_http_server;
mod source_browse;
mod source_history;
mod source_related;
mod source_review;
mod source_search;
mod ssh_server;
mod supervisor;
mod tags;
mod transaction_outcome;
mod verify_forge_position;
mod verify_object;
mod verify_read;
mod verify_ref;
mod webhook_commands;
mod workflow_command;
mod workflow_limits;
mod workflow_merge_watch;
#[cfg(target_os = "linux")]
mod workspace;
#[cfg(target_os = "linux")]
mod workspace_apply;

use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    // One operator time policy for every command: `fg --timeout-secs <s> ...`
    // (frankengit-root-doctrine-x2mv.4.50).
    let arguments = match fgit_cli::take_global_command_timeout(arguments) {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("fg: {error}");
            return ExitCode::from(2);
        }
    };
    run_subcommand(&arguments)
}

fn run_subcommand(arguments: &[String]) -> ExitCode {
    if arguments
        .first()
        .is_some_and(|argument| argument == "reflog")
    {
        return match reflog::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"reference_history_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "setup")
    {
        return match fgit_cli::setup_commands::run_setup(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "release-attempt")
    {
        return match fgit_cli::release_attempt::run_release_attempt(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "release")
        && arguments.get(1).is_some_and(|sub| sub == "attempt")
    {
        return match fgit_cli::release_attempt::run_release_attempt(&arguments[2..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "release")
        && arguments.get(1).is_some_and(|sub| sub == "rc-manifest")
    {
        return match fgit_cli::release_rc_commands::run_release(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "entitlement")
    {
        return match fgit_cli::entitlement::run_entitlement(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "witness")
    {
        return match fgit_cli::witness_cli::run_witness(&arguments[1..]) {
            Ok((code, output)) => {
                print!("{output}");
                ExitCode::from(code)
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "doctor")
        && arguments[1..]
            .iter()
            .any(|argument| argument == "--audit-durability")
    {
        return match fgit_cli::lrc_por_cli::run_doctor_audit_durability(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"doctor_audit_durability_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "doctor")
        && arguments[1..]
            .iter()
            .any(|argument| argument == "--check-projections")
    {
        let (cleaned_args, explain) = fgit_cli::witness_cli::strip_explain_flags(arguments);
        let as_json = cleaned_args[1..]
            .iter()
            .any(|argument| argument == "--json");
        let (code, body, card) = fgit_cli::doctor_projections::run_repo_doctor_projections_cli(
            &cleaned_args,
            as_json,
            explain,
        );
        if as_json {
            println!("{body}");
        } else {
            print!("{body}");
        }
        if let Some(rendered_card) = card {
            if as_json {
                eprintln!("{rendered_card}");
            } else {
                println!("{rendered_card}");
            }
        }
        return ExitCode::from(code);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "doctor")
    {
        if arguments[1..]
            .iter()
            .any(|argument| argument == "--help" || argument == "-h")
        {
            println!("{}", fgit_cli::doctor_json::REPO_DOCTOR_USAGE);
            return ExitCode::SUCCESS;
        }
        if arguments[1..]
            .iter()
            .any(|argument| argument == "--diagnose-latency")
        {
            let (cleaned_args, explain) = fgit_cli::witness_cli::strip_explain_flags(arguments);
            let as_json = cleaned_args[1..]
                .iter()
                .any(|argument| argument == "--json");
            let (code, body, card) = fgit_cli::doctor_json::run_repo_doctor_diagnose_latency_cli(
                &cleaned_args,
                as_json,
                explain,
            );
            if as_json {
                println!("{body}");
            } else {
                print!("{body}");
            }
            if let Some(rendered_card) = card {
                if as_json {
                    eprintln!("{rendered_card}");
                } else {
                    println!("{rendered_card}");
                }
            }
            return ExitCode::from(code);
        }
        if arguments[1..]
            .iter()
            .any(|argument| argument == "--check-coherence")
        {
            let (cleaned_args, explain) = fgit_cli::witness_cli::strip_explain_flags(arguments);
            let as_json = cleaned_args[1..]
                .iter()
                .any(|argument| argument == "--json");
            let (code, body, card) = fgit_cli::doctor_json::run_repo_doctor_coherence_cli(
                &cleaned_args,
                as_json,
                explain,
            );
            if as_json {
                println!("{body}");
            } else {
                print!("{body}");
            }
            if let Some(rendered_card) = card {
                if as_json {
                    eprintln!("{rendered_card}");
                } else {
                    println!("{rendered_card}");
                }
            }
            return ExitCode::from(code);
        }
        let (cleaned_args, explain) = fgit_cli::witness_cli::strip_explain_flags(arguments);
        if explain {
            let as_json = cleaned_args[1..]
                .iter()
                .any(|argument| argument == "--json");
            let code = run_subcommand(&cleaned_args);
            let exit_u8 = if code == ExitCode::SUCCESS {
                0
            } else if code == ExitCode::from(2) {
                2
            } else {
                1
            };
            if let Ok(card) = fgit_cli::witness_cli::build_doctor_explain_card(
                exit_u8,
                "sha1",
                "",
                "fg-doctor-cli",
            ) {
                if as_json {
                    eprintln!("{}", card.to_canonical_json());
                } else {
                    println!("{}", card.render_unicode_box());
                }
            }
            return code;
        }
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "doctor")
        && arguments[1..]
            .iter()
            .any(|argument| argument == "--installation")
    {
        return match fgit_cli::entitlement::run_installation_doctor(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "doctor")
    {
        if arguments[1..]
            .iter()
            .any(|argument| argument == "--help" || argument == "-h")
        {
            println!("{}", fgit_cli::doctor_json::REPO_DOCTOR_USAGE);
            return ExitCode::SUCCESS;
        }
        if arguments[1..].iter().any(|argument| argument == "--json") {
            let (code, rendered) = fgit_cli::doctor_json::run_repo_doctor_json(&arguments);
            println!("{rendered}");
            return ExitCode::from(code);
        }
    }
    if arguments.first().is_some_and(|argument| argument == "lfs") {
        #[cfg(unix)]
        {
            use fgit_node::source_retrieval::lfs_transfer;
            return match lfs_transfer::run_with_timeout(
                &arguments[1..],
                &mut std::io::stdout().lock(),
                fgit_cli::command_timeout_override_duration(),
            ) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("{}", lfs_transfer::error_json(&error));
                    ExitCode::from(2)
                }
            };
        }
        #[cfg(not(unix))]
        {
            eprintln!("LFS custody portability requires the Unix artifact storage profile");
            return ExitCode::from(2);
        }
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "dedup")
    {
        return match dedup::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"dedup_command_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "account")
    {
        return match account_commands::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"account_command_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "principal")
    {
        return match principal_commands::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"principal_command_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "quota")
    {
        return match quota_commands::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"quota_command_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "agent-credential")
    {
        return match agent_credentials::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"agent_credential_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if let Some(identity_cmd) = arguments
        .first()
        .map(String::as_str)
        .filter(|name| matches!(*name, "token" | "deploy-key" | "org" | "team"))
    {
        let result = match identity_cmd {
            "token" => identity_commands::run_token(&arguments[1..]),
            "deploy-key" => identity_commands::run_deploy_key(&arguments[1..]),
            "org" => identity_commands::run_org(&arguments[1..]),
            "team" => identity_commands::run_team(&arguments[1..]),
            _ => unreachable!(),
        };
        return match result {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"identity_command_error\",\"schema_version\":1,\"command\":{},\"error\":{}}}",
                    publication_support::quote(identity_cmd),
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "checkpoint")
    {
        return match checkpoint::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                let error_type = if arguments
                    .get(1)
                    .is_some_and(|argument| argument == "repository")
                {
                    "repository_checkpoint_error"
                } else {
                    "outcome_checkpoint_error"
                };
                eprintln!(
                    "{{\"type\":\"{error_type}\",\"schema_version\":1,\"complete\":false,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "agent")
    {
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "settle")
        {
            return match fgit_cli::agent_settle::run(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!("{}", fgit_cli::agent_settle::error_json(&error));
                    ExitCode::from(2)
                }
            };
        }
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "recover")
        {
            return match fgit_cli::agent_recover::run(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!("{}", fgit_cli::agent_recover::error_json(&error));
                    ExitCode::from(2)
                }
            };
        }
        if arguments.get(1).is_some_and(|argument| argument == "task") {
            return match fgit_cli::agent_tasks::run(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!("{}", fgit_cli::agent_tasks::error_json(&error));
                    ExitCode::from(2)
                }
            };
        }
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "verify-ecc")
        {
            return match fgit_cli::agent_verify_ecc::run_verify_ecc(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_verify_ecc::error_json("verify_ecc", &error)
                    );
                    ExitCode::from(2)
                }
            };
        }
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "revoke-capability")
        {
            return match fgit_cli::agent_verify_ecc::run_revoke_capability(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_verify_ecc::error_json("revoke_capability", &error)
                    );
                    ExitCode::from(2)
                }
            };
        }
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "mint-capability")
        {
            return match fgit_cli::agent_capability_chain::run_mint_capability(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json("mint_capability", &error)
                    );
                    ExitCode::from(2)
                }
            };
        }
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "attenuate-capability")
        {
            return match fgit_cli::agent_capability_chain::run_attenuate_capability(&arguments[2..])
            {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json(
                            "attenuate_capability",
                            &error
                        )
                    );
                    ExitCode::from(2)
                }
            };
        }
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "issue-discharge")
        {
            return match fgit_cli::agent_capability_chain::run_issue_discharge(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json("issue_discharge", &error)
                    );
                    ExitCode::from(2)
                }
            };
        }
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "seal-capability")
        {
            return match fgit_cli::agent_capability_chain::run_seal_capability(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json("seal_capability", &error)
                    );
                    ExitCode::from(2)
                }
            };
        }
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "export-revocation-proof")
        {
            return match fgit_cli::agent_capability_chain::run_export_revocation_proof(
                &arguments[2..],
            ) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json(
                            "export_revocation_proof",
                            &error
                        )
                    );
                    ExitCode::from(2)
                }
            };
        }
        if arguments
            .get(1)
            .is_some_and(|argument| argument == "verify-discharge")
        {
            return match fgit_cli::agent_capability_chain::run_verify_discharge(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json("verify_discharge", &error)
                    );
                    ExitCode::from(2)
                }
            };
        }
        return match fgit_cli::agent_context::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{}", fgit_cli::agent_context::error_json(&error));
                ExitCode::from(2)
            }
        };
    }
    if arguments.first().is_some_and(|argument| argument == "gc") {
        return match maintenance::run_gc(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"gc_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "repair")
    {
        if fgit_cli::lrc_por_cli::should_handle_repair(&arguments[1..]) {
            return match fgit_cli::lrc_por_cli::run_repair_lrc_or_por(&arguments[1..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{{\"type\":\"repair_error\",\"schema_version\":1,\"error\":{}}}",
                        publication_support::quote(&error)
                    );
                    ExitCode::from(2)
                }
            };
        }
        return match maintenance::run_repair(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"repair_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "compact")
    {
        return match maintenance::run_compact(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"compact_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "artifact")
    {
        return ExitCode::from(artifact_command::run(&arguments[1..]));
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "release")
    {
        return match releases_attachments_command::run_release(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"release_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "attachment")
    {
        return match releases_attachments_command::run_attachment(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"attachment_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "bisect")
    {
        return match bisect_command::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"bisection_error\",\"schema_version\":1,\"complete\":false,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "verify-forge-position")
    {
        return match verify_forge_position::run(&arguments[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", verify_forge_position::error_json(&error));
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "verify-object")
    {
        return match verify_object::run(&arguments[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", verify_object::error_json(&error));
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "verify-ref")
    {
        return match verify_ref::run(&arguments[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", verify_ref::error_json(&error));
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "verify-read")
    {
        return match verify_read::run(&arguments[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", verify_read::error_json(&error));
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| matches!(argument.as_str(), "backup" | "repository-backup"))
    {
        if arguments
            .first()
            .is_some_and(|argument| argument == "backup")
            && arguments.get(1).is_some_and(|sub| sub == "authority")
        {
            return fgit_node::source_retrieval::authority_backup::run_cli_with_timeout(
                &arguments[2..],
                fgit_cli::command_timeout_override_duration(),
            );
        }
        let slice = if arguments
            .first()
            .is_some_and(|argument| argument == "backup")
            && arguments.get(1).is_some_and(|sub| sub == "repository")
        {
            &arguments[2..]
        } else {
            &arguments[1..]
        };
        use fgit_node::source_retrieval::backup;
        return match backup::run_with_timeout(
            slice,
            &mut std::io::stdout().lock(),
            fgit_cli::command_timeout_override_duration(),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", backup::error_json(&error));
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "authority-backup")
    {
        return fgit_node::source_retrieval::authority_backup::run_cli_with_timeout(
            &arguments[1..],
            fgit_cli::command_timeout_override_duration(),
        );
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "index")
    {
        match arguments.get(1).map(String::as_str) {
            Some("cold") => {
                return fgit_cli::cold_index_cli::run_cold_index_cli(&arguments[2..]);
            }
            Some("maintain") => {
                return fgit_node::source_retrieval::index_maintain::run_cli_with_timeout(
                    &arguments[2..],
                    fgit_cli::command_timeout_override_duration(),
                );
            }
            Some("scope") => {
                return fgit_node::source_retrieval::index_scope::run_cli_with_timeout(
                    &arguments[2..],
                    fgit_cli::command_timeout_override_duration(),
                );
            }
            Some("symbols") => {
                return fgit_node::source_retrieval::symbol_index::run_cli_with_timeout(
                    &arguments[2..],
                    fgit_cli::command_timeout_override_duration(),
                );
            }
            _ => {
                return fgit_node::source_retrieval::index_cli::run_cli_with_timeout(
                    &arguments[1..],
                    fgit_cli::command_timeout_override_duration(),
                );
            }
        }
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "index-maintain")
    {
        return fgit_node::source_retrieval::index_maintain::run_cli_with_timeout(
            &arguments[1..],
            fgit_cli::command_timeout_override_duration(),
        );
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "index-scope")
    {
        return fgit_node::source_retrieval::index_scope::run_cli_with_timeout(
            &arguments[1..],
            fgit_cli::command_timeout_override_duration(),
        );
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "symbol-index")
    {
        return fgit_node::source_retrieval::symbol_index::run_cli_with_timeout(
            &arguments[1..],
            fgit_cli::command_timeout_override_duration(),
        );
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "estimate")
    {
        return match estimate_command::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "import")
    {
        return match import_command::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "scrub")
    {
        return match scrub::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"scrub_error\",\"schema_version\":1,\"complete\":false,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments.first().is_some_and(|argument| argument == "fsck") {
        return match fsck::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"fsck_error\",\"schema_version\":1,\"complete\":false,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "graph")
    {
        return match graph::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"graph_ancestry_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "webhook")
    {
        return match webhook_commands::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"webhook_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "notification")
    {
        return match notification_dispatch_commands::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"notification_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "workflow")
    {
        return match workflow_command::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"workflow_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "serve-http")
    {
        return match smart_http_server::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"smart_http_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "supervise")
    {
        return match supervisor::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"supervisor_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "events")
    {
        return match events::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"forge_event_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments.first().is_some_and(|argument| argument == "tag") {
        return match tags::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"tag_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if let Some(command @ ("tree" | "show")) = arguments.first().map(String::as_str) {
        return match source_browse::run(&arguments[1..], command == "show") {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"source_read_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "serve-atp")
    {
        return match bundle::run_serve_atp(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"atp_serve_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "fetch-atp")
    {
        return match bundle::run_fetch_atp(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"atp_fetch_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "bundle")
    {
        return match bundle::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"bundle_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments.first().is_some_and(|argument| argument == "mcp") {
        return match fgit_cli::mcp::run(&arguments[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments.first().is_some_and(|argument| argument == "refs") {
        return match branches::run_inventory(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"reference_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "branch")
    {
        return match branches::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"branch_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "rebase")
    {
        let result = if arguments.get(1).is_some_and(|argument| argument == "apply") {
            rebase_apply::run(&arguments[2..])
        } else if arguments[1..] == ["--help"] {
            rebase::run(&arguments[1..]).and_then(|_| rebase_apply::run(&arguments[1..]))
        } else {
            rebase::run(&arguments[1..])
        };
        return match result {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{{\"type\":\"rebase_error\",\"schema_version\":1,\"error\":{}}}",
                    publication_support::quote(&error)
                );
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "protection")
    {
        return match protection::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "compat-ledger")
    {
        let (cleaned_args, explain) = fgit_cli::witness_cli::strip_explain_flags(arguments);
        let as_json = cleaned_args[1..]
            .iter()
            .any(|argument| argument == "--json");
        let exit_u8 = match compat_ledger::run(&cleaned_args[1..]) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("fg: compat_ledger_refused: {error}");
                2
            }
        };
        if explain {
            let (passed_rows, failed_rows) = match exit_u8 {
                0 => (1, 0),
                1 => (0, 1),
                _ => (0, 0),
            };
            if let Ok(card) = fgit_cli::witness_cli::build_compat_ledger_explain_card(
                passed_rows,
                failed_rows,
                "sha1",
                "",
                "fg-compat-ledger-cli",
            ) {
                if as_json {
                    eprintln!("{}", card.to_canonical_json());
                } else {
                    println!("{}", card.render_unicode_box());
                }
            }
        }
        return ExitCode::from(exit_u8);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "evidence")
    {
        return match evidence_commands::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "mfa-proof")
    {
        return match mfa_proof::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "queue")
    {
        return match queue::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "discussion")
    {
        return match discussions::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "milestone")
    {
        return match milestones::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "inbox")
    {
        return match notification_commands::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "issue")
    {
        return match issues::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "patch")
    {
        return match patch_command::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if let Some(command @ ("cherry-pick" | "revert")) = arguments.first().map(String::as_str) {
        let direction = if command == "revert" {
            fgit_forge::preparation::replay::ReplayDirection::Revert
        } else {
            fgit_forge::preparation::replay::ReplayDirection::CherryPick
        };
        return match commit_replay::run(&arguments[1..], direction) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "outcome")
    {
        return match transaction_outcome::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    let review_mode = match (
        arguments.first().map(String::as_str),
        arguments.get(1).map(String::as_str),
    ) {
        (Some("pr"), Some("review")) => Some(review_commands::Mode::Review),
        (Some("pr"), Some("dismiss-review")) => Some(review_commands::Mode::Dismiss),
        (Some("pr"), Some("reviews")) => Some(review_commands::Mode::Reviews),
        (Some("merge"), Some("apply-reviewed")) => Some(review_commands::Mode::Apply),
        _ => None,
    };
    if let Some(mode) = review_mode {
        return match review_commands::run(&arguments[2..], mode) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "related")
    {
        return match source_related::run(&arguments[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| matches!(argument.as_str(), "log" | "blame"))
    {
        return match source_history::run(&arguments[1..], arguments[0] == "blame") {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    // Read-only artifact inspection is independent of the Linux host-tool adapter.
    if arguments
        .first()
        .is_some_and(|argument| argument == "workspace" || argument == "merge")
        && arguments
            .get(1)
            .is_some_and(|argument| argument == "inspect")
    {
        return match source_review::inspect_bundle(&arguments[2..], arguments[0] == "merge") {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    let pr_diff = arguments.first().is_some_and(|argument| argument == "pr")
        && arguments.get(1).is_some_and(|argument| argument == "diff");
    if pr_diff || arguments.first().is_some_and(|argument| argument == "diff") {
        return match source_review::run(&arguments[if pr_diff { 2 } else { 1 }..], pr_diff) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments.first().is_some_and(|argument| argument == "pr") {
        return match pull_request::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "search")
    {
        return match source_search::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "merge")
    {
        return match merge_apply::run(&arguments[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("fg: {error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "workspace")
    {
        #[cfg(target_os = "linux")]
        {
            let outcome = if arguments.get(1).is_some_and(|argument| argument == "apply") {
                workspace_apply::run(&arguments[1..])
            } else {
                workspace::run(&arguments[1..])
            };
            return match outcome {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("fg: {error}");
                    ExitCode::from(2)
                }
            };
        }
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("fg: the trusted sparse workspace host adapter is supported only on Linux");
            return ExitCode::from(2);
        }
    }
    let outcome = if arguments
        .first()
        .is_some_and(|argument| argument == "serve")
    {
        guarded_git_server::run(arguments)
    } else if arguments
        .first()
        .is_some_and(|argument| argument == "serve-ssh")
    {
        ssh_server::run(arguments)
    } else {
        fgit_cli::run(arguments).map_err(|error| error.to_string())
    };
    match outcome {
        Ok(fgit_cli::CliOutcome::Initialized(fgit_node::NodeInitialization::Created)) => {
            println!("initialized authority head");
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::Initialized(fgit_node::NodeInitialization::IdenticalRetry)) => {
            println!("authority head already initialized");
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::Imported { command_count }) => {
            println!("published {command_count} source-import ref commands");
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::DoctorCoherence(report)) => {
            print!("{}", fgit_cli::doctor_json::render_coherence_human(&report));
            ExitCode::from(u8::from(!report.h1_trivial))
        }
        Ok(fgit_cli::CliOutcome::DoctorLatencyDiagnosis(report)) => {
            print!(
                "{}",
                fgit_cli::doctor_json::render_latency_diagnosis_human(&report)
            );
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::Doctor(report)) => {
            let features_suffix = format_doctor_storage_features_suffix(arguments.get(1));
            println!(
                "authenticated authority head at generation {}; repository_incarnation={}; object_format={}{}{}",
                report.authority_head().receipt().generation().get(),
                report.repository_incarnation_id(),
                report.object_format().as_str(),
                report
                    .sampled_object()
                    .map_or_else(String::new, |identity| format!(
                        "; verified object sample {identity}"
                    )),
                features_suffix,
            );
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::DoctorWithJointBudget(report)) => {
            let features_suffix = format_doctor_storage_features_suffix(arguments.get(1));
            println!(
                "authenticated authority head at generation {}; repository_incarnation={}; object_format={}{}{}",
                report.authority_head().receipt().generation().get(),
                report.repository_incarnation_id(),
                report.object_format().as_str(),
                report
                    .sampled_object()
                    .map_or_else(String::new, |identity| format!(
                        "; verified object sample {identity}"
                    )),
                features_suffix,
            );
            let jb = report.joint_budget();
            let total_refused: u64 = fgit_node::ServiceClass::ALL
                .into_iter()
                .map(|c| jb.class(c).total_refused)
                .sum();
            println!(
                "joint_budget: pool_conserved={}; slots={}/{}; outstanding={}; queued={}; fg_completed={}; repair_completed={}; checkpoint_completed={}; outbox_completed={}; refused={}; oldest_wait_ticks={}; peak_wait_ticks={}",
                jb.pool_conserved,
                jb.available_capacity
                    .get(fgit_node::Grade::FailureDomainSlots),
                jb.total_capacity.get(fgit_node::Grade::FailureDomainSlots),
                jb.total_outstanding_permits,
                jb.total_queued_waiters,
                jb.class(fgit_node::ServiceClass::Foreground)
                    .total_completed,
                jb.class(fgit_node::ServiceClass::Repair).total_completed,
                jb.class(fgit_node::ServiceClass::Checkpoint)
                    .total_completed,
                jb.class(fgit_node::ServiceClass::Outbox).total_completed,
                total_refused,
                jb.max_oldest_waiter_age_ticks(),
                jb.max_observed_wait_ticks(),
            );
            if jb.closed || !jb.pool_conserved {
                println!(
                    "joint_budget_recovery_hint: ledger is unreadable or closed; run `fg doctor <storage-root> <tenant-id-hex> <repository-id-hex> --repair-joint-budget` to quarantine and rebuild maintenance/joint-budget.v1"
                );
            }
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::DoctorWithJointBudgetRecovery { report, recovery }) => {
            let features_suffix = format_doctor_storage_features_suffix(arguments.get(1));
            println!(
                "authenticated authority head at generation {}; repository_incarnation={}; object_format={}{}{}",
                report.authority_head().receipt().generation().get(),
                report.repository_incarnation_id(),
                report.object_format().as_str(),
                report
                    .sampled_object()
                    .map_or_else(String::new, |identity| format!(
                        "; verified object sample {identity}"
                    )),
                features_suffix,
            );
            match &recovery {
                fgit_node::JointBudgetLedgerRecovery::Healthy { .. } => {
                    println!("joint_budget_recovery: status=healthy");
                }
                fgit_node::JointBudgetLedgerRecovery::Initialized { .. } => {
                    println!("joint_budget_recovery: status=initialized");
                }
                fgit_node::JointBudgetLedgerRecovery::QuarantinedAndRebuilt {
                    quarantine_path,
                    ..
                } => {
                    println!(
                        "joint_budget_recovery: status=quarantined_and_rebuilt; quarantine_path={}",
                        quarantine_path.display()
                    );
                }
            }
            let jb = report.joint_budget();
            let total_refused: u64 = fgit_node::ServiceClass::ALL
                .into_iter()
                .map(|c| jb.class(c).total_refused)
                .sum();
            println!(
                "joint_budget: pool_conserved={}; slots={}/{}; outstanding={}; queued={}; fg_completed={}; repair_completed={}; checkpoint_completed={}; outbox_completed={}; refused={}; oldest_wait_ticks={}; peak_wait_ticks={}",
                jb.pool_conserved,
                jb.available_capacity
                    .get(fgit_node::Grade::FailureDomainSlots),
                jb.total_capacity.get(fgit_node::Grade::FailureDomainSlots),
                jb.total_outstanding_permits,
                jb.total_queued_waiters,
                jb.class(fgit_node::ServiceClass::Foreground)
                    .total_completed,
                jb.class(fgit_node::ServiceClass::Repair).total_completed,
                jb.class(fgit_node::ServiceClass::Checkpoint)
                    .total_completed,
                jb.class(fgit_node::ServiceClass::Outbox).total_completed,
                total_refused,
                jb.max_oldest_waiter_age_ticks(),
                jb.max_observed_wait_ticks(),
            );
            if jb.closed || !jb.pool_conserved {
                println!(
                    "joint_budget_recovery_hint: ledger is unreadable or closed; run `fg doctor <storage-root> <tenant-id-hex> <repository-id-hex> --repair-joint-budget` to quarantine and rebuild maintenance/joint-budget.v1"
                );
            }
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::Served {
            listen_address,
            service,
            receive_path,
            unauthenticated_network_push,
        }) => {
            println!(
                "served bounded git-daemon run on {listen_address}: accepted={}, completed={}, refused={}, receive_path={receive_path}, unauthenticated_network_push={unauthenticated_network_push}",
                service.accepted_sessions(),
                service.completed_sessions(),
                service.refused_sessions(),
            );
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::ContinuouslyServed {
            listen_address,
            service,
            receive_path,
            unauthenticated_network_push,
        }) => {
            println!(
                "served continuous Git service on {listen_address}: accepted={}, completed={}, refused={}, receive_path={receive_path}, unauthenticated_network_push={unauthenticated_network_push}",
                service.accepted_sessions(),
                service.completed_sessions(),
                service.refused_sessions(),
            );
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::Exported { destination, bytes }) => {
            println!(
                "exported {bytes} authority-selected pack bytes to {}",
                destination.display()
            );
            ExitCode::SUCCESS
        }
        Ok(fgit_cli::CliOutcome::At(report)) => {
            match report {
                fgit_cli::AtReport::Summary {
                    snapshot_summary,
                    target,
                    head_id,
                    decision_sequence,
                    refs_count,
                    prs_count,
                } => {
                    println!(
                        "snapshot at {target} (head {head_id}, decision {:?}): {refs_count} refs, {prs_count} pull requests; {snapshot_summary}",
                        decision_sequence
                    );
                }
                fgit_cli::AtReport::Refs { position, refs } => {
                    println!("references at {position} ({} total):", refs.len());
                    for (name, oid) in refs {
                        println!("  {name} -> {oid}");
                    }
                }
                fgit_cli::AtReport::PullRequests {
                    position,
                    pull_requests,
                } => {
                    println!(
                        "pull requests at {position} ({} total):",
                        pull_requests.len()
                    );
                    for (number, title, state, branch) in pull_requests {
                        println!("  #{number} [{state}] {title} (into {branch})");
                    }
                }
                fgit_cli::AtReport::Issues {
                    position,
                    head,
                    issues,
                } => {
                    println!("issues at {position} (head {head}, {} total)", issues.len());
                    for issue in issues {
                        let state = match issue.state {
                            fgit_forge::event::issue::IssueState::Open => "open",
                            fgit_forge::event::issue::IssueState::Closed => "closed",
                        };
                        println!(
                            "  #{} [{state}] v{} {:?} (comments {}, locked {})",
                            issue.number.get(),
                            issue.version.get(),
                            issue.title,
                            issue.comments,
                            issue.locked
                        );
                    }
                }
                fgit_cli::AtReport::Checks {
                    position,
                    pull_request,
                    page,
                } => {
                    if let Some(page) = page {
                        println!(
                            "checks for #{pull_request} at {position} (head {}, source {}, source current: {}, {} observations):",
                            page.source_head,
                            page.source_tip,
                            page.source_current,
                            page.checks.len()
                        );
                        for check in page.checks {
                            let evidence = check
                                .evidence_sha256
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<String>();
                            println!(
                                "  {} [{}] {} (publisher {}, evidence sha256:{evidence}, {} bytes)",
                                check.id,
                                format_args!("{:?}", check.conclusion),
                                check.job,
                                check.publisher,
                                check.evidence_bytes
                            );
                        }
                    } else {
                        println!(
                            "checks for #{pull_request} at {position}: no visible native pull request"
                        );
                    }
                }
                fgit_cli::AtReport::Reviews {
                    position,
                    head,
                    pull_request,
                    page,
                } => {
                    if let Some(page) = page {
                        println!(
                            "reviews for #{pull_request} at {position} (head {head}, PR version {}, policy epoch {}, reviewers {})",
                            page.pull_request_version.get(),
                            page.policy_epoch.get(),
                            page.reviews.len()
                        );
                        for row in page.reviews {
                            let event = row.event;
                            let candidate = event.candidate.map_or_else(
                                || "source only".to_owned(),
                                |binding| format!("candidate {}", binding.commit),
                            );
                            println!(
                                "  {} [{:?}, {:?}] review v{}, PR v{}, epoch {}, {candidate}, reason {:?}",
                                event.reviewer,
                                event.decision,
                                row.freshness,
                                row.version.get(),
                                event.subject.pull_request_version.get(),
                                event.subject.policy_epoch.get(),
                                event.reason
                            );
                        }
                    } else {
                        println!(
                            "reviews for #{pull_request} at {position} (head {head}) no visible native pull request"
                        );
                    }
                }
                fgit_cli::AtReport::Comments {
                    position,
                    pull_request,
                    page,
                } => {
                    if let Some(page) = page {
                        println!(
                            "comments for #{pull_request} at {position} (head {}, discussion version {}, {} comments):",
                            page.source_head,
                            page.discussion_version.map_or(0, |v| v.get()),
                            page.comments.len()
                        );
                        for comment in page.comments {
                            let anchor = match (&comment.anchor, comment.anchor_status) {
                                (Some(anchor), Some(status)) => format!(
                                    " [anchor {}:{}:line_start={}+{} blob={} status={}]",
                                    anchor.side.as_str(),
                                    String::from_utf8_lossy(&anchor.path),
                                    anchor.line_start,
                                    anchor.line_count,
                                    anchor.blob,
                                    status.as_str()
                                ),
                                _ => String::new(),
                            };
                            println!(
                                "  #{} actor={}{}: {}",
                                comment.version.get(),
                                comment.actor,
                                anchor,
                                comment.body
                            );
                        }
                    } else {
                        println!(
                            "comments for #{pull_request} at {position}: no visible native pull request"
                        );
                    }
                }
                fgit_cli::AtReport::Diff {
                    older,
                    newer,
                    ref_changes_count,
                    pr_changes_count,
                } => {
                    println!(
                        "diff between {older} and {newer}: {ref_changes_count} ref changes, {pr_changes_count} pull request changes"
                    );
                }
                fgit_cli::AtReport::Organisations {
                    position,
                    organisations,
                } => {
                    println!(
                        "organisations at {position} ({} total):",
                        organisations.len()
                    );
                    for org in organisations {
                        let members = org
                            .members
                            .iter()
                            .map(|(principal, role)| format!("{principal}:{}", role.label()))
                            .collect::<Vec<_>>()
                            .join(",");
                        println!(
                            "  #{} slug={} name={} version={} members=[{}]",
                            org.number.get(),
                            org.slug,
                            org.display_name,
                            org.version.get(),
                            members
                        );
                    }
                }
                fgit_cli::AtReport::Teams { position, teams } => {
                    println!("teams at {position} ({} total):", teams.len());
                    for team in teams {
                        let members = team
                            .members
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        println!(
                            "  #{} org={} slug={} name={} version={} members=[{}]",
                            team.number.get(),
                            team.organisation.get(),
                            team.slug,
                            team.display_name,
                            team.version.get(),
                            members
                        );
                    }
                }
                fgit_cli::AtReport::Evidence { position, entries } => {
                    println!("evidence at {position} ({} decisions):", entries.len());
                    for entry in entries {
                        let auth = match entry.authentication {
                            None => "historical_unrecorded",
                            Some(
                                fgit_admission::evidence::AdmissionAuthentication::OperatorAssertion,
                            ) => "operator_assertion",
                            Some(fgit_admission::evidence::AdmissionAuthentication::HttpToken) => {
                                "http_token"
                            }
                            Some(
                                fgit_admission::evidence::AdmissionAuthentication::SshDeployKey,
                            ) => "ssh_deploy_key",
                            Some(
                                fgit_admission::evidence::AdmissionAuthentication::AgentCredential(
                                    _,
                                ),
                            ) => "agent_credential",
                            Some(
                                fgit_admission::evidence::AdmissionAuthentication::HttpMultiFactor,
                            ) => "http_multi_factor",
                        };
                        let teams = entry
                            .actor_teams
                            .as_ref()
                            .map(|items| items.join(","))
                            .unwrap_or_default();
                        let refusal = entry
                            .refusal_code
                            .map(|code| format!(" refusal={code:?}"))
                            .unwrap_or_default();
                        let profile = entry
                            .policy_profile
                            .map(|name| format!(" policy_profile={name}"))
                            .unwrap_or_default();
                        let teams_field = if entry.actor_teams.is_some() {
                            format!(" actor_teams=[{teams}]")
                        } else {
                            String::new()
                        };
                        println!(
                            "  seq={} tx={} outcome={} principal={} auth={}{}{}{}",
                            entry.decision_sequence,
                            entry.tx_id,
                            entry.outcome,
                            entry.principal_id,
                            auth,
                            profile,
                            teams_field,
                            refusal
                        );
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("fg: {error}");
            ExitCode::from(2)
        }
    }
}

fn format_doctor_storage_features_suffix(storage_root_arg: Option<&String>) -> String {
    let Some(root) = storage_root_arg else {
        return String::new();
    };
    let Ok(summary) =
        fgit_object_fabric::local::inspect_storage_features_read_only(std::path::Path::new(root))
    else {
        return String::new();
    };
    let features = if summary.features.is_empty() {
        "none".to_owned()
    } else {
        summary
            .features
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "; storage_features={features}; oldest_supported_release={}",
        summary.oldest_release
    )
}

#[cfg(test)]
mod operator_subcommand_dispatch_tests {
    use super::run_subcommand;
    use std::process::ExitCode;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn inbox_dispatches_its_complete_native_command_family() {
        assert_eq!(
            run_subcommand(&vec_args(&["inbox", "--help"])),
            ExitCode::SUCCESS
        );
        for action in [
            "list",
            "show",
            "subscribe",
            "mute",
            "automatic",
            "read",
            "unread",
        ] {
            assert_eq!(
                run_subcommand(&vec_args(&["inbox", action, "--help"])),
                ExitCode::SUCCESS
            );
            assert_eq!(
                run_subcommand(&vec_args(&["inbox", action])),
                ExitCode::from(2)
            );
        }
    }

    #[test]
    fn checkpoint_dispatches_help_and_refuses_missing_scope() {
        for items in [
            vec!["checkpoint", "--help"],
            vec!["checkpoint", "outcomes", "--help"],
            vec!["checkpoint", "repository", "--help"],
        ] {
            assert_eq!(run_subcommand(&vec_args(&items)), ExitCode::SUCCESS);
        }
        assert_eq!(
            run_subcommand(&vec_args(&["checkpoint"])),
            ExitCode::from(2)
        );
        assert_eq!(
            run_subcommand(&vec_args(&["checkpoint", "unknown", "--help"])),
            ExitCode::from(2)
        );
    }

    #[test]
    fn index_scope_help_dispatches_to_index_scope_cli() {
        assert_eq!(
            run_subcommand(&vec_args(&["index-scope", "--help"])),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_subcommand(&vec_args(&["index", "scope", "--help"])),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn operator_subcommands_dispatch_with_specific_exit_codes() {
        // `authority-backup` and `backup`/`repository-backup` return ExitCode::from(2) on invalid arguments.
        assert_eq!(
            run_subcommand(&vec_args(&["authority-backup"])),
            ExitCode::from(2)
        );
        assert_eq!(
            run_subcommand(&vec_args(&["backup", "authority"])),
            ExitCode::from(2)
        );
        assert_eq!(
            run_subcommand(&vec_args(&["repository-backup"])),
            ExitCode::from(2)
        );
        assert_eq!(
            run_subcommand(&vec_args(&["backup", "repository"])),
            ExitCode::from(2)
        );
        assert_eq!(run_subcommand(&vec_args(&["backup"])), ExitCode::from(2));
        // `index`, `index-maintain`, `index-scope`, and `symbol-index` return ExitCode::FAILURE (1)
        // on usage errors instead of falling through to `fgit_cli::run` (which returns ExitCode::from(2)).
        assert_eq!(run_subcommand(&vec_args(&["index"])), ExitCode::FAILURE);
        assert_eq!(
            run_subcommand(&vec_args(&["index-maintain"])),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_subcommand(&vec_args(&["index", "maintain"])),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_subcommand(&vec_args(&["index-scope"])),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_subcommand(&vec_args(&["index", "scope"])),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_subcommand(&vec_args(&["symbol-index"])),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_subcommand(&vec_args(&["index", "symbols"])),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn graph_ancestry_dispatches_help_and_refuses_unknown_subcommand() {
        for items in [
            vec!["graph", "--help"],
            vec!["graph", "ancestry", "--help"],
            vec!["graph", "ancestry", "build", "--help"],
            vec!["graph", "ancestry", "status", "--help"],
            vec!["graph", "ancestry", "check-ancestor", "--help"],
            vec!["graph", "ancestry", "merge-base", "--help"],
            vec!["graph", "ancestry", "verify", "--help"],
        ] {
            assert_eq!(run_subcommand(&vec_args(&items)), ExitCode::SUCCESS);
        }
        assert_eq!(
            run_subcommand(&vec_args(&["graph", "unknown"])),
            ExitCode::from(2)
        );
        assert_eq!(
            run_subcommand(&vec_args(&["graph", "ancestry", "unknown"])),
            ExitCode::from(2)
        );
    }

    #[test]
    fn witness_subcommand_dispatches_and_doctor_explain_strips_flag_cleanly() {
        assert_eq!(
            run_subcommand(&vec_args(&["witness", "--help"])),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_subcommand(&vec_args(&["witness", "matrices", "--json"])),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_subcommand(&vec_args(&[
                "witness",
                "decide",
                "--domain",
                "storage_repair",
                "--posterior",
                "0,0,1000000",
                "--explain",
            ])),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_subcommand(&vec_args(&["witness", "unknown-verb"])),
            ExitCode::from(2)
        );
        assert_eq!(
            run_subcommand(&vec_args(&["doctor", "--help", "--explain"])),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_subcommand(&vec_args(&["doctor", "--help", "--galaxy-brain"])),
            ExitCode::SUCCESS
        );
    }
}
