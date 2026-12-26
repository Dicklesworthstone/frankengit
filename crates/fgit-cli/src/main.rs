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
mod command_registry;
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
mod hidden_refs;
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
use fgit_cli::service_stop;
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

fn eprintln_cli_error(error: &impl std::fmt::Display) {
    let prog = fgit_cli::program_name::program_name();
    let rendered = fgit_cli::program_name::format_usage(&error.to_string());
    eprintln!("{prog}: {rendered}");
}

fn main() -> ExitCode {
    let mut raw_args = std::env::args();
    let _ = fgit_cli::program_name::init_program_name(raw_args.next().as_deref());
    let arguments = raw_args.collect::<Vec<_>>();
    // One operator time policy for every command: `fg --timeout-secs <s> ...`
    // (frankengit-root-doctrine-x2mv.4.50).
    let arguments = match fgit_cli::take_global_command_timeout(arguments) {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln_cli_error(&error);
            return ExitCode::from(2);
        }
    };
    run_subcommand(&arguments)
}

use command_registry::{CommandGroup, CommandSpec};

const COMMANDS: &[CommandSpec] = &[
    // Start
    CommandSpec {
        name: "setup",
        group: CommandGroup::Start,
        summary: "Interactive first-time repository and service setup",
        handler: cmd_setup,
    },
    CommandSpec {
        name: "init",
        group: CommandGroup::Start,
        summary: "Create a new canonical repository authority store",
        handler: cmd_init,
    },
    CommandSpec {
        name: "import",
        group: CommandGroup::Start,
        summary: "Import refs and objects from a local Git directory",
        handler: cmd_import,
    },
    CommandSpec {
        name: "estimate",
        group: CommandGroup::Start,
        summary: "Estimate repository import size, objects, and budgets",
        handler: cmd_estimate,
    },
    // Work with Git
    CommandSpec {
        name: "export",
        group: CommandGroup::Git,
        summary: "Export an authority-selected Git pack to a new file",
        handler: cmd_export,
    },
    CommandSpec {
        name: "fetch-atp",
        group: CommandGroup::Git,
        summary: "Fetch a repository transfer bundle over ATP",
        handler: cmd_fetch_atp,
    },
    CommandSpec {
        name: "bundle",
        group: CommandGroup::Git,
        summary: "Create, inspect, import, or sync Git bundles",
        handler: cmd_bundle,
    },
    CommandSpec {
        name: "lfs",
        group: CommandGroup::Git,
        summary: "Inspect and transfer content-addressed Git LFS payloads",
        handler: cmd_lfs,
    },
    CommandSpec {
        name: "branch",
        group: CommandGroup::Git,
        summary: "Create, update, rename, delete, or set default branches",
        handler: cmd_branch,
    },
    CommandSpec {
        name: "refs",
        group: CommandGroup::Git,
        summary: "List canonical repository references",
        handler: cmd_refs,
    },
    CommandSpec {
        name: "reflog",
        group: CommandGroup::Git,
        summary: "Inspect canonical reference update history",
        handler: cmd_reflog,
    },
    CommandSpec {
        name: "tag",
        group: CommandGroup::Git,
        summary: "Create, list, verify, or delete Git tags",
        handler: cmd_tag,
    },
    CommandSpec {
        name: "tree",
        group: CommandGroup::Git,
        summary: "Browse committed directory trees at an authority head",
        handler: cmd_tree_or_show,
    },
    CommandSpec {
        name: "show",
        group: CommandGroup::Git,
        summary: "Display a committed blob, tree, commit, or tag",
        handler: cmd_tree_or_show,
    },
    CommandSpec {
        name: "log",
        group: CommandGroup::Git,
        summary: "Inspect commit history at an authenticated head",
        handler: cmd_log_or_blame,
    },
    CommandSpec {
        name: "blame",
        group: CommandGroup::Git,
        summary: "Annotate line-by-line commit provenance for a file",
        handler: cmd_log_or_blame,
    },
    CommandSpec {
        name: "diff",
        group: CommandGroup::Git,
        summary: "Compare trees, commits, or pull-request changes",
        handler: cmd_diff,
    },
    CommandSpec {
        name: "search",
        group: CommandGroup::Git,
        summary: "Search repository source text, symbols, or regexes",
        handler: cmd_search,
    },
    CommandSpec {
        name: "related",
        group: CommandGroup::Git,
        summary: "Find files related by co-change or graph proximity",
        handler: cmd_related,
    },
    CommandSpec {
        name: "graph",
        group: CommandGroup::Git,
        summary: "Build, inspect, and query commit ancestry graphs",
        handler: cmd_graph,
    },
    CommandSpec {
        name: "bisect",
        group: CommandGroup::Git,
        summary: "Run publication-state historical bisection predicates",
        handler: cmd_bisect,
    },
    CommandSpec {
        name: "patch",
        group: CommandGroup::Git,
        summary: "Prepare or apply native patches and initial commits",
        handler: cmd_patch,
    },
    CommandSpec {
        name: "cherry-pick",
        group: CommandGroup::Git,
        summary: "Prepare or apply a native commit cherry-pick",
        handler: cmd_commit_replay,
    },
    CommandSpec {
        name: "revert",
        group: CommandGroup::Git,
        summary: "Prepare or apply a native commit revert",
        handler: cmd_commit_replay,
    },
    CommandSpec {
        name: "rebase",
        group: CommandGroup::Git,
        summary: "Prepare or apply a native branch rebase",
        handler: cmd_rebase,
    },
    CommandSpec {
        name: "at",
        group: CommandGroup::Git,
        summary: "Query refs, PRs, issues, or evidence at a historical position",
        handler: cmd_at,
    },
    // Review and merge
    CommandSpec {
        name: "issue",
        group: CommandGroup::ReviewAndMerge,
        summary: "Open, edit, comment on, search, and manage native issues",
        handler: cmd_issue,
    },
    CommandSpec {
        name: "pr",
        group: CommandGroup::ReviewAndMerge,
        summary: "Open, review, diff, comment on, and manage pull requests",
        handler: cmd_pr,
    },
    CommandSpec {
        name: "merge",
        group: CommandGroup::ReviewAndMerge,
        summary: "Prepare, inspect, resolve, or apply native merges",
        handler: cmd_merge,
    },
    CommandSpec {
        name: "queue",
        group: CommandGroup::ReviewAndMerge,
        summary: "Manage and land canonical merge-queue entries",
        handler: cmd_queue,
    },
    CommandSpec {
        name: "protection",
        group: CommandGroup::ReviewAndMerge,
        summary: "Inspect or update branch protection policies",
        handler: cmd_protection,
    },
    CommandSpec {
        name: "hidden-refs",
        group: CommandGroup::ReviewAndMerge,
        summary: "Inspect or update canonical hidden-ref visibility policies",
        handler: cmd_hidden_refs,
    },
    CommandSpec {
        name: "discussion",
        group: CommandGroup::ReviewAndMerge,
        summary: "Create, reply to, and manage native repository discussions",
        handler: cmd_discussion,
    },
    CommandSpec {
        name: "milestone",
        group: CommandGroup::ReviewAndMerge,
        summary: "Create, update, list, or close repository milestones",
        handler: cmd_milestone,
    },
    CommandSpec {
        name: "inbox",
        group: CommandGroup::ReviewAndMerge,
        summary: "Read, subscribe, mute, or mark repository notifications",
        handler: cmd_inbox,
    },
    CommandSpec {
        name: "release",
        group: CommandGroup::ReviewAndMerge,
        summary: "Manage canonical releases, RC manifests, and release attempts",
        handler: cmd_release,
    },
    CommandSpec {
        name: "attachment",
        group: CommandGroup::ReviewAndMerge,
        summary: "Upload, list, and manage release or issue attachments",
        handler: cmd_attachment,
    },
    CommandSpec {
        name: "workflow",
        group: CommandGroup::ReviewAndMerge,
        summary: "Run, dispatch, watch, or publish native workflow checks",
        handler: cmd_workflow,
    },
    CommandSpec {
        name: "artifact",
        group: CommandGroup::ReviewAndMerge,
        summary: "Inspect or manage retained workflow artifacts",
        handler: cmd_artifact,
    },
    CommandSpec {
        name: "events",
        group: CommandGroup::ReviewAndMerge,
        summary: "Stream or inspect canonical forge event feeds",
        handler: cmd_events,
    },
    // Operate
    CommandSpec {
        name: "serve",
        group: CommandGroup::Operate,
        summary: "Serve guarded raw Git transport (git-daemon protocol)",
        handler: cmd_serve,
    },
    CommandSpec {
        name: "serve-http",
        group: CommandGroup::Operate,
        summary: "Serve Smart HTTP Git and native forge REST APIs",
        handler: cmd_serve_http,
    },
    CommandSpec {
        name: "serve-ssh",
        group: CommandGroup::Operate,
        summary: "Serve pure-Rust SSH Git transport with deploy keys",
        handler: cmd_serve_ssh,
    },
    CommandSpec {
        name: "serve-atp",
        group: CommandGroup::Operate,
        summary: "Serve fountain-coded ATP repository transfers",
        handler: cmd_serve_atp,
    },
    CommandSpec {
        name: "supervise",
        group: CommandGroup::Operate,
        summary: "Supervise multi-service listeners with drain control",
        handler: cmd_supervise,
    },
    CommandSpec {
        name: "doctor",
        group: CommandGroup::Operate,
        summary: "Check authority head, storage features, coherence, and budgets",
        handler: cmd_doctor,
    },
    CommandSpec {
        name: "scrub",
        group: CommandGroup::Operate,
        summary: "Audit object fabric, LFS custody, and storage integrity",
        handler: cmd_scrub,
    },
    CommandSpec {
        name: "gc",
        group: CommandGroup::Operate,
        summary: "Garbage-collect unreferenced objects under authenticated roots",
        handler: cmd_gc,
    },
    CommandSpec {
        name: "repair",
        group: CommandGroup::Operate,
        summary: "Repair damaged objects, LRC stripes, or storage proofs",
        handler: cmd_repair,
    },
    CommandSpec {
        name: "compact",
        group: CommandGroup::Operate,
        summary: "Compact loose object segments into generation packs",
        handler: cmd_compact,
    },
    CommandSpec {
        name: "backup",
        group: CommandGroup::Operate,
        summary: "Export, verify, or restore repository and authority backups",
        handler: cmd_backup,
    },
    CommandSpec {
        name: "repository-backup",
        group: CommandGroup::Operate,
        summary: "Alias for repository-level backup export, verify, and restore",
        handler: cmd_backup,
    },
    CommandSpec {
        name: "authority-backup",
        group: CommandGroup::Operate,
        summary: "Export or restore portable SQLite authority metadata",
        handler: cmd_authority_backup,
    },
    CommandSpec {
        name: "checkpoint",
        group: CommandGroup::Operate,
        summary: "Create, inspect, or verify outcome and repository checkpoints",
        handler: cmd_checkpoint,
    },
    CommandSpec {
        name: "dedup",
        group: CommandGroup::Operate,
        summary: "Inspect or manage content deduplication pools",
        handler: cmd_dedup,
    },
    CommandSpec {
        name: "entitlement",
        group: CommandGroup::Operate,
        summary: "Inspect or validate deployment entitlement envelopes",
        handler: cmd_entitlement,
    },
    CommandSpec {
        name: "webhook",
        group: CommandGroup::Operate,
        summary: "Manage and dispatch outbound repository webhooks",
        handler: cmd_webhook,
    },
    CommandSpec {
        name: "notification",
        group: CommandGroup::Operate,
        summary: "Dispatch and reconcile outbound notification deliveries",
        handler: cmd_notification,
    },
    CommandSpec {
        name: "account",
        group: CommandGroup::Operate,
        summary: "Create, inspect, suspend, close, or export accounts",
        handler: cmd_account,
    },
    CommandSpec {
        name: "principal",
        group: CommandGroup::Operate,
        summary: "Create, inspect, or deprovision canonical principals",
        handler: cmd_principal,
    },
    CommandSpec {
        name: "quota",
        group: CommandGroup::Operate,
        summary: "Inspect or configure storage and request capacity quotas",
        handler: cmd_quota,
    },
    CommandSpec {
        name: "token",
        group: CommandGroup::Operate,
        summary: "Create, list, rotate, or revoke personal access tokens",
        handler: cmd_identity,
    },
    CommandSpec {
        name: "deploy-key",
        group: CommandGroup::Operate,
        summary: "Create, list, rotate, or revoke SSH deploy keys",
        handler: cmd_identity,
    },
    CommandSpec {
        name: "org",
        group: CommandGroup::Operate,
        summary: "Create and manage canonical organisations and memberships",
        handler: cmd_identity,
    },
    CommandSpec {
        name: "team",
        group: CommandGroup::Operate,
        summary: "Create and manage canonical teams and memberships",
        handler: cmd_identity,
    },
    CommandSpec {
        name: "mfa-proof",
        group: CommandGroup::Operate,
        summary: "Generate or verify Ed25519 DSSE multi-factor auth proofs",
        handler: cmd_mfa_proof,
    },
    CommandSpec {
        name: "index",
        group: CommandGroup::Operate,
        summary: "Build, refresh, recover, or query lexical and cold source indexes",
        handler: cmd_index,
    },
    CommandSpec {
        name: "index-maintain",
        group: CommandGroup::Operate,
        summary: "Run foreground lexical and symbol index maintenance",
        handler: cmd_index_maintain,
    },
    CommandSpec {
        name: "index-scope",
        group: CommandGroup::Operate,
        summary: "Build, refresh, or query scoped lexical source indexes",
        handler: cmd_index_scope,
    },
    CommandSpec {
        name: "symbol-index",
        group: CommandGroup::Operate,
        summary: "Build, refresh, recover, or query Rust symbol indexes",
        handler: cmd_symbol_index,
    },
    // Agents
    CommandSpec {
        name: "agent",
        group: CommandGroup::Agents,
        summary: "Manage agent context packets, tasks, capabilities, and ECC verification",
        handler: cmd_agent,
    },
    CommandSpec {
        name: "agent-credential",
        group: CommandGroup::Agents,
        summary: "Issue, inspect, or revoke scoped agent bearer credentials",
        handler: cmd_agent_credential,
    },
    CommandSpec {
        name: "mcp",
        group: CommandGroup::Agents,
        summary: "Run the Model Context Protocol stdio server over a repository",
        handler: cmd_mcp,
    },
    CommandSpec {
        name: "workspace",
        group: CommandGroup::Agents,
        summary: "Run, recover, inspect, or apply isolated TreeFS workspaces",
        handler: cmd_workspace,
    },
    // Verify
    CommandSpec {
        name: "fsck",
        group: CommandGroup::Verify,
        summary: "Verify full native Git object graph and commitment integrity",
        handler: cmd_fsck,
    },
    CommandSpec {
        name: "outcome",
        group: CommandGroup::Verify,
        summary: "Recover canonical transaction outcomes by principal and key",
        handler: cmd_outcome,
    },
    CommandSpec {
        name: "evidence",
        group: CommandGroup::Verify,
        summary: "Export, import, and manage portable cross-org evidence packs",
        handler: cmd_evidence,
    },
    CommandSpec {
        name: "verify-read",
        group: CommandGroup::Verify,
        summary: "Verify a blob and Merkle proof against a trusted authority head",
        handler: cmd_verify_read,
    },
    CommandSpec {
        name: "verify-ref",
        group: CommandGroup::Verify,
        summary: "Verify a reference inclusion proof against a trusted authority head",
        handler: cmd_verify_ref,
    },
    CommandSpec {
        name: "verify-object",
        group: CommandGroup::Verify,
        summary: "Verify an object closure proof against a trusted authority head",
        handler: cmd_verify_object,
    },
    CommandSpec {
        name: "verify-forge-position",
        group: CommandGroup::Verify,
        summary: "Verify a forge position proof against a trusted authority head",
        handler: cmd_verify_forge_position,
    },
    CommandSpec {
        name: "witness",
        group: CommandGroup::Verify,
        summary: "Inspect and verify decision-core witness cards and matrices",
        handler: cmd_witness,
    },
    CommandSpec {
        name: "compat-ledger",
        group: CommandGroup::Verify,
        summary: "Run and audit the Git compatibility ledger matrix",
        handler: cmd_compat_ledger,
    },
    CommandSpec {
        name: "release-attempt",
        group: CommandGroup::Verify,
        summary: "Execute or verify a canonical release-attempt envelope",
        handler: cmd_release_attempt,
    },
];

fn run_subcommand(arguments: &[String]) -> ExitCode {
    command_registry::dispatch(COMMANDS, arguments)
}

fn is_help_flag(arguments: &[String]) -> bool {
    arguments.len() == 2 && matches!(arguments[1].as_str(), "--help" | "-h")
}

fn cmd_init(arguments: &[String]) -> ExitCode {
    if is_help_flag(arguments) {
        println!("{}", fgit_cli::INIT_USAGE);
        return ExitCode::SUCCESS;
    }
    let outcome = fgit_cli::run(arguments).map_err(|error| match error {
        fgit_cli::CliRefusal::Usage => fgit_cli::INIT_USAGE.to_owned(),
        other => other.to_string(),
    });
    render_cli_outcome(arguments, outcome)
}

fn cmd_export(arguments: &[String]) -> ExitCode {
    if is_help_flag(arguments) {
        println!("{}", fgit_cli::EXPORT_USAGE);
        return ExitCode::SUCCESS;
    }
    let outcome = fgit_cli::run(arguments).map_err(|error| match error {
        fgit_cli::CliRefusal::Usage => fgit_cli::EXPORT_USAGE.to_owned(),
        other => other.to_string(),
    });
    render_cli_outcome(arguments, outcome)
}

fn cmd_at(arguments: &[String]) -> ExitCode {
    if is_help_flag(arguments) {
        println!("{}", fgit_cli::AT_USAGE);
        return ExitCode::SUCCESS;
    }
    let outcome = fgit_cli::run(arguments).map_err(|error| match error {
        fgit_cli::CliRefusal::Usage => fgit_cli::AT_USAGE.to_owned(),
        other => other.to_string(),
    });
    render_cli_outcome(arguments, outcome)
}

fn cmd_serve(arguments: &[String]) -> ExitCode {
    if is_help_flag(arguments) {
        println!("{}", guarded_git_server::USAGE);
        return ExitCode::SUCCESS;
    }
    render_cli_outcome(arguments, guarded_git_server::run(arguments))
}

fn cmd_serve_ssh(arguments: &[String]) -> ExitCode {
    if is_help_flag(arguments) {
        println!("{}", ssh_server::USAGE);
        return ExitCode::SUCCESS;
    }
    render_cli_outcome(arguments, ssh_server::run(arguments))
}

fn cmd_reflog(arguments: &[String]) -> ExitCode {
    match reflog::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"reference_history_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_setup(arguments: &[String]) -> ExitCode {
    match fgit_cli::setup_commands::run_setup(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn cmd_release_attempt(arguments: &[String]) -> ExitCode {
    match fgit_cli::release_attempt::run_release_attempt(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn cmd_entitlement(arguments: &[String]) -> ExitCode {
    match fgit_cli::entitlement::run_entitlement(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn cmd_witness(arguments: &[String]) -> ExitCode {
    match fgit_cli::witness_cli::run_witness(&arguments[1..]) {
        Ok((code, output)) => {
            print!("{output}");
            ExitCode::from(code)
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn cmd_doctor(arguments: &[String]) -> ExitCode {
    if arguments[1..]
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
    if arguments[1..]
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
    if arguments[1..]
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        println!(
            "{}",
            fgit_cli::program_name::format_usage(fgit_cli::doctor_json::REPO_DOCTOR_USAGE)
        );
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
        let (code, body, card) =
            fgit_cli::doctor_json::run_repo_doctor_coherence_cli(&cleaned_args, as_json, explain);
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
        let code = cmd_doctor(&cleaned_args);
        let exit_u8 = if code == ExitCode::SUCCESS {
            0
        } else if code == ExitCode::from(2) {
            2
        } else {
            1
        };
        if let Ok(card) =
            fgit_cli::witness_cli::build_doctor_explain_card(exit_u8, "sha1", "", "fg-doctor-cli")
        {
            if as_json {
                eprintln!("{}", card.to_canonical_json());
            } else {
                println!("{}", card.render_unicode_box());
            }
        }
        return code;
    }
    if arguments[1..]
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
    if arguments[1..].iter().any(|argument| argument == "--json") {
        let (code, rendered) = fgit_cli::doctor_json::run_repo_doctor_json(&arguments);
        println!("{rendered}");
        return ExitCode::from(code);
    }
    let outcome = fgit_cli::run(arguments).map_err(|error| match error {
        fgit_cli::CliRefusal::Usage => {
            fgit_cli::program_name::format_usage(fgit_cli::doctor_json::REPO_DOCTOR_USAGE)
        }
        other => other.to_string(),
    });
    render_cli_outcome(arguments, outcome)
}

fn cmd_lfs(arguments: &[String]) -> ExitCode {
    #[cfg(unix)]
    {
        use fgit_node::source_retrieval::lfs_transfer;
        match lfs_transfer::run_with_timeout(
            &arguments[1..],
            &mut std::io::stdout().lock(),
            fgit_cli::command_timeout_override_duration(),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", lfs_transfer::error_json(&error));
                ExitCode::from(2)
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = arguments;
        eprintln!("LFS custody portability requires the Unix artifact storage profile");
        ExitCode::from(2)
    }
}

fn cmd_dedup(arguments: &[String]) -> ExitCode {
    match dedup::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"dedup_command_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_account(arguments: &[String]) -> ExitCode {
    match account_commands::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"account_command_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_principal(arguments: &[String]) -> ExitCode {
    match principal_commands::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"principal_command_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_quota(arguments: &[String]) -> ExitCode {
    match quota_commands::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"quota_command_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_agent_credential(arguments: &[String]) -> ExitCode {
    match agent_credentials::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"agent_credential_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_identity(arguments: &[String]) -> ExitCode {
    let identity_cmd = arguments[0].as_str();
    let result = match identity_cmd {
        "token" => identity_commands::run_token(&arguments[1..]),
        "deploy-key" => identity_commands::run_deploy_key(&arguments[1..]),
        "org" => identity_commands::run_org(&arguments[1..]),
        "team" => identity_commands::run_team(&arguments[1..]),
        _ => unreachable!(),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"identity_command_error\",\"schema_version\":1,\"command\":{},\"error\":{}}}",
                publication_support::quote(identity_cmd),
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_checkpoint(arguments: &[String]) -> ExitCode {
    match checkpoint::run(&arguments[1..]) {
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
    }
}

fn cmd_agent(arguments: &[String]) -> ExitCode {
    match arguments.get(1).map(String::as_str) {
        Some("settle") => match fgit_cli::agent_settle::run(&arguments[2..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{}", fgit_cli::agent_settle::error_json(&error));
                ExitCode::from(2)
            }
        },
        Some("recover") => match fgit_cli::agent_recover::run(&arguments[2..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{}", fgit_cli::agent_recover::error_json(&error));
                ExitCode::from(2)
            }
        },
        Some("task") => match fgit_cli::agent_tasks::run(&arguments[2..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{}", fgit_cli::agent_tasks::error_json(&error));
                ExitCode::from(2)
            }
        },
        Some("verifier") => match fgit_cli::agent_verifier::run(&arguments[2..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{}", fgit_cli::agent_verifier::error_json("cli", &error));
                ExitCode::from(2)
            }
        },
        Some("verify-ecc") => match fgit_cli::agent_verify_ecc::run_verify_ecc(&arguments[2..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!(
                    "{}",
                    fgit_cli::agent_verify_ecc::error_json("verify_ecc", &error)
                );
                ExitCode::from(2)
            }
        },
        Some("revoke-capability") => {
            match fgit_cli::agent_verify_ecc::run_revoke_capability(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_verify_ecc::error_json("revoke_capability", &error)
                    );
                    ExitCode::from(2)
                }
            }
        }
        Some("mint-capability") => {
            match fgit_cli::agent_capability_chain::run_mint_capability(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json("mint_capability", &error)
                    );
                    ExitCode::from(2)
                }
            }
        }
        Some("attenuate-capability") => {
            match fgit_cli::agent_capability_chain::run_attenuate_capability(&arguments[2..]) {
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
            }
        }
        Some("issue-discharge") => {
            match fgit_cli::agent_capability_chain::run_issue_discharge(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json("issue_discharge", &error)
                    );
                    ExitCode::from(2)
                }
            }
        }
        Some("seal-capability") => {
            match fgit_cli::agent_capability_chain::run_seal_capability(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json("seal_capability", &error)
                    );
                    ExitCode::from(2)
                }
            }
        }
        Some("export-revocation-proof") => {
            match fgit_cli::agent_capability_chain::run_export_revocation_proof(&arguments[2..]) {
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
            }
        }
        Some("verify-discharge") => {
            match fgit_cli::agent_capability_chain::run_verify_discharge(&arguments[2..]) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln!(
                        "{}",
                        fgit_cli::agent_capability_chain::error_json("verify_discharge", &error)
                    );
                    ExitCode::from(2)
                }
            }
        }
        _ => match fgit_cli::agent_context::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{}", fgit_cli::agent_context::error_json(&error));
                ExitCode::from(2)
            }
        },
    }
}

fn cmd_gc(arguments: &[String]) -> ExitCode {
    match maintenance::run_gc(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"gc_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_repair(arguments: &[String]) -> ExitCode {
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
    match maintenance::run_repair(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"repair_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_compact(arguments: &[String]) -> ExitCode {
    match maintenance::run_compact(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"compact_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_artifact(arguments: &[String]) -> ExitCode {
    ExitCode::from(artifact_command::run(&arguments[1..]))
}

fn cmd_release(arguments: &[String]) -> ExitCode {
    if arguments.get(1).is_some_and(|sub| sub == "attempt") {
        return match fgit_cli::release_attempt::run_release_attempt(&arguments[2..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    if arguments.get(1).is_some_and(|sub| {
        matches!(
            sub.as_str(),
            "rc-manifest"
                | "sbom"
                | "provenance"
                | "notes"
                | "prepare-sign"
                | "offline-sign"
                | "assemble-signed"
                | "publish-bundle"
        )
    }) {
        return match fgit_cli::release_rc_commands::run_release(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    match releases_attachments_command::run_release(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"release_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_attachment(arguments: &[String]) -> ExitCode {
    match releases_attachments_command::run_attachment(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"attachment_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_bisect(arguments: &[String]) -> ExitCode {
    match bisect_command::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"bisection_error\",\"schema_version\":1,\"complete\":false,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_verify_forge_position(arguments: &[String]) -> ExitCode {
    match verify_forge_position::run(&arguments[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", verify_forge_position::error_json(&error));
            ExitCode::from(2)
        }
    }
}

fn cmd_verify_object(arguments: &[String]) -> ExitCode {
    match verify_object::run(&arguments[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", verify_object::error_json(&error));
            ExitCode::from(2)
        }
    }
}

fn cmd_verify_ref(arguments: &[String]) -> ExitCode {
    match verify_ref::run(&arguments[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", verify_ref::error_json(&error));
            ExitCode::from(2)
        }
    }
}

fn cmd_verify_read(arguments: &[String]) -> ExitCode {
    match verify_read::run(&arguments[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", verify_read::error_json(&error));
            ExitCode::from(2)
        }
    }
}

fn cmd_backup(arguments: &[String]) -> ExitCode {
    if arguments[0] == "backup" && arguments.get(1).is_some_and(|sub| sub == "authority") {
        return fgit_node::source_retrieval::authority_backup::run_cli_with_timeout(
            &arguments[2..],
            fgit_cli::command_timeout_override_duration(),
        );
    }
    let slice =
        if arguments[0] == "backup" && arguments.get(1).is_some_and(|sub| sub == "repository") {
            &arguments[2..]
        } else {
            &arguments[1..]
        };
    use fgit_node::source_retrieval::backup;
    let mut output = std::io::stdout().lock();
    let done = if slice
        .first()
        .is_some_and(|word| fgit_cli::installation_files::answers(word))
    {
        fgit_cli::installation_files::run(slice, &mut output)
    } else {
        backup::run_with_timeout(
            slice,
            &mut output,
            fgit_cli::command_timeout_override_duration(),
        )
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", backup::error_json(&error));
            ExitCode::from(2)
        }
    }
}

fn cmd_authority_backup(arguments: &[String]) -> ExitCode {
    fgit_node::source_retrieval::authority_backup::run_cli_with_timeout(
        &arguments[1..],
        fgit_cli::command_timeout_override_duration(),
    )
}

fn cmd_index(arguments: &[String]) -> ExitCode {
    match arguments.get(1).map(String::as_str) {
        Some("cold") => fgit_cli::cold_index_cli::run_cold_index_cli(&arguments[2..]),
        Some("maintain") => fgit_node::source_retrieval::index_maintain::run_cli_with_timeout(
            &arguments[2..],
            fgit_cli::command_timeout_override_duration(),
        ),
        Some("scope") => fgit_node::source_retrieval::index_scope::run_cli_with_timeout(
            &arguments[2..],
            fgit_cli::command_timeout_override_duration(),
        ),
        Some("symbols") => fgit_node::source_retrieval::symbol_index::run_cli_with_timeout(
            &arguments[2..],
            fgit_cli::command_timeout_override_duration(),
        ),
        _ => fgit_node::source_retrieval::index_cli::run_cli_with_timeout(
            &arguments[1..],
            fgit_cli::command_timeout_override_duration(),
        ),
    }
}

fn cmd_index_maintain(arguments: &[String]) -> ExitCode {
    fgit_node::source_retrieval::index_maintain::run_cli_with_timeout(
        &arguments[1..],
        fgit_cli::command_timeout_override_duration(),
    )
}

fn cmd_index_scope(arguments: &[String]) -> ExitCode {
    fgit_node::source_retrieval::index_scope::run_cli_with_timeout(
        &arguments[1..],
        fgit_cli::command_timeout_override_duration(),
    )
}

fn cmd_symbol_index(arguments: &[String]) -> ExitCode {
    fgit_node::source_retrieval::symbol_index::run_cli_with_timeout(
        &arguments[1..],
        fgit_cli::command_timeout_override_duration(),
    )
}

fn cmd_estimate(arguments: &[String]) -> ExitCode {
    match estimate_command::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_import(arguments: &[String]) -> ExitCode {
    match import_command::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_scrub(arguments: &[String]) -> ExitCode {
    match scrub::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"scrub_error\",\"schema_version\":1,\"complete\":false,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_fsck(arguments: &[String]) -> ExitCode {
    match fsck::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"fsck_error\",\"schema_version\":1,\"complete\":false,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_graph(arguments: &[String]) -> ExitCode {
    match graph::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"graph_ancestry_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_webhook(arguments: &[String]) -> ExitCode {
    match webhook_commands::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"webhook_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_notification(arguments: &[String]) -> ExitCode {
    match notification_dispatch_commands::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"notification_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_workflow(arguments: &[String]) -> ExitCode {
    match workflow_command::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"workflow_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_serve_http(arguments: &[String]) -> ExitCode {
    match smart_http_server::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"smart_http_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_supervise(arguments: &[String]) -> ExitCode {
    match supervisor::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"supervisor_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_events(arguments: &[String]) -> ExitCode {
    match events::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"forge_event_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_tag(arguments: &[String]) -> ExitCode {
    match tags::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"tag_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_tree_or_show(arguments: &[String]) -> ExitCode {
    match source_browse::run(&arguments[1..], arguments[0] == "show") {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"source_read_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_serve_atp(arguments: &[String]) -> ExitCode {
    match bundle::run_serve_atp(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"atp_serve_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_fetch_atp(arguments: &[String]) -> ExitCode {
    match bundle::run_fetch_atp(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"atp_fetch_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_bundle(arguments: &[String]) -> ExitCode {
    match bundle::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"bundle_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_mcp(arguments: &[String]) -> ExitCode {
    match fgit_cli::mcp::run(&arguments[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_refs(arguments: &[String]) -> ExitCode {
    match branches::run_inventory(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"reference_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_branch(arguments: &[String]) -> ExitCode {
    match branches::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"branch_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_rebase(arguments: &[String]) -> ExitCode {
    let result = if arguments.get(1).is_some_and(|argument| argument == "apply") {
        rebase_apply::run(&arguments[2..])
    } else if arguments[1..] == ["--help"] {
        rebase::run(&arguments[1..]).and_then(|_| rebase_apply::run(&arguments[1..]))
    } else {
        rebase::run(&arguments[1..])
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{{\"type\":\"rebase_error\",\"schema_version\":1,\"error\":{}}}",
                publication_support::quote(&error)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_protection(arguments: &[String]) -> ExitCode {
    match protection::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_hidden_refs(arguments: &[String]) -> ExitCode {
    match hidden_refs::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_compat_ledger(arguments: &[String]) -> ExitCode {
    let (cleaned_args, explain) = fgit_cli::witness_cli::strip_explain_flags(arguments);
    let as_json = cleaned_args[1..]
        .iter()
        .any(|argument| argument == "--json");
    let exit_u8 = match compat_ledger::run(&cleaned_args[1..]) {
        Ok(code) => code,
        Err(error) => {
            eprintln!(
                "{}: compat_ledger_refused: {}",
                fgit_cli::program_name::program_name(),
                fgit_cli::program_name::format_usage(&error.to_string())
            );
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
    ExitCode::from(exit_u8)
}

fn cmd_evidence(arguments: &[String]) -> ExitCode {
    match evidence_commands::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_mfa_proof(arguments: &[String]) -> ExitCode {
    match mfa_proof::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_queue(arguments: &[String]) -> ExitCode {
    match queue::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_discussion(arguments: &[String]) -> ExitCode {
    match discussions::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_milestone(arguments: &[String]) -> ExitCode {
    match milestones::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_inbox(arguments: &[String]) -> ExitCode {
    match notification_commands::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_issue(arguments: &[String]) -> ExitCode {
    match issues::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_patch(arguments: &[String]) -> ExitCode {
    match patch_command::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_commit_replay(arguments: &[String]) -> ExitCode {
    let direction = if arguments[0] == "revert" {
        fgit_forge::preparation::replay::ReplayDirection::Revert
    } else {
        fgit_forge::preparation::replay::ReplayDirection::CherryPick
    };
    match commit_replay::run(&arguments[1..], direction) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_outcome(arguments: &[String]) -> ExitCode {
    match transaction_outcome::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_related(arguments: &[String]) -> ExitCode {
    match source_related::run(&arguments[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_log_or_blame(arguments: &[String]) -> ExitCode {
    match source_history::run(&arguments[1..], arguments[0] == "blame") {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_diff(arguments: &[String]) -> ExitCode {
    match source_review::run(&arguments[1..], false) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_pr(arguments: &[String]) -> ExitCode {
    match arguments.get(1).map(String::as_str) {
        Some("review") => {
            match review_commands::run(&arguments[2..], review_commands::Mode::Review) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln_cli_error(&error);
                    ExitCode::from(2)
                }
            }
        }
        Some("dismiss-review") => {
            match review_commands::run(&arguments[2..], review_commands::Mode::Dismiss) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln_cli_error(&error);
                    ExitCode::from(2)
                }
            }
        }
        Some("reviews") => {
            match review_commands::run(&arguments[2..], review_commands::Mode::Reviews) {
                Ok(code) => ExitCode::from(code),
                Err(error) => {
                    eprintln_cli_error(&error);
                    ExitCode::from(2)
                }
            }
        }
        Some("diff") => match source_review::run(&arguments[2..], true) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln_cli_error(&error);
                ExitCode::from(2)
            }
        },
        _ => match pull_request::run(&arguments[1..]) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln_cli_error(&error);
                ExitCode::from(2)
            }
        },
    }
}

fn cmd_search(arguments: &[String]) -> ExitCode {
    match source_search::run(&arguments[1..]) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_merge(arguments: &[String]) -> ExitCode {
    if arguments.get(1).is_some_and(|sub| sub == "apply-reviewed") {
        return match review_commands::run(&arguments[2..], review_commands::Mode::Apply) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln_cli_error(&error);
                ExitCode::from(2)
            }
        };
    }
    if arguments.get(1).is_some_and(|sub| sub == "inspect") {
        return match source_review::inspect_bundle(&arguments[2..], true) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln_cli_error(&error);
                ExitCode::from(2)
            }
        };
    }
    match merge_apply::run(&arguments[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln_cli_error(&error);
            ExitCode::from(2)
        }
    }
}

fn cmd_workspace(arguments: &[String]) -> ExitCode {
    if arguments.get(1).is_some_and(|sub| sub == "inspect") {
        return match source_review::inspect_bundle(&arguments[2..], false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln_cli_error(&error);
                ExitCode::from(2)
            }
        };
    }
    #[cfg(target_os = "linux")]
    {
        let outcome = if arguments.get(1).is_some_and(|argument| argument == "apply") {
            workspace_apply::run(&arguments[1..])
        } else {
            workspace::run(&arguments[1..])
        };
        match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln_cli_error(&error);
                ExitCode::from(2)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if is_help_flag(arguments) {
            println!(
                "{}",
                fgit_cli::program_name::format_usage(
                    "usage: fg workspace <run|run-batch|bench-shared|recover|inspect|apply> ... (host adapter supported on Linux; fg workspace inspect works everywhere)"
                )
            );
            return ExitCode::SUCCESS;
        }
        eprintln_cli_error(&"the trusted sparse workspace host adapter is supported only on Linux");
        ExitCode::from(2)
    }
}

fn render_cli_outcome(
    arguments: &[String],
    outcome: Result<fgit_cli::CliOutcome, String>,
) -> ExitCode {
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
            print_doctor_authority_report(&report, arguments.get(1))
        }
        Ok(fgit_cli::CliOutcome::DoctorWithJointBudget(report)) => {
            let authority_code = print_doctor_authority_report(&report, arguments.get(1));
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
                return ExitCode::from(1);
            }
            authority_code
        }
        Ok(fgit_cli::CliOutcome::DoctorWithJointBudgetRecovery { report, recovery }) => {
            let authority_code = print_doctor_authority_report(&report, arguments.get(1));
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
                return ExitCode::from(1);
            }
            authority_code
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
            eprintln_cli_error(&error);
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

fn print_doctor_authority_report(
    report: &fgit_node::DoctorReport,
    storage_root_arg: Option<&String>,
) -> ExitCode {
    let features_suffix = format_doctor_storage_features_suffix(storage_root_arg);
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
    let checks = report.authority_checks();
    let status = if checks.is_healthy() { "ok" } else { "damaged" };
    let db_status = if checks.db_integrity_errors.is_empty() {
        "ok"
    } else {
        "failed"
    };
    let config_status = if checks.configuration_verified {
        "ok"
    } else {
        "failed"
    };
    let policy_status = if checks.hidden_ref_policy_verified {
        "ok"
    } else {
        "failed"
    };
    let ref_status = if checks.ref_state_verified {
        "ok"
    } else {
        "failed"
    };
    println!(
        "authority_checks: status={status}; read_only={}; db_integrity={db_status} (bound={}); config={config_status}; hidden_ref_policy={policy_status}; ref_state={ref_status}; refs_verified={}/{} (bound={}, bound_hit={}); outcome_batches_verified={} (bound={}, bound_hit={}, reached_genesis={}); object_closures_verified={}; elapsed_ms={}",
        checks.read_only_open,
        checks.db_integrity_error_bound,
        checks.refs_verified,
        checks.refs_total,
        checks.refs_bound,
        checks.refs_bound_hit,
        checks.outcome_batches_verified,
        checks.outcome_batches_bound,
        checks.outcome_batches_bound_hit,
        checks.reached_genesis,
        checks.object_closures_verified,
        checks.elapsed_ms,
    );
    if let Some(layout) = report.root_layout() {
        println!(
            "root_layout: layout={}; verified_reads={}",
            fgit_cli::root_layout_cli_name(layout),
            fgit_cli::root_layout_verified_read_summary(layout),
        );
    } else {
        println!(
            "root_layout: layout=unknown; verified_reads=unavailable (configuration body could not be read; path absence is not proven yet)"
        );
    }
    if checks.open_repaired_database {
        let detail = checks
            .open_repair_summary
            .as_deref()
            .unwrap_or("opening authority.fsqlite applied fsqlite migration repairs");
        println!(
            "open_repair_notice: {detail}; opening with --allow-open-repair mutated files on disk; inspect the preserved pre-migration backup and run a fresh read-only `fg doctor` before serving"
        );
    } else if checks.pre_migration_backup_present {
        let backup = checks
            .pre_migration_backup_path
            .as_deref()
            .unwrap_or("authority.fsqlite.pre-migration-bak");
        println!(
            "pre_migration_backup_notice: {backup} is present from an earlier fsqlite migration repair; verify repository state and archive or remove the backup once validated"
        );
    }
    if checks.unclean_wal_detected {
        println!(
            "unclean_stop_caveat: authority.fsqlite-wal has {} uncheckpointed bytes from an unclean stop; doctor cannot prove from inside the store whether the last acknowledged pushes survived a power cut (verify against an external witness or client receipt)",
            checks.unclean_wal_bytes
        );
    }
    if let Some(dir_sync_err) = &checks.directory_sync_error {
        println!(
            "durability_class: lower_durability (directory_sync_unsupported: {dir_sync_err}; atomic renames are not crash-durable on this filesystem)"
        );
    }
    for damage in &checks.damages {
        println!(
            "damage [{}] kind={}: {}",
            damage.stable_code(),
            damage.kind.as_str(),
            damage.detail
        );
        println!("  affects: {}", damage.affects());
        println!("  next_step: {}", damage.next_step());
    }
    if checks.is_healthy() && checks.directory_sync_error.is_none() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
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

    #[test]
    fn dispatch_table_registers_every_command_and_help_exits_zero() {
        assert_eq!(run_subcommand(&vec_args(&[])), ExitCode::SUCCESS);
        assert_eq!(run_subcommand(&vec_args(&["--help"])), ExitCode::SUCCESS);
        assert_eq!(run_subcommand(&vec_args(&["-h"])), ExitCode::SUCCESS);
        assert_eq!(run_subcommand(&vec_args(&["help"])), ExitCode::SUCCESS);
        assert_eq!(
            run_subcommand(&vec_args(&["help", "init"])),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_subcommand(&vec_args(&["no-such-command"])),
            ExitCode::from(2)
        );
        crate::command_registry::verify_dispatch_table(super::COMMANDS)
            .expect("every top-level command must be listed in fg --help and exit 0 on --help");
    }
}
