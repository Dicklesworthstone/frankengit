//! Operator reads of canonical delivery state. Local registration and dead-letter
//! files never select event bytes or become an independent source of truth.

use std::{collections::BTreeMap, io::Write, path::PathBuf};

use fgit_node::{NodeConfig, OneNode};
use fgit_types::{AsciiSlug, GitHashAlgorithm, RepositoryAuthorityHeadId, RepositoryId, TenantId};

use crate::publication_support::quote;

mod manual;

struct Options {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    expected_head: Option<String>,
    after: Option<AsciiSlug>,
    limit: u16,
    key: Option<AsciiSlug>,
    destination: Option<AsciiSlug>,
    webhook_id: Option<u64>,
    attempt: Option<u32>,
    at_least_once: bool,
    permissive: bool,
    canonical_principal: Option<fgit_types::PrincipalId>,
    replay_key: Option<String>,
    max_entries: usize,
    settle_projection: bool,
}

pub(super) fn run(action: &str, args: &[String]) -> Result<u8, String> {
    let options = parse(action, args)?;
    let (exit_code, output) = match action {
        "outbox" => (0, list(&options)?),
        "inspect" => (0, inspect(&options)?),
        "progress" => (0, progress(&options)?),
        "receipt" => (0, receipt(&options)?),
        "compact" => (0, compact(&options)?),
        "deliver" | "replay" => {
            if options.canonical_principal.is_some() {
                let signals =
                    fgit_node::TerminationSignals::install().map_err(|e| e.to_string())?;
                manual::execute_canonical(&options, action == "replay", &|| signals.requested())?
            } else {
                manual::execute(&options, action == "replay")?
            }
        }
        _ => return Err("unsupported canonical webhook action".into()),
    };
    writeln!(std::io::stdout().lock(), "{output}")
        .map_err(|error| {
            if matches!(action, "deliver" | "replay") {
                format!("webhook result output failed; the receiver may already have accepted this delivery: {error}")
            } else {
                format!("cannot write canonical webhook result: {error}")
            }
        })?;
    Ok(exit_code)
}

fn with_node<T>(
    options: &Options,
    operation: impl FnOnce(&OneNode) -> Result<T, String>,
) -> Result<T, String> {
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|error| error.to_string())?;
    let result = node
        .bring_into_service_at_current_head()
        .map(|_| ())
        .map_err(|error| error.to_string())
        .and_then(|()| operation(&node));
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    match (result, cleanup) {
        (Ok(value), None) => Ok(value),
        (result, cleanup) => Err(format!(
            "canonical webhook read did not complete{}{}; no delivery was attempted",
            result
                .err()
                .map_or_else(String::new, |error| format!("; read: {error}")),
            cleanup.map_or_else(String::new, |error| format!("; shutdown: {error}")),
        )),
    }
}

fn list(options: &Options) -> Result<String, String> {
    let page = with_node(options, |node| {
        let request = fgit_cli::command_request_context(node);
        node.runtime()
            .block_on(node.read_forge_outbox_in(&request, options.after, options.limit, None))
            .map_err(|error| error.to_string())
    })?;
    check_head(options, page.source_head)?;
    let entries = page.entries.iter().map(|entry| {
        format!(
            "{{\"delivery_id\":{},\"destination\":{},\"effect_class\":{},\"payload_root\":{},\"effect_state_root\":{}}}",
            quote(entry.delivery_key().as_str()), quote(entry.destination().as_str()),
            quote(entry.effect_class().as_str()), quote(&entry.payload_root().to_string()),
            quote(&entry.effect_state_root().to_string()),
        )
    }).collect::<Vec<_>>().join(",");
    let after = page
        .next_after
        .map_or_else(|| "null".into(), |key| quote(key.as_str()));
    Ok(format!(
        "{{\"type\":\"forge_outbox_page\",\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},\"object_format\":{},\"source_head\":{},\"snapshot_token\":{},\"includes_settled\":true,\"entries\":[{}],\"next_after\":{},\"node_closed\":true}}",
        quote(&options.tenant.to_string()),
        quote(&options.repository.to_string()),
        quote(options.format.as_str()),
        quote(&page.source_head.to_string()),
        quote(&head_token(page.source_head)),
        entries,
        after,
    ))
}

fn inspect(options: &Options) -> Result<String, String> {
    let key = options.key.ok_or("missing --delivery-id")?;
    let destination = options.destination.ok_or("missing --destination")?;
    let selected = with_node(options, |node| {
        let request = fgit_cli::command_request_context(node);
        node.runtime()
            .block_on(node.select_forge_delivery_in(&request, key, destination, None))
            .map_err(|error| error.to_string())
    })?;
    check_head(options, selected.source_head())?;
    let request = selected.as_request();
    let mut output = format!(
        "{{\"type\":\"forge_delivery_payload\",\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},\"source_head\":{},\"snapshot_token\":{},\"delivery_id\":{},\"destination\":{},\"payload_root\":{},\"effect_state_root\":{},\"events_count\":{},\"events\":[",
        quote(&options.tenant.to_string()),
        quote(&options.repository.to_string()),
        quote(&selected.source_head().to_string()),
        quote(&head_token(selected.source_head())),
        quote(request.key.as_str()),
        quote(request.destination.as_str()),
        quote(&request.payload_root.to_string()),
        quote(&selected.entry().effect_state_root().to_string()),
        request.events.events.len(),
    );
    for (index, event) in request.events.events.iter().enumerate() {
        let frame = fgit_codec::encode_body(event).map_err(|error| error.to_string())?;
        let bytes = frame
            .len()
            .checked_mul(2)
            .and_then(|value| value.checked_add(128))
            .ok_or("inspection size overflow")?;
        reserve_inspection(&mut output, bytes)?;
        if index != 0 {
            output.push(',');
        }
        let _ = std::fmt::Write::write_fmt(
            &mut output,
            format_args!(
                "{{\"kind\":{},\"version\":{},\"canonical_frame_hex\":\"",
                event.payload.kind(),
                event.version.get(),
            ),
        );
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in frame {
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 15)]));
        }
        output.push_str("\"}");
    }
    let suffix = "],\"node_closed\":true,\"sent\":false,\"settled\":false}";
    reserve_inspection(&mut output, suffix.len())?;
    output.push_str(suffix);
    Ok(output)
}

fn progress(options: &Options) -> Result<String, String> {
    use fgit_node::webhook::ReconcileState;

    let key = options.key.ok_or("missing --delivery-id")?;
    let destination = options.destination.ok_or("missing --destination")?;
    let (head, plan) = with_node(options, |node| {
        let request = fgit_cli::command_request_context(node);
        node.runtime()
            .block_on(node.read_forge_dispatch_plan_snapshot_in(&request, key, destination, None))
            .map_err(|error| error.to_string())
    })?;
    check_head(options, head)?;
    let plan =
        plan.ok_or("no authenticated canonical dispatch plan for this delivery and destination")?;
    let root = plan.root().map_err(|error| error.to_string())?;
    // The verified profile bounds this to 32 routes. Keep full-width IDs
    // and millisecond values exact for consumers using JSON numbers as f64.
    let routes = plan.routes().iter().map(|member| {
        let state = match member.state {
            ReconcileState::Pending { .. } if member.in_flight => "in_flight",
            ReconcileState::Pending { .. } => "pending",
            ReconcileState::Probing { .. } => "probing",
            ReconcileState::Delivered { .. } => "delivered",
            ReconcileState::Undeliverable { .. } => "undeliverable",
            ReconcileState::Indeterminate { .. } => "indeterminate",
        };
        format!(
            "{{\"route_id\":\"{}\",\"state\":{},\"attempt_ordinal\":{},\"attempt_limit\":{},\"not_before_millis\":\"{}\"}}",
            member.route.id, quote(state), member.attempt, member.route.max_attempts, member.not_before_millis,
        )
    }).collect::<Vec<_>>().join(",");
    Ok(format!(
        "{{\"type\":\"forge_delivery_progress\",\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},\"source_head\":{},\"snapshot_token\":{},\"delivery_id\":{},\"destination\":{},\"progress_root\":{},\"finished\":{},\"routes\":[{}],\"node_closed\":true,\"sent\":false}}",
        quote(&options.tenant.to_string()),
        quote(&options.repository.to_string()),
        quote(&head.to_string()),
        quote(&head_token(head)),
        quote(plan.delivery_key().as_str()),
        quote(plan.destination().as_str()),
        quote(&root.to_string()),
        plan.finished_effect_root().is_some(),
        routes,
    ))
}

fn receipt(options: &Options) -> Result<String, String> {
    let key = options.key.ok_or("missing --delivery-id")?;
    let destination = options.destination.ok_or("missing --destination")?;
    let selected = with_node(options, |node| {
        let request = fgit_cli::command_request_context(node);
        node.runtime()
            .block_on(node.read_retired_forge_receipt_in(&request, key, destination, None))
            .map_err(|error| error.to_string())
    })?;
    check_head(options, selected.source_head())?;
    render_receipt(
        options,
        selected.source_head(),
        selected.effect(),
        selected.receipt(),
    )
}

fn render_receipt(
    options: &Options,
    head: RepositoryAuthorityHeadId,
    effect: &fgit_codec::CanonicalOutboxEffectState,
    receipt: &fgit_codec::CanonicalOutboxDeliveryReceipt,
) -> Result<String, String> {
    let frame = fgit_codec::encode_body(receipt).map_err(|error| error.to_string())?;
    let mut frame_hex = String::new();
    reserve_inspection(
        &mut frame_hex,
        frame.len().checked_mul(2).ok_or("receipt size overflow")?,
    )?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in frame {
        frame_hex.push(char::from(HEX[usize::from(byte >> 4)]));
        frame_hex.push(char::from(HEX[usize::from(byte & 15)]));
    }
    let disposition = match receipt.disposition() {
        fgit_codec::OutboxDeliveryDisposition::Acknowledged => "acknowledged",
        fgit_codec::OutboxDeliveryDisposition::TerminallyRefused => "terminally_refused",
        fgit_codec::OutboxDeliveryDisposition::Indeterminate => {
            return Err("retired delivery has an unresolved receipt".into());
        }
    };
    Ok(format!(
        "{{\"type\":\"forge_delivery_receipt\",\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},\"source_head\":{},\"snapshot_token\":{},\"delivery_id\":{},\"destination\":{},\"payload_root\":{},\"effect_state_root\":{},\"receipt_root\":{},\"disposition\":{},\"canonical_frame_hex\":{},\"retired\":true,\"canonical_settled\":true,\"sent\":false,\"node_closed\":true}}",
        quote(&options.tenant.to_string()),
        quote(&options.repository.to_string()),
        quote(&head.to_string()),
        quote(&head_token(head)),
        quote(receipt.delivery_key().as_str()),
        quote(receipt.destination().as_str()),
        quote(&receipt.payload_root().to_string()),
        quote(
            &effect
                .root()
                .map_err(|error| error.to_string())?
                .to_string()
        ),
        quote(
            &receipt
                .root()
                .map_err(|error| error.to_string())?
                .to_string()
        ),
        quote(disposition),
        quote(&frame_hex),
    ))
}

fn reserve_inspection(output: &mut String, bytes: usize) -> Result<(), String> {
    const MAX_INSPECTION_BYTES: usize = 64 * 1024 * 1024;
    if output
        .len()
        .checked_add(bytes)
        .is_none_or(|size| size > MAX_INSPECTION_BYTES)
    {
        return Err("canonical webhook inspection exceeds 64 MiB".into());
    }
    output
        .try_reserve(bytes)
        .map_err(|_| "cannot allocate bounded inspection".into())
}

fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let identity = head.as_internal_object_id();
    let hex: String = identity
        .digest()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("alg:{}:{hex}", identity.algorithm().code_point())
}

fn compact(options: &Options) -> Result<String, String> {
    let principal = options
        .canonical_principal
        .ok_or_else(|| "compact requires --principal <principal-id>".to_owned())?;
    with_node(options, |node| {
        let request = node.outbox_delivery_context();
        let idempotency = fgit_authority::IdempotencyKey::new(
            format!("cli-outbox-compact-{}", options.max_entries).into_bytes(),
        )
        .map_err(|err| err.to_string())?;
        let session = fgit_node::LoopbackReceiveSession::authenticated(principal, idempotency);
        let report = if options.settle_projection {
            node.runtime()
                .block_on(node.settle_and_compact_projection_outbox_checked_in(
                    &request,
                    &session,
                    fgit_admission::AdmissionLimits::default(),
                    options.max_entries,
                    fgit_admission::merge::native::settlement::CompactionCrashBoundary::None,
                ))
                .map_err(|err| err.to_string())?
        } else {
            node.runtime()
                .block_on(node.compact_settled_outbox_in(
                    &request,
                    &session,
                    fgit_admission::AdmissionLimits::default(),
                    options.max_entries,
                    fgit_admission::merge::native::settlement::CompactionCrashBoundary::None,
                ))
                .map_err(|err| err.to_string())?
        };
        match report {
            Some(rep) => {
                let chunk_hex = fgit_crypto::lowercase_hex(rep.chunk_root.bytes().as_bytes());
                let mmr_hex = fgit_crypto::lowercase_hex(rep.mmr_root.bytes().as_bytes());
                let outbox_hex = fgit_crypto::lowercase_hex(rep.outbox_root.bytes().as_bytes());
                Ok(format!(
                    "{{\"compacted\":true,\"compacted_entries\":{},\"remaining_active_entries\":{},\"chunk_ordinal\":{},\"settled_count\":{},\"migrated_from_v1\":{},\"chunk_root\":{},\"mmr_root\":{},\"outbox_root\":{}}}",
                    rep.compacted_entries,
                    rep.remaining_active_entries,
                    rep.chunk_ordinal,
                    rep.settled_count,
                    rep.migrated_from_v1,
                    quote(&chunk_hex),
                    quote(&mmr_hex),
                    quote(&outbox_hex),
                ))
            }
            None => Ok(
                "{\"compacted\":false,\"compacted_entries\":0,\"reason\":\"no_eligible_settled_entries\"}"
                    .to_owned(),
            ),
        }
    })
}

fn check_head(options: &Options, head: RepositoryAuthorityHeadId) -> Result<(), String> {
    if options
        .expected_head
        .as_ref()
        .is_some_and(|expected| *expected != head_token(head))
    {
        return Err("SnapshotMoved: canonical webhook source differs from --expected-head".into());
    }
    Ok(())
}

fn parse(action: &str, args: &[String]) -> Result<Options, String> {
    if !matches!(
        action,
        "outbox" | "inspect" | "progress" | "receipt" | "deliver" | "replay" | "compact"
    ) || args.len() > 30
        || args.iter().any(|value| value.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 32768
    {
        return Err("invalid or oversized canonical webhook command".into());
    }
    let (storage, tenant, repository, mut index) = super::parse_base(args)?;
    if args[0].is_empty() || args[0].len() > 4096 {
        return Err("invalid storage path".into());
    }
    let mut flags = BTreeMap::new();
    while index < args.len() {
        let flag = args[index].as_str();
        // Compaction can replan a CAS. A CLI preflight cannot enforce a
        // caller-supplied predecessor across retries.
        let permitted = flag == "--object-format"
            || (action != "compact" && flag == "--expected-head")
            || (action == "outbox" && matches!(flag, "--after" | "--limit"))
            || (action == "compact"
                && matches!(
                    flag,
                    "--principal" | "--max-entries" | "--settle-projection"
                ))
            || (matches!(
                action,
                "inspect" | "progress" | "receipt" | "deliver" | "replay"
            ) && matches!(flag, "--delivery-id" | "--destination"))
            || (matches!(action, "deliver" | "replay")
                && matches!(
                    flag,
                    "--id"
                        | "--attempt"
                        | "--at-least-once"
                        | "--permissive-for-tests"
                        | "--canonical-principal"
                        | "--replay-key"
                ));
        if !permitted {
            return Err(format!("unknown {action} option {flag}"));
        }
        index += 1;
        if matches!(
            flag,
            "--at-least-once" | "--permissive-for-tests" | "--settle-projection"
        ) {
            if flags.insert(flag, "").is_some() {
                return Err(format!("duplicate {action} option {flag}"));
            }
            continue;
        }
        let value = args
            .get(index)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if value.is_empty() || value.starts_with("--") {
            return Err(format!("missing value for {flag}"));
        }
        if flags.insert(flag, value.as_str()).is_some() {
            return Err(format!("duplicate {action} option {flag}"));
        }
        index += 1;
    }
    let format = match flags.get("--object-format").copied().unwrap_or("sha1") {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err("object format must be sha1 or sha256".into()),
    };
    let slug = |flag: &'static str| -> Result<Option<AsciiSlug>, String> {
        flags
            .get(flag)
            .map(|value| {
                AsciiSlug::try_new("delivery_parameter", value.as_bytes())
                    .map_err(|error| error.to_string())
            })
            .transpose()
    };
    let key = slug("--delivery-id")?;
    let destination = slug("--destination")?;
    if !matches!(action, "outbox" | "compact") && (key.is_none() || destination.is_none()) {
        return Err(
            "canonical delivery requires --delivery-id and --destination from fg webhook outbox"
                .into(),
        );
    }
    let webhook_id = flags
        .get("--id")
        .map(|value| value.parse::<u64>().map_err(|_| "invalid webhook id"))
        .transpose()?;
    let attempt = flags
        .get("--attempt")
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|_| "manual attempt must be 1..16")
        })
        .transpose()?;
    if attempt.is_some_and(|attempt| !(1..=16).contains(&attempt)) {
        return Err("manual attempt must be 1..16".into());
    }
    if matches!(action, "deliver" | "replay")
        && (webhook_id.is_none() || !flags.contains_key("--at-least-once"))
    {
        return Err("manual delivery requires --id and explicit --at-least-once; automatic settlement is not supported".into());
    }
    let canonical_principal = flags
        .get("--canonical-principal")
        .or_else(|| flags.get("--principal"))
        .map(|v| fgit_types::PrincipalId::from_hex(v).map_err(|e| e.to_string()))
        .transpose()?;
    let replay_key = flags.get("--replay-key").map(|s| s.to_string());
    if action == "compact" && canonical_principal.is_none() {
        return Err("compact requires --principal <principal-id>".into());
    }
    if action != "compact"
        && (canonical_principal.is_some() || replay_key.is_some())
        && (action != "replay"
            || canonical_principal.is_none()
            || replay_key.is_none()
            || attempt.is_some())
    {
        return Err("canonical replay requires --canonical-principal and --replay-key; --attempt cannot reopen the original delivery".into());
    }
    let max_entries = match flags.get("--max-entries").copied() {
        Some(raw) => {
            if !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err("max-entries must be 1..16384".into());
            }
            let parsed = raw
                .parse::<usize>()
                .map_err(|_| "max-entries must be 1..16384")?;
            if !(1..=fgit_codec::MAX_OUTBOX_SETTLED_CHUNK_ENTRIES).contains(&parsed) {
                return Err("max-entries must be 1..16384".into());
            }
            parsed
        }
        None => 4096,
    };
    if replay_key.as_ref().is_some_and(|s| {
        s.is_empty()
            || s.len() > 128
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b))
    }) {
        return Err("replay key must be 1..128 ASCII letters, digits or -._/".into());
    }
    let limit = flags.get("--limit").copied().unwrap_or("50");
    if !limit.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("outbox limit must be 1..100".into());
    }
    let limit = limit
        .parse::<u16>()
        .map_err(|_| "outbox limit must be 1..100")?;
    if !(1..=100).contains(&limit) {
        return Err("outbox limit must be 1..100".into());
    }
    Ok(Options {
        storage,
        tenant,
        repository,
        format,
        expected_head: flags
            .get("--expected-head")
            .map(|value| (*value).to_owned()),
        after: slug("--after")?,
        limit,
        key,
        destination,
        webhook_id,
        attempt,
        at_least_once: flags.contains_key("--at-least-once"),
        permissive: flags.contains_key("--permissive-for-tests"),
        canonical_principal,
        replay_key,
        max_entries,
        settle_projection: flags.contains_key("--settle-projection"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &[&str]) -> Vec<String> {
        [
            "data",
            "11111111111111111111111111111111",
            "22222222222222222222222222222222",
            "--trusted-local",
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn canonical_reads_require_trusted_local_and_bounded_options() {
        assert!(parse("outbox", &args(&[])).is_ok());
        let mut missing = args(&[]);
        missing.pop();
        assert!(parse("outbox", &missing).is_err());
        for extra in [
            vec!["--limit", "0"],
            vec!["--limit", "101"],
            vec!["--limit", "65536"],
            vec!["--limit", "-1"],
            vec!["--unknown", "1"],
            vec!["--limit"],
        ] {
            assert!(parse("outbox", &args(&extra)).is_err(), "{extra:?}");
        }
        assert!(parse("outbox", &args(&["--limit", "1", "--limit", "2"])).is_err());
    }

    #[test]
    fn compact_never_accepts_an_unenforced_head_condition() {
        let principal = "33333333333333333333333333333333";
        for projection in [false, true] {
            let mut input = args(&["--principal", principal]);
            if projection {
                input.push("--settle-projection".to_owned());
            }
            assert!(parse("compact", &input).is_ok());
            input.extend(["--expected-head".to_owned(), "alg:1:deadbeef".to_owned()]);
            assert!(parse("compact", &input).is_err());
        }
        assert!(parse("outbox", &args(&["--expected-head", "alg:1:deadbeef"])).is_ok());
    }

    #[test]
    fn inspection_requires_both_original_delivery_parameters() {
        assert!(parse("inspect", &args(&["--delivery-id", "delivery-1"])).is_err());
        let options = parse(
            "inspect",
            &args(&[
                "--delivery-id",
                "delivery-1",
                "--destination",
                "forge-projection",
                "--object-format",
                "sha256",
            ]),
        )
        .unwrap();
        assert_eq!(options.key.unwrap().as_str(), "delivery-1");
        assert_eq!(options.destination.unwrap().as_str(), "forge-projection");
        assert_eq!(options.format, GitHashAlgorithm::Sha256);
        assert!(parse("outbox", &args(&["--delivery-id", "delivery-1"])).is_err());
    }

    #[test]
    fn progress_requires_an_exact_delivery_and_only_accepts_read_options() {
        let selection = ["--delivery-id", "abc", "--destination", "forge-projection"];
        assert!(parse("progress", &args(&selection[..2])).is_err());
        assert!(parse("progress", &args(&selection[2..])).is_err());
        let mut input = args(&selection);
        input.extend(["--expected-head".to_owned(), "alg:1:abc".to_owned()]);
        let parsed = parse("progress", &input).unwrap();
        assert_eq!(parsed.expected_head.as_deref(), Some("alg:1:abc"));
        for extra in [
            &["--at-least-once"][..],
            &["--settle-projection"],
            &["--permissive-for-tests"],
            &["--attempt", "1"],
            &["--id", "1"],
            &["--expected-head", "second"],
            &["--destination", "other"],
            &["--delivery-id", "other"],
        ] {
            let mut invalid = input.clone();
            invalid.extend(extra.iter().map(|flag| flag.to_string()));
            assert!(parse("progress", &invalid).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn receipt_read_requires_exact_identity_and_cannot_enable_a_send() {
        let parameters = [
            "--delivery-id",
            "delivery-1",
            "--destination",
            "forge-projection",
        ];
        assert!(parse("receipt", &args(&[])).is_err());
        assert!(parse("receipt", &args(&parameters[..2])).is_err());
        assert!(parse("receipt", &args(&parameters)).is_ok());
        for network_flag in [
            "--id",
            "--attempt",
            "--at-least-once",
            "--permissive-for-tests",
        ] {
            let mut input = args(&parameters);
            input.extend([network_flag.to_owned(), "1".to_owned()]);
            assert!(parse("receipt", &input).is_err(), "{network_flag}");
        }
        let mut duplicate = args(&parameters);
        duplicate.extend(["--destination".to_owned(), "other".to_owned()]);
        assert!(parse("receipt", &duplicate).is_err());
    }

    #[test]
    fn inspection_budget_refuses_before_reserving_unbounded_memory() {
        let mut output = String::from("{}");
        assert!(reserve_inspection(&mut output, usize::MAX).is_err());
        assert!(reserve_inspection(&mut output, 64 * 1024 * 1024).is_err());
        assert_eq!(output, "{}");
    }

    #[test]
    fn manual_delivery_requires_explicit_duplicate_risk_and_rejects_duplicate_flags() {
        let base = [
            "--id",
            "7",
            "--delivery-id",
            "delivery-1",
            "--destination",
            "forge-projection",
        ];
        assert!(parse("deliver", &args(&base)).is_err());
        let mut explicit = base.to_vec();
        explicit.push("--at-least-once");
        assert!(parse("deliver", &args(&explicit)).is_ok());
        assert!(parse("replay", &args(&explicit)).is_ok());
        explicit.push("--at-least-once");
        assert!(parse("deliver", &args(&explicit)).is_err());
        assert!(parse("inspect", &args(&["--at-least-once"])).is_err());
    }

    #[test]
    fn manual_attempts_are_bounded_before_opening_storage() {
        for attempt in ["0", "17", "-1", "4294967296"] {
            assert!(
                parse(
                    "deliver",
                    &args(&[
                        "--id",
                        "7",
                        "--delivery-id",
                        "delivery-1",
                        "--destination",
                        "forge-projection",
                        "--at-least-once",
                        "--attempt",
                        attempt,
                    ])
                )
                .is_err()
            );
        }
    }
}
