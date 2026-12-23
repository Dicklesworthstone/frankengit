//! Trusted-local outbound notification route registration, dead-letter inspection,
//! canonical outbox dispatch, and settled receipt queries (`NB-09`).
//!
//! Every outbound notification evaluates CURRENT canonical hidden-ref redaction
//! and recipient preferences before rendering SMTP/email or signed HTTP push
//! digest payloads, and settles delivery receipts canonically through the
//! repository outbox.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use fgit_authority::IdempotencyKey;
use fgit_forge::notification_delivery::{
    NotificationChannel, NotificationDeliveryMode, NotificationRouteId,
    NotificationRouteRegistration, PushDigestConfig, SmtpAuthCredentials, SmtpRelayConfig,
    SmtpRelayParams, ValidatedEmailAddress,
};
use fgit_forge::webhook::{SsrfPolicy, WebhookRetrySchedule, WebhookSecret};
use fgit_node::notification_delivery::{
    NotificationDispatchConfig, NotificationRouteStore, current_unix_millis,
};
use fgit_node::webhook::{ObligationState, ReconcileState};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{AsciiSlug, GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};

use crate::publication_support::quote;

const USAGE: &str = "\
usage: fg notification register-smtp <storage-root> <tenant-id> <repository-id> --trusted-local
         --id <route-id> --recipient <principal-id> --relay <smtp://host:port>
         --from <addr> --to <addr> --auth-user <user> --auth-secret <secret>
         [--ehlo <domain>] [--mode immediate|digest] [--max-attempts <1..16>]
         [--initial-delay-ms <ms>] [--max-delay-ms <ms>] [--permissive-for-tests]
usage: fg notification register-push <storage-root> <tenant-id> <repository-id> --trusted-local
         --id <route-id> --recipient <principal-id> --url <http://host:port/path>
         --secret <hex-secret> [--mode immediate|digest] [--max-attempts <1..16>]
         [--initial-delay-ms <ms>] [--max-delay-ms <ms>] [--permissive-for-tests]
usage: fg notification list <storage-root> <tenant-id> <repository-id> --trusted-local
usage: fg notification dead-letter list <storage-root> <tenant-id> <repository-id> --trusted-local
usage: fg notification dispatch <storage-root> <tenant-id> <repository-id> --trusted-local
         --canonical-principal <principal-id> [--route-id <route-id>]
         [--destination <canonical-destination>] [--object-format sha1|sha256]
         [--max-deliveries <1..1000>] [--max-scan-entries <1..16384>]
         [--attempt-timeout-secs <1..60>] [--permissive-for-tests]
usage: fg notification receipt <storage-root> <tenant-id> <repository-id> --trusted-local
         --delivery-id <delivery-id> --destination <canonical-destination>
         [--object-format sha1|sha256]

Use a DNS name, dotted-decimal IPv4 or bracketed IPv6 for the SMTP relay. Control
bytes and ambiguous numeric hosts are refused even with --permissive-for-tests.
If an older store contains blocked SMTP relays, re-register each reported ID
for its original recipient with a verified canonical host. Until all are fixed,
route listing and dispatch remain unavailable.

Dispatch starts each event with all active routes (maximum 32). --route-id
limits fresh sends in this sweep. Other members remain pending until served.
Use the original principal, route configuration and network policy on retry.
To resume a single-route plan after adding routes, select its original ID.
Drain older plans that lack a network policy commitment before upgrading.

Outbound notifications evaluate CURRENT canonical hidden-ref policy and recipient
preferences before rendering. TLS transports (smtps://, https://) refuse with
TlsTransportNotAdmitted until a pure-Rust TLS client is admitted; no plaintext fallback.
Exit 0: settled or no work. 1: pending routes or backoff. 2: refusal. 3: indeterminate delivery.";

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] {
        println!("{USAGE}");
        return Ok(0);
    }
    if args.len() == 2 && args[1] == "--help" {
        println!("{USAGE}");
        return Ok(0);
    }
    match args[0].as_str() {
        "register-smtp" => run_register_smtp(&args[1..]),
        "register-push" => run_register_push(&args[1..]),
        "list" => run_list(&args[1..]),
        "dead-letter" => run_dead_letter(&args[1..]),
        "dispatch" => run_dispatch(&args[1..]),
        "receipt" => run_receipt(&args[1..]),
        other => Err(format!("unknown notification subcommand: {other}")),
    }
}

struct BaseArgs {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    flags: BTreeMap<String, String>,
    switches: Vec<String>,
}

fn parse_base_and_flags(
    args: &[String],
    allowed_flags: &[&str],
    allowed_switches: &[&str],
) -> Result<BaseArgs, String> {
    if args.len() < 4 || args.len() > 40 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    if args[0].is_empty() || args[0].len() > 4096 {
        return Err("invalid storage-root path".into());
    }
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut flags = BTreeMap::new();
    let mut switches = Vec::new();
    let mut i = 3;
    while i < args.len() {
        let token = args[i].as_str();
        if token == "--trusted-local" || allowed_switches.contains(&token) {
            if switches.iter().any(|s| s == token) {
                return Err(format!("duplicate switch {token}"));
            }
            switches.push(token.to_owned());
            i += 1;
        } else if allowed_flags.contains(&token) {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {token}"))?;
            if val.len() > 4096 {
                return Err(format!("value for {token} exceeds bound"));
            }
            if flags.insert(token.to_owned(), val.clone()).is_some() {
                return Err(format!("duplicate flag {token}"));
            }
            i += 2;
        } else {
            return Err(format!("unknown notification flag: {token}"));
        }
    }
    if !switches.iter().any(|s| s == "--trusted-local") {
        return Err("--trusted-local is required".into());
    }
    Ok(BaseArgs {
        storage,
        tenant,
        repository,
        flags,
        switches,
    })
}

fn require_flag<'a>(base: &'a BaseArgs, name: &str) -> Result<&'a str, String> {
    base.flags
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("{name} is required"))
}

fn has_switch(base: &BaseArgs, name: &str) -> bool {
    base.switches.iter().any(|s| s == name)
}

fn parse_u64_range(raw: &str, min: u64, max: u64, name: &str) -> Result<u64, String> {
    let val = raw
        .parse::<u64>()
        .map_err(|_| format!("invalid integer for {name}"))?;
    if !(min..=max).contains(&val) {
        return Err(format!("{name} must be in {min}..={max}"));
    }
    Ok(val)
}

fn parse_format(base: &BaseArgs) -> Result<GitHashAlgorithm, String> {
    match base.flags.get("--object-format").map(String::as_str) {
        None | Some("sha1") => Ok(GitHashAlgorithm::Sha1),
        Some("sha256") => Ok(GitHashAlgorithm::Sha256),
        Some(other) => Err(format!("unsupported --object-format '{other}'")),
    }
}

fn parse_retry_schedule(base: &BaseArgs) -> Result<WebhookRetrySchedule, String> {
    let max_attempts = match base.flags.get("--max-attempts") {
        Some(raw) => parse_u64_range(raw, 1, 16, "--max-attempts")? as u32,
        None => 3,
    };
    let initial_ms = match base.flags.get("--initial-delay-ms") {
        Some(raw) => parse_u64_range(raw, 0, 86_400_000, "--initial-delay-ms")?,
        None => 100,
    };
    let max_ms = match base.flags.get("--max-delay-ms") {
        Some(raw) => parse_u64_range(raw, 0, 86_400_000, "--max-delay-ms")?,
        None => initial_ms.max(5_000),
    };
    if initial_ms > max_ms {
        return Err("--initial-delay-ms must not exceed --max-delay-ms".into());
    }
    Ok(WebhookRetrySchedule {
        max_attempts,
        initial_delay: Duration::from_millis(initial_ms),
        max_delay: Duration::from_millis(max_ms),
    })
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("hex secret must have even length".into());
    }
    let mut bytes = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0.iter() {
        let txt = std::str::from_utf8(pair).map_err(|_| "non-UTF-8 hex")?;
        let byte = u8::from_str_radix(txt, 16).map_err(|_| "invalid hex character in secret")?;
        bytes.push(byte);
    }
    Ok(bytes)
}

fn run_register_smtp(args: &[String]) -> Result<u8, String> {
    let base = parse_base_and_flags(
        args,
        &[
            "--id",
            "--recipient",
            "--relay",
            "--from",
            "--to",
            "--auth-user",
            "--auth-secret",
            "--ehlo",
            "--mode",
            "--max-attempts",
            "--initial-delay-ms",
            "--max-delay-ms",
        ],
        &["--permissive-for-tests"],
    )?;
    let id = NotificationRouteId(parse_u64_range(
        require_flag(&base, "--id")?,
        1,
        u64::MAX,
        "--id",
    )?);
    let recipient = PrincipalId::from_hex(require_flag(&base, "--recipient")?)
        .map_err(|_| "invalid --recipient")?;
    let relay = require_flag(&base, "--relay")?;
    let from =
        ValidatedEmailAddress::parse(require_flag(&base, "--from")?).map_err(|e| e.to_string())?;
    let to =
        ValidatedEmailAddress::parse(require_flag(&base, "--to")?).map_err(|e| e.to_string())?;
    let auth_user = require_flag(&base, "--auth-user")?;
    let auth_secret = require_flag(&base, "--auth-secret")?;
    let ehlo = base
        .flags
        .get("--ehlo")
        .cloned()
        .unwrap_or_else(|| "frankengit.local".to_owned());
    let mode = match base.flags.get("--mode").map(String::as_str) {
        Some(raw) => NotificationDeliveryMode::parse(raw).map_err(|e| e.to_string())?,
        None => NotificationDeliveryMode::Immediate,
    };
    let retry_schedule = parse_retry_schedule(&base)?;
    let ssrf_policy = if has_switch(&base, "--permissive-for-tests") {
        SsrfPolicy::PERMISSIVE_FOR_TESTS
    } else {
        SsrfPolicy::STRICT
    };
    let auth = SmtpAuthCredentials::new(auth_user, auth_secret.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    let cfg = SmtpRelayConfig::new(SmtpRelayParams {
        relay_url: relay,
        ssrf_policy,
        ehlo_domain: ehlo,
        from_address: from,
        recipient_address: to,
        auth,
        require_starttls: false,
    })
    .map_err(|e| e.to_string())?;
    let target_redacted = cfg.redacted_target();
    let reg = NotificationRouteRegistration {
        id,
        recipient,
        channel: NotificationChannel::SmtpEmail(cfg),
        mode,
        active: true,
        retry_schedule,
    };
    let store = open_notification_route_store(&base.storage)?;
    store.register(reg)?;
    println!(
        "{{\"type\":\"notification_route_registered\",\"schema_version\":1,\"route_id\":{},\"channel\":\"smtp_email\",\"recipient\":{},\"mode\":{},\"target\":{}}}",
        id.0,
        quote(&recipient.to_string()),
        quote(mode.as_str()),
        quote(&target_redacted),
    );
    Ok(0)
}

fn run_register_push(args: &[String]) -> Result<u8, String> {
    let base = parse_base_and_flags(
        args,
        &[
            "--id",
            "--recipient",
            "--url",
            "--secret",
            "--mode",
            "--max-attempts",
            "--initial-delay-ms",
            "--max-delay-ms",
        ],
        &["--permissive-for-tests"],
    )?;
    let id = NotificationRouteId(parse_u64_range(
        require_flag(&base, "--id")?,
        1,
        u64::MAX,
        "--id",
    )?);
    let recipient = PrincipalId::from_hex(require_flag(&base, "--recipient")?)
        .map_err(|_| "invalid --recipient")?;
    let url = require_flag(&base, "--url")?;
    let secret_bytes = hex_decode(require_flag(&base, "--secret")?)?;
    let secret = WebhookSecret::new(secret_bytes).map_err(|e| e.to_string())?;
    let mode = match base.flags.get("--mode").map(String::as_str) {
        Some(raw) => NotificationDeliveryMode::parse(raw).map_err(|e| e.to_string())?,
        None => NotificationDeliveryMode::PushDigest,
    };
    let retry_schedule = parse_retry_schedule(&base)?;
    let ssrf_policy = if has_switch(&base, "--permissive-for-tests") {
        SsrfPolicy::PERMISSIVE_FOR_TESTS
    } else {
        SsrfPolicy::STRICT
    };
    let cfg = PushDigestConfig::new(url, ssrf_policy, secret).map_err(|e| e.to_string())?;
    let target_redacted = cfg.url().raw().to_owned();
    let reg = NotificationRouteRegistration {
        id,
        recipient,
        channel: NotificationChannel::PushDigestHttp(cfg),
        mode,
        active: true,
        retry_schedule,
    };
    let store = open_notification_route_store(&base.storage)?;
    store.register(reg)?;
    println!(
        "{{\"type\":\"notification_route_registered\",\"schema_version\":1,\"route_id\":{},\"channel\":\"push_digest_http\",\"recipient\":{},\"mode\":{},\"target\":{}}}",
        id.0,
        quote(&recipient.to_string()),
        quote(mode.as_str()),
        quote(&target_redacted),
    );
    Ok(0)
}

fn run_list(args: &[String]) -> Result<u8, String> {
    let base = parse_base_and_flags(args, &[], &[])?;
    let store = open_notification_route_store(&base.storage)?;
    let routes = store.list()?;
    for route in routes {
        println!(
            "{{\"type\":\"notification_route\",\"schema_version\":1,\"route_id\":{},\"recipient\":{},\"channel\":{},\"mode\":{},\"active\":{},\"max_attempts\":{},\"target\":{}}}",
            route.id.0,
            quote(&route.recipient.to_string()),
            quote(route.channel.kind_name()),
            quote(route.mode.as_str()),
            route.active,
            route.retry_schedule.max_attempts,
            quote(&route.channel.redacted_target()),
        );
    }
    Ok(0)
}

fn run_dead_letter(args: &[String]) -> Result<u8, String> {
    if args.first().map(String::as_str) != Some("list") {
        return Err("usage: fg notification dead-letter list <storage-root> <tenant-id> <repository-id> --trusted-local".into());
    }
    let base = parse_base_and_flags(&args[1..], &[], &[])?;
    let store = open_notification_route_store(&base.storage)?;
    let entries = store.dead_letters().list()?;
    for entry in entries {
        println!(
            "{{\"type\":\"notification_dead_letter\",\"schema_version\":1,\"delivery_id\":{},\"route_id\":{},\"recipient\":{},\"channel\":{},\"target\":{},\"payload_root\":{},\"attempts\":{},\"terminal_reason\":{},\"failed_at_unix_secs\":{}}}",
            quote(entry.delivery_id.as_str()),
            entry.route_id.0,
            quote(&entry.recipient.to_string()),
            quote(&entry.channel_kind),
            quote(&entry.target_redacted),
            quote(&entry.payload_root.to_string()),
            entry.attempts,
            quote(&entry.terminal_reason),
            entry.failed_at_unix_secs,
        );
    }
    Ok(0)
}

fn open_notification_route_store(
    storage: &std::path::Path,
) -> Result<NotificationRouteStore, String> {
    fgit_object_fabric::local::validate_storage_features_read_only(storage)
        .map_err(|error| error.to_string())?;
    NotificationRouteStore::open(storage.join("notifications"))
}

// Always drain the node, including on a refused route file, before returning
// control to an operator who may immediately repair the store and retry.
fn with_notification_node<T>(
    base: &BaseArgs,
    format: GitHashAlgorithm,
    operation: impl FnOnce(&OneNode) -> Result<T, String>,
) -> Result<T, String> {
    let mut node = OneNode::open_existing(
        NodeConfig::new(base.storage.clone(), base.tenant, base.repository)
            .with_object_format(format),
    )
    .map_err(|e| format!("cannot open node: {e}"))?;
    let result = node
        .bring_into_service_at_current_head()
        .map_err(|e| format!("cannot bring node into service: {e}"))
        .and_then(|_| operation(&node));
    match (result, node.shutdown()) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(format!("notification node shutdown failed: {error}")),
        (Err(cause), Err(error)) => Err(format!(
            "{cause}. Notification node shutdown failed: {error}"
        )),
    }
}

fn run_dispatch(args: &[String]) -> Result<u8, String> {
    let base = parse_base_and_flags(
        args,
        &[
            "--canonical-principal",
            "--route-id",
            "--destination",
            "--object-format",
            "--max-deliveries",
            "--max-scan-entries",
            "--attempt-timeout-secs",
        ],
        &["--permissive-for-tests"],
    )?;
    let principal = PrincipalId::from_hex(require_flag(&base, "--canonical-principal")?)
        .map_err(|_| "invalid --canonical-principal")?;
    let format = parse_format(&base)?;
    let max_deliveries = match base.flags.get("--max-deliveries") {
        Some(raw) => parse_u64_range(raw, 1, 1_000, "--max-deliveries")? as u32,
        None => 16,
    };
    let max_scan = match base.flags.get("--max-scan-entries") {
        Some(raw) => parse_u64_range(raw, 1, 16_384, "--max-scan-entries")? as usize,
        None => 16_384,
    };
    let timeout_secs = match base.flags.get("--attempt-timeout-secs") {
        Some(raw) => parse_u64_range(raw, 1, 60, "--attempt-timeout-secs")?,
        None => 5,
    };
    let route_filter = match base.flags.get("--route-id") {
        Some(raw) => Some(NotificationRouteId(parse_u64_range(
            raw,
            1,
            u64::MAX,
            "--route-id",
        )?)),
        None => None,
    };
    let destination_filter = match base.flags.get("--destination") {
        Some(raw) => Some(
            AsciiSlug::try_new("destination", raw.as_bytes())
                .map_err(|_| "invalid --destination")?,
        ),
        None => None,
    };
    let ssrf_policy = if has_switch(&base, "--permissive-for-tests") {
        SsrfPolicy::PERMISSIVE_FOR_TESTS
    } else {
        SsrfPolicy::STRICT
    };

    with_notification_node(&base, format, |node| {
        let store = node.notification_route_store()?;
        let routes: Vec<_> = store.list()?.into_iter().filter(|r| r.active).collect();
        let selected = route_filter.and_then(|id| routes.iter().find(|r| r.id == id));
        if routes.is_empty() || (route_filter.is_some() && selected.is_none()) {
            return Err("no active notification routes matched".into());
        }

        let request = node.outbox_delivery_context();
        let page = node
            .runtime()
            .block_on(node.read_forge_outbox_snapshot_in(&request, max_scan, None))
            .map_err(|e| format!("cannot read outbox snapshot: {e}"))?;

        let mut out = std::io::stdout().lock();
        let mut total_sends: u32 = 0;
        let mut accepted_routes: usize = 0;
        let mut rejected_routes: usize = 0;
        let mut pending_routes: usize = 0;
        let mut unknown_routes: usize = 0;

        for entry in page.entries {
            if entry.effect_class() != AsciiSlug::from_static("forge-event") {
                continue;
            }
            if destination_filter.is_some_and(|d| d != entry.destination()) {
                continue;
            }
            let remaining_allowance = max_deliveries.saturating_sub(total_sends);
            if remaining_allowance == 0 {
                pending_routes += 1;
                break;
            }
            let key = entry.delivery_key();
            // Older filtered sweeps could already have deferred a singleton.
            // Only an authenticated plan can select that exact prior membership.
            // The dispatcher rechecks the owner and every binding before I/O.
            let members = if let Some(route) = selected
                && routes.len() > 1
                && entry.predecessor_effect_state_root().is_some()
                && let Some(plan) = node
                    .runtime()
                    .block_on(node.read_forge_dispatch_in(&request, key, None))
                    .map_err(|e| format!("cannot read canonical notification plan: {e}"))?
                && matches!(plan.routes(), [only] if only.route.id == route.id.0)
            {
                std::slice::from_ref(route)
            } else {
                routes.as_slice()
            };
            if members.len() > fgit_admission::merge::native::dispatch::MAX_ROUTES {
                return Err("too many active notification routes for canonical dispatch".into());
            }
            let session = LoopbackReceiveSession::authenticated(
                principal,
                IdempotencyKey::new(
                    format!("canonical-notification/{}", key.as_str()).into_bytes(),
                )
                .map_err(|e| e.to_string())?,
            );
            let cfg = NotificationDispatchConfig {
                ssrf_policy,
                attempt_timeout: Duration::from_secs(timeout_secs),
                send_allowance: remaining_allowance,
            };
            let report = node
                .runtime()
                .block_on(node.dispatch_notification_outbox_filtered_in(
                    &request,
                    &session,
                    key,
                    entry.destination(),
                    members.to_vec(),
                    route_filter,
                    cfg,
                    Default::default(),
                    &current_unix_millis,
                ))
                .map_err(|e| format!("canonical notification dispatch failed: {e}"))?;
            total_sends = total_sends.saturating_add(report.dispatch.sends);
            for member in report.dispatch.progress.routes() {
                match member.state {
                    ReconcileState::Delivered { .. } => accepted_routes += 1,
                    ReconcileState::Undeliverable { .. } => rejected_routes += 1,
                    ReconcileState::Indeterminate { .. } => unknown_routes += 1,
                    _ => pending_routes += 1,
                }
            }
            let settled = report.dispatch.effect.as_ref().is_some_and(|e| {
                matches!(
                    e.state(),
                    ObligationState::Acknowledged
                        | ObligationState::TerminallyFailed
                        | ObligationState::Escalated
                )
            });
            let progress_root = report
                .dispatch
                .progress
                .root()
                .map_err(|e| e.to_string())?
                .to_string();
            writeln!(
                out,
                "{{\"type\":\"notification_dispatch_canonical\",\"schema_version\":1,\"delivery_id\":{},\"destination\":{},\"progress_root\":{},\"attempts\":{},\"canonical_settled\":{}}}",
                quote(key.as_str()),
                quote(entry.destination().as_str()),
                quote(&progress_root),
                report.dispatch.sends,
                settled,
            )
            .map_err(|e| e.to_string())?;
        }
        writeln!(
            out,
            "{{\"type\":\"notification_dispatch_sweep\",\"schema_version\":1,\"attempts\":{},\"accepted_routes\":{},\"rejected_routes\":{},\"pending_routes\":{},\"unknown_routes\":{}}}",
            total_sends, accepted_routes, rejected_routes, pending_routes, unknown_routes,
        )
        .map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;

        if unknown_routes > 0 {
            Ok(3)
        } else if pending_routes > 0 {
            Ok(1)
        } else {
            Ok(0)
        }
    })
}

fn run_receipt(args: &[String]) -> Result<u8, String> {
    let base = parse_base_and_flags(
        args,
        &["--delivery-id", "--destination", "--object-format"],
        &[],
    )?;
    let delivery_id = AsciiSlug::try_new(
        "delivery_id",
        require_flag(&base, "--delivery-id")?.as_bytes(),
    )
    .map_err(|_| "invalid --delivery-id")?;
    let destination = AsciiSlug::try_new(
        "destination",
        require_flag(&base, "--destination")?.as_bytes(),
    )
    .map_err(|_| "invalid --destination")?;
    let format = parse_format(&base)?;

    let receipt = with_notification_node(&base, format, |node| {
        let request = node.outbox_delivery_context();
        node.runtime()
            .block_on(node.read_retired_forge_receipt_in(&request, delivery_id, destination, None))
            .map_err(|e| format!("cannot read canonical notification receipt: {e}"))
    })?;
    let evidence_root = receipt
        .effect()
        .evidence_root()
        .map(|d| d.to_string())
        .unwrap_or_default();
    println!(
        "{{\"type\":\"notification_receipt\",\"schema_version\":1,\"delivery_id\":{},\"destination\":{},\"state\":{},\"disposition\":{},\"receipt_root\":{}}}",
        quote(delivery_id.as_str()),
        quote(destination.as_str()),
        quote(&format!("{:?}", receipt.effect().state())),
        quote(&format!("{:?}", receipt.receipt().disposition())),
        quote(&evidence_root),
    );
    Ok(0)
}
