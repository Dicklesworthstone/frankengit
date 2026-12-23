use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_forge::webhook::{
    SsrfPolicy, WebhookEventFilter, WebhookId, WebhookRegistration, WebhookRetrySchedule,
    WebhookSecret, WebhookSecretRotation,
};
use fgit_node::webhook::WebhookStore;
use fgit_types::{RepositoryId, TenantId};

use crate::publication_support::quote;

mod delivery;
mod dispatcher;
mod subscription;

const USAGE: &str =
    "usage: fg webhook register <storage-root> <tenant-id> <repository-id> --trusted-local
         --id <id> --url <url> --secret <hex-secret>
         [--filter <all|event1,event2>] [--permissive-for-tests]
usage: fg webhook list <storage-root> <tenant-id> <repository-id> --trusted-local
usage: fg webhook rotate <storage-root> <tenant-id> <repository-id> --trusted-local
         --id <id> --new-secret <hex-secret> [--window-secs <seconds>]
usage: fg webhook dead-letter list <storage-root> <tenant-id> <repository-id> --trusted-local
usage: fg webhook dead-letter replay <storage-root> <tenant-id> <repository-id> --trusted-local
         --id <id> --delivery-id <delivery-id> --destination <canonical-destination>
         --at-least-once [--object-format sha1|sha256] [--expected-head <snapshot-token>]
         [--canonical-principal <principal-id> --replay-key <new-stable-key>]
         [--permissive-for-tests]
usage: fg webhook deliver <storage-root> <tenant-id> <repository-id> --trusted-local
         --id <id> --delivery-id <delivery-id> --destination <canonical-destination>
         --at-least-once [--attempt <1..16>] [--object-format sha1|sha256]
         [--expected-head <snapshot-token>] [--permissive-for-tests]
usage: fg webhook outbox <storage-root> <tenant-id> <repository-id> --trusted-local
         [--object-format sha1|sha256] [--limit <1..100>] [--after <delivery-id>]
         [--expected-head <snapshot-token>]
usage: fg webhook inspect <storage-root> <tenant-id> <repository-id> --trusted-local
         --delivery-id <delivery-id> --destination <canonical-destination>
         [--object-format sha1|sha256] [--expected-head <snapshot-token>]
usage: fg webhook progress <storage-root> <tenant-id> <repository-id> --trusted-local
         --delivery-id <delivery-id> --destination <canonical-destination>
         [--object-format sha1|sha256] [--expected-head <snapshot-token>]
usage: fg webhook receipt <storage-root> <tenant-id> <repository-id> --trusted-local
         --delivery-id <delivery-id> --destination <canonical-destination>
         [--object-format sha1|sha256] [--expected-head <snapshot-token>]
usage: fg webhook compact <storage-root> <tenant-id> <repository-id> --trusted-local
         --principal <principal-id> [--object-format sha1|sha256]
         [--max-entries <1..16384>] [--settle-projection]

usage: fg webhook dispatch --help
usage: fg webhook dispatch-migrate --help
usage: fg webhook dispatch-status --help

Progress reads canonical routes for an active or retired delivery without sending.
An in-flight marker or an indeterminate outcome cannot authorize another send.
Compact moves terminal entries with canonical receipts into history.
--settle-projection also reconciles forge entries when no local webhook is active.
An active webhook keeps retained forge entries. Legacy dispatch cannot release
them. Use dispatch fanout --canonical-principal with the complete intended route
set before any legacy sends. See docs/WEBHOOK_OPERATOR_DELIVERY.md.

Legacy manual deliver/replay can duplicate an effect and never settle its canonical
obligation. Replay contacts the receiver; diagnostic dead letters are retained.
Exit 0: acceptance observed; 1: transient failure; 2: refusal; 3: outcome unknown.
See docs/WEBHOOK_OPERATOR_DELIVERY.md for the supported operator profile.";

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] {
        println!("{USAGE}");
        return Ok(0);
    }

    match args[0].as_str() {
        "dispatch" => dispatcher::run(&args[1..]),
        "dispatch-migrate" => dispatcher::run_migration(&args[1..]),
        "dispatch-status" => dispatcher::run_status(&args[1..]),
        "register" => run_register(&args[1..]),
        "list" => run_list(&args[1..]),
        "rotate" => run_rotate(&args[1..]),
        "dead-letter" => run_dead_letter(&args[1..]),
        "outbox" | "inspect" | "progress" | "receipt" | "deliver" | "compact" => {
            delivery::run(args[0].as_str(), &args[1..])
        }
        _ => Err(format!("unknown webhook subcommand: {}", args[0])),
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let raw = s.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err("hex secret must have even length".into());
    }
    let decode_nibble = |byte: u8, pos: usize| -> Result<u8, String> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(format!("invalid hex character in secret at position {pos}")),
        }
    };
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        let pos = idx * 2;
        let hi = decode_nibble(chunk[0], pos)?;
        let lo = decode_nibble(chunk[1], pos + 1)?;
        bytes.push((hi << 4) | lo);
    }
    Ok(bytes)
}

fn parse_base(args: &[String]) -> Result<(PathBuf, TenantId, RepositoryId, usize), String> {
    if args.len() < 4 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repo = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    if args[3] != "--trusted-local" {
        return Err("missing mandatory --trusted-local flag".into());
    }
    Ok((storage, tenant, repo, 4))
}

fn run_register(args: &[String]) -> Result<u8, String> {
    let (storage, _tenant, _repo, mut idx) = parse_base(args)?;

    let mut id = None;
    let mut url = None;
    let mut secret_hex = None;
    let mut permissive = false;
    let mut filter = WebhookEventFilter::Wildcard;

    while idx < args.len() {
        match args[idx].as_str() {
            "--id" => {
                idx += 1;
                let val = args.get(idx).ok_or("missing argument for --id")?;
                id = Some(val.parse::<u64>().map_err(|_| "invalid webhook id")?);
            }
            "--url" => {
                idx += 1;
                url = Some(args.get(idx).ok_or("missing argument for --url")?.clone());
            }
            "--secret" => {
                idx += 1;
                secret_hex = Some(
                    args.get(idx)
                        .ok_or("missing argument for --secret")?
                        .clone(),
                );
            }
            "--filter" => {
                idx += 1;
                let val = args.get(idx).ok_or("missing argument for --filter")?;
                if val == "all" || val == "*" {
                    filter = WebhookEventFilter::Wildcard;
                } else {
                    let parts: Vec<String> = val.split(',').map(|s| s.trim().to_string()).collect();
                    filter = WebhookEventFilter::Selected(parts);
                }
            }
            "--permissive-for-tests" => {
                permissive = true;
            }
            unknown => return Err(format!("unknown argument: {unknown}")),
        }
        idx += 1;
    }

    let webhook_id = id.ok_or("missing mandatory --id")?;
    let url_str = url.ok_or("missing mandatory --url")?;
    let secret_str = secret_hex.ok_or("missing mandatory --secret")?;

    let secret_bytes = hex_decode(&secret_str)?;
    let secret = WebhookSecret::new(secret_bytes).map_err(|e| e.to_string())?;

    let ssrf_policy = if permissive {
        SsrfPolicy::PERMISSIVE_FOR_TESTS
    } else {
        SsrfPolicy::STRICT
    };

    let validated_url = ssrf_policy
        .validate_url(&url_str)
        .map_err(|e| e.to_string())?;

    let reg = WebhookRegistration {
        id: WebhookId(webhook_id),
        url: validated_url,
        secrets: WebhookSecretRotation::new(secret),
        filter,
        active: true,
        retry_schedule: WebhookRetrySchedule::default(),
    };

    let store = open_webhook_store(&storage)?;
    store.register(reg)?;

    println!(
        "{{\"type\":\"webhook_registered\",\"schema_version\":1,\"id\":{},\"url\":{},\"status\":\"active\"}}",
        webhook_id,
        quote(&url_str)
    );
    Ok(0)
}

fn run_list(args: &[String]) -> Result<u8, String> {
    let (storage, _tenant, _repo, _) = parse_base(args)?;
    let store = open_webhook_store(&storage)?;
    let list = store.list();

    let items: Vec<String> = list
        .iter()
        .map(|r| {
            format!(
                "{{\"id\":{},\"url\":{},\"active\":{}}}",
                r.id.0,
                quote(r.url.raw()),
                r.active
            )
        })
        .collect();

    println!(
        "{{\"type\":\"webhook_list\",\"schema_version\":1,\"count\":{},\"webhooks\":[{}]}}",
        items.len(),
        items.join(",")
    );
    Ok(0)
}

fn run_rotate(args: &[String]) -> Result<u8, String> {
    let (storage, _tenant, _repo, mut idx) = parse_base(args)?;

    let mut id = None;
    let mut new_secret_hex = None;
    let mut window_secs = 86400u64;

    while idx < args.len() {
        match args[idx].as_str() {
            "--id" => {
                idx += 1;
                let val = args.get(idx).ok_or("missing argument for --id")?;
                id = Some(val.parse::<u64>().map_err(|_| "invalid webhook id")?);
            }
            "--new-secret" => {
                idx += 1;
                new_secret_hex = Some(
                    args.get(idx)
                        .ok_or("missing argument for --new-secret")?
                        .clone(),
                );
            }
            "--window-secs" => {
                idx += 1;
                let val = args.get(idx).ok_or("missing argument for --window-secs")?;
                window_secs = val.parse::<u64>().map_err(|_| "invalid window-secs")?;
            }
            unknown => return Err(format!("unknown argument: {unknown}")),
        }
        idx += 1;
    }

    let webhook_id = id.ok_or("missing mandatory --id")?;
    let secret_str = new_secret_hex.ok_or("missing mandatory --new-secret")?;
    let secret_bytes = hex_decode(&secret_str)?;
    let new_secret = WebhookSecret::new(secret_bytes).map_err(|e| e.to_string())?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();

    let store = open_webhook_store(&storage)?;
    store.rotate_secret(WebhookId(webhook_id), new_secret, window_secs, now_secs)?;

    println!(
        "{{\"type\":\"webhook_secret_rotated\",\"schema_version\":1,\"id\":{},\"window_secs\":{}}}",
        webhook_id, window_secs
    );
    Ok(0)
}

fn run_dead_letter(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("missing dead-letter action (list|replay)".into());
    }
    match args[0].as_str() {
        "list" => {
            let (storage, _tenant, _repo, _) = parse_base(&args[1..])?;
            let store = open_webhook_store(&storage)?;
            let dl = store.list_dead_letters();
            let items: Vec<String> = dl
                .iter()
                .map(|e| {
                    format!(
                        "{{\"delivery_id\":{},\"webhook_id\":{},\"target_url\":{},\"terminal_reason\":{},\"attempts\":{}}}",
                        quote(e.delivery_id.as_str()),
                        e.webhook_id.0,
                        quote(&e.target_url),
                        quote(&e.terminal_reason),
                        e.attempts
                    )
                })
                .collect();
            println!(
                "{{\"type\":\"webhook_dead_letter_list\",\"schema_version\":1,\"count\":{},\"dead_letters\":[{}]}}",
                items.len(),
                items.join(",")
            );
            Ok(0)
        }
        "replay" => delivery::run("replay", &args[1..]),
        unknown => Err(format!("unknown dead-letter action: {unknown}")),
    }
}

fn open_webhook_store(storage: &std::path::Path) -> Result<WebhookStore, String> {
    fgit_object_fabric::local::validate_storage_features_read_only(storage)
        .map_err(|error| error.to_string())?;
    WebhookStore::open(storage.join("webhooks"))
}

#[cfg(test)]
mod tests {
    use super::hex_decode;

    #[test]
    fn webhook_cli_hex_decode_rejects_multibyte_utf8_and_signed_hex() {
        assert!(hex_decode("a€").is_err());
        assert!(hex_decode(&format!("a€{}", "0".repeat(28))).is_err());
        assert!(hex_decode(&"é".repeat(16)).is_err());
        assert!(hex_decode(&"+0".repeat(16)).is_err());
        assert!(hex_decode("abc").is_err());

        // Permitted twins: lowercase and uppercase hex decode identically.
        assert_eq!(
            hex_decode("00abCDff").unwrap(),
            vec![0x00, 0xab, 0xcd, 0xff]
        );
    }
}
