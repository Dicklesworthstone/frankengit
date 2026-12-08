//! Pure-Rust helper for deriving Ed25519 MFA verifying keys and signing
//! short-lived `X-FrankenGit-Mfa-Proof` HTTP step-up headers.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use fgit_crypto::{DsseEd25519SigningKey, sha256_digest};
use fgit_identity::reauth::MAX_ELEVATION_WINDOW_SECONDS;
use fgit_node::smart_http::server::sign_http_mfa_proof;
use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};

const USAGE: &str = "usage:\n\
  fg mfa-proof verifying-key <signing-key-file>\n\
  fg mfa-proof sign <tenant-id> <repository-id> <incarnation-id> <principal-id>\n\
    --token-file <path> --signing-key-file <path>\n\
    (--ttl-secs <1..300> | --issued-at <unix-s> --expires-at <unix-s>)\n\n\
Derives the 64-lowercase-hex Ed25519 verifying key for frankengit-http-credentials-v3\n\
(`mfa:<verifying-key-hex>`) or signs a live `X-FrankenGit-Mfa-Proof` header value bound\n\
to the tenant, repository, incarnation, principal, and bearer token digest.";

const MAX_KEY_FILE_BYTES: usize = 256;

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] {
        println!("{USAGE}");
        return Ok(0);
    }
    match args[0].as_str() {
        "verifying-key" => {
            if args.len() != 2 || args[1].is_empty() {
                return Err(USAGE.to_owned());
            }
            let seed = read_seed_file(Path::new(&args[1]))?;
            let key = DsseEd25519SigningKey::from_seed(seed);
            println!("{}", hex_lower(key.verifying_key().as_bytes()));
            Ok(0)
        }
        "sign" => {
            let header = sign_from_args(&args[1..])?;
            println!("{header}");
            Ok(0)
        }
        _ => Err(USAGE.to_owned()),
    }
}

fn sign_from_args(args: &[String]) -> Result<String, String> {
    if args.len() < 8 || args.len() > 14 {
        return Err(USAGE.to_owned());
    }
    let tenant = TenantId::from_hex(&args[0]).map_err(|_| "invalid tenant ID".to_owned())?;
    let repository =
        RepositoryId::from_hex(&args[1]).map_err(|_| "invalid repository ID".to_owned())?;
    let incarnation = RepositoryIncarnationId::from_hex(&args[2])
        .map_err(|_| "invalid incarnation ID".to_owned())?;
    let principal =
        PrincipalId::from_hex(&args[3]).map_err(|_| "invalid principal ID".to_owned())?;
    let mut token_file: Option<&str> = None;
    let mut signing_key_file: Option<&str> = None;
    let mut ttl_secs: Option<u64> = None;
    let mut issued_at: Option<u64> = None;
    let mut expires_at: Option<u64> = None;
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for {flag}"))?
            .as_str();
        i += 2;
        match flag {
            "--token-file" => {
                if token_file.replace(value).is_some() {
                    return Err("duplicate --token-file".to_owned());
                }
            }
            "--signing-key-file" => {
                if signing_key_file.replace(value).is_some() {
                    return Err("duplicate --signing-key-file".to_owned());
                }
            }
            "--ttl-secs" => {
                let parsed = parse_u64(value, "--ttl-secs")?;
                if parsed == 0 || parsed > MAX_ELEVATION_WINDOW_SECONDS {
                    return Err(format!(
                        "--ttl-secs must be 1..={MAX_ELEVATION_WINDOW_SECONDS}"
                    ));
                }
                if ttl_secs.replace(parsed).is_some() {
                    return Err("duplicate --ttl-secs".to_owned());
                }
            }
            "--issued-at" => {
                let parsed = parse_u64(value, "--issued-at")?;
                if issued_at.replace(parsed).is_some() {
                    return Err("duplicate --issued-at".to_owned());
                }
            }
            "--expires-at" => {
                let parsed = parse_u64(value, "--expires-at")?;
                if expires_at.replace(parsed).is_some() {
                    return Err("duplicate --expires-at".to_owned());
                }
            }
            _ => return Err(format!("unknown mfa-proof option {flag:?}")),
        }
    }
    let token_path = token_file.ok_or("--token-file is required")?;
    let key_path = signing_key_file.ok_or("--signing-key-file is required")?;
    let (issued, expires) = match (ttl_secs, issued_at, expires_at) {
        (Some(ttl), None, None) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "system clock precedes unix epoch".to_owned())?
                .as_secs();
            if now == 0 {
                return Err("system clock returned zero unix instant".to_owned());
            }
            let expires = now
                .checked_add(ttl)
                .ok_or_else(|| "MFA proof expiry timestamp overflow".to_owned())?;
            (now, expires)
        }
        (None, Some(start), Some(end)) => (start, end),
        _ => {
            return Err(
                "specify either --ttl-secs OR both --issued-at and --expires-at".to_owned(),
            );
        }
    };
    let token_bytes = read_token_file(Path::new(token_path))?;
    let token_hash = sha256_digest(&token_bytes);
    let seed = read_seed_file(Path::new(key_path))?;
    let key = DsseEd25519SigningKey::from_seed(seed);
    sign_http_mfa_proof(
        &key,
        tenant,
        repository,
        incarnation,
        principal,
        &token_hash,
        issued,
        expires,
    )
    .map_err(|error| format!("cannot sign MFA proof: {error}"))
}

fn parse_u64(text: &str, flag: &str) -> Result<u64, String> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("{flag} must be a canonical decimal integer"));
    }
    text.parse().map_err(|_| format!("{flag} out of range"))
}

fn read_small_regular_file(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let before =
        fs::symlink_metadata(path).map_err(|error| format!("cannot inspect {label}: {error}"))?;
    if !before.is_file() || before.len() > MAX_KEY_FILE_BYTES as u64 {
        return Err(format!(
            "{label} must be a regular file of at most {MAX_KEY_FILE_BYTES} bytes"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.mode() & 0o077 != 0 {
            return Err(format!(
                "{label} must have private permissions (0600 or stricter)"
            ));
        }
    }
    let file = File::open(path).map_err(|error| format!("cannot open {label}: {error}"))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("cannot inspect {label}: {error}"))?;
    if !opened.is_file() || opened.len() > MAX_KEY_FILE_BYTES as u64 {
        return Err(format!(
            "{label} changed to a non-regular or oversized file"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.mode() & 0o077 != 0
            || before.dev() != opened.dev()
            || before.ino() != opened.ino()
        {
            return Err(format!(
                "{label} changed or is not private (0600 or stricter)"
            ));
        }
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve(MAX_KEY_FILE_BYTES + 1)
        .map_err(|_| format!("{label} allocation refused"))?;
    file.take(MAX_KEY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {label}: {error}"))?;
    if bytes.len() > MAX_KEY_FILE_BYTES {
        return Err(format!("{label} exceeded size bound"));
    }
    Ok(bytes)
}

fn read_token_file(path: &Path) -> Result<[u8; 64], String> {
    let raw = read_small_regular_file(path, "token file")?;
    let trimmed = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
    if trimmed.len() != 64
        || !trimmed
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err("token file must contain exactly 64 lowercase hex characters".to_owned());
    }
    let mut out = [0_u8; 64];
    out.copy_from_slice(trimmed);
    Ok(out)
}

fn read_seed_file(path: &Path) -> Result<[u8; 32], String> {
    let raw = read_small_regular_file(path, "signing key file")?;
    if raw.len() == 32 {
        let mut seed = [0_u8; 32];
        seed.copy_from_slice(&raw);
        return Ok(seed);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "signing key file must be 32 raw bytes or 64 lowercase hex chars".to_owned())?
        .trim();
    if text.len() != 64
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("signing key file must be 32 raw bytes or 64 lowercase hex chars".to_owned());
    }
    let mut seed = [0_u8; 32];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| "invalid hex byte in signing key".to_owned())?;
    }
    Ok(seed)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn signs_valid_proof_and_refuses_excessive_window() {
        let dir = std::env::temp_dir().join(format!(
            "fg-mfa-proof-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let token_path = dir.join("token.txt");
        let key_path = dir.join("mfa.key");
        fs::write(&token_path, format!("{}\n", "a".repeat(64))).unwrap();
        fs::write(&key_path, "42".repeat(32)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let args = vec![
            "11".repeat(16),
            "22".repeat(16),
            "33".repeat(16),
            "44".repeat(16),
            "--token-file".into(),
            token_path.to_string_lossy().into_owned(),
            "--signing-key-file".into(),
            key_path.to_string_lossy().into_owned(),
            "--issued-at".into(),
            "1750000000".into(),
            "--expires-at".into(),
            "1750000120".into(),
        ];
        let header = sign_from_args(&args).unwrap();
        let parts: Vec<&str> = header.split(':').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "1750000000");
        assert_eq!(parts[1], "1750000120");
        assert_eq!(parts[2].len(), 128);

        // Window > 300s refuses.
        let mut bad_args = args;
        *bad_args.last_mut().unwrap() = "1750000301".into();
        assert!(sign_from_args(&bad_args).is_err());

        fs::remove_dir_all(dir).unwrap();
    }
}
