//! Shared private-file input for canonical sponsored-agent credentials.
use std::path::Path;

const TOKEN_BYTES: usize = 72;

fn validate(bytes: &[u8]) -> Result<&[u8], String> {
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if bytes.len() != TOKEN_BYTES
        || !bytes.starts_with(b"fgagent_")
        || !bytes[8..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(
            "token file must contain fgagent_ plus 64 lowercase hex digits and optionally one LF"
                .into(),
        );
    }
    Ok(bytes)
}

/// Read one bounded private credential file. The optional final LF is removed.
/// Error messages never contain file contents or bearer bytes.
///
/// The launch operator owns the stable file and its parent directories.
///
/// # Errors
///
/// Refuses symlinks, non-regular or oversized files, group/world access on Unix,
/// malformed tokens, or failed filesystem reads.
pub fn read(path: &Path) -> Result<Vec<u8>, String> {
    // Open with O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, verify stable inode and
    // private 0600 permissions before reading, and cap allocation strictly at
    // TOKEN_BYTES + 1.
    let bytes = fgit_node::bounded_file::read_private_regular_bytes(
        path,
        TOKEN_BYTES + 1,
        "agent token file",
    )?;
    Ok(validate(&bytes)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_enforces_private_mode_symlink_size_and_format_bounds() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "fgit-agent-token-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let valid_token = format!("fgagent_{}", "a".repeat(64));
        let valid_path = dir.join("valid.token");
        fs::write(&valid_path, format!("{valid_token}\n")).expect("write valid token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&valid_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }
        assert_eq!(
            read(&valid_path).expect("valid 0600 token"),
            valid_token.as_bytes()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let world_path = dir.join("world.token");
            fs::write(&world_path, &valid_token).expect("write world token");
            fs::set_permissions(&world_path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
            assert!(
                read(&world_path).is_err(),
                "0644 token file must be refused"
            );

            let link_path = dir.join("link.token");
            symlink(&valid_path, &link_path).expect("create symlink");
            assert!(
                read(&link_path).is_err(),
                "symlink token file must be refused"
            );
        }

        let oversized_path = dir.join("oversized.token");
        fs::write(&oversized_path, format!("{valid_token}\n\n")).expect("write oversized");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&oversized_path, fs::Permissions::from_mode(0o600))
                .expect("chmod 600");
        }
        assert!(
            read(&oversized_path).is_err(),
            "oversized token file must be refused"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
