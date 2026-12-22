//! Require an explicit SSH repository ownership profile before startup.
//!
//! Ownership is recorded in the identity authority, not in each repository.
//! Omitting that authority cannot establish that a repository is unowned.

use std::collections::BTreeMap;
use std::path::PathBuf;

use fgit_node::IdentityAuthorityConfig;
use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};

pub(super) const UNOWNED_FLAG: &str = "--unowned-repositories";
pub(super) const REQUIRED: &str = "SSH ownership configuration is required: supply --identity-storage-root, --identity-tenant and --identity-repository, or explicitly assert that every served repository is unowned with --unowned-repositories";

const IDENTITY_FLAGS: [&str; 4] = [
    "--identity-storage-root",
    "--identity-tenant",
    "--identity-repository",
    "--identity-object-format",
];

/// Parse the same ownership contract for single-repository and routed SSH.
/// This performs no I/O and must run before keys, catalogs, stop controls or
/// listeners are opened. The standalone assertion is an operator declaration,
/// not a lookup or an alternative source of canonical ownership.
pub(super) fn parse(
    flags: &BTreeMap<&str, &str>,
) -> Result<Option<IdentityAuthorityConfig>, String> {
    if !flags.contains_key(UNOWNED_FLAG)
        && !IDENTITY_FLAGS.iter().any(|flag| flags.contains_key(flag))
    {
        return Err(REQUIRED.into());
    }
    parse_optional(flags)
}

/// Like [`parse`], except omitting both `--unowned-repositories` and all
/// `--identity-*` flags returns `Ok(None)` so `v2` multi-repository catalogs
/// carrying per-route identity authorities can satisfy ownership per row.
pub(super) fn parse_optional(
    flags: &BTreeMap<&str, &str>,
) -> Result<Option<IdentityAuthorityConfig>, String> {
    if flags.contains_key(UNOWNED_FLAG) {
        if IDENTITY_FLAGS.iter().any(|flag| flags.contains_key(flag)) {
            return Err(
                "--unowned-repositories cannot be combined with any --identity-* option".into(),
            );
        }
        return Ok(None);
    }

    match (
        flags.get("--identity-storage-root"),
        flags.get("--identity-tenant"),
        flags.get("--identity-repository"),
    ) {
        (Some(root), Some(tenant), Some(repository)) => {
            if root.is_empty() || root.starts_with("--") || root.as_bytes().contains(&0) {
                return Err("invalid --identity-storage-root".into());
            }
            let tenant = TenantId::from_hex(tenant)
                .map_err(|_| "invalid --identity-tenant".to_owned())?;
            let repository = RepositoryId::from_hex(repository)
                .map_err(|_| "invalid --identity-repository".to_owned())?;
            let format = match flags.get("--identity-object-format").copied() {
                None | Some("sha1") => GitHashAlgorithm::Sha1,
                Some("sha256") => GitHashAlgorithm::Sha256,
                Some(other) => return Err(format!("invalid --identity-object-format {other:?}")),
            };
            Ok(Some(IdentityAuthorityConfig::new(
                PathBuf::from(*root),
                tenant,
                repository,
                format,
            )))
        }
        (None, None, None) if !flags.contains_key("--identity-object-format") => Ok(None),
        _ => Err(
            "--identity-storage-root, --identity-tenant and --identity-repository must be supplied together; --identity-object-format only qualifies that authority"
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "11111111111111111111111111111111";
    const REPOSITORY: &str = "22222222222222222222222222222222";

    fn configured() -> BTreeMap<&'static str, &'static str> {
        BTreeMap::from([
            ("--identity-storage-root", "/operator/identity"),
            ("--identity-tenant", TENANT),
            ("--identity-repository", REPOSITORY),
        ])
    }

    #[test]
    fn ownership_is_explicit_for_both_object_formats() {
        assert_eq!(parse(&BTreeMap::new()).unwrap_err(), REQUIRED);
        assert!(
            parse(&BTreeMap::from([(UNOWNED_FLAG, "")]))
                .unwrap()
                .is_none()
        );

        for format in [None, Some("sha1"), Some("sha256")] {
            let mut flags = configured();
            if let Some(format) = format {
                flags.insert("--identity-object-format", format);
            }
            let identity = parse(&flags).unwrap().unwrap();
            assert_eq!(identity.storage_root, PathBuf::from("/operator/identity"));
            assert_eq!(identity.tenant_id, TenantId::from_hex(TENANT).unwrap());
            assert_eq!(
                identity.repository_id,
                RepositoryId::from_hex(REPOSITORY).unwrap()
            );
            assert_eq!(
                identity.object_format,
                if format == Some("sha256") {
                    GitHashAlgorithm::Sha256
                } else {
                    GitHashAlgorithm::Sha1
                }
            );
        }
    }

    #[test]
    fn no_partial_bundle_or_standalone_override_hides_identity_settings() {
        let complete = configured();
        for mask in 1_u8..7 {
            let partial: BTreeMap<_, _> = complete
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1_u8 << *index) != 0)
                .map(|(_, (key, value))| (*key, *value))
                .collect();
            assert!(parse(&partial).is_err(), "{partial:?}");
        }
        assert!(parse(&BTreeMap::from([("--identity-object-format", "sha1")])).is_err());

        for flag in IDENTITY_FLAGS {
            let flags = BTreeMap::from([(UNOWNED_FLAG, ""), (flag, "present")]);
            assert!(
                parse(&flags).unwrap_err().contains("cannot be combined"),
                "{flag}"
            );
        }
        let mut flags = configured();
        flags.insert(UNOWNED_FLAG, "");
        assert!(parse(&flags).is_err());
    }

    #[test]
    fn malformed_authorities_are_not_reinterpreted_as_standalone() {
        for (flag, value) in [
            ("--identity-storage-root", ""),
            ("--identity-storage-root", "--allow-receive"),
            ("--identity-storage-root", "identity\0root"),
            ("--identity-tenant", "invalid"),
            ("--identity-repository", "invalid"),
            ("--identity-object-format", ""),
            ("--identity-object-format", "SHA256"),
            ("--identity-object-format", "sha512"),
        ] {
            let mut flags = configured();
            flags.insert(flag, value);
            assert!(parse(&flags).is_err(), "{flag}={value:?}");
        }
    }
}
