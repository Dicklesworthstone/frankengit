//! Independent exact publication approval, never inferred from task text.
#[cfg(any(target_os = "linux", test))]
use super::Clock;
use super::Options;
use fgit_crypto::sha256_digest;
use fgit_schema::json::{self, Value};
use fgit_types::{GitHashAlgorithm, GitOid, PrincipalId, RefName};

pub(super) const MAX_SPEC_BYTES: usize = 64 * 1024;

pub(super) struct Spec {
    pub publisher: PrincipalId,
    pub reference: RefName,
    pub base: GitOid,
    pub candidate: GitOid,
    pub tree: GitOid,
    pub bundle_sha256: [u8; 32],
    pub check_receipt_sha256: [u8; 32],
    dispatch_before: u64,
    sha256: [u8; 32],
}

impl Spec {
    pub fn parse(
        bytes: &[u8],
        expected: &[u8; 32],
        format: GitHashAlgorithm,
    ) -> Result<Self, String> {
        if bytes.len() > MAX_SPEC_BYTES || sha256_digest(bytes) != *expected {
            return Err("publication spec differs from its independently retained SHA-256".into());
        }
        let value = json::parse_with(
            bytes,
            json::Limits {
                input: MAX_SPEC_BYTES,
                depth: 2,
                nodes: 64,
                items: 16,
                string: 2048,
            },
        )
        .map_err(str::to_owned)?;
        let fields = value.object().ok_or("publication spec must be an object")?;
        let names = [
            "schema",
            "publisher",
            "source_ref_hex",
            "expected_base",
            "candidate_commit",
            "candidate_tree",
            "bundle_sha256",
            "check_receipt_sha256",
            "dispatch_before_unix_nanos",
            "idempotency_nonce",
        ];
        if fields.len() != names.len() || names.iter().any(|name| !fields.contains_key(*name)) {
            return Err("publication spec has unknown or missing fields".into());
        }
        let string = |name: &str| -> Result<&str, String> {
            fields
                .get(name)
                .and_then(Value::text)
                .ok_or_else(|| format!("publication spec {name} must be text"))
        };
        if string("schema")? != "native-task-publication-v1" {
            return Err("unsupported publication spec schema".into());
        }
        let publisher = string("publisher")?;
        exact_hex(publisher, 16, 16)?;
        let publisher = PrincipalId::from_hex(publisher).map_err(|error| error.to_string())?;
        let reference = exact_hex(string("source_ref_hex")?, 1, 1024)?;
        let reference = RefName::try_new(&reference).map_err(|error| error.to_string())?;
        if !reference.as_bytes().starts_with(b"refs/heads/") {
            return Err("task publication requires one exact fully qualified branch ref".into());
        }
        let oid = |name: &str| -> Result<GitOid, String> {
            let value = string(name)?;
            exact_hex(value, format.digest_len(), format.digest_len())?;
            let id = GitOid::from_hex(format, value).map_err(|error| error.to_string())?;
            if id.is_zero() {
                return Err("publication object IDs must be nonzero".into());
            }
            Ok(id)
        };
        let base = oid("expected_base")?;
        let candidate = oid("candidate_commit")?;
        let tree = oid("candidate_tree")?;
        if base == candidate {
            return Err("publication base and candidate must be distinct".into());
        }
        let bundle_sha256 = root(string("bundle_sha256")?)?;
        let check_receipt_sha256 = root(string("check_receipt_sha256")?)?;
        if root(string("idempotency_nonce")?)? == [0; 32] {
            return Err(
                "publication requires an independently selected nonzero idempotency nonce".into(),
            );
        }
        let dispatch_before = fields
            .get("dispatch_before_unix_nanos")
            .and_then(Value::unsigned)
            .filter(|value| *value > 0)
            .ok_or("publication dispatch cutoff must be a nonzero integer")?;
        Ok(Self {
            publisher,
            reference,
            base,
            candidate,
            tree,
            bundle_sha256,
            check_receipt_sha256,
            dispatch_before,
            sha256: *expected,
        })
    }

    /// The cutoff gates only a new dispatch. An original canonical decision remains
    /// recoverable afterward without authorizing new work or a different key.
    #[cfg(any(target_os = "linux", test))]
    pub fn authorize_now(&self, clock: &Clock) -> Result<(), String> {
        if clock.now().value() >= self.dispatch_before {
            Err("independent publication dispatch cutoff has passed".into())
        } else {
            Ok(())
        }
    }

    pub const fn dispatch_before(&self) -> u64 {
        self.dispatch_before
    }

    pub fn idempotency_key(
        &self,
        options: &Options,
        approval: &[u8; 32],
    ) -> Result<[u8; 32], String> {
        if *approval == [0; 32] {
            return Err(
                "publication approval root must be independently supplied and nonzero".into(),
            );
        }
        let mut bytes = b"frankengit/native-task-publication/v1\0".to_vec();
        bytes.extend_from_slice(options.tenant.as_bytes());
        bytes.extend_from_slice(options.repository.as_bytes());
        bytes.extend_from_slice(options.incarnation.as_bytes());
        bytes.extend_from_slice(options.sponsor.as_bytes());
        // The exact file hash already binds publisher, raw reference bytes, all
        // candidate/check pins, dispatch cutoff and independent retry nonce.
        bytes.extend_from_slice(&self.sha256);
        bytes.extend_from_slice(approval);
        Ok(sha256_digest(&bytes))
    }

    #[cfg(target_os = "linux")]
    pub fn bind(&self, checked: &super::super::checks::RetainedCheck<'_>) -> Result<(), String> {
        let candidate = checked.candidate();
        self.bind_selected(
            candidate.spec.reference.as_bytes(),
            candidate.spec.expected,
            candidate.candidate,
            candidate.tree,
            sha256_digest(candidate.bundle),
            checked.receipt_sha256(),
            checked.succeeded(),
            checked.requires_containment(),
        )
    }

    #[cfg(any(target_os = "linux", test))]
    fn bind_selected(
        &self,
        reference: &[u8],
        base: GitOid,
        candidate: GitOid,
        tree: GitOid,
        bundle: [u8; 32],
        check_receipt: [u8; 32],
        succeeded: bool,
        containment: bool,
    ) -> Result<(), String> {
        if self.reference.as_bytes() != reference
            || self.base != base
            || self.candidate != candidate
            || self.tree != tree
            || self.bundle_sha256 != bundle
            || self.check_receipt_sha256 != check_receipt
        {
            return Err("publication spec differs from exact checked candidate provenance".into());
        }
        if !succeeded || containment {
            return Err(
                "publication requires a verified successful check with completed cleanup".into(),
            );
        }
        Ok(())
    }
}

fn root(value: &str) -> Result<[u8; 32], String> {
    exact_hex(value, 32, 32)?
        .try_into()
        .map_err(|_| "publication root has wrong width".into())
}

fn exact_hex(value: &str, minimum: usize, maximum: usize) -> Result<Vec<u8>, String> {
    if value.len() < minimum * 2
        || value.len() > maximum * 2
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(
            "publication identities require bounded canonical lowercase hexadecimal".into(),
        );
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |byte| {
                if byte <= b'9' {
                    byte - b'0'
                } else {
                    byte - b'a' + 10
                }
            };
            Ok(digit(pair[0]) * 16 + digit(pair[1]))
        })
        .collect()
}

#[cfg(test)]
#[path = "spec_tests.rs"]
mod tests;
