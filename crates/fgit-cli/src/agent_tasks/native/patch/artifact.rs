//! Retained native bundle plus exact host receipt. Decoding is never authority.
use super::spec::Spec;
use crate::agent_tasks::hex;
use fgit_agent::native_tasks::NativeTaskClaimRequest;
use fgit_crypto::sha256_digest;
use fgit_schema::json::{self, Value, number, object, text};
use fgit_types::{GitHashAlgorithm, GitOid, RepositoryCommitId};

pub(super) const MAX_RECEIPT_BYTES: usize = 64 * 1024;
pub(super) const MAX_BUNDLE_BYTES: usize = 128 * 1024 * 1024;
pub(super) const MAX_ARTIFACT_BYTES: usize = 20 + MAX_BUNDLE_BYTES + MAX_RECEIPT_BYTES;

/// Facts borrowed from the actual native candidate owner. This codec creates
/// no verified candidate type and grants no publication authority.
pub(super) struct CandidateFacts<'a> {
    pub source_commit: GitOid,
    pub source_rcr: RepositoryCommitId,
    pub candidate_commit: GitOid,
    pub root_tree: GitOid,
    pub bundle: &'a [u8],
    pub commit_body: &'a [u8],
    pub object_count: usize,
    pub paths: Vec<&'a [u8]>,
}

pub(super) fn receipt(
    original: &NativeTaskClaimRequest,
    spec: &Spec,
    input: [u8; 32],
    patch: &[u8],
    candidate: CandidateFacts<'_>,
) -> Result<Vec<u8>, String> {
    object([
        ("profile", text("native-task-candidate-v1")),
        ("request_id", text(hex(&original.request_id()))),
        ("run_commitment", text(hex(&original.expected_run()))),
        ("input_commitment", text(hex(&input))),
        (
            "reference",
            text(
                std::str::from_utf8(spec.reference.as_bytes())
                    .map_err(|error| error.to_string())?,
            ),
        ),
        ("source_commit", text(candidate.source_commit.to_string())),
        ("source_rcr", text(candidate.source_rcr.to_string())),
        (
            "candidate_commit",
            text(candidate.candidate_commit.to_string()),
        ),
        ("root_tree", text(candidate.root_tree.to_string())),
        ("patch_sha256", text(hex(&sha256_digest(patch)))),
        ("patch_bytes", number(patch.len() as u64)),
        ("bundle_sha256", text(hex(&sha256_digest(candidate.bundle)))),
        (
            "commit_body_sha256",
            text(hex(&sha256_digest(candidate.commit_body))),
        ),
        ("bundle_bytes", number(candidate.bundle.len() as u64)),
        ("object_count", number(candidate.object_count as u64)),
        (
            "paths",
            Value::Array(candidate.paths.iter().map(|path| text(hex(path))).collect()),
        ),
        ("checks_executed", Value::Bool(false)),
        ("repository_published", Value::Bool(false)),
    ])
    .encode(MAX_RECEIPT_BYTES)
    .map(String::into_bytes)
    .map_err(str::to_owned)
}

pub(super) fn encode(bundle: &[u8], receipt: &[u8]) -> Result<Vec<u8>, String> {
    if bundle.is_empty()
        || bundle.len() > MAX_BUNDLE_BYTES
        || receipt.is_empty()
        || receipt.len() > MAX_RECEIPT_BYTES
    {
        return Err("candidate artifact exceeds the native profile".into());
    }
    let mut bytes = Vec::with_capacity(20 + bundle.len() + receipt.len());
    bytes.extend_from_slice(b"FGTPCH01");
    bytes.extend_from_slice(&(bundle.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&(receipt.len() as u32).to_be_bytes());
    bytes.extend_from_slice(bundle);
    bytes.extend_from_slice(receipt);
    Ok(bytes)
}

pub(super) struct Archive<'a> {
    pub bundle: &'a [u8],
    pub receipt: &'a [u8],
    pub candidate: GitOid,
    pub tree: GitOid,
}

pub(super) fn decode<'a>(
    bytes: &'a [u8],
    original: &NativeTaskClaimRequest,
    spec: &Spec,
    expected_input: [u8; 32],
    format: GitHashAlgorithm,
) -> Result<Archive<'a>, String> {
    if bytes.len() < 20 || bytes.len() > MAX_ARTIFACT_BYTES || &bytes[..8] != b"FGTPCH01" {
        return Err("invalid native task candidate artifact".into());
    }
    let bundle_len = usize::try_from(u64::from_be_bytes(
        bytes[8..16].try_into().map_err(|_| "artifact length")?,
    ))
    .map_err(|_| "artifact length")?;
    let receipt_len =
        u32::from_be_bytes(bytes[16..20].try_into().map_err(|_| "artifact length")?) as usize;
    if bundle_len == 0
        || bundle_len > MAX_BUNDLE_BYTES
        || receipt_len == 0
        || receipt_len > MAX_RECEIPT_BYTES
        || 20usize
            .checked_add(bundle_len)
            .and_then(|length| length.checked_add(receipt_len))
            != Some(bytes.len())
    {
        return Err("truncated, trailing, or excessive candidate artifact".into());
    }
    let bundle = &bytes[20..20 + bundle_len];
    let receipt = &bytes[20 + bundle_len..];
    let body = json::parse_with(
        receipt,
        json::Limits {
            input: MAX_RECEIPT_BYTES,
            depth: 3,
            nodes: 200,
            items: 128,
            string: 8192,
        },
    )
    .map_err(str::to_owned)?;
    let fields = body.object().ok_or("candidate receipt must be an object")?;
    let value = |name: &str| -> Result<&str, String> {
        fields
            .get(name)
            .and_then(Value::text)
            .ok_or_else(|| format!("missing candidate field: {name}"))
    };
    if fields.len() != 18
        || value("profile")? != "native-task-candidate-v1"
        || value("request_id")? != hex(&original.request_id())
        || value("run_commitment")? != hex(&original.expected_run())
        || value("input_commitment")? != hex(&expected_input)
        || value("reference")?.as_bytes() != spec.reference.as_bytes()
        || value("source_commit")? != spec.expected.to_string()
        || value("bundle_sha256")? != hex(&sha256_digest(bundle))
        || fields.get("bundle_bytes").and_then(Value::unsigned) != Some(bundle_len as u64)
        || fields.get("checks_executed") != Some(&Value::Bool(false))
        || fields.get("repository_published") != Some(&Value::Bool(false))
    {
        return Err("candidate artifact does not match its original request and input".into());
    }
    let patch_bytes = fields
        .get("patch_bytes")
        .and_then(Value::unsigned)
        .filter(|count| *count > 0 && *count <= super::spec::MAX_PATCH_BYTES as u64)
        .ok_or("invalid retained patch length")?;
    let patch_sha256 = super::super::options::commitment(value("patch_sha256")?)?;
    if spec.commitment_with_patch_identity(original, patch_bytes, patch_sha256) != expected_input {
        return Err("retained patch spec does not match independently pinned input".into());
    }
    let candidate =
        GitOid::from_hex(format, value("candidate_commit")?).map_err(|error| error.to_string())?;
    let tree = GitOid::from_hex(format, value("root_tree")?).map_err(|error| error.to_string())?;
    if candidate.is_zero() || tree.is_zero() || candidate == spec.expected {
        return Err("retained candidate identities are invalid".into());
    }
    Ok(Archive {
        bundle,
        receipt,
        candidate,
        tree,
    })
}
