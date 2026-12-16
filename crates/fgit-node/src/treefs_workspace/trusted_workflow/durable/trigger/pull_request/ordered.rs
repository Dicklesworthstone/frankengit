//! Original settled source batches survive changes to current PR metadata.
//! These private records only suppress already owned work. Canonical history
//! must independently contain the same batch and native commit before any
//! record can stop the backward walk; current visibility/reachability still
//! decides whether the next pending source may execute.
use super::{
    GitOid, OneNode, Path, RefName, RepositoryDecisionBatchId, TrustedWorkflowFailure, hex,
    invalid, reporting, source_event_id,
};
use fgit_schema::json::{self, Object, Value};
use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes};
use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt;

pub(in super::super) struct SettledSources {
    sources: BTreeSet<(RepositoryDecisionBatchId, GitOid)>,
    metadata_left: usize,
}

impl Default for SettledSources {
    fn default() -> Self {
        Self {
            sources: BTreeSet::new(),
            metadata_left: 8 * 1024 * 1024,
        }
    }
}

impl SettledSources {
    /// The caller first verifies/reconstructs the original settlement while
    /// holding the same exclusive watch owner. A renamed event, altered source,
    /// or borrowed PR identity cannot advance the authenticated source cursor.
    pub(in super::super) fn insert(
        &mut self,
        node: &OneNode,
        reference: &RefName,
        number: u64,
        directory: &[u8],
        path: &Path,
        scope: &[u8; 32],
        key: &str,
    ) -> Result<(), TrustedWorkflowFailure> {
        let sources = reporting::Sources::read(path, scope, key)?;
        let bytes = reporting::read_private(
            &path.join("event.json"),
            (192 * 1024).min(self.metadata_left),
        )?;
        self.metadata_left = self
            .metadata_left
            .checked_sub(bytes.len())
            .ok_or_else(|| invalid("ordered PR settlement metadata limit exceeded"))?;
        let document = json::parse_with(
            &bytes,
            json::Limits {
                input: 192 * 1024,
                depth: 8,
                nodes: 256,
                items: 64,
                string: 8192,
            },
        )
        .map_err(|_| invalid("invalid ordered PR settlement metadata"))?;
        let event = object(&document)?;
        if !matches!(
            text(event, "profile")?,
            "latest-canonical-pull-request-head-v1" | "ordered-canonical-pull-request-head-v1"
        ) {
            return Err(invalid(
                "ordered PR settlement requires source-head custody",
            ));
        }
        for (field, expected) in [
            ("tenant_id", node.tenant_id().to_string()),
            ("repository_id", node.repository_id().to_string()),
            (
                "repository_incarnation",
                node.repository_incarnation_id().to_string(),
            ),
            ("ref_hex", hex(reference.as_bytes())),
            ("workflow_directory_hex", hex(directory)),
            ("custody_directory_hex", hex(path.as_os_str().as_bytes())),
            ("event_id", key.to_owned()),
            ("dispatch_id", key[..32].to_owned()),
            ("commit", sources.commit.to_string()),
        ] {
            if text(event, field)? != expected {
                return Err(invalid("ordered PR settlement binding differs"));
            }
        }
        if sources.commit.algorithm() != node.object_format() || sources.commit.is_zero() {
            return Err(invalid("ordered PR settlement native identity differs"));
        }
        let pull = object(
            event
                .get("pull_request")
                .ok_or_else(|| invalid("ordered PR settlement lacks its PR"))?,
        )?;
        if decimal(text(pull, "number")?)? != number
            || pull.get("synthetic_merge") != Some(&Value::Bool(false))
            || text(pull, "execution_profile")? != "source-head-only"
        {
            return Err(invalid("ordered PR settlement subject differs"));
        }
        let version = decimal(text(pull, "version")?)?;
        let target = RefName::try_new(&unhex(text(pull, "target_ref_hex")?, 4096)?)
            .map_err(|_| invalid("invalid ordered PR target reference"))?;
        if !target.as_bytes().starts_with(b"refs/heads/") {
            return Err(invalid("ordered PR settlement target is not a branch"));
        }
        let target_text = text(pull, "observed_target_commit")?;
        let target_commit = GitOid::from_hex(node.object_format(), target_text)
            .map_err(|_| invalid("invalid ordered PR target commit"))?;
        if target_commit.is_zero() || target_commit.to_string() != target_text {
            return Err(invalid("invalid ordered PR target commit"));
        }
        let batch = batch(text(event, "decision_batch")?)?;
        if hex(&source_event_id(
            scope,
            number,
            version,
            batch,
            &target,
            target_commit,
        )) != key
        {
            return Err(invalid("ordered PR settlement event identity differs"));
        }
        self.sources.insert((batch, sources.commit));
        Ok(())
    }

    pub(in super::super) fn contains(
        &self,
        batch: RepositoryDecisionBatchId,
        commit: GitOid,
    ) -> bool {
        self.sources.contains(&(batch, commit))
    }
}

fn object(value: &Value) -> Result<&Object, TrustedWorkflowFailure> {
    value
        .object()
        .ok_or_else(|| invalid("ordered PR settlement object missing"))
}

fn text<'a>(fields: &'a Object, name: &str) -> Result<&'a str, TrustedWorkflowFailure> {
    fields
        .get(name)
        .and_then(Value::text)
        .ok_or_else(|| invalid("ordered PR settlement field missing"))
}

fn decimal(value: &str) -> Result<u64, TrustedWorkflowFailure> {
    let number = value
        .parse::<u64>()
        .ok()
        .filter(|number| *number != 0 && number.to_string() == value)
        .ok_or_else(|| invalid("invalid ordered PR settlement number"))?;
    Ok(number)
}

fn unhex(value: &str, maximum: usize) -> Result<Vec<u8>, TrustedWorkflowFailure> {
    if value.is_empty() || value.len() > maximum * 2 || !value.len().is_multiple_of(2) {
        return Err(invalid("invalid ordered PR settlement hex width"));
    }
    let digit = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(invalid("invalid ordered PR settlement hex")),
    };
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect()
}

fn batch(value: &str) -> Result<RepositoryDecisionBatchId, TrustedWorkflowFailure> {
    let prefix = format!(
        "{}/{CANONICAL_CODEC_VERSION}/alg:",
        RepositoryDecisionBatchId::DOMAIN
    );
    let (algorithm, digest) = value
        .strip_prefix(&prefix)
        .and_then(|rest| rest.split_once('/'))
        .ok_or_else(|| invalid("invalid ordered PR decision batch"))?;
    let algorithm = u16::try_from(decimal(algorithm)?)
        .ok()
        .and_then(|algorithm| DigestAlgorithmId::try_new(algorithm).ok())
        .ok_or_else(|| invalid("invalid ordered PR decision algorithm"))?;
    let digest = DigestBytes::try_new(&unhex(digest, 64)?)
        .map_err(|_| invalid("invalid ordered PR decision digest"))?;
    let batch = RepositoryDecisionBatchId::from_digest(algorithm, CANONICAL_CODEC_VERSION, digest);
    if batch.to_string() != value {
        return Err(invalid("noncanonical ordered PR decision identity"));
    }
    Ok(batch)
}
