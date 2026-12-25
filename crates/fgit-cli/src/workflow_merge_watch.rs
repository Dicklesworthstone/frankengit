//! Explicit operator policy for automatically preparing a PR's CI candidate.
//! Shared by the foreground watcher and the HTTP-owned controller; parsing
//! neither reads ambient Git identity nor grants a network request authority.

use std::collections::BTreeMap;

use fgit_forge::preparation::rebase::{EmptyCommitPolicy, RebaseCommitter};
use fgit_forge::preparation::replay::ReplayProfile;
use fgit_forge::preparation::{MergeCommitStyle, MergeMetadata, MergeProfile};
use fgit_types::{GitHashAlgorithm, GitOid, PrincipalId, RefName};

#[cfg(test)]
mod rebase_tests;

#[derive(Clone, Debug)]
pub struct Options {
    pub(crate) reference: RefName,
    pub(crate) principal: PrincipalId,
    preparation: Preparation,
}

#[derive(Clone, Debug)]
enum Preparation {
    Merge {
        metadata: MergeMetadata,
        profile: MergeProfile,
        style: MergeCommitStyle,
    },
    Rebase {
        upstream: GitOid,
        committer: RebaseCommitter,
        profile: ReplayProfile,
        empty_policy: EmptyCommitPolicy,
    },
}

pub fn is_option(name: &str) -> bool {
    matches!(
        name,
        "--merge-candidate-ref"
            | "--merge-candidate-ref-hex"
            | "--merge-principal"
            | "--merge-author"
            | "--merge-committer"
            | "--merge-timestamp"
            | "--merge-message"
            | "--merge-profile"
            | "--merge-method"
            | "--merge-upstream"
            | "--merge-empty"
    )
}

pub fn server_option(name: &str) -> Option<&'static str> {
    Some(match name {
        "--workflow-merge-candidate-ref" | "--workflow-merge-candidate-ref-prefix" => {
            "--merge-candidate-ref"
        }
        "--workflow-merge-candidate-ref-hex" | "--workflow-merge-candidate-ref-prefix-hex" => {
            "--merge-candidate-ref-hex"
        }
        "--workflow-merge-principal" => "--merge-principal",
        "--workflow-merge-author" => "--merge-author",
        "--workflow-merge-committer" => "--merge-committer",
        "--workflow-merge-timestamp" => "--merge-timestamp",
        "--workflow-merge-message" => "--merge-message",
        "--workflow-merge-profile" => "--merge-profile",
        "--workflow-merge-method" => "--merge-method",
        "--workflow-merge-upstream" => "--merge-upstream",
        "--workflow-merge-empty" => "--merge-empty",
        _ => return None,
    })
}

/// The map contains only normalized merge option names. Both callers consume
/// each option and its value together before calling this pure parser.
pub fn parse(fields: &BTreeMap<&str, &str>) -> Result<Option<Options>, String> {
    if fields.is_empty() {
        return Ok(None);
    }
    if fields.keys().any(|name| !is_option(name)) {
        return Err("unknown merge-candidate watch option".into());
    }
    let required = |name: &str| {
        fields
            .get(name)
            .copied()
            .ok_or_else(|| format!("merge-candidate watch requires {name}"))
    };
    let bytes = match (
        fields.get("--merge-candidate-ref"),
        fields.get("--merge-candidate-ref-hex"),
    ) {
        (Some(reference), None) => reference.as_bytes().to_vec(),
        (None, Some(encoded)) => decode_ref(encoded)?,
        _ => {
            return Err(
                "supply exactly one of --merge-candidate-ref and --merge-candidate-ref-hex".into(),
            );
        }
    };
    if !bytes.starts_with(b"refs/heads/") || bytes.len() > 1024 {
        return Err(
            "merge candidate requires a full branch reference of at most 1024 bytes".into(),
        );
    }
    let reference = RefName::try_new(&bytes).map_err(|_| "invalid merge candidate reference")?;
    let principal = PrincipalId::from_hex(required("--merge-principal")?)
        .map_err(|_| "invalid merge publication principal")?;
    let timestamp = required("--merge-timestamp")?;
    if timestamp.is_empty()
        || timestamp.starts_with('0')
        || !timestamp.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("--merge-timestamp requires a canonical positive Unix timestamp".into());
    }
    let timestamp = timestamp
        .parse()
        .map_err(|_| "--merge-timestamp is out of range")?;
    let preparation = if fields.get("--merge-method") == Some(&"rebase") {
        if fields.contains_key("--merge-author") || fields.contains_key("--merge-message") {
            return Err("rebase preserves original authors and messages; omit --merge-author and --merge-message".into());
        }
        let committer = RebaseCommitter {
            identity: required("--merge-committer")?.to_owned(),
            timestamp,
        };
        committer
            .validate()
            .map_err(|_| "invalid explicit rebase committer or timestamp")?;
        let encoded = required("--merge-upstream")?;
        let format = match encoded.len() {
            40 => GitHashAlgorithm::Sha1,
            64 => GitHashAlgorithm::Sha256,
            _ => return Err("--merge-upstream requires a full native object ID".into()),
        };
        let upstream = GitOid::from_hex(format, encoded)
            .map_err(|_| "--merge-upstream requires a full native object ID")?;
        if upstream.is_zero() || upstream.to_string() != encoded {
            return Err("--merge-upstream requires a nonzero lowercase native object ID".into());
        }
        let profile =
            match fields
                .get("--merge-profile")
                .copied()
                .unwrap_or("builtin-attributes-v1")
            {
                "path" => ReplayProfile::PathMergeV1,
                "builtin-attributes-v1" => ReplayProfile::BuiltinAttributesV1,
                "exact-renames" => ReplayProfile::ExactRenamesV1,
                _ => return Err(
                    "rebase --merge-profile must be builtin-attributes-v1, path or exact-renames"
                        .into(),
                ),
            };
        let empty_policy = match required("--merge-empty")? {
            "stop" => EmptyCommitPolicy::Stop,
            "drop" => EmptyCommitPolicy::Drop,
            "keep" => EmptyCommitPolicy::Keep,
            _ => return Err("--merge-empty must be stop, drop or keep".into()),
        };
        Preparation::Rebase {
            upstream,
            committer,
            profile,
            empty_policy,
        }
    } else {
        if fields.contains_key("--merge-upstream") || fields.contains_key("--merge-empty") {
            return Err("--merge-upstream and --merge-empty require --merge-method rebase".into());
        }
        let metadata = MergeMetadata {
            author: required("--merge-author")?.to_owned(),
            committer: required("--merge-committer")?.to_owned(),
            timestamp,
            message: required("--merge-message")?.as_bytes().to_vec(),
        };
        metadata
            .validate()
            .map_err(|_| "invalid explicit merge author, committer, timestamp or message")?;
        let profile = match fields
            .get("--merge-profile")
            .copied()
            .unwrap_or("builtin-attributes-v1")
        {
            "path" => MergeProfile::PathMergeV1,
            "exact-renames" => MergeProfile::ExactRenamesV1,
            "similarity-renames-v1" => MergeProfile::SimilarityRenamesV1,
            "builtin-attributes-v1" => MergeProfile::BuiltinAttributesV1,
            "builtin-attributes-compact-v2" => MergeProfile::BuiltinAttributesCompactV2,
            "recursive-path-merge-v1" => MergeProfile::RecursivePathMergeV1,
            "compact-path-merge-v1" => MergeProfile::CompactPathMergeV1,
            _ => {
                return Err(
                "--merge-profile must be path, exact-renames, similarity-renames-v1, builtin-attributes-v1, builtin-attributes-compact-v2, recursive-path-merge-v1 or compact-path-merge-v1".into(),
            );
            }
        };
        let style = match fields
            .get("--merge-method")
            .copied()
            .unwrap_or("merge-commit")
        {
            "merge-commit" => MergeCommitStyle::TwoParent,
            "squash" => MergeCommitStyle::Squash,
            _ => return Err("--merge-method must be merge-commit, squash or rebase".into()),
        };
        Preparation::Merge {
            metadata,
            profile,
            style,
        }
    };
    Ok(Some(Options {
        reference,
        principal,
        preparation,
    }))
}

fn decode_ref(value: &str) -> Result<Vec<u8>, String> {
    if value.is_empty()
        || value.len() > 2048
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("merge candidate ref hex must be bounded lowercase complete bytes".into());
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|_| "invalid ref hex")?;
            u8::from_str_radix(text, 16).map_err(|_| "invalid ref hex".to_owned())
        })
        .collect()
}

impl Options {
    pub(crate) const fn is_rebase(&self) -> bool {
        matches!(self.preparation, Preparation::Rebase { .. })
    }

    pub(crate) fn validate_format(&self, format: GitHashAlgorithm) -> Result<(), String> {
        if let Preparation::Rebase { upstream, .. } = &self.preparation
            && upstream.algorithm() != format
        {
            return Err(
                "rebase upstream must use the watched repository's native hash format".into(),
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) const fn metadata(&self) -> Option<&MergeMetadata> {
        match &self.preparation {
            Preparation::Merge { metadata, .. } => Some(metadata),
            Preparation::Rebase { .. } => None,
        }
    }

    #[cfg(test)]
    pub(crate) const fn style(&self) -> Option<MergeCommitStyle> {
        match &self.preparation {
            Preparation::Merge { style, .. } => Some(*style),
            Preparation::Rebase { .. } => None,
        }
    }

    #[cfg(test)]
    pub(crate) const fn profile(&self) -> MergeProfile {
        match &self.preparation {
            Preparation::Merge { profile, .. } => *profile,
            Preparation::Rebase {
                profile: ReplayProfile::BuiltinAttributesV1,
                ..
            } => MergeProfile::BuiltinAttributesV1,
            Preparation::Rebase {
                profile: ReplayProfile::PathMergeV1,
                ..
            } => MergeProfile::PathMergeV1,
            Preparation::Rebase {
                profile: ReplayProfile::ExactRenamesV1,
                ..
            } => MergeProfile::ExactRenamesV1,
        }
    }

    pub(crate) fn validate_queue_selection(
        &self,
        target: &RefName,
        incarnation_pinned: bool,
    ) -> Result<(), String> {
        if !incarnation_pinned {
            return Err("queue candidate publication requires --expected-incarnation".into());
        }
        if self.reference == *target {
            return Err("merge candidate ref must differ from the watched queue target ref".into());
        }
        Ok(())
    }

    pub(crate) fn validate_selection(
        &self,
        source: &RefName,
        pull_request: Option<u64>,
        incarnation_pinned: bool,
    ) -> Result<(), String> {
        if self.is_rebase() {
            return Err(
                "rebase candidate watching requires an exact --merge-queue selection".into(),
            );
        }
        if pull_request.is_none() {
            return Err("merge-candidate watch requires a native --pull-request selection".into());
        }
        if !incarnation_pinned {
            return Err("merge-candidate publication requires --expected-incarnation".into());
        }
        if self.reference == *source {
            return Err("merge candidate ref must differ from the watched PR source ref".into());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn node_config(
        &self,
    ) -> Result<fgit_node::workflow_watch::PullRequestMergeWatchConfig, String> {
        match &self.preparation {
            Preparation::Merge {
                metadata,
                profile,
                style,
            } => fgit_node::workflow_watch::PullRequestMergeWatchConfig::try_new(
                self.reference.clone(),
                self.principal,
                metadata.clone(),
                *profile,
                *style,
            ),
            Preparation::Rebase {
                upstream,
                committer,
                profile,
                empty_policy,
            } => fgit_node::workflow_watch::PullRequestMergeWatchConfig::try_new_rebase(
                self.reference.clone(),
                self.principal,
                *upstream,
                committer.clone(),
                *profile,
                *empty_policy,
            ),
        }
        .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields() -> BTreeMap<&'static str, &'static str> {
        BTreeMap::from([
            ("--merge-candidate-ref", "refs/heads/ci/pr-1"),
            ("--merge-principal", "33333333333333333333333333333333"),
            ("--merge-author", "CI <ci@example.test>"),
            ("--merge-committer", "CI <ci@example.test>"),
            ("--merge-timestamp", "1700000000"),
            ("--merge-message", "Test the exact candidate\n"),
        ])
    }

    #[test]
    fn identity_is_explicit_and_preserves_exact_message_and_method() {
        let parsed = parse(&fields()).unwrap().unwrap();
        assert_eq!(
            parsed.metadata().unwrap().message,
            b"Test the exact candidate\n"
        );
        assert_eq!(parsed.metadata().unwrap().timestamp, 1_700_000_000);
        assert_eq!(parsed.profile(), MergeProfile::BuiltinAttributesV1);
        assert_eq!(parsed.style().unwrap(), MergeCommitStyle::TwoParent);
        let mut selected = fields();
        selected.insert("--merge-profile", "exact-renames");
        selected.insert("--merge-method", "squash");
        let parsed = parse(&selected).unwrap().unwrap();
        assert_eq!(parsed.profile(), MergeProfile::ExactRenamesV1);
        assert_eq!(parsed.style().unwrap(), MergeCommitStyle::Squash);
        selected.insert("--merge-message", "--merge-method");
        assert_eq!(
            parse(&selected)
                .unwrap()
                .unwrap()
                .metadata()
                .unwrap()
                .message,
            b"--merge-method"
        );
    }

    #[test]
    fn builtin_attributes_selection_preserves_explicit_watch_policy() {
        let baseline = parse(&fields()).unwrap().unwrap();
        let mut selected = fields();
        selected.insert("--merge-profile", "builtin-attributes-v1");
        let parsed = parse(&selected).unwrap().unwrap();
        assert_eq!(parsed.profile(), MergeProfile::BuiltinAttributesV1);
        assert_eq!(parsed.reference, baseline.reference);
        assert_eq!(parsed.principal, baseline.principal);
        assert_eq!(parsed.metadata().unwrap(), baseline.metadata().unwrap());
        assert_eq!(parsed.style().unwrap(), baseline.style().unwrap());
        #[cfg(target_os = "linux")]
        assert_eq!(parsed.node_config().unwrap().profile(), parsed.profile());
    }

    #[test]
    fn opt_in_profiles_reach_native_watch_without_changing_custody_or_metadata() {
        let baseline = parse(&fields()).unwrap().unwrap();
        for (name, profile) in [
            (
                "builtin-attributes-compact-v2",
                MergeProfile::BuiltinAttributesCompactV2,
            ),
            (
                "recursive-path-merge-v1",
                MergeProfile::RecursivePathMergeV1,
            ),
            ("compact-path-merge-v1", MergeProfile::CompactPathMergeV1),
        ] {
            let mut selected = fields();
            selected.insert("--merge-profile", name);
            let parsed = parse(&selected).unwrap().unwrap();
            assert_eq!(parsed.profile(), profile);
            assert_eq!(parsed.reference, baseline.reference);
            assert_eq!(parsed.principal, baseline.principal);
            assert_eq!(parsed.metadata().unwrap(), baseline.metadata().unwrap());
            assert_eq!(parsed.style().unwrap(), baseline.style().unwrap());
            #[cfg(target_os = "linux")]
            assert_eq!(parsed.node_config().unwrap().profile(), parsed.profile());
        }
    }

    #[test]
    fn partial_or_invalid_authority_and_identity_never_gain_defaults() {
        assert!(parse(&BTreeMap::new()).unwrap().is_none());
        for key in fields().keys() {
            let mut missing = fields();
            missing.remove(key);
            assert!(parse(&missing).is_err(), "{key}");
        }
        for (key, value) in [
            ("--merge-candidate-ref", "refs/tags/ci"),
            ("--merge-candidate-ref", "refs/heads/../ci"),
            ("--merge-principal", "not-a-principal"),
            ("--merge-author", "CI"),
            ("--merge-committer", "CI <ci@example.test>\n"),
            ("--merge-timestamp", "0"),
            ("--merge-timestamp", "01700000000"),
            ("--merge-timestamp", "9223372036854775808"),
            ("--merge-timestamp", "1.5"),
            ("--merge-message", ""),
            ("--merge-message", "bad\0message"),
            ("--merge-method", "rebase"),
            ("--merge-profile", "guess"),
        ] {
            let mut bad = fields();
            bad.insert(key, value);
            assert!(parse(&bad).is_err(), "{key}={value:?}");
        }
    }

    #[test]
    fn byte_ref_is_exact_and_exclusive_with_text() {
        let mut selected = fields();
        selected.remove("--merge-candidate-ref");
        selected.insert(
            "--merge-candidate-ref-hex",
            "726566732f68656164732f63692fff",
        );
        assert_eq!(
            parse(&selected).unwrap().unwrap().reference.as_bytes(),
            b"refs/heads/ci/\xff"
        );
        selected.insert("--merge-candidate-ref", "refs/heads/ci/pr-1");
        assert!(parse(&selected).is_err());
        selected.remove("--merge-candidate-ref");
        for value in ["", "a", "726566732F", "zz"] {
            selected.insert("--merge-candidate-ref-hex", value);
            assert!(parse(&selected).is_err());
        }
    }

    #[test]
    fn publication_requires_native_pr_incarnation_and_separate_branch() {
        let parsed = parse(&fields()).unwrap().unwrap();
        let source = RefName::try_new(b"refs/heads/topic").unwrap();
        assert!(parsed.validate_selection(&source, Some(1), true).is_ok());
        assert!(parsed.validate_selection(&source, None, true).is_err());
        assert!(parsed.validate_selection(&source, Some(1), false).is_err());
        assert!(
            parsed
                .validate_selection(&parsed.reference, Some(1), true)
                .is_err()
        );
    }
}
