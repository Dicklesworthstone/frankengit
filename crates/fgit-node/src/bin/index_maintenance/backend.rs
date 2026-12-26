//! Closed maintenance profiles sharing one progress/ownership/drain protocol.
//! Index-specific authority and recovery stay in their native owners.
use super::{
    CANONICAL_CODEC_VERSION, GenerationActivation, GenerationAuthorityError, GenerationRecovery,
    GraphGenerationId, NodeRequestContext, NodeWorkspaceRefusal, OneNode, RefName, invalid, io,
};
#[cfg(test)]
use super::{OsString, State, generation, parse};
use fgit_forge::source_search::{SearchError, SearchLimits};
use fgit_forge::source_symbols::index as symbols;
use fgit_graph::GenerationReadLimits;
use fgit_graph::lexical::{IndexError, LexicalError, LexicalTokenProfile};
use fgit_node::source_retrieval::command_budget::{
    lexical_writer_diagnostic, symbol_writer_diagnostic,
};
use fgit_projection::ivm::{IvmError, TreeDiffPolicy};
use fgit_types::{GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId};

type SymbolFailure = symbols::AccessError<NodeWorkspaceRefusal, GenerationAuthorityError>;
const CONFIG_DIGEST_DOMAIN: &[u8] = b"frankengit-index-maintenance-config-v1\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexKind {
    Lexical,
    Symbols,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceTarget {
    pub source_head: RepositoryAuthorityHeadId,
    pub tip_commit: Option<GitOid>,
}

impl SourceTarget {
    pub fn head_digest(&self) -> io::Result<[u8; 32]> {
        head_digest(&self.source_head)
    }

    pub fn tip_bytes(&self) -> Option<Vec<u8>> {
        self.tip_commit.map(|oid| oid.as_bytes().to_vec())
    }
}

/// Evaluates `O(|changed subtrees|)` Git tree-diff Z-Set IVM telemetry and the
/// compiled A11 `IVM_MAINTENANCE_MATRIX` decision for an index maintenance pass.
pub fn evaluate_commit_ivm_telemetry(
    node: &OneNode,
    request: &NodeRequestContext,
    prev_commit: Option<GitOid>,
    next_commit: GitOid,
    total_prev_files: u64,
    is_strict_ancestor: bool,
) -> Result<fgit_node::TreeIvmRefreshOutcome, IvmError> {
    node.diff_commits_ivm(
        request,
        prev_commit,
        next_commit,
        total_prev_files,
        is_strict_ancestor,
        &TreeDiffPolicy::default(),
    )
}

fn emit_optional_ivm_telemetry(node: &OneNode, request: &NodeRequestContext, commit: GitOid) {
    let Some(path) = std::env::var_os("FGIT_IVM_TELEMETRY_NDJSON") else {
        return;
    };
    if let Ok(outcome) = evaluate_commit_ivm_telemetry(node, request, None, commit, 0, true) {
        use std::io::Write as _;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(file, "{}", outcome.telemetry.to_ndjson_line());
        }
    }
}

pub(super) fn head_digest(head: &RepositoryAuthorityHeadId) -> io::Result<[u8; 32]> {
    let id = head.as_internal_object_id();
    if id.algorithm().code_point() != 2 || id.codec_version() != CANONICAL_CODEC_VERSION {
        return Err(invalid("Unsupported authority head identity profile."));
    }
    let digest: [u8; 32] = id
        .digest()
        .as_bytes()
        .try_into()
        .map_err(|_| invalid("Unsupported authority head digest width."))?;
    if digest == [0; 32] {
        return Err(invalid("Zero authority head digest."));
    }
    Ok(digest)
}

/// Deterministic SHA-256 commitment over all indexing configuration inputs that
/// can alter admissibility or output for a fixed `(source_head, tip_commit)`.
/// Widening/changing `SearchLimits`, token profile, index kind, or hash format
/// changes this digest and immediately invalidates prior suppression watermarks.
#[must_use]
pub fn config_digest(
    kind: IndexKind,
    token_profile: Option<LexicalTokenProfile>,
    format: GitHashAlgorithm,
    limits: SearchLimits,
) -> [u8; 32] {
    let mut payload = Vec::with_capacity(128);
    payload.extend_from_slice(CONFIG_DIGEST_DOMAIN);
    payload.extend_from_slice(kind.name().as_bytes());
    payload.push(0);
    payload.extend_from_slice(
        token_profile
            .map_or("default", LexicalTokenProfile::as_str)
            .as_bytes(),
    );
    payload.push(0);
    payload.extend_from_slice(format.as_str().as_bytes());
    payload.push(0);
    for value in [
        limits.max_matches,
        limits.max_entries,
        limits.max_files,
        limits.max_depth,
        limits.max_file_bytes,
        limits.max_total_bytes,
    ] {
        payload.extend_from_slice(&(value as u64).to_be_bytes());
    }
    fgit_crypto::sha256_digest(&payload)
}

/// Single-row O(1) authenticated observation of ONLY the current
/// `RepositoryAuthorityHeadId` (zero immutable frame reads, zero ref-state or
/// configuration materialization). Because `RepositoryAuthorityHeadId` is a
/// SHA-256 commitment over the complete repository authority state at that
/// head, an unchanged head identity proves no ref tip or hidden-ref policy has
/// changed since the head was verified.
pub(super) async fn observe_authority_head_id(
    node: &OneNode,
    request: &NodeRequestContext,
) -> Result<RepositoryAuthorityHeadId, String> {
    let authenticated = node
        .authenticate_authority_head_in(request)
        .await
        .map_err(|error| error.to_string())?;
    let body = authenticated.body().map_err(|error| error.to_string())?;
    fgit_authority::authority_head_identity(&body).map_err(|error| error.to_string())
}

/// Cheap O(1) authenticated observation of the canonical authority head and
/// visible ref tip via the node's exact-head materializer cache. Performs zero
/// tree traversal, zero blob reads, and zero checkpoint writes.
pub(super) async fn observe_source_target(
    node: &OneNode,
    request: &NodeRequestContext,
    reference: &RefName,
) -> Result<SourceTarget, String> {
    let selected = node
        .materialize_admission_in(request)
        .await
        .map_err(|error| error.to_string())?;
    let source_head = selected.basis().id();
    let tip_commit = if selected.snapshot().hidden_refs.hides(reference.as_bytes()) {
        None
    } else {
        selected.snapshot().refs.get(reference).copied()
    };
    Ok(SourceTarget {
        source_head,
        tip_commit,
    })
}

pub struct Source {
    pub source_head: RepositoryAuthorityHeadId,
    pub commit: GitOid,
    pub coverage: fgit_node::source_retrieval::IndexCoverage,
    pub token_profile: Option<LexicalTokenProfile>,
}

#[derive(Debug)]
pub enum AttemptFailure {
    /// Deterministic for the exact `(source_head, tip_commit, config_digest)` tuple.
    /// Re-traversing the identical snapshot under identical config cannot succeed.
    PermanentForSource {
        source_head: RepositoryAuthorityHeadId,
        tip_commit: Option<GitOid>,
        config_digest: [u8; 32],
        refusal_class: &'static str,
        message: String,
    },
    /// Transient or ambiguous failure (I/O, timeout, lock contention, cancellation,
    /// snapshot movement, authority read failure). Retried with bounded backoff.
    Transient {
        refusal_class: &'static str,
        message: String,
    },
    Publication {
        candidate: GraphGenerationId,
        error: String,
        definite_race: bool,
    },
}

fn classify_search_error(cause: &SearchError) -> Result<&'static str, &'static str> {
    match cause {
        SearchError::Budget("index files" | "files") => Ok("budget_index_files"),
        SearchError::Budget("index source bytes" | "source bytes" | "total bytes") => {
            Ok("budget_source_bytes")
        }
        SearchError::Budget("entries" | "tree entries" | "index entries") => Ok("budget_entries"),
        SearchError::Budget("depth" | "tree depth") => Ok("budget_tree_depth"),
        SearchError::Budget("file bytes") => Ok("budget_file_bytes"),
        SearchError::Budget(_) => Ok("budget_snapshot_limit"),
        SearchError::InvalidLimits => Ok("invalid_limits"),
        SearchError::InvalidObjectFormat => Ok("invalid_object_format"),
        SearchError::Capability(_) => Ok("capability_refused"),
        SearchError::Cancelled => Err("cancelled"),
        SearchError::Source(_) => Err("source_read"),
        SearchError::Base(_) => Err("base_read"),
        SearchError::InvalidQuery => Err("invalid_query"),
    }
}

fn classify_workspace_refusal(error: &NodeWorkspaceRefusal) -> Result<&'static str, &'static str> {
    match error {
        NodeWorkspaceRefusal::SourceSearch(cause) => classify_search_error(cause),
        NodeWorkspaceRefusal::RefUnavailable => Ok("ref_unavailable"),
        NodeWorkspaceRefusal::CommitRequired => Ok("commit_required"),
        NodeWorkspaceRefusal::ObjectFormatMismatch => Ok("object_format_mismatch"),
        NodeWorkspaceRefusal::RepositoryMismatch => Ok("repository_mismatch"),
        NodeWorkspaceRefusal::SourceIndex(index_err) => match index_err.as_ref() {
            IndexError::Lexical(LexicalError::Limit(_)) => Ok("budget_lexical_index"),
            IndexError::Lexical(LexicalError::Invalid("token profile mismatch")) => {
                Ok("token_profile_mismatch")
            }
            IndexError::Lexical(LexicalError::Cancelled) => Err("cancelled"),
            _ => Err("lexical_index_error"),
        },
        NodeWorkspaceRefusal::Cancelled { .. } => Err("cancelled"),
        NodeWorkspaceRefusal::Authority(_) => Err("authority_unavailable"),
        NodeWorkspaceRefusal::Cell(_) => Err("cell_refusal"),
        NodeWorkspaceRefusal::WorkspaceBusy => Err("workspace_busy"),
        NodeWorkspaceRefusal::WorkspaceCapacity => Err("workspace_capacity"),
        NodeWorkspaceRefusal::SourceBrowse(_) => Err("snapshot_moved_or_browse"),
        NodeWorkspaceRefusal::SourceIndexStale => Err("index_stale"),
        NodeWorkspaceRefusal::Object(_) => Err("object_read"),
        _ => Err("transient_workspace_refusal"),
    }
}

pub(super) fn classify_lexical_failure(
    error: NodeWorkspaceRefusal,
    target: Option<&SourceTarget>,
    cfg_digest: [u8; 32],
) -> AttemptFailure {
    if let NodeWorkspaceRefusal::SourceIndexPublication { candidate, error } = error {
        return AttemptFailure::Publication {
            candidate,
            definite_race: super::definite_race(&error),
            error: error.to_string(),
        };
    }
    let message = lexical_writer_diagnostic(&error);
    match classify_workspace_refusal(&error) {
        Ok(refusal_class) => match target {
            Some(target) => AttemptFailure::PermanentForSource {
                source_head: target.source_head,
                tip_commit: target.tip_commit,
                config_digest: cfg_digest,
                refusal_class,
                message,
            },
            None => AttemptFailure::Transient {
                refusal_class,
                message,
            },
        },
        Err(refusal_class) => AttemptFailure::Transient {
            refusal_class,
            message,
        },
    }
}

pub(super) fn classify_symbol_failure(
    error: SymbolFailure,
    target: Option<&SourceTarget>,
    cfg_digest: [u8; 32],
) -> AttemptFailure {
    if let SymbolFailure::Publication { candidate, cause } = error {
        let candidate = match GraphGenerationId::from_internal_object_id(candidate) {
            Ok(candidate) => candidate,
            // The worker refuses and retains an already armed row and
            // lock on this protocol violation; it never clears pending.
            Err(error) => {
                return AttemptFailure::Transient {
                    refusal_class: "invalid_publication_candidate",
                    message: format!("Invalid publication candidate: {error}; cause: {cause}"),
                };
            }
        };
        let definite_race = matches!(
            cause.as_ref(),
            SymbolFailure::Generation(
                GenerationAuthorityError::PredecessorMismatch { .. }
                    | GenerationAuthorityError::ConcurrentActivation
                    | GenerationAuthorityError::HeadAlreadyInitialized
            )
        );
        return AttemptFailure::Publication {
            candidate,
            definite_race,
            error: cause.to_string(),
        };
    }
    let message = symbol_writer_diagnostic(&error);
    let classification = match &error {
        SymbolFailure::Source(workspace_err) => classify_workspace_refusal(workspace_err),
        SymbolFailure::Index(symbols::Error::Source(search_err)) => {
            classify_search_error(search_err)
        }
        SymbolFailure::Index(symbols::Error::Limit("source bytes")) => Ok("budget_source_bytes"),
        SymbolFailure::Index(symbols::Error::Limit(_)) => Ok("budget_symbol_limit"),
        SymbolFailure::Index(symbols::Error::Cancelled) => Err("cancelled"),
        SymbolFailure::Index(_) => Err("symbol_index_error"),
        SymbolFailure::Stale => Err("symbol_stale"),
        SymbolFailure::Authority(_)
        | SymbolFailure::Generation(_)
        | SymbolFailure::Key(_)
        | SymbolFailure::Uninitialized
        | SymbolFailure::Missing(_)
        | SymbolFailure::Conflict(_) => Err("symbol_authority_or_store"),
        SymbolFailure::Publication { .. } => unreachable!("handled above"),
    };
    match classification {
        Ok(refusal_class) => match target {
            Some(target) => AttemptFailure::PermanentForSource {
                source_head: target.source_head,
                tip_commit: target.tip_commit,
                config_digest: cfg_digest,
                refusal_class,
                message,
            },
            None => AttemptFailure::Transient {
                refusal_class,
                message,
            },
        },
        Err(refusal_class) => AttemptFailure::Transient {
            refusal_class,
            message,
        },
    }
}

impl IndexKind {
    /// Stable name in progress output and metric labels.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lexical => "lexical",
            Self::Symbols => "symbols",
        }
    }
    pub(super) fn bind(self, namespace: String, required: Option<LexicalTokenProfile>) -> String {
        // Keep legacy progress bytes exact. Only a pinned lexical worker
        // adds a suffix so a restart cannot silently drop its requirement.
        match (self, required) {
            (Self::Lexical, None) => namespace,
            (Self::Lexical, Some(LexicalTokenProfile::AsciiWordV1)) => {
                format!("{namespace} ascii1")
            }
            (Self::Lexical, Some(LexicalTokenProfile::UnicodeWordV1)) => {
                format!("{namespace} unicode1")
            }
            (Self::Symbols, _) => format!("{namespace} symbols1"),
        }
    }
    pub(super) async fn recover(
        self,
        node: &OneNode,
        request: &NodeRequestContext,
        reference: &RefName,
        candidate: GraphGenerationId,
        minimum: Option<&GenerationActivation>,
    ) -> Result<GenerationRecovery, String> {
        // The worker hands its floor to every build, so the candidate follows it.
        let limits = GenerationReadLimits {
            stop_at_checkpoint: true,
            ..GenerationReadLimits::default()
        };
        match self {
            Self::Lexical => node
                .recover_source_index_local_in(request, reference, candidate, minimum, limits)
                .await
                .map_err(|e| e.to_string()),
            Self::Symbols => node
                .recover_source_symbol_index_local_in(
                    request, reference, candidate, minimum, limits,
                )
                .await
                .map_err(|e| e.to_string()),
        }
    }
    pub(super) async fn reconcile(
        self,
        node: &OneNode,
        request: &NodeRequestContext,
        reference: &RefName,
        target: Option<&SourceTarget>,
        minimum: Option<&GenerationActivation>,
        limits: SearchLimits,
        required_profile: Option<LexicalTokenProfile>,
        cfg_digest: [u8; 32],
        barrier: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<(Source, GenerationActivation), AttemptFailure> {
        let expected_head = target.map(|t| t.source_head);
        match self {
            Self::Lexical => node
                .reconcile_source_index_with_metadata_local_in(
                    request,
                    reference,
                    expected_head,
                    minimum,
                    limits,
                    Default::default(),
                    required_profile,
                    barrier,
                )
                .await
                .map(|(source, activation, coverage, token_profile)| {
                    emit_optional_ivm_telemetry(node, request, source.commit);
                    (
                        Source {
                            source_head: source.source_head,
                            commit: source.commit,
                            coverage,
                            token_profile: Some(token_profile),
                        },
                        activation,
                    )
                })
                .map_err(|error| classify_lexical_failure(error, target, cfg_digest)),
            Self::Symbols => Box::pin(node.reconcile_source_symbol_index_with_coverage_local_in(
                request,
                reference,
                expected_head,
                minimum,
                limits,
                Default::default(),
                barrier,
            ))
            .await
            .map(|(source, activation, coverage)| {
                emit_optional_ivm_telemetry(node, request, source.commit);
                (
                    Source {
                        source_head: source.head,
                        commit: source.commit,
                        coverage,
                        token_profile: None,
                    },
                    activation,
                )
            })
            .map_err(|error| classify_symbol_failure(error, target, cfg_digest)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_crypto::{IdentityDomain, internal_algorithm_id, internal_domain_tag};
    use fgit_types::{DigestBytes, InternalObjectId};

    fn sample_head(byte: u8) -> RepositoryAuthorityHeadId {
        RepositoryAuthorityHeadId::from_internal_object_id(InternalObjectId::new(
            internal_algorithm_id(IdentityDomain::RepositoryAuthorityHead),
            internal_domain_tag(IdentityDomain::RepositoryAuthorityHead),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[byte; 32]).unwrap(),
        ))
        .unwrap()
    }

    fn sample_target() -> SourceTarget {
        SourceTarget {
            source_head: sample_head(0x42),
            tip_commit: Some(
                GitOid::from_hex(
                    GitHashAlgorithm::Sha1,
                    "1111111111111111111111111111111111111111",
                )
                .unwrap(),
            ),
        }
    }

    #[test]
    fn only_whole_snapshot_limits_suggest_explicit_lexical_coverage() {
        let target = sample_target();
        let cfg = config_digest(
            IndexKind::Lexical,
            None,
            GitHashAlgorithm::Sha1,
            SearchLimits::default(),
        );
        let lexical = |cause| NodeWorkspaceRefusal::SourceSearch(Box::new(cause));
        let symbols = |cause| SymbolFailure::Index(symbols::Error::Source(cause));
        let limits = SearchLimits::default();
        for (failure, expected_class, expected, kind) in [
            (
                classify_lexical_failure(
                    lexical(SearchError::Budget("index files")),
                    Some(&target),
                    cfg,
                ),
                "budget_index_files",
                limits.max_files,
                "regular files",
            ),
            (
                classify_symbol_failure(symbols(SearchError::Budget("files")), Some(&target), cfg),
                "budget_index_files",
                limits.max_files,
                "regular files",
            ),
            (
                classify_lexical_failure(
                    lexical(SearchError::Budget("index source bytes")),
                    Some(&target),
                    cfg,
                ),
                "budget_source_bytes",
                limits.max_total_bytes,
                "source bytes",
            ),
            (
                classify_symbol_failure(
                    SymbolFailure::Index(symbols::Error::Limit("source bytes")),
                    Some(&target),
                    cfg,
                ),
                "budget_source_bytes",
                limits.max_total_bytes,
                "source bytes",
            ),
        ] {
            let AttemptFailure::PermanentForSource {
                source_head,
                tip_commit,
                config_digest: actual_cfg,
                refusal_class,
                message,
            } = failure
            else {
                panic!("expected PermanentForSource refusal")
            };
            assert_eq!(source_head, target.source_head);
            assert_eq!(tip_commit, target.tip_commit);
            assert_eq!(actual_cfg, cfg);
            assert_eq!(refusal_class, expected_class);
            assert!(message.contains(&format!("{expected} {kind}")), "{message}");
            assert!(message.contains("fg index scope build") && message.contains("lexical only"));
            assert!(!message.contains("--pack-max-blob-mib"));
        }

        // Cancelled is strictly Transient; per-file byte limit is PermanentForSource without scope advice.
        let cancelled = lexical(SearchError::Cancelled);
        let cancelled_msg = cancelled.to_string();
        assert!(matches!(
            classify_lexical_failure(cancelled, Some(&target), cfg),
            AttemptFailure::Transient {
                refusal_class: "cancelled",
                message
            } if message == cancelled_msg
        ));

        let file_bytes = lexical(SearchError::Budget("file bytes"));
        let file_bytes_msg = file_bytes.to_string();
        assert!(matches!(
            classify_lexical_failure(file_bytes, Some(&target), cfg),
            AttemptFailure::PermanentForSource {
                refusal_class: "budget_file_bytes",
                message,
                ..
            } if message == file_bytes_msg
        ));

        let index_bytes = SymbolFailure::Index(symbols::Error::Limit("index bytes"));
        let index_bytes_msg = index_bytes.to_string();
        assert!(matches!(
            classify_symbol_failure(index_bytes, Some(&target), cfg),
            AttemptFailure::PermanentForSource {
                refusal_class: "budget_symbol_limit",
                message,
                ..
            } if message == index_bytes_msg
        ));

        // Without an authenticated target, even deterministic refusals degrade to Transient (fail closed).
        assert!(matches!(
            classify_lexical_failure(lexical(SearchError::Budget("index files")), None, cfg),
            AttemptFailure::Transient {
                refusal_class: "budget_index_files",
                ..
            }
        ));
    }

    #[test]
    fn transient_vs_permanent_classification_covers_timeout_busy_and_snapshot_moved() {
        let target = sample_target();
        let cfg = config_digest(
            IndexKind::Lexical,
            None,
            GitHashAlgorithm::Sha256,
            SearchLimits::default(),
        );
        for transient_err in [
            NodeWorkspaceRefusal::Cancelled { exhaustion: None },
            NodeWorkspaceRefusal::WorkspaceBusy,
            NodeWorkspaceRefusal::WorkspaceCapacity,
            NodeWorkspaceRefusal::SourceIndexStale,
            NodeWorkspaceRefusal::SourceBrowse(Box::new(
                fgit_forge::source_browse::SourceBrowseError::SnapshotMoved,
            )),
        ] {
            assert!(matches!(
                classify_lexical_failure(transient_err, Some(&target), cfg),
                AttemptFailure::Transient { .. }
            ));
        }
        assert!(matches!(
            classify_lexical_failure(NodeWorkspaceRefusal::RefUnavailable, Some(&target), cfg),
            AttemptFailure::PermanentForSource {
                refusal_class: "ref_unavailable",
                ..
            }
        ));
        assert!(matches!(
            classify_symbol_failure(
                SymbolFailure::Index(symbols::Error::Cancelled),
                Some(&target),
                cfg
            ),
            AttemptFailure::Transient {
                refusal_class: "cancelled",
                ..
            }
        ));
    }

    #[test]
    fn config_digest_changes_whenever_any_indexing_dimension_changes() {
        let base = SearchLimits::default();
        let d_base = config_digest(IndexKind::Lexical, None, GitHashAlgorithm::Sha1, base);
        assert_ne!(d_base, [0; 32]);
        assert_eq!(
            d_base,
            config_digest(IndexKind::Lexical, None, GitHashAlgorithm::Sha1, base)
        );
        assert_ne!(
            d_base,
            config_digest(IndexKind::Symbols, None, GitHashAlgorithm::Sha1, base)
        );
        assert_ne!(
            d_base,
            config_digest(
                IndexKind::Lexical,
                Some(LexicalTokenProfile::UnicodeWordV1),
                GitHashAlgorithm::Sha1,
                base
            )
        );
        assert_ne!(
            d_base,
            config_digest(IndexKind::Lexical, None, GitHashAlgorithm::Sha256, base)
        );
        let narrower_files = SearchLimits {
            max_files: base.max_files - 1,
            ..base
        };
        assert_ne!(
            d_base,
            config_digest(
                IndexKind::Lexical,
                None,
                GitHashAlgorithm::Sha1,
                narrower_files
            )
        );
        let narrower_bytes = SearchLimits {
            max_total_bytes: base.max_total_bytes - 1,
            ..base
        };
        assert_ne!(
            d_base,
            config_digest(
                IndexKind::Lexical,
                None,
                GitHashAlgorithm::Sha1,
                narrower_bytes
            )
        );
    }

    #[test]
    fn symbol_progress_cannot_be_resumed_as_lexical_or_vice_versa() {
        let namespace = "tenant repository incarnation sha1".to_owned();
        let refs = [b"refs/heads/main".to_vec()];
        let lexical = State::new(IndexKind::Lexical.bind(namespace.clone(), None), &refs).unwrap();
        let symbols = State::new(IndexKind::Symbols.bind(namespace.clone(), None), &refs).unwrap();
        assert_eq!(IndexKind::Lexical.bind(namespace.clone(), None), namespace);
        assert_eq!(
            IndexKind::Symbols.bind(namespace.clone(), None),
            format!("{namespace} symbols1")
        );
        assert_ne!(lexical.encode().unwrap(), symbols.encode().unwrap());
        assert!(State::decode(&lexical.encode().unwrap(), &symbols).is_err());
        assert!(State::decode(&symbols.encode().unwrap(), &lexical).is_err());
        assert_eq!(
            State::decode(&symbols.encode().unwrap(), &symbols).unwrap(),
            symbols
        );
        let pinned = |profile| {
            State::new(
                IndexKind::Lexical.bind(namespace.clone(), Some(profile)),
                &refs,
            )
            .unwrap()
        };
        let ascii = pinned(LexicalTokenProfile::AsciiWordV1);
        let unicode = pinned(LexicalTokenProfile::UnicodeWordV1);
        let modes = [&lexical, &symbols, &ascii, &unicode];
        for (i, source) in modes.iter().enumerate() {
            let bytes = source.encode().unwrap();
            for (j, target) in modes.iter().enumerate() {
                assert_eq!(State::decode(&bytes, target).is_ok(), i == j);
            }
        }
    }
    #[test]
    fn symbols_share_only_the_same_definitive_race_classification() {
        let candidate = generation([9; 32]).unwrap();
        let cfg = config_digest(
            IndexKind::Symbols,
            None,
            GitHashAlgorithm::Sha1,
            SearchLimits::default(),
        );
        for (error, race) in [
            (GenerationAuthorityError::ConcurrentActivation, true),
            (GenerationAuthorityError::HeadAlreadyInitialized, true),
            (GenerationAuthorityError::CheckpointUnresolved, false),
            (GenerationAuthorityError::InvalidActivationReceipt, false),
            (
                GenerationAuthorityError::Authority(fgit_authority::AuthorityFailure::Ambiguous(
                    fgit_authority::AmbiguityReason::NoResponse,
                )),
                false,
            ),
        ] {
            let error = SymbolFailure::Publication {
                candidate: *candidate.as_internal_object_id(),
                cause: Box::new(SymbolFailure::Generation(error)),
            };
            assert!(
                matches!(classify_symbol_failure(error, None, cfg), AttemptFailure::Publication {
                candidate:actual,definite_race,.. } if actual == candidate && definite_race == race)
            );
        }
        let cancelled = SymbolFailure::Publication {
            candidate: *candidate.as_internal_object_id(),
            cause: Box::new(SymbolFailure::Index(symbols::Error::Cancelled)),
        };
        assert!(matches!(
            classify_symbol_failure(cancelled, None, cfg),
            AttemptFailure::Publication {
                definite_race: false,
                ..
            }
        ));
        assert!(matches!(
            classify_symbol_failure(SymbolFailure::Stale, None, cfg),
            AttemptFailure::Transient {
                refusal_class: "symbol_stale",
                ..
            }
        ));
    }
    #[test]
    fn symbols_are_an_explicit_bounded_mode_not_an_implicit_fallback() {
        let args: Vec<OsString> = [
            "/node",
            "01010101010101010101010101010101",
            "02020202020202020202020202020202",
            "sha1",
            "/private-progress",
            "init",
            "1",
            "0",
            "refs/heads/main",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        assert_eq!(parse(&args).unwrap().profile, IndexKind::Lexical);
        let mut symbols = vec![OsString::from("--symbols")];
        symbols.extend(args);
        assert_eq!(parse(&symbols).unwrap().profile, IndexKind::Symbols);
        symbols.insert(0, OsString::from("--symbols"));
        assert!(parse(&symbols).is_err());
        assert!(parse(&[OsString::from("--symbols")]).is_err());
    }
}
