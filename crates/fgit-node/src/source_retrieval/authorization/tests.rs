//! Response-binding contract tests, not evidence of host authentication or live
//! source selection. Persisted-node HTTP/MCP coverage exercises those owners.
use super::*;
use crate::source_retrieval::{GenerationVector, InitialQuery};
use fgit_crypto::{GitObjectKind, IdentityDomain, git_object_id, internal_object_id};
use fgit_forge::event::agent_credential::{AgentCredentialId, SponsorKind};
use fgit_forge::source_search::SourceMatch;
use fgit_forge::source_symbols::{SymbolKind, index as symbols};
use fgit_graph::lexical::{IndexedLexicalReport, LexicalReport, LexicalSpan};
use fgit_graph::{GenerationActivation, GraphGenerationId};
use fgit_types::{
    CodecVersion, Digest, GitHashAlgorithm, HeadGeneration, RefName, RepositoryAuthorityHeadId,
    RepositoryCommitId, RepositoryId, RepositoryIncarnationId, SchemaFamily, SchemaId, TenantId,
};

fn cancelled() -> Result<(), RetrievalError> {
    Err(RetrievalError::Source(
        crate::NodeWorkspaceRefusal::Cancelled { exhaustion: None },
    ))
}
fn bind(
    context: &SourceReadContext,
    report: &mut InitialReport,
    maximum: usize,
    live: &mut impl FnMut() -> Result<(), RetrievalError>,
) -> Result<InitialAuthorization, RetrievalError> {
    InitialAuthorization::bind(
        context,
        InitialLabelInput::exact(
            &report.content,
            &report.path,
            &report.symbols,
            &report.vector,
        ),
        &mut report.result_bytes,
        maximum,
        live,
    )
}

fn fixture(format: GitHashAlgorithm) -> (SourceReadContext, InitialReport) {
    let id = |domain, family, body: &[u8]| {
        internal_object_id(
            domain,
            SchemaId::new(SchemaFamily::from_static(family), 1, 0),
            CodecVersion::new(1, 0),
            body,
        )
    };
    let namespace = LexicalNamespace {
        tenant: TenantId::from_bytes([1; 16]),
        repository: RepositoryId::from_bytes([2; 16]),
        incarnation: RepositoryIncarnationId::from_bytes([3; 16]),
        object_format: format,
    };
    let context = SourceReadContext {
        namespace,
        host: Host::TrustedLocalMcp,
    };
    let forge = id(IdentityDomain::MerkleLeaf, "test", b"forge");
    let source = LexicalSource {
        namespace,
        reference: RefName::try_new(b"refs/heads/main").unwrap(),
        source_head: RepositoryAuthorityHeadId::from_internal_object_id(id(
            IdentityDomain::RepositoryAuthorityHead,
            "repository-authority-head",
            b"head",
        ))
        .unwrap(),
        source_rcr: RepositoryCommitId::from_internal_object_id(id(
            IdentityDomain::RepositoryCommitRecord,
            "repository-commit-record",
            b"rcr",
        ))
        .unwrap(),
        forge_position_root: Digest::new(forge.algorithm(), *forge.digest()),
        commit: git_object_id(format, GitObjectKind::Commit, b"commit"),
        tree: git_object_id(format, GitObjectKind::Tree, b"tree"),
    };
    let generation = |body| GenerationActivation {
        generation_id: GraphGenerationId::from_internal_object_id(id(
            IdentityDomain::Generation,
            "graph-generation",
            body,
        ))
        .unwrap(),
        authority_generation: HeadGeneration::FIRST,
    };
    let lexical = generation(b"lexical");
    let symbol = generation(b"symbol");
    let query = InitialQuery::new(&[b"Thing".to_vec()], &[b"src".to_vec()]).unwrap();
    let blob = git_object_id(format, GitObjectKind::Blob, b"struct Thing;");
    let content = IndexedLexicalReport {
        source: source.clone(),
        generation: lexical.clone(),
        selected_generation_head: lexical.clone(),
        query: query.content().clone(),
        results: LexicalReport {
            hits: vec![LexicalHit {
                document_id: 1,
                path: b"src/Thing.rs".to_vec(),
                blob,
                content_bytes: 13,
                spans: vec![LexicalSpan {
                    query_index: 0,
                    byte_offset: 7,
                    byte_length: 5,
                }],
            }],
            complete: true,
            next_after: None,
            work_units: 1,
        },
        indexed_documents: 1,
        indexed_source_bytes: 13,
        coverage_complete: true,
        omissions: vec![],
        non_regular_entries: 0,
        segments_read: 1,
        payload_bytes_read: 128,
        generation_bytes_read: 128,
    };
    let mut path = content.clone();
    path.query = query.path().clone();
    path.results.hits[0].spans[0].byte_offset = 4;
    let symbols = symbols::Report {
        source: symbols::Source {
            tenant: namespace.tenant,
            repository: namespace.repository,
            incarnation: namespace.incarnation,
            format,
            reference: source.reference.clone(),
            head: source.source_head,
            rcr: source.source_rcr,
            forge: source.forge_position_root,
            commit: source.commit,
            tree: source.tree,
        },
        matches: vec![SymbolMatch {
            name: b"Thing".to_vec(),
            kind: SymbolKind::Struct,
            raw_identifier: false,
            location: SourceMatch {
                path: b"src/Thing.rs".to_vec(),
                blob,
                byte_offset: 7,
                line: 1,
                byte_column: 8,
                excerpt: b"struct Thing;".to_vec(),
                excerpt_offset: 0,
                match_length: 5,
            },
        }],
        complete: true,
        coverage_complete: true,
        omissions: vec![],
        generation: *symbol.generation_id.as_internal_object_id(),
        generation_number: 1,
        indexed_files: 1,
        indexed_declarations: 1,
        indexed_source_bytes: 13,
        unsupported_language_files: 0,
        non_regular_entries: 0,
        tables_read: 1,
        payload_bytes_read: 128,
        work_units: 1,
    };
    let vector = GenerationVector {
        lexical,
        symbols: Some(symbol),
    };
    let report = InitialReport::from_channels(
        &context,
        content,
        path,
        SymbolChannel::Available(Box::new(symbols)),
        vector,
        400,
        super::super::MAX_RESULT_BYTES,
        &mut || Ok(()),
    )
    .unwrap();
    (context, report)
}
#[test]
fn lexical_union_counts_overlaps_once_and_requires_one_path_order_in_both_modes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (context, original) = fixture(format);
        let check = |r: &InitialReport| {
            for input in [
                InitialLabelInput::exact(&r.content, &r.path, &r.symbols, &r.vector),
                InitialLabelInput::revalidated(
                    r.source(),
                    &r.content,
                    &r.path,
                    &r.symbols,
                    &r.vector,
                ),
            ] {
                InitialAuthorization::bind(&context, input, &mut 0, 4096, &mut || Ok(()))?;
            }
            Ok::<_, RetrievalError>(())
        };
        check(&original).unwrap();
        let mut disjoint = original.clone();
        let row = &mut disjoint.path.results.hits[0];
        row.path = b"src/Thing.txt".to_vec();
        row.document_id = 3; // IDs need not be contiguous.
        for channel in [&mut disjoint.content, &mut disjoint.path] {
            channel.indexed_documents = 2;
            channel.indexed_source_bytes = 26;
        }
        check(&disjoint).unwrap();
        for (count, bytes) in [(1, 26), (2, 25)] {
            let mut short = disjoint.clone();
            for channel in [&mut short.content, &mut short.path] {
                channel.indexed_documents = count;
                channel.indexed_source_bytes = bytes;
            }
            assert!(matches!(
                check(&short),
                Err(RetrievalError::MixedGeneration)
            ));
        }
        disjoint.content.results.hits[0].document_id = 4;
        assert!(matches!(
            check(&disjoint),
            Err(RetrievalError::MixedGeneration)
        ));
        let mut changed = original.clone();
        changed.path.results.hits[0].content_bytes -= 1;
        assert!(matches!(check(&changed), Err(RetrievalError::MixedSource)));
        check(&original).unwrap();
    }
}

#[test]
fn declaration_budget_counts_distinct_files_and_tightens_after_hydration() {
    use crate::source_retrieval::context::{Assembly, ContextLimits, InitialContext, Plan};
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (read, original) = fixture(format);
        let mut report = original.clone();
        let SymbolChannel::Available(symbols) = &mut report.symbols else {
            panic!("missing fixture symbols")
        };
        let mut second = symbols.matches[0].clone();
        second.location.path = b"src/Z.rs".to_vec();
        symbols.matches.push(second);
        symbols.indexed_files = 2;
        symbols.indexed_declarations = 2;
        symbols.tables_read = 2;
        symbols.indexed_source_bytes = 26;
        bind(&read, &mut report, 4096, &mut || Ok(())).unwrap();
        if let SymbolChannel::Available(symbols) = &mut report.symbols {
            symbols.indexed_source_bytes -= 1;
        }
        assert!(matches!(
            bind(&read, &mut report, 4096, &mut || Ok(())),
            Err(RetrievalError::MixedGeneration)
        ));

        for declared in [12, 13] {
            let mut report = original.clone();
            report.content.results.hits.clear();
            report.path.results.hits.clear();
            if let SymbolChannel::Available(symbols) = &mut report.symbols {
                symbols.matches[0].location.excerpt.truncate(12);
                symbols.indexed_source_bytes = declared;
            }
            report.authorization = bind(&read, &mut report, 4096, &mut || Ok(())).unwrap();
            let limits = ContextLimits::default();
            let plan = Plan::new(&report, limits, &|| false).unwrap();
            let mut assembly = Assembly::default();
            assembly
                .observe(&plan.files[0], b"struct Thing;", limits, &|| false)
                .unwrap();
            let result = InitialContext::finish(report, &plan, assembly, 13, &mut || Ok(()));
            if declared == 12 {
                assert!(matches!(result, Err(RetrievalError::MixedGeneration)));
            } else {
                assert_eq!(result.unwrap().source_bytes_read(), 13);
            }
        }
    }
}

#[test]
fn omitted_file_metadata_survives_symbol_selection_without_becoming_a_hit() {
    use crate::source_retrieval::context::{Assembly, ContextLimits, Plan};
    use fgit_graph::lexical::{LexicalOmission, LexicalOmissionReason};
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (read, mut report) = fixture(format);
        let row = report.content.results.hits[0].clone();
        for channel in [&mut report.content, &mut report.path] {
            channel.results.hits.clear();
            channel.indexed_documents = 0;
            channel.indexed_source_bytes = 0;
            channel.segments_read = 0;
            channel.coverage_complete = false;
            channel.omissions.push(LexicalOmission {
                path: row.path.clone(),
                blob: row.blob,
                source_bytes: 13,
                reason: LexicalOmissionReason::FileBytes,
                limit: 12,
            });
            channel.validate_coverage().unwrap();
        }
        let before = report.result_bytes;
        let mut calls = 0;
        assert!(
            bind(&read, &mut report, 4096, &mut || {
                calls += 1;
                if calls == 2 { cancelled() } else { Ok(()) }
            })
            .is_err()
        );
        assert_eq!(report.result_bytes, before);
        report.authorization = bind(&read, &mut report, 4096, &mut || Ok(())).unwrap();
        let limits = ContextLimits::default();
        let plan = Plan::new(&report, limits, &|| false).unwrap();
        assert_eq!(plan.files.len(), 1);
        let mut assembly = Assembly::default();
        assert!(matches!(
            assembly.observe(&plan.files[0], b"struct Thing; ", limits, &|| false),
            Err(RetrievalError::Invalid("context source length"))
        ));
        assembly
            .observe(&plan.files[0], b"struct Thing;", limits, &|| false)
            .unwrap();
        for (blob, size) in [
            (git_object_id(format, GitObjectKind::Blob, b"other"), 13),
            (row.blob, 12),
        ] {
            let mut bad = report.clone();
            for channel in [&mut bad.content, &mut bad.path] {
                channel.omissions[0].blob = blob;
                channel.omissions[0].source_bytes = size;
                channel.omissions[0].limit = 10;
            }
            assert!(matches!(
                bind(&read, &mut bad, 4096, &mut || Ok(())),
                Err(RetrievalError::MixedSource)
            ));
            assert!(bad.validate_authorization(&read, &mut || Ok(())).is_err());
        }
        let SymbolChannel::Available(symbols) = &mut report.symbols else {
            panic!("missing fixture symbols")
        };
        symbols.matches.clear();
        symbols.indexed_files = 0;
        symbols.indexed_source_bytes = 0;
        symbols.indexed_declarations = 0;
        symbols.tables_read = 0;
        symbols.coverage_complete = false;
        symbols.omissions.push(symbols::Omission {
            path: row.path,
            blob: row.blob,
            source_bytes: 13,
            reason: symbols::OmissionReason::FileBytes,
            limit: Some(10),
            byte_offset: None,
        });
        symbols.validate_coverage().unwrap();
        report.authorization = bind(&read, &mut report, 4096, &mut || Ok(())).unwrap();
        assert!(
            Plan::new(&report, limits, &|| false)
                .unwrap()
                .files
                .is_empty()
        );
        report.path.omissions[0].source_bytes += 1;
        report.content.omissions[0].source_bytes += 1;
        assert!(matches!(
            bind(&read, &mut report, 4096, &mut || Ok(())),
            Err(RetrievalError::MixedSource)
        ));
    }
}

#[test]
fn labels_are_deterministic_and_keep_position_domains_and_host_grants_distinct() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (context, mut report) = fixture(format);
        let labels = bind(&context, &mut report, 4096, &mut || Ok(())).unwrap();
        labels.validate(&context, &report, &mut || Ok(())).unwrap();
        let (same, mut other) = fixture(format);
        let repeated = bind(&same, &mut other, 4096, &mut || Ok(())).unwrap();
        assert_eq!(labels.binding, repeated.binding);
        assert_eq!(labels.content, repeated.content);
        assert_eq!(labels.path, repeated.path);
        assert_eq!(labels.symbols, repeated.symbols);
        assert_ne!(labels.content[0], labels.path[0]);
        assert_ne!(labels.content[0], labels.symbols[0]);
        let mut cli = context.clone();
        cli.host = Host::TrustedLocalCli;
        assert!(labels.validate(&cli, &report, &mut || Ok(())).is_err());
        let mut principal = context.clone();
        principal.host = Host::HttpCredential(PrincipalId::from_bytes([9; 16]));
        assert!(
            labels
                .validate(&principal, &report, &mut || Ok(()))
                .is_err()
        );
        // The original grant remains permitted; changing a rejected host cannot
        // mutate the immutable retained original binding.
        labels.validate(&context, &report, &mut || Ok(())).unwrap();
    }
}
#[test]
fn substituted_rows_source_generations_and_labels_refuse_beside_originals() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (context, mut report) = fixture(format);
        let labels = bind(&context, &mut report, 4096, &mut || Ok(())).unwrap();
        let mut changed = report.clone();
        changed.content.results.hits[0].path = b"src/Other.rs".to_vec();
        assert!(labels.validate(&context, &changed, &mut || Ok(())).is_err());
        let mut changed = report.clone();
        changed.content.results.hits[0].spans[0].byte_offset += 1;
        assert!(labels.validate(&context, &changed, &mut || Ok(())).is_err());
        let mut changed = report.clone();
        changed.content.source.reference = RefName::try_new(b"refs/heads/other").unwrap();
        assert!(labels.validate(&context, &changed, &mut || Ok(())).is_err());
        let mut changed = report.clone();
        changed.path.source.namespace.tenant = TenantId::from_bytes([8; 16]);
        assert!(labels.validate(&context, &changed, &mut || Ok(())).is_err());
        let mut changed = report.clone();
        changed.path.generation.authority_generation = HeadGeneration::try_new(2).unwrap();
        assert!(labels.validate(&context, &changed, &mut || Ok(())).is_err());
        let mut changed = report.clone();
        changed.vector.lexical.authority_generation = HeadGeneration::try_new(2).unwrap();
        assert!(labels.validate(&context, &changed, &mut || Ok(())).is_err());
        let mut changed = report.clone();
        if let SymbolChannel::Available(s) = &mut changed.symbols {
            s.matches[0].location.path = b"src/Other.rs".to_vec();
        }
        assert!(labels.validate(&context, &changed, &mut || Ok(())).is_err());
        let mut changed = labels.clone();
        changed.content[0] = changed.path[0];
        assert!(changed.validate(&context, &report, &mut || Ok(())).is_err());
        labels.validate(&context, &report, &mut || Ok(())).unwrap();
    }
}
#[test]
fn labels_charge_the_existing_result_budget_before_vector_allocation() {
    let (context, report) = fixture(GitHashAlgorithm::Sha256);
    let charge = DESCRIPTOR_BYTES + report.source().reference.as_bytes().len() + 3 * ROW_BYTES;
    let exact = report.result_bytes() + charge;
    let mut allowed = report.clone();
    bind(&context, &mut allowed, exact, &mut || Ok(())).unwrap();
    assert_eq!(allowed.result_bytes(), exact);
    let mut short = report.clone();
    assert!(matches!(
        bind(&context, &mut short, exact - 1, &mut || Ok(())),
        Err(RetrievalError::Limit(_))
    ));
    assert_eq!(short.result_bytes(), report.result_bytes());
    let mut stopped = report.clone();
    assert!(bind(&context, &mut stopped, exact, &mut cancelled).is_err());
    assert_eq!(stopped.result_bytes(), report.result_bytes());
    let labels = bind(&context, &mut stopped, exact, &mut || Ok(())).unwrap();
    assert!(labels.validate(&context, &stopped, &mut cancelled).is_err());
    labels.validate(&context, &stopped, &mut || Ok(())).unwrap();
}

#[test]
fn same_http_host_principal_substitution_refuses_beside_original() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut read, report) = fixture(format);
        read.host = Host::HttpCredential(PrincipalId::from_bytes([7; 16]));
        let mut original = report.clone();
        let labels = bind(&read, &mut original, 4096, &mut || Ok(())).unwrap();
        let mut other = read.clone();
        other.host = Host::HttpCredential(PrincipalId::from_bytes([8; 16]));
        let mut same_rows = report.clone();
        let other_labels = bind(&other, &mut same_rows, 4096, &mut || Ok(())).unwrap();
        assert_ne!(labels.binding(), other_labels.binding());
        assert_ne!(labels.content, other_labels.content);
        assert!(labels.validate(&other, &original, &mut || Ok(())).is_err());
        labels.validate(&read, &original, &mut || Ok(())).unwrap();
    }
}

fn agent_authentication(
    grant_root: Digest,
    sponsor: u8,
    credential: u8,
    run: u8,
    authenticated_at: u64,
    expires_at: u64,
) -> AgentAuthentication {
    AgentAuthentication::try_new(
        PrincipalId::from_bytes([6; 16]),
        PrincipalId::from_bytes([sponsor; 16]),
        SponsorKind::Human,
        AgentCredentialId::try_new([credential; 32]).unwrap(),
        grant_root,
        [run; 32],
        authenticated_at,
        expires_at,
    )
    .unwrap()
}

#[test]
fn sponsored_labels_bind_the_actual_sponsor_credential_and_original_request() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (base, report) = fixture(format);
        let deadline = Instant::now() + Duration::from_secs(300);
        let original =
            agent_authentication(report.source().forge_position_root, 7, 8, 9, 1, u64::MAX);
        let read = model_agent_context(base.namespace, original, deadline);
        assert_eq!(read.principal(), Some(original.agent()));
        assert_eq!(read.sponsor(), Some(original.sponsor()));
        assert_ne!(read.principal(), read.sponsor());
        assert_eq!(read.agent_authentication(), Some(original));
        let mut source = report.clone();
        let labels = bind(&read, &mut source, 4096, &mut || Ok(())).unwrap();
        assert_eq!(labels.sponsor(), Some(original.sponsor()));
        assert_eq!(labels.agent_authentication(), Some(original));
        for authentication in [
            agent_authentication(original.grant_root(), 10, 8, 9, 1, u64::MAX),
            agent_authentication(original.grant_root(), 7, 10, 9, 1, u64::MAX),
            agent_authentication(original.grant_root(), 7, 8, 10, 1, u64::MAX),
            agent_authentication(original.grant_root(), 7, 8, 9, 2, u64::MAX),
            agent_authentication(original.grant_root(), 7, 8, 9, 1, u64::MAX - 1),
        ] {
            let changed = model_agent_context(base.namespace, authentication, deadline);
            let mut same_rows = report.clone();
            let other = bind(&changed, &mut same_rows, 4096, &mut || Ok(())).unwrap();
            assert_ne!(labels.binding(), other.binding());
            assert_ne!(labels.content, other.content);
            assert!(labels.validate(&changed, &source, &mut || Ok(())).is_err());
        }
        labels.validate(&read, &source, &mut || Ok(())).unwrap();
    }
}

#[test]
fn mcp_agent_labels_preserve_sponsorship_without_reusing_http_or_local_authority() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (local, report) = fixture(format);
        let deadline = Instant::now() + Duration::from_secs(300);
        let authentication =
            agent_authentication(report.source().forge_position_root, 7, 8, 9, 1, u64::MAX);
        let http = model_agent_context(local.namespace, authentication, deadline);
        let mcp = model_mcp_agent_context(local.namespace, authentication, deadline);
        let mut source = report.clone();
        let labels = bind(&mcp, &mut source, 4096, &mut || Ok(())).unwrap();
        assert_eq!(labels.host(), "mcp-sponsored-agent-source-read-credential");
        assert_eq!(labels.principal(), Some(authentication.agent()));
        assert_eq!(labels.sponsor(), Some(authentication.sponsor()));
        assert_eq!(labels.agent_authentication(), Some(authentication));
        labels.validate(&mcp, &source, &mut || Ok(())).unwrap();
        for other_host in [http, local] {
            let mut same_rows = report.clone();
            let other = bind(&other_host, &mut same_rows, 4096, &mut || Ok(())).unwrap();
            assert_ne!(labels.binding(), other.binding());
            assert!(
                labels
                    .validate(&other_host, &source, &mut || Ok(()))
                    .is_err()
            );
            assert!(other.validate(&mcp, &same_rows, &mut || Ok(())).is_err());
        }
    }
}

#[test]
fn sponsored_source_lifetime_cannot_outlast_either_original_clock() {
    let (base, report) = fixture(GitHashAlgorithm::Sha256);
    let origin = Instant::now();
    let authentication = agent_authentication(report.source().forge_position_root, 7, 8, 9, 10, 20);
    let wall = Some(Duration::from_secs(15));
    for read in [
        model_agent_context(
            base.namespace,
            authentication,
            origin + Duration::from_secs(10),
        ),
        model_mcp_agent_context(
            base.namespace,
            authentication,
            origin + Duration::from_secs(10),
        ),
    ] {
        assert_eq!(
            read.remaining_at(origin, wall),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            read.remaining_at(origin + Duration::from_secs(8), wall),
            Some(Duration::from_secs(2))
        );
        for (monotonic, wall) in [
            (origin + Duration::from_secs(10), wall),
            (origin, Some(Duration::from_secs(20))),
            (origin, Some(Duration::from_secs(21))),
            (origin, Some(Duration::from_secs(9))),
            (origin, None),
        ] {
            assert_eq!(read.remaining_at(monotonic, wall), Some(Duration::ZERO));
        }
    }
    assert_eq!(base.remaining_at(origin, None), None);

    let expired = model_agent_context(
        base.namespace,
        agent_authentication(report.source().forge_position_root, 7, 8, 9, 1, u64::MAX),
        origin,
    );
    let mut unchanged = report.clone();
    assert!(matches!(
        bind(&expired, &mut unchanged, 4096, &mut || Ok(())),
        Err(RetrievalError::Source(
            crate::NodeWorkspaceRefusal::Cancelled { exhaustion: None }
        ))
    ));
    assert_eq!(unchanged.result_bytes(), report.result_bytes());
}
#[test]
fn non_power_of_two_rows_do_not_retain_uncharged_digest_slots() {
    let (read, mut report) = fixture(GitHashAlgorithm::Sha256);
    if let SymbolChannel::Available(symbols) = &mut report.symbols {
        let row = symbols.matches[0].clone();
        symbols.matches.resize(513, row);
    }
    let labels = bind(
        &read,
        &mut report,
        super::super::MAX_RESULT_BYTES,
        &mut || Ok(()),
    )
    .unwrap();
    assert_eq!(labels.symbols.len(), 513);
    assert_eq!(labels.symbols.capacity(), labels.symbols.len());
    assert_eq!(labels.content.capacity(), labels.content.len());
    assert_eq!(labels.path.capacity(), labels.path.len());
    labels.validate(&read, &report, &mut || Ok(())).unwrap();
    assert!(matches!(
        labels.validate(&read, &report, &mut || Err(RetrievalError::Limit(
            "label budget"
        ))),
        Err(RetrievalError::Limit("label budget"))
    ));
}
#[test]
fn revalidated_labels_keep_current_and_each_original_source_distinct() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (read, report) = fixture(format);
        let mut current = report.source().clone();
        current.source_head =
            RepositoryAuthorityHeadId::from_internal_object_id(internal_object_id(
                IdentityDomain::RepositoryAuthorityHead,
                SchemaId::new(SchemaFamily::from_static("repository-authority-head"), 1, 0),
                CodecVersion::new(1, 0),
                b"current",
            ))
            .unwrap();
        let mut symbols = report.symbols.clone();
        if let SymbolChannel::Available(s) = &mut symbols {
            s.source.head = RepositoryAuthorityHeadId::from_internal_object_id(internal_object_id(
                IdentityDomain::RepositoryAuthorityHead,
                SchemaId::new(SchemaFamily::from_static("repository-authority-head"), 1, 0),
                CodecVersion::new(1, 0),
                b"symbol-original",
            ))
            .unwrap();
        }
        let input = || {
            InitialLabelInput::revalidated(
                &current,
                &report.content,
                &report.path,
                &symbols,
                &report.vector,
            )
        };
        let mut retained = report.result_bytes;
        let labels =
            InitialAuthorization::bind(&read, input(), &mut retained, 4096, &mut || Ok(()))
                .unwrap();
        labels
            .validate_input(&read, input(), &mut || Ok(()))
            .unwrap();
        assert_ne!(labels.binding(), report.authorization().binding());
        assert!(labels.validate(&read, &report, &mut || Ok(())).is_err());
        let mut changed_current = current.clone();
        changed_current.reference = RefName::try_new(b"refs/heads/other").unwrap();
        assert!(
            labels
                .validate_input(
                    &read,
                    InitialLabelInput::revalidated(
                        &changed_current,
                        &report.content,
                        &report.path,
                        &symbols,
                        &report.vector
                    ),
                    &mut || Ok(())
                )
                .is_err()
        );
        let mut changed_symbols = symbols.clone();
        if let SymbolChannel::Available(s) = &mut changed_symbols {
            s.source.head = current.source_head;
        }
        assert!(
            labels
                .validate_input(
                    &read,
                    InitialLabelInput::revalidated(
                        &current,
                        &report.content,
                        &report.path,
                        &changed_symbols,
                        &report.vector
                    ),
                    &mut || Ok(())
                )
                .is_err()
        );
        labels
            .validate_input(&read, input(), &mut || Ok(()))
            .unwrap();
    }
}
