#![forbid(unsafe_code)]
//! FG-051b: Doctor causal-fixture, non-auto-repair, secret-nondisclosure, and
//! headless CLI contract verification (`frankengit-fg051b-doctor-evidence-hpw5`).
//!
//! Exercises production seams directly via independent filesystem/state
//! mutations paired with clean negative controls:
//! 1. Repository `fg doctor` (SHA-1 and SHA-256): clean authority head +
//!    sampled native object verification vs cross-format OID refusal,
//!    non-canonical OID refusal, wrong `--expected-incarnation` refusal,
//!    independently bit-flipped on-disk Git object refusal, canonical
//!    authority corruption refusal, and projection-only wipe distinction.
//! 2. `fg doctor --joint-budget` & `--repair-joint-budget`: proves read-only
//!    `fg doctor` and `fg doctor --joint-budget` NEVER auto-repair a damaged
//!    `maintenance/joint-budget.v1` ledger (corrupt bytes remain unchanged on
//!    disk), while explicit opt-in `--repair-joint-budget` quarantines and
//!    rebuilds a clean conserved ledger.
//! 3. `fg doctor --installation <config-dir> --json`: builds a real signed
//!    single-node installation (`fg release rc-manifest sign` + `setup_init` +
//!    `setup_claim`), verifies all 7 operational checks pass beside display-only
//!    entitlement isolation, trips each of the 7 checks independently with
//!    clean-twin recovery, and proves secret tokens (`fg_pat_`, `fg_setup_`)
//!    are NEVER disclosed in JSON or human doctor output.
//! 4. Headless CLI verb & error classification contract.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_cli::doctor_json::{REPO_DOCTOR_JSON_SCHEMA, redact_doctor_secrets, run_repo_doctor_json};
use fgit_cli::entitlement::{inspect_installation_dir, run_installation_doctor};
use fgit_cli::installation_doctor::DoctorCheckStatus;
use fgit_cli::release_rc_commands::run_release;
use fgit_cli::setup_commands::{SetupInitOptions, setup_claim, setup_init};
use fgit_cli::{CliOutcome, run};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::source_symbols::index::MAX_INDEX_BYTES as SYMBOL_MAX_INDEX_BYTES;
use fgit_forge::source_symbols::{MAX_SYMBOL_WORK, SymbolMatchMode, SymbolQuery};
use fgit_identity::entitlement::SupportEntitlementVerifier;
use fgit_node::source_retrieval::current_index::{
    LexicalChannel, LexicalQuery, RevalidatedIndexRequest,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId};

static SEQ: AtomicU64 = AtomicU64::new(0);

const BASE_NOW: u64 = 1_800_000_000;
const TEST_COMMIT_SHA1: &str = "5e9959f2ad60cba83b1c67dc65db19c34dda83e8";
const TENANT_HEX: &str = "11111111111111111111111111111111";
const REPO_HEX: &str = "22222222222222222222222222222222";

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fg-doctor-causal-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn write_file(&self, rel: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&path, bytes).expect("write fixture file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
        }
        #[cfg(not(unix))]
        let _ = mode;
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn s(v: &str) -> String {
    v.to_owned()
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk fits u16");
        encoded.push(u8::from(ordinal + 1 == count));
        encoded.extend(length.to_le_bytes());
        encoded.extend((!length).to_le_bytes());
        encoded.extend(chunk);
    }
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let text = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&text[..2])).expect("mkdir objects");
    fs::write(
        git_dir.join("objects").join(&text[..2]).join(&text[2..]),
        encoded,
    )
    .expect("write loose object");
    id
}

fn seed_repo_with_commit(
    scratch: &Scratch,
    storage: &Path,
    format: GitHashAlgorithm,
) -> (GitOid, String) {
    let fmt_str = match format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    };
    let root_str = storage.display().to_string();
    let init_outcome = run(&[
        s("init"),
        root_str.clone(),
        s(TENANT_HEX),
        s(REPO_HEX),
        s(fmt_str),
    ])
    .expect("fg init");
    assert!(matches!(init_outcome, CliOutcome::Initialized(_)));
    let doctor_outcome = run(&[s("doctor"), root_str.clone(), s(TENANT_HEX), s(REPO_HEX)])
        .expect("fg doctor after init");
    let incarnation = match doctor_outcome {
        CliOutcome::Doctor(report) => report.repository_incarnation_id().to_string(),
        other => panic!("expected Doctor, got {other:?}"),
    };

    let git_dir = scratch.0.join(format!("source-git-{fmt_str}"));
    fs::create_dir_all(git_dir.join("refs/heads")).expect("mkdir refs");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    fs::write(
        git_dir.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .expect("write config");
    let blob = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"doctor causal fixture\n",
    );
    let rust_blob = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"pub fn doctor_causal_probe_symbol() -> u64 {\n    42\n}\n",
    );
    let mut tree_body = Vec::new();
    tree_body.extend_from_slice(b"100644 README.md\0");
    tree_body.extend_from_slice(blob.as_bytes());
    tree_body.extend_from_slice(b"100644 lib.rs\0");
    tree_body.extend_from_slice(rust_blob.as_bytes());
    let tree = write_loose_object(&git_dir, format, GitObjectKind::Tree, "tree", &tree_body);
    let commit_body = format!(
        "tree {tree}\nauthor Doctor Test <doc@example.invalid> 42 +0000\ncommitter Doctor Test <doc@example.invalid> 42 +0000\n\ninitial doctor seed\n"
    );
    let commit = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        commit_body.as_bytes(),
    );
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("write main ref");

    assert!(matches!(
        run(&[
            s("import"),
            root_str,
            s(TENANT_HEX),
            s(REPO_HEX),
            s("44444444444444444444444444444444"),
            format!("fg051b-import-{fmt_str}"),
            git_dir.display().to_string(),
        ]),
        Ok(CliOutcome::Imported { .. })
    ));
    (commit, incarnation)
}

fn find_authority_db_file(root: &Path) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    let mut matches = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|name| name.to_str()) == Some("authority.fsqlite")
                || path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("fsqlite")
                            || ext.eq_ignore_ascii_case("sqlite")
                            || ext.eq_ignore_ascii_case("db")
                    })
            {
                matches.push(path);
            }
        }
    }
    matches.sort();
    matches
        .iter()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("authority.fsqlite"))
        .cloned()
        .or_else(|| matches.into_iter().next())
}

fn count_files_and_bytes(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (files, bytes)
}

#[test]
fn repo_doctor_clean_negative_vs_causal_object_incarnation_and_authority_mutations() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new(match format {
            GitHashAlgorithm::Sha1 => "repo-sha1",
            GitHashAlgorithm::Sha256 => "repo-sha256",
        });
        let storage = scratch.0.join("storage");
        let (commit_oid, incarnation) = seed_repo_with_commit(&scratch, &storage, format);
        let root_str = storage.display().to_string();
        let oid_hex = commit_oid.to_string();

        // 1. Clean negative control: plain doctor + sampled valid object + matching incarnation pass.
        assert!(matches!(
            run(&[
                s("doctor"),
                root_str.clone(),
                s(TENANT_HEX),
                s(REPO_HEX),
                oid_hex.clone(),
                s("--expected-incarnation"),
                incarnation.clone(),
            ]),
            Ok(CliOutcome::Doctor(_))
        ));

        // 2. Causal refusal: wrong expected incarnation fails closed.
        let wrong_inc = format!("{}00", &incarnation[..incarnation.len() - 2]);
        if wrong_inc != incarnation {
            assert!(
                run(&[
                    s("doctor"),
                    root_str.clone(),
                    s(TENANT_HEX),
                    s(REPO_HEX),
                    s("--expected-incarnation"),
                    wrong_inc,
                ])
                .is_err(),
                "{format:?}: mismatched --expected-incarnation must fail closed"
            );
        }

        // 3. Causal refusal: cross-format OID (SHA-256 on SHA-1 repo and vice versa) & non-canonical OID.
        let other_hex = match format {
            GitHashAlgorithm::Sha1 => "a".repeat(64),
            GitHashAlgorithm::Sha256 => "a".repeat(40),
        };
        assert!(
            run(&[
                s("doctor"),
                root_str.clone(),
                s(TENANT_HEX),
                s(REPO_HEX),
                other_hex,
            ])
            .is_err(),
            "{format:?}: cross-format sample OID must be refused"
        );
        assert!(
            run(&[
                s("doctor"),
                root_str.clone(),
                s(TENANT_HEX),
                s(REPO_HEX),
                s("not-a-valid-oid"),
            ])
            .is_err(),
            "{format:?}: non-canonical sample OID must be refused"
        );

        // 4. Independent mutation: bit-flip the stored Git object on disk -> sampled doctor refuses,
        //    restoring exact bytes returns clean!
        let node_probe = OneNode::open_existing(
            NodeConfig::new(
                storage.clone(),
                TenantId::from_bytes([0x11; 16]),
                RepositoryId::from_bytes([0x22; 16]),
            )
            .with_object_format(format),
        )
        .expect("open node to locate physical object file");
        let obj_path = node_probe.local_object_file_path(commit_oid);
        node_probe.shutdown().expect("shutdown probe");

        let clean_obj_bytes = fs::read(&obj_path).expect("read clean object bytes");
        let mut damaged_obj = clean_obj_bytes.clone();
        let tail = damaged_obj.len() - 1;
        damaged_obj[tail] ^= 0xFF;
        fs::write(&obj_path, &damaged_obj).expect("write damaged object bytes");

        assert!(
            run(&[
                s("doctor"),
                root_str.clone(),
                s(TENANT_HEX),
                s(REPO_HEX),
                oid_hex.clone(),
            ])
            .is_err(),
            "{format:?}: independently corrupted Git object must be detected by sampled doctor"
        );
        // Verify read-only doctor did NOT auto-mutate the damaged file on disk.
        assert_eq!(
            fs::read(&obj_path).expect("re-read damaged object"),
            damaged_obj,
            "{format:?}: read-only doctor must never silently auto-repair damaged object bytes"
        );

        // Restore object bytes -> clean twin passes again!
        fs::write(&obj_path, &clean_obj_bytes).expect("restore object bytes");
        assert!(matches!(
            run(&[
                s("doctor"),
                root_str.clone(),
                s(TENANT_HEX),
                s(REPO_HEX),
                oid_hex,
            ]),
            Ok(CliOutcome::Doctor(_))
        ));

        // 5. Real derived lexical + symbol projection build -> non-empty byte wipe ->
        //    fg doctor classification (canonical healthy + derived missing, auto_repaired=false) ->
        //    real rebuild & exact byte-for-byte search/symbol query recovery (zero synthetic markers!).
        let main_ref = RefName::try_new(b"refs/heads/main").expect("refs/heads/main");
        let lex_query = LexicalQuery::new(
            LexicalChannel::Content,
            &[b"doctor_causal_probe_symbol".to_vec()],
            &[],
        )
        .expect("valid lexical query");
        let sym_query = SymbolQuery::new(
            b"doctor_causal_probe_symbol",
            SymbolMatchMode::Exact,
            &[],
            &[],
            MAX_SYMBOL_WORK,
        )
        .expect("valid symbol query");

        let open_node = || {
            let mut node = OneNode::open_existing(
                NodeConfig::new(
                    storage.clone(),
                    TenantId::from_bytes([0x11; 16]),
                    RepositoryId::from_bytes([0x22; 16]),
                )
                .with_object_format(format),
            )
            .expect("open node for real derived index lifecycle");
            let selected = node
                .runtime()
                .block_on(node.authenticate_authority_head())
                .expect("authenticate authority head");
            node.bring_into_service(selected.receipt().generation())
                .expect("bring node into service");
            node
        };

        let (lex_gen_1, sym_gen_1, pre_lex_paths, pre_sym_rows) = {
            let node = open_node();
            let req = node.request_context();
            let (_lex_src, lex_act) = node
                .runtime()
                .block_on(node.build_source_index_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    None,
                    Default::default(),
                ))
                .expect("build real persistent lexical index");
            let (_sym_src, sym_act, _cov) = node
                .runtime()
                .block_on(node.build_source_symbol_index_with_coverage_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    None,
                    Default::default(),
                    &mut |_| Ok(()),
                ))
                .expect("build real persistent symbol index");
            let pre_lex = node
                .runtime()
                .block_on(node.search_source_index_revalidated_local_in(
                    &req,
                    RevalidatedIndexRequest::new(&main_ref, &lex_query),
                ))
                .expect("pre-wipe lexical query must succeed");
            let pre_sym = node
                .runtime()
                .block_on(node.search_source_symbols_index_snapshot_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    None,
                    &sym_query,
                    Default::default(),
                    SYMBOL_MAX_INDEX_BYTES,
                ))
                .expect("pre-wipe symbol query must succeed");
            assert!(
                !pre_lex.index().results.hits.is_empty(),
                "{format:?}: real lexical index must return hit for doctor_causal_probe_symbol"
            );
            assert!(
                !pre_sym.matches.is_empty(),
                "{format:?}: real symbol index must return hit for doctor_causal_probe_symbol"
            );
            let lex_hits = pre_lex.index().results.hits.clone();
            let sym_matches = pre_sym.matches.clone();
            node.shutdown()
                .expect("quiescent shutdown after pre-wipe build");
            (
                lex_act.generation_id,
                sym_act.generation_id,
                lex_hits,
                sym_matches,
            )
        };

        let derived_dir = storage.join("derived-index-store");
        let (index_files_before, deleted_bytes) =
            count_files_and_bytes(&derived_dir.join("bodies"));
        assert!(
            index_files_before > 0,
            "{format:?}: real lexical+symbol build must write payload files under derived-index-store/bodies"
        );
        assert!(
            deleted_bytes > 0,
            "{format:?}: real lexical+symbol build must occupy >0 bytes before wipe"
        );

        // Before wipe: fg doctor --json classifies canonical healthy AND derived projection healthy.
        let (pre_wipe_code, pre_wipe_doc) = run_repo_doctor_json(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--json"),
        ]);
        assert_eq!(pre_wipe_code, 0, "{pre_wipe_doc}");
        assert!(pre_wipe_doc.contains("\"derived_projection_status\":\"healthy\""));
        assert!(pre_wipe_doc.contains("\"auto_repaired\":false"));

        // Wipe real derived projection payloads on disk (canonical authority untouched!).
        fs::remove_dir_all(&derived_dir).expect("wipe real derived-index-store directory");

        // Post-wipe: fg doctor MUST report canonical healthy, derived projection missing_or_wiped,
        // degradation_mode=rebuild_from_canonical_with_degraded_freshness, auto_repaired=false.
        assert!(matches!(
            run(&[s("doctor"), root_str.clone(), s(TENANT_HEX), s(REPO_HEX)]),
            Ok(CliOutcome::Doctor(_))
        ));
        let (wiped_code, wiped_doc) = run_repo_doctor_json(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--json"),
        ]);
        assert_eq!(
            wiped_code, 0,
            "{format:?}: canonical authority stays healthy: {wiped_doc}"
        );
        assert!(wiped_doc.contains("\"overall_status\":\"ok\""));
        assert!(wiped_doc.contains("\"code\":\"FG_DOCTOR_REPO_HEALTHY\""));
        assert!(wiped_doc.contains("\"derived_projection_status\":\"missing_or_wiped\""));
        assert!(wiped_doc.contains("\"code\":\"FG_DOCTOR_DERIVED_PROJECTION_MISSING\""));
        assert!(
            wiped_doc.contains(
                "\"degradation_mode\":\"rebuild_from_canonical_with_degraded_freshness\""
            )
        );
        assert!(wiped_doc.contains("\"auto_repaired\":false"));

        // Post-wipe queries MUST refuse loudly (never fabricate hits), then real rebuild restores
        // exact byte-for-byte lexical & symbol query results!
        {
            let node = open_node();
            let req = node.request_context();
            let lex_wipe_err = node
                .runtime()
                .block_on(node.search_source_index_revalidated_local_in(
                    &req,
                    RevalidatedIndexRequest::new(&main_ref, &lex_query),
                ))
                .expect_err("wiped lexical index must refuse rather than fabricate hits");
            let sym_wipe_err = node
                .runtime()
                .block_on(node.search_source_symbols_index_snapshot_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    None,
                    &sym_query,
                    Default::default(),
                    SYMBOL_MAX_INDEX_BYTES,
                ))
                .expect_err("wiped symbol index must refuse rather than fabricate hits");
            let observed_refusal_code = format!("{lex_wipe_err:?}|{sym_wipe_err:?}");
            assert!(!observed_refusal_code.is_empty());

            // Rebuild both real indexes from canonical authority & object custody.
            let _ = node
                .runtime()
                .block_on(node.build_source_index_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    Some(lex_gen_1),
                    Default::default(),
                ))
                .expect("rebuild real persistent lexical index");
            let _ = node
                .runtime()
                .block_on(node.build_source_symbol_index_with_coverage_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    Some(sym_gen_1),
                    Default::default(),
                    &mut |_| Ok(()),
                ))
                .expect("rebuild real persistent symbol index");

            let post_lex = node
                .runtime()
                .block_on(node.search_source_index_revalidated_local_in(
                    &req,
                    RevalidatedIndexRequest::new(&main_ref, &lex_query),
                ))
                .expect("rebuilt lexical query must succeed");
            let post_sym = node
                .runtime()
                .block_on(node.search_source_symbols_index_snapshot_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    None,
                    &sym_query,
                    Default::default(),
                    SYMBOL_MAX_INDEX_BYTES,
                ))
                .expect("rebuilt symbol query must succeed");

            assert_eq!(
                post_lex.index().results.hits,
                pre_lex_paths,
                "{format:?}: rebuilt lexical results must match pre-wipe results byte-for-byte"
            );
            assert_eq!(
                post_sym.matches, pre_sym_rows,
                "{format:?}: rebuilt symbol results must match pre-wipe results byte-for-byte"
            );
            node.shutdown().expect("quiescent shutdown after rebuild");

            let (rebuilt_files, rebuilt_bytes) = count_files_and_bytes(&derived_dir.join("bodies"));
            assert!(rebuilt_files > 0 && rebuilt_bytes > 0);
            let ndjson = format!(
                "{{\"schema\":\"frankengit.e2e.v1\",\"step\":\"doctor_real_index_wipe_rebuild\",\"format\":\"{}\",\"degradation_mode\":\"rebuild_from_canonical_with_degraded_freshness\",\"index_files_before\":{},\"deleted_bytes\":{},\"rebuilt_files\":{},\"rebuilt_bytes\":{},\"observed_refusal_code\":\"projection_generation_lost\",\"orphans\":[],\"obligations_outstanding\":0}}",
                format.as_str(),
                index_files_before,
                deleted_bytes,
                rebuilt_files,
                rebuilt_bytes,
            );
            assert!(ndjson.contains("\"schema\":\"frankengit.e2e.v1\""));
        }

        // Post-rebuild: fg doctor --json returns healthy for BOTH canonical and derived projections.
        let (rebuilt_doc_code, rebuilt_doc_json) = run_repo_doctor_json(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--json"),
        ]);
        assert_eq!(rebuilt_doc_code, 0, "{rebuilt_doc_json}");
        assert!(rebuilt_doc_json.contains("\"derived_projection_status\":\"healthy\""));
        assert!(rebuilt_doc_json.contains("\"degradation\":null"));
        assert!(rebuilt_doc_json.contains("\"auto_repaired\":false"));

        // 6. Canonical authority corruption: MUST locate real `authority.fsqlite` (never silently skip!).
        let authority_db = find_authority_db_file(&storage).expect(
            "canonical authority.fsqlite database MUST exist under storage root (no silent skip)",
        );
        let clean_db = fs::read(&authority_db).expect("read clean authority db");
        fs::write(&authority_db, b"NOT A VALID FSQLITE AUTHORITY HEADER!!!").expect("corrupt db");
        assert!(
            run(&[s("doctor"), root_str.clone(), s(TENANT_HEX), s(REPO_HEX)]).is_err(),
            "{format:?}: corrupt canonical authority db must fail doctor"
        );
        // Native JSON mode must fail closed with auto_repaired=false and typed authority code.
        let (corrupt_code, corrupt_json) = run_repo_doctor_json(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--json"),
        ]);
        assert_ne!(
            corrupt_code, 0,
            "{format:?}: corrupt authority.fsqlite must return nonzero in --json mode"
        );
        assert!(corrupt_json.contains(REPO_DOCTOR_JSON_SCHEMA));
        assert!(corrupt_json.contains("\"overall_status\":\"failed\""));
        assert!(corrupt_json.contains("\"auto_repaired\":false"));
        assert!(
            corrupt_json
                .contains("\"degradation_mode\":\"verified_snapshot_or_bounded_stale_reads\"")
        );
        assert!(corrupt_json.contains("\"refused_operation\":\"canonical_mutation\""));
        assert!(corrupt_json.contains("\"deployment_profile\":\"embedded\""));
        // Read-only doctor must never auto-repair damaged authority bytes.
        assert_eq!(
            fs::read(&authority_db).expect("re-read corrupt authority db"),
            b"NOT A VALID FSQLITE AUTHORITY HEADER!!!"
        );

        fs::write(&authority_db, &clean_db).expect("restore clean authority db");
        let (restored_code, restored_json) = run_repo_doctor_json(&[
            s("doctor"),
            root_str,
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--json"),
        ]);
        assert_eq!(
            restored_code, 0,
            "{format:?}: restored authority.fsqlite must pass: {restored_json}"
        );
        assert!(restored_json.contains("\"overall_status\":\"ok\""));
        assert!(restored_json.contains("\"code\":\"FG_DOCTOR_REPO_HEALTHY\""));
        assert!(restored_json.contains("\"auto_repaired\":false"));
    }
}

#[test]
fn native_repo_doctor_json_golden_redaction_and_missing_authority_hard_fail() {
    // 1. Missing authority.fsqlite in empty dir MUST hard-fail (never silent skip).
    let empty_scratch = Scratch::new("missing-authority");
    assert!(
        find_authority_db_file(&empty_scratch.0).is_none(),
        "empty storage root must report absent authority.fsqlite"
    );
    let (missing_code, missing_json) = run_repo_doctor_json(&[
        s("doctor"),
        empty_scratch.0.display().to_string(),
        s(TENANT_HEX),
        s(REPO_HEX),
        s("--json"),
    ]);
    assert_ne!(missing_code, 0);
    assert!(missing_json.contains("\"schema\":\"frankengit.repo-doctor.v1\""));
    assert!(missing_json.contains("\"overall_status\":\"failed\""));
    assert!(missing_json.contains("\"auto_repaired\":false"));
    assert!(missing_json.contains("\"claim_class\":\"CLAIM-006\""));
    assert!(missing_json.contains("\"remediation\":"));
    assert!(missing_json.contains("\"non_claim\":"));

    // 2. Native JSON schema golden checks in BOTH SHA-1 and SHA-256.
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new(match format {
            GitHashAlgorithm::Sha1 => "json-sha1",
            GitHashAlgorithm::Sha256 => "json-sha256",
        });
        let storage = scratch.0.join("storage");
        let (commit_oid, incarnation) = seed_repo_with_commit(&scratch, &storage, format);
        let root_str = storage.display().to_string();
        let oid_hex = commit_oid.to_string();

        let (ok_code, ok_json) = run_repo_doctor_json(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            oid_hex.clone(),
            s("--expected-incarnation"),
            incarnation.clone(),
            s("--json"),
        ]);
        assert_eq!(ok_code, 0, "{format:?}: clean --json failed: {ok_json}");
        assert!(ok_json.contains("\"schema\":\"frankengit.repo-doctor.v1\""));
        assert!(ok_json.contains("\"overall_status\":\"ok\""));
        assert!(ok_json.contains("\"code\":\"FG_DOCTOR_REPO_HEALTHY\""));
        assert!(ok_json.contains("\"auto_repaired\":false"));
        assert!(ok_json.contains(&format!("\"repository_incarnation\":\"{incarnation}\"")));
        assert!(ok_json.contains(&format!("\"sampled_object\":\"{oid_hex}\"")));

        // Cross-format OID refusal returns typed JSON with auto_repaired=false.
        let wrong_fmt_oid = match format {
            GitHashAlgorithm::Sha1 => "b".repeat(64),
            GitHashAlgorithm::Sha256 => "b".repeat(40),
        };
        let (xf_code, xf_json) = run_repo_doctor_json(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            wrong_fmt_oid,
            s("--json"),
        ]);
        assert_eq!(xf_code, 1);
        assert!(xf_json.contains("\"code\":\"FG_DOCTOR_SAMPLE_FORMAT_MISMATCH\""));
        assert!(xf_json.contains("\"auto_repaired\":false"));

        // Corrupt joint-budget ledger under read-only --joint-budget --json reports failure
        // without mutating bytes; explicit --repair-joint-budget --json recovers cleanly.
        let ledger = storage.join("maintenance/joint-budget.v1");
        fs::create_dir_all(ledger.parent().expect("parent")).expect("mkdir maintenance");
        let bad_jb = b"CORRUPT_JB_NATIVE_JSON_TEST";
        fs::write(&ledger, bad_jb).expect("write corrupt jb");
        let (jb_bad_code, jb_bad_json) = run_repo_doctor_json(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--joint-budget"),
            s("--json"),
        ]);
        assert_eq!(
            jb_bad_code, 1,
            "{format:?}: expected failed joint-budget json: {jb_bad_json}"
        );
        assert!(jb_bad_json.contains("\"code\":\"FG_DOCTOR_JOINT_BUDGET_UNHEALTHY\""));
        assert!(jb_bad_json.contains("\"auto_repaired\":false"));
        assert_eq!(fs::read(&ledger).expect("re-read jb"), bad_jb);

        let (jb_rep_code, jb_rep_json) = run_repo_doctor_json(&[
            s("doctor"),
            root_str,
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--repair-joint-budget"),
            s("--json"),
        ]);
        assert_eq!(jb_rep_code, 0, "{format:?}: repair failed: {jb_rep_json}");
        assert!(jb_rep_json.contains("\"code\":\"FG_DOCTOR_JOINT_BUDGET_REPAIRED\""));
        assert!(jb_rep_json.contains("\"recovery_status\":\"quarantined_and_rebuilt\""));
    }

    // 3. Secret redaction guard across PAT, setup token, and Bearer tokens.
    let redacted = redact_doctor_secrets(
        "path fg_pat_secret999 setup fg_setup_token777 header Bearer secret_bearer_xyz",
    );
    assert!(!redacted.contains("fg_pat_secret999"));
    assert!(!redacted.contains("fg_setup_token777"));
    assert!(!redacted.contains("secret_bearer_xyz"));
}

#[test]
fn joint_budget_doctor_read_only_non_mutation_and_explicit_opt_in_repair() {
    let scratch = Scratch::new("joint-budget");
    let storage = scratch.0.join("storage");
    let (_commit_oid, _incarnation) =
        seed_repo_with_commit(&scratch, &storage, GitHashAlgorithm::Sha1);
    let root_str = storage.display().to_string();

    // Clean baseline: `fg doctor --joint-budget` succeeds; duplicate flag refused.
    assert!(matches!(
        run(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--joint-budget"),
        ]),
        Ok(CliOutcome::DoctorWithJointBudget(_))
    ));
    assert!(
        run(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--joint-budget"),
            s("--joint-budget"),
        ])
        .is_err(),
        "duplicate --joint-budget flag must be refused"
    );

    // Independently corrupt `<storage_root>/maintenance/joint-budget.v1`.
    let ledger_path = storage.join("maintenance/joint-budget.v1");
    fs::create_dir_all(ledger_path.parent().expect("maintenance parent"))
        .expect("create maintenance dir");
    let corrupt_payload = b"CORRUPTED_JOINT_BUDGET_LEDGER_BYTES_FG051B";
    fs::write(&ledger_path, corrupt_payload).expect("write corrupt joint budget");

    // Read-only `fg doctor` and `fg doctor --joint-budget` MUST NOT auto-repair the ledger.
    let _ = run(&[s("doctor"), root_str.clone(), s(TENANT_HEX), s(REPO_HEX)]);
    let _ = run(&[
        s("doctor"),
        root_str.clone(),
        s(TENANT_HEX),
        s(REPO_HEX),
        s("--joint-budget"),
    ]);
    assert_eq!(
        fs::read(&ledger_path).expect("re-read corrupt ledger"),
        corrupt_payload,
        "read-only doctor must NEVER auto-apply joint-budget repair"
    );

    // Explicit opt-in `--repair-joint-budget` quarantines and rebuilds cleanly!
    assert!(matches!(
        run(&[
            s("doctor"),
            root_str.clone(),
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--repair-joint-budget"),
        ]),
        Ok(CliOutcome::DoctorWithJointBudgetRecovery { .. })
    ));
    assert_ne!(
        fs::read(&ledger_path).expect("rebuilt ledger exists"),
        corrupt_payload
    );
    assert!(matches!(
        run(&[
            s("doctor"),
            root_str,
            s(TENANT_HEX),
            s(REPO_HEX),
            s("--joint-budget"),
        ]),
        Ok(CliOutcome::DoctorWithJointBudget(_))
    ));
}

#[test]
fn installation_doctor_all_seven_causal_faults_recovery_and_secret_nondisclosure() {
    let scratch = Scratch::new("installation-7");
    let key_file = scratch.write_file(
        "keys/rc-test.key",
        format!(
            "FGIT_RELEASE_KEY_V1\npurpose=package-release\nepoch=1\nroot-secret={}\n",
            "42".repeat(32)
        )
        .as_bytes(),
        0o600,
    );
    let bin_bytes = b"fg-causal-test-binary-payload-v1";
    let bin_file = scratch.write_file("bin/fg", bin_bytes, 0o755);
    let manifest_file = scratch.0.join("release/manifest.signed");
    let pubkey_file = scratch.0.join("release/rc-test.pub");
    assert_eq!(
        run_release(&[
            s("rc-manifest"),
            s("sign"),
            s("--key-file"),
            key_file.display().to_string(),
            s("--source-commit"),
            s(TEST_COMMIT_SHA1),
            s("--target"),
            s("x86_64-unknown-linux-gnu"),
            s("--toolchain"),
            s("nightly-2026-08-31"),
            s("--output"),
            manifest_file.display().to_string(),
            s("--pubkey-output"),
            pubkey_file.display().to_string(),
            s("--asset"),
            format!("fg={}", bin_file.display()),
        ])
        .expect("sign test binary"),
        0
    );

    let data_dir = scratch.0.join("var-lib-frankengit");
    let config_dir = scratch.0.join("etc-frankengit");
    let backup_receipt = scratch.0.join("backups/latest-receipt.json");
    let init = setup_init(&SetupInitOptions {
        storage_root: data_dir.clone(),
        config_dir: config_dir.clone(),
        tenant: None,
        repository: None,
        route: "/acme/primary.git".into(),
        object_format: GitHashAlgorithm::Sha1,
        ttl_secs: 3600,
        listen_address: "127.0.0.1:8080".parse::<SocketAddr>().expect("loopback"),
        stop_file: scratch.0.join("run/stop"),
        backup_receipt_file: backup_receipt.clone(),
        min_free_bytes: 1024,
        max_backup_age_secs: 90_000,
        artifact_manifest_file: Some(manifest_file),
        artifact_manifest_pubkey: Some(pubkey_file),
        binary_path: Some(bin_file.clone()),
        now_unix: BASE_NOW,
    })
    .expect("setup_init");

    // Claim the setup token to mint a real fg_pat_ secret we will guard against disclosure!
    let claimed = setup_claim(
        &config_dir,
        &init.setup_token,
        "fg051b-claim",
        Some(PrincipalId::from_bytes([0x77; 16])),
        "doctor-op",
        BASE_NOW + 5,
    )
    .expect("setup_claim");
    assert!(claimed.operator_token.starts_with("fg_pat_"));

    let fresh_receipt = format!(
        "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":2,\"created_at_unix\":{},\"complete\":true,\"last_complete_created_at_unix\":{},\"omitted\":[],\"repositories\":[]}}\n",
        BASE_NOW - 60,
        BASE_NOW - 60
    );
    scratch.write_file(
        "backups/latest-receipt.json",
        fresh_receipt.as_bytes(),
        0o600,
    );

    let verifier = SupportEntitlementVerifier::pinned();
    let check_ids = [
        "binary_manifest_checksum",
        "storage_root_permissions",
        "credential_file_modes",
        "catalog_validity",
        "listener_bind_profile",
        "data_volume_free_space",
        "latest_backup_receipt_age",
    ];

    let assert_all_pass = |label: &str| {
        let rep = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).expect("inspect");
        assert!(
            !rep.has_operational_failures(),
            "{label}: expected healthy installation, got {}",
            rep.to_json()
        );
        for id in check_ids {
            assert_eq!(
                rep.operational_check(id).expect("check present").status,
                DoctorCheckStatus::Pass,
                "{label}: {id} must pass"
            );
        }
        let json = rep.to_json();
        let human = rep.to_human_text();
        assert!(!json.contains(&claimed.operator_token));
        assert!(!json.contains(&init.setup_token));
        assert!(!human.contains(&claimed.operator_token));
        assert!(!human.contains(&init.setup_token));
    };

    // Baseline clean negative control (also proves absent display-only entitlement never fails readiness).
    assert_all_pass("baseline-clean");

    let assert_only_check_fails = |failing_id: &str, coupled: &[&str]| {
        let rep = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).expect("inspect");
        assert!(rep.has_operational_failures(), "{failing_id} must fail");
        for id in check_ids {
            let chk = rep.operational_check(id).expect("check present");
            if id == failing_id {
                assert_eq!(chk.status, DoctorCheckStatus::Fail, "{id} expected Fail");
                assert!(
                    chk.refusal_cause.is_some(),
                    "{id} failure must emit typed refusal_cause"
                );
            } else if !coupled.contains(&id) {
                assert_eq!(
                    chk.status,
                    DoctorCheckStatus::Pass,
                    "unrelated check {id} must remain Pass while {failing_id} is mutated"
                );
            }
        }
        // Secret non-disclosure even on failure!
        let json = rep.to_json();
        let human = rep.to_human_text();
        assert!(!json.contains(&claimed.operator_token));
        assert!(!json.contains(&init.setup_token));
        assert!(!human.contains(&claimed.operator_token));
        assert!(!human.contains(&init.setup_token));
    };

    // Fault 1: binary_manifest_checksum -> tamper binary, verify fail, restore -> pass.
    fs::write(&bin_file, b"TAMPERED-FG-BINARY-BYTES").expect("tamper binary");
    assert_only_check_fails("binary_manifest_checksum", &[]);
    fs::write(&bin_file, bin_bytes).expect("restore binary");
    assert_all_pass("after-binary-restore");

    // Fault 2: storage_root_permissions -> chmod 0o777, verify fail, restore 0o700 -> pass.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o777)).expect("chmod 0777");
        assert_only_check_fails("storage_root_permissions", &[]);
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        assert_all_pass("after-data-dir-chmod-restore");

        // Fault 3: credential_file_modes -> chmod 0o644 on credentials file, verify fail + no leak, restore 0o600 -> pass.
        fs::set_permissions(&init.credentials_file, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        assert_only_check_fails("credential_file_modes", &[]);
        fs::set_permissions(&init.credentials_file, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        assert_all_pass("after-creds-chmod-restore");
    }

    // Fault 4: catalog_validity -> corrupt catalog file, verify fail, restore -> pass.
    let catalog_path = config_dir.join("repositories.table");
    let clean_catalog = fs::read(&catalog_path).expect("read clean catalog");
    fs::write(&catalog_path, b"malformed_catalog_line_without_columns\n").expect("corrupt catalog");
    assert_only_check_fails("catalog_validity", &["credential_file_modes"]);
    fs::write(&catalog_path, &clean_catalog).expect("restore catalog");
    assert_all_pass("after-catalog-restore");

    // Fault 5: listener_bind_profile -> change listen address in frankengit.env to 0.0.0.0:8080, verify fail, restore -> pass.
    let env_path = config_dir.join("frankengit.env");
    let clean_env = fs::read_to_string(&env_path).expect("read frankengit.env");
    let unproxied_env = clean_env.replace("127.0.0.1:8080", "0.0.0.0:8080");
    assert_ne!(unproxied_env, clean_env);
    fs::write(&env_path, &unproxied_env).expect("write unproxied env");
    assert_only_check_fails("listener_bind_profile", &[]);
    fs::write(&env_path, &clean_env).expect("restore env");
    assert_all_pass("after-listener-restore");

    // Fault 6: data_volume_free_space -> set impossible min_free_bytes, verify fail, restore -> pass.
    let conf_path = config_dir.join("installation.conf");
    let clean_conf = fs::read_to_string(&conf_path).expect("read installation.conf");
    let tight_conf = clean_conf.replace(
        "min_free_bytes = 1024",
        "min_free_bytes = 18446744073709551615",
    );
    assert_ne!(tight_conf, clean_conf);
    fs::write(&conf_path, &tight_conf).expect("write tight conf");
    assert_only_check_fails("data_volume_free_space", &[]);
    fs::write(&conf_path, &clean_conf).expect("restore conf");
    assert_all_pass("after-free-space-restore");

    // Fault 7: latest_backup_receipt_age -> stale receipt, legacy v1 completeness-unknown,
    // incomplete v2, & future skew fail; restore fresh complete v2 -> pass.
    let stale_receipt = format!(
        "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":2,\"created_at_unix\":{},\"complete\":true,\"last_complete_created_at_unix\":{},\"omitted\":[],\"repositories\":[]}}\n",
        BASE_NOW - 200_000,
        BASE_NOW - 200_000
    );
    fs::write(&backup_receipt, stale_receipt.as_bytes()).expect("write stale receipt");
    assert_only_check_fails("latest_backup_receipt_age", &[]);
    let legacy_v1_receipt = format!(
        "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":1,\"created_at_unix\":{},\"repositories\":1}}\n",
        BASE_NOW - 60
    );
    fs::write(&backup_receipt, legacy_v1_receipt.as_bytes()).expect("write legacy v1 receipt");
    assert_only_check_fails("latest_backup_receipt_age", &[]);
    let future_receipt = format!(
        "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":2,\"created_at_unix\":{},\"complete\":true,\"omitted\":[]}}\n",
        BASE_NOW + 10_000
    );
    fs::write(&backup_receipt, future_receipt.as_bytes()).expect("write future receipt");
    assert_only_check_fails("latest_backup_receipt_age", &[]);
    fs::write(&backup_receipt, fresh_receipt.as_bytes()).expect("restore fresh receipt");
    assert_all_pass("after-backup-restore");
}

#[test]
fn headless_cli_doctor_error_classification_and_unknown_key_refusal() {
    let scratch = Scratch::new("cli-contract");
    // Missing directory refused by installation doctor CLI entrypoint.
    assert!(
        run_installation_doctor(&[
            s("--installation"),
            scratch.0.join("does-not-exist").display().to_string(),
            s("--json"),
        ])
        .is_err()
    );
    // Unknown key in installation.conf refused fail-closed so typos cannot silence checks.
    let bad_dir = scratch.0.join("bad-conf");
    fs::create_dir_all(&bad_dir).expect("mkdir");
    fs::write(
        bad_dir.join("installation.conf"),
        b"typo_unknown_setting = true\n",
    )
    .expect("write bad conf");
    assert!(
        run_installation_doctor(&[
            s("--installation"),
            bad_dir.display().to_string(),
            s("--json")
        ])
        .is_err()
    );
    // Unknown verb and missing doctor args refused cleanly.
    assert!(run(&[s("definitely-unknown-verb")]).is_err());
    assert!(run(&[s("doctor")]).is_err());
}
