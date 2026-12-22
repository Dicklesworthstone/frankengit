#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

mod claims;
mod enabled_macros;
mod sheaf_overlap;

const REGISTRY_MARKER_V1: &str = "# franken-registry-v1";
const DEPENDENCY_POLICY_MARKER_V2: &str = "# franken-registry-v2";

/// Column count of `registries/dependency_policy.tsv` after FG-069 added
/// `build_script` and `proc_macro`. Named rather than repeated so a future
/// column cannot be added to `registry_schemas` while a length gate elsewhere
/// silently keeps skipping every row.
const DEPENDENCY_POLICY_COLUMNS: usize = 12;
const CONSTELLATION_MARKER: &str = "# franken-constellation-v1";
const LAYER_REPORT_MARKER: &str = "# franken-layer-report-v1";
const CRATE_LAYERS_FILE: &str = "registries/crate_layers.tsv";
const CRATE_LAYERS_COLUMNS: [&str; 5] = [
    "crate",
    "layer",
    "allowed_dependency_layers",
    "owner",
    "status",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckSet {
    All,
    Docs,
    Registries,
    Constitution,
    Constellation,
    CrateGraph,
    Claims,
    ClaimsStatus,
    LayerReport,
    SheafOverlap,
    LedgerPolicy,
    LedgerFsqlitePolicy,
    LedgerSqlmodelPolicy,
    LedgerTuiPolicy,
    LedgerConstellation,
    LedgerUnsafe,
}

impl CheckSet {
    fn parse(value: Option<&str>) -> Result<Self, String> {
        match value.unwrap_or("all") {
            "all" => Ok(Self::All),
            "docs" => Ok(Self::Docs),
            "registries" => Ok(Self::Registries),
            "constitution" => Ok(Self::Constitution),
            "constellation" => Ok(Self::Constellation),
            "crate-graph" => Ok(Self::CrateGraph),
            "claims" => Ok(Self::Claims),
            "claims-status" => Ok(Self::ClaimsStatus),
            "layer-report" => Ok(Self::LayerReport),
            "sheaf-overlap" => Ok(Self::SheafOverlap),
            "ledger-policy" => Ok(Self::LedgerPolicy),
            "ledger-fsqlite-policy" => Ok(Self::LedgerFsqlitePolicy),
            "ledger-sqlmodel-policy" => Ok(Self::LedgerSqlmodelPolicy),
            "ledger-tui-policy" => Ok(Self::LedgerTuiPolicy),
            "ledger-constellation" => Ok(Self::LedgerConstellation),
            "ledger-unsafe" => Ok(Self::LedgerUnsafe),
            other => Err(format!(
                "unknown command `{other}`; expected all, docs, registries, constitution, constellation, crate-graph, claims, claims-status, layer-report, sheaf-overlap, ledger-policy, ledger-fsqlite-policy, ledger-sqlmodel-policy, ledger-tui-policy, ledger-constellation, or ledger-unsafe"
            )),
        }
    }

    const fn includes_docs(self) -> bool {
        matches!(self, Self::All | Self::Docs)
    }

    const fn includes_registries(self) -> bool {
        matches!(self, Self::All | Self::Docs | Self::Registries)
    }

    const fn includes_constitution(self) -> bool {
        matches!(self, Self::All | Self::Constitution)
    }

    const fn is_ledger(self) -> bool {
        matches!(
            self,
            Self::LedgerPolicy
                | Self::LedgerFsqlitePolicy
                | Self::LedgerSqlmodelPolicy
                | Self::LedgerTuiPolicy
                | Self::LedgerConstellation
                | Self::LedgerUnsafe
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Invocation {
    check_set: CheckSet,
    json: bool,
    root_override: Option<PathBuf>,
    require_observed_linkage: bool,
    check_sheaf_overlap: bool,
}

fn parse_invocation(arguments: impl IntoIterator<Item = String>) -> Result<Invocation, String> {
    let mut positional = Vec::new();
    let mut json = false;
    let mut root_override = None;
    let mut require_observed_linkage = false;
    let mut check_sheaf_overlap = false;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--json" => json = true,
            "--require-observed-linkage" => require_observed_linkage = true,
            "--check-sheaf-overlap" => check_sheaf_overlap = true,
            "--root" => {
                let Some(value) = arguments.next() else {
                    return Err("--root requires a directory path".to_owned());
                };
                if root_override.replace(PathBuf::from(value)).is_some() {
                    return Err("--root may be provided only once".to_owned());
                }
            }
            _ => positional.push(argument),
        }
    }
    let check_set = CheckSet::parse(positional.first().map(String::as_str))?;
    if positional.len() > 1 {
        return Err(format!(
            "unexpected positional arguments: {:?}",
            &positional[1..]
        ));
    }
    Ok(Invocation {
        check_set,
        json,
        root_override,
        require_observed_linkage,
        check_sheaf_overlap,
    })
}

#[derive(Debug)]
struct Report {
    errors: Vec<String>,
    notes: Vec<String>,
    linkage_log: Vec<String>,
    markdown_files: usize,
    registry_rows: usize,
    rust_files: usize,
}

impl Report {
    const fn new() -> Self {
        Self {
            errors: Vec::new(),
            notes: Vec::new(),
            linkage_log: Vec::new(),
            markdown_files: 0,
            registry_rows: 0,
            rust_files: 0,
        }
    }

    fn error(&mut self, message: impl Into<String>) {
        self.errors.push(message.into());
    }
}

fn main() -> ExitCode {
    let invocation = match parse_invocation(env::args().skip(1)) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };

    let root = match invocation.root_override {
        Some(path) => match explicit_workspace_root(path) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(2);
            }
        },
        None => workspace_root(),
    };
    if invocation.check_set.is_ledger() {
        return match generate_admission_ledger(&root, invocation.check_set) {
            Ok(output) => {
                print!("{output}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("admission ledger generation failed: {error}");
                ExitCode::from(1)
            }
        };
    }
    if invocation.check_set == CheckSet::ClaimsStatus {
        return match claims::render_status(&root) {
            Ok(output) => {
                print!("{output}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("claim-status generation failed: {error}");
                ExitCode::from(1)
            }
        };
    }
    if invocation.check_set == CheckSet::LayerReport {
        let mut report = Report::new();
        let layer_report = evaluate_crate_layers(&root, &mut report);
        report.errors.sort();
        report.errors.dedup();
        print!("{}", layer_report.render());
        if report.errors.is_empty() {
            return ExitCode::SUCCESS;
        }
        for error in report.errors {
            eprintln!("layer-report error: {error}");
        }
        return ExitCode::from(1);
    }
    if invocation.check_set == CheckSet::SheafOverlap {
        let ledger = sheaf_overlap::evaluate_sheaf_overlap(&root);
        if invocation.json {
            print!("{}", ledger.render_json());
        } else {
            print!("{}", ledger.render_human());
        }
        return if ledger.is_coherent() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }
    let mut report = Report::new();
    if invocation.check_set == CheckSet::Constellation {
        check_constellation_manifests(&root, &mut report);
        check_constellation(&root, &mut report);
    } else if invocation.check_set == CheckSet::CrateGraph {
        check_workspace_crate_graph(&root, &mut report);
        check_forbidden_artifacts(&root, &mut report);
    } else if invocation.check_set == CheckSet::Claims {
        claims::check(&root, &mut report);
        claims::check_readme(&root, &mut report);
    } else {
        check_required_files(&root, &mut report);
        // Hoisted out of `check_registries` deliberately. The pin compares a
        // Rust source constant against a document, so it belongs to BOTH the
        // registry lane (which enforces the vocabulary) and the constitution
        // lane (which is where `KNOWN_STATUSES` actually lives). Running it
        // only under `includes_registries` left `verify.sh constitution` blind
        // to a divergence introduced by editing Rust -- measured, not inferred:
        // with a seventh value planted in the ledger, constitution exited 0
        // while docs exited 1. The `||` rather than a call in each branch is
        // what keeps `All` from reporting every divergence twice.
        if invocation.check_set.includes_registries()
            || invocation.check_set.includes_constitution()
        {
            check_status_vocabulary_pin(&root, &mut report);
            check_dependency_policy_rationale_versions(&root, &mut report);
        }
        if invocation.check_set.includes_registries() {
            check_registries(&root, &mut report);
        }
        if invocation.check_set.includes_docs() {
            check_markdown(&root, &mut report);
            claims::check_readme(&root, &mut report);
            check_workflows(&root, &mut report);
            check_contract_phrases(&root, &mut report);
            check_adr0010_standing_policy(&root, &mut report);
        }
        if invocation.check_set.includes_constitution() {
            check_rust_sources(&root, &mut report);
            check_workspace_crate_graph(&root, &mut report);
            let _ = evaluate_crate_layers(&root, &mut report);
            check_manifests(&root, &mut report);
            check_constellation(&root, &mut report);
            check_unsafe_ledger_policies(&root, &mut report);
            enabled_macros::check_macro_surface(
                &root,
                invocation.require_observed_linkage,
                &mut report,
            );
            check_toolchain(&root, &mut report);
        }
        if invocation.check_sheaf_overlap {
            let _ = sheaf_overlap::check_sheaf_overlap(&root, &mut report);
        }
        check_forbidden_artifacts(&root, &mut report);
    }

    if let Some(log_path) = env::var_os("FGIT_LINKAGE_LOG_PATH")
        && !log_path.is_empty()
        && invocation.check_set.includes_constitution()
    {
        let mut payload = String::new();
        for line in &report.linkage_log {
            payload.push_str(line);
            payload.push('\n');
        }
        if let Err(error) = fs::write(&log_path, payload) {
            report.error(format!(
                "cannot write FGIT_LINKAGE_LOG_PATH `{}`: {error}",
                Path::new(&log_path).display()
            ));
        }
    }

    report.errors.sort();
    report.errors.dedup();
    if invocation.json {
        print_json(&report);
    } else {
        print_human(&report);
    }

    if report.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn explicit_workspace_root(path: PathBuf) -> Result<PathBuf, String> {
    let canonical = fs::canonicalize(&path)
        .map_err(|error| format!("cannot resolve --root `{}`: {error}", path.display()))?;
    if !canonical.is_dir() {
        return Err(format!(
            "--root `{}` is not a directory",
            canonical.display()
        ));
    }
    Ok(canonical)
}

/// Resolves the repository root at runtime so a relocated binary can never
/// silently validate the checkout it was built from: prefer Cargo's runtime
/// manifest-dir variable, then walk upward from the current directory to the
/// repository sentinels, and fail closed otherwise.
fn workspace_root() -> PathBuf {
    if let Some(dir) = env::var_os("CARGO_MANIFEST_DIR")
        && let Some(root) = Path::new(&dir).parent().and_then(Path::parent)
        && root.join("registries").is_dir()
    {
        return root.to_path_buf();
    }
    let mut current = env::current_dir().expect("cannot read the current directory");
    loop {
        if current.join("registries/verification_lanes.tsv").is_file()
            && current.join("VERIFY_SPEC.md").is_file()
        {
            return current;
        }
        assert!(
            current.pop(),
            "cannot locate the FrankenGit repository root from the current directory"
        );
    }
}

fn check_required_files(root: &Path, report: &mut Report) {
    const REQUIRED: &[&str] = &[
        "Cargo.toml",
        "Cargo.lock",
        "constellation.lock",
        "rust-toolchain.toml",
        "LICENSE",
        "README.md",
        "ARCHITECTURE.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md",
        "VERIFY_SPEC.md",
        "SECURITY_THREAT_MODEL.md",
        "docs/ADR-0001-CANONICAL-STATE.md",
        "docs/AGENT_PROTOCOL.md",
        "docs/ATP_GIT_PROFILE.md",
        "docs/CALM_AND_OBLIGATIONS.md",
        "docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md",
        "docs/FRANKEN_SUITE_DEEP_DIVE_SYNTHESIS.md",
        "docs/FRESH_EYES_AUDIT_2026-08-19.md",
        "docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md",
        "docs/GIT_COMPATIBILITY_MATRIX.md",
        "docs/GIT_TREE_FS.md",
        "docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md",
        "docs/INITIAL_ISSUE_BACKLOG.md",
        "docs/LICENSING_DECISION.md",
        "docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md",
        "docs/NEGATIVE_EVIDENCE_LEDGER.md",
        "docs/NORMATIVE_PROTOCOL_CONTRACTS.md",
        "docs/OBJECT_STORE_DECISION_LOG.md",
        "docs/ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md",
        "docs/RAPTORQ_PERMEATION_MAP.md",
        "docs/RESEARCH_PROVENANCE.md",
        "registries/README.md",
        "registries/artifact_inventory.tsv",
        "registries/attack_matrix.tsv",
        "registries/calm_operations.tsv",
        "registries/claim_classes.tsv",
        "registries/claims.tsv",
        "registries/compatibility_ledger.tsv",
        "registries/compatibility_tiers.tsv",
        "registries/crate_layers.tsv",
        "registries/degradation_modes.tsv",
        "registries/dependency_policy.tsv",
        "registries/durable_objects.tsv",
        "registries/evidence_packs.tsv",
        "registries/graph_views.tsv",
        "registries/invariants.tsv",
        "registries/negative_evidence.tsv",
        "registries/performance_targets.tsv",
        "registries/publication_primitives.tsv",
        "registries/release_profiles.tsv",
        "registries/verification_lanes.tsv",
        ".github/workflows/docs-integrity.yml",
        "ops/dsr/frankengit.yaml.example",
        "scripts/verify.sh",
        "tools/registry-check/Cargo.toml",
        "tools/registry-check/src/main.rs",
    ];

    for relative in REQUIRED {
        if !root.join(relative).is_file() {
            report.error(format!("missing required file: {relative}"));
        }
    }
}

/// How many coordination classes `docs/CALM_AND_OBLIGATIONS.md` section 1 declares.
const CALM_CLASS_COUNT: usize = 7;

/// How many degradation rows `ARCHITECTURE.md` section 20 declares.
const DEGRADATION_CLASS_COUNT: usize = 12;

fn registry_schemas() -> BTreeMap<&'static str, &'static [&'static str]> {
    BTreeMap::from([
        (
            "artifact_inventory.tsv",
            &[
                "id",
                "path",
                "classification",
                "disposition",
                "rationale",
                "status",
            ][..],
        ),
        (
            "attack_matrix.tsv",
            &[
                "id",
                "threat_model_ref",
                "attack_description",
                "owning_suite",
                "status",
                "required_test_symbols",
            ][..],
        ),
        (
            "calm_operations.tsv",
            &[
                "id",
                "operation",
                "class",
                "authority",
                "proof",
                "fallback",
                "status",
            ][..],
        ),
        (
            "claim_classes.tsv",
            &[
                "id",
                "rank",
                "stronger_than",
                "required_evidence",
                "forbidden_upgrade",
                "status",
            ][..],
        ),
        (
            "claims.tsv",
            &[
                "id",
                "claim_class",
                "scope",
                "owner_invariant",
                "required_artifacts",
                "evidence_class",
                "status",
                "source_revision",
                "toolchain",
                "target_profile",
                "assumptions",
                "non_claims",
                "revalidation",
                "fallback_wording",
            ][..],
        ),
        (
            "compatibility_ledger.tsv",
            &[
                "id",
                "section",
                "surface",
                "target_status",
                "cohort",
                "release_profiles",
                "producer_suites",
                "tier_a_binding",
                "accepted_divergences",
                "owning_bead",
                "status",
            ][..],
        ),
        (
            "compatibility_tiers.tsv",
            &[
                "id",
                "tier",
                "gcm_surfaces",
                "service",
                "transport",
                "protocol",
                "object_format",
                "operation",
                "oracle_pin",
                "owning_suite",
                "status",
            ][..],
        ),
        (
            "crate_layers.tsv",
            &[
                "crate",
                "layer",
                "allowed_dependency_layers",
                "owner",
                "status",
            ][..],
        ),
        (
            "degradation_modes.tsv",
            &[
                "id",
                "failure_class",
                "architecture_failure",
                "allowed_service_mode",
                "forbidden_behavior",
                "profiles",
                "owning_subsystem",
                "owning_bead",
                "owning_suite",
                "status",
            ][..],
        ),
        (
            "dependency_policy.tsv",
            &[
                "id",
                "crate_pattern",
                "scope",
                "decision",
                "owner",
                "rationale",
                "feature_policy",
                "unsafe_policy",
                "ffi_policy",
                "status",
                // FG-069 moves only dependency_policy.tsv to its v2 schema.
                // Other registries remain v1 until their own schema migration.
                "build_script",
                "proc_macro",
            ][..],
        ),
        (
            "durable_objects.tsv",
            &[
                "id",
                "object_class",
                "canonical_identity",
                "raptorq_profile",
                "encoding_class",
                "post_decode_verification",
                "retention_owner",
                "status",
            ][..],
        ),
        (
            "evidence_packs.tsv",
            &[
                "id",
                "body_family",
                "source_path",
                "completeness_field",
                "allowed_classes",
                "status",
            ][..],
        ),
        (
            "graph_views.tsv",
            &[
                "id",
                "authority_class",
                "source",
                "builder",
                "allowed_decisions",
                "forbidden_decisions",
                "status",
            ][..],
        ),
        (
            "invariants.tsv",
            &[
                "id",
                "owner",
                "statement",
                "verification",
                "release_blocking",
                "status",
            ][..],
        ),
        (
            "negative_evidence.tsv",
            &[
                "id",
                "class",
                "hypothesis",
                "disposition",
                "evidence",
                "revisit_condition",
                "status",
            ][..],
        ),
        (
            "performance_targets.tsv",
            &[
                "id",
                "metric",
                "workload",
                "corpus",
                "object_format",
                "hardware_class",
                "hot_cold_state",
                "percentile",
                "threshold",
                "claim_class",
                "equivalence_oracle",
                "owner_bead",
                "owning_suite",
                "status",
            ][..],
        ),
        (
            "publication_primitives.tsv",
            &[
                "id",
                "object_class",
                "body_store",
                "authority_key",
                "primitive",
                "linearization",
                "recovery",
                "status",
            ][..],
        ),
        (
            "release_profiles.tsv",
            &["profile", "owner_bead", "disposition", "non_claim"][..],
        ),
        (
            "verification_lanes.tsv",
            &[
                "id",
                "command",
                "execution",
                "artifacts",
                "release_blocking",
                "status",
            ][..],
        ),
    ])
}

fn registry_marker_for(file_name: &str) -> &'static str {
    match file_name {
        "dependency_policy.tsv" => DEPENDENCY_POLICY_MARKER_V2,
        _ => REGISTRY_MARKER_V1,
    }
}

/// The closed set of CALM coordination classes, parsed from the one document
/// that defines them.
///
/// Deliberately parsed rather than restated here. A hard-coded list in this
/// checker would be a second source of truth for a closed set that already has
/// an authoritative home, and the two would drift the first time someone edited
/// one of them -- which is exactly the failure this check exists to prevent one
/// layer down, in the registry.
fn calm_coordination_classes(root: &Path, report: &mut Report) -> BTreeSet<String> {
    let path = root.join("docs/CALM_AND_OBLIGATIONS.md");
    let display = relative(root, &path);
    let mut classes = BTreeSet::new();
    let text = match fs::read_to_string(&path) {
        Ok(value) => value,
        Err(error) => {
            report.error(format!("cannot read {display}: {error}"));
            return classes;
        }
    };
    let mut in_section = false;
    for line in text.lines() {
        if line.starts_with("## 1.") {
            in_section = true;
            continue;
        }
        if in_section && line.starts_with("## ") {
            break;
        }
        if !in_section {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- `")
            && let Some((name, _)) = rest.split_once("`:")
        {
            classes.insert(name.to_owned());
        }
    }
    // Non-vacuity guard. If a documentation restructure breaks this parse, the
    // set goes empty and every registry value would match nothing -- or worse,
    // an empty set would be treated as "no constraint". Fail loudly instead: a
    // closed-set check that silently stopped constraining anything is the
    // decorative-gate failure this project keeps finding.
    if classes.len() != CALM_CLASS_COUNT {
        report.error(format!(
            "expected {CALM_CLASS_COUNT} coordination classes in {display} section 1, parsed {}; \
             the calm_operations class check would be vacuous",
            classes.len()
        ));
    }
    classes
}

fn check_registries(root: &Path, report: &mut Report) {
    let schemas = registry_schemas();
    let calm_classes = calm_coordination_classes(root, report);
    let registry_dir = root.join("registries");
    for (file_name, expected_header) in schemas {
        let path = registry_dir.join(file_name);
        let display = relative(root, &path);
        let text = match fs::read_to_string(&path) {
            Ok(value) => value,
            Err(error) => {
                report.error(format!("cannot read registry {display}: {error}"));
                continue;
            }
        };
        let mut meaningful = text
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty());
        let Some((marker_line, marker)) = meaningful.next() else {
            report.error(format!("empty registry: {display}"));
            continue;
        };
        let expected_marker = registry_marker_for(file_name);
        if marker.trim() != expected_marker {
            report.error(format!(
                "registry marker mismatch at {display}:{}: expected `{expected_marker}`",
                marker_line + 1
            ));
        }
        let Some((header_line, header)) =
            meaningful.find(|(_, line)| !line.trim().starts_with('#'))
        else {
            report.error(format!("registry has no header: {display}"));
            continue;
        };
        let actual_header = header.split('\t').collect::<Vec<_>>();
        if actual_header != expected_header {
            report.error(format!(
                "registry header mismatch at {display}:{}: expected {:?}, observed {:?}",
                header_line + 1,
                expected_header,
                actual_header
            ));
            continue;
        }

        let status_index = actual_header.iter().position(|field| *field == "status");
        // Only `calm_operations.tsv` carries a coordination class; every other
        // registry's `class`-like column means something else.
        let class_index = if file_name == "calm_operations.tsv" {
            actual_header.iter().position(|field| *field == "class")
        } else {
            None
        };
        let id_index = actual_header
            .iter()
            .position(|field| *field == "id")
            .unwrap_or(0);
        let mut ids = BTreeSet::new();
        let mut previous_id: Option<String> = None;
        for (line_index, line) in text.lines().enumerate().skip(header_line + 1) {
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let fields = line.split('\t').collect::<Vec<_>>();
            if fields.len() != actual_header.len() {
                report.error(format!(
                    "registry column count mismatch at {display}:{}: expected {}, observed {}",
                    line_index + 1,
                    actual_header.len(),
                    fields.len()
                ));
                continue;
            }
            for (index, value) in fields.iter().enumerate() {
                if value.trim().is_empty() {
                    report.error(format!(
                        "empty registry field `{}` at {display}:{}",
                        actual_header[index],
                        line_index + 1
                    ));
                }
            }
            // FG-012 acceptance 5a: the coordination class must be one of the
            // seven declared classes. This is what makes the registry rows
            // load-bearing today -- running code branches on them -- rather
            // than a design-time note nothing validates.
            if let Some(index) = class_index
                && let Some(value) = fields.get(index)
            {
                let value = value.trim();
                if !calm_classes.is_empty() && !calm_classes.contains(value) {
                    report.error(format!(
                        "unknown coordination class `{value}` at {display}:{}: \
                         docs/CALM_AND_OBLIGATIONS.md section 1 declares only {:?}",
                        line_index + 1,
                        calm_classes
                    ));
                }
            }
            let id = if file_name == "release_profiles.tsv" {
                format!("{}\t{}", fields[0], fields[1])
            } else {
                fields[id_index].to_owned()
            };
            if !ids.insert(id.clone()) {
                report.error(format!(
                    "duplicate registry id `{id}` at {display}:{}",
                    line_index + 1
                ));
            }
            if let Some(previous) = &previous_id
                && id < *previous
            {
                report.error(format!(
                    "registry IDs are not strictly sorted at {display}:{}: `{id}` follows `{previous}`",
                    line_index + 1
                ));
            }
            previous_id = Some(id);

            if let Some(index) = status_index
                && !is_known_status(fields[index])
            {
                report.error(format!(
                    "unknown status `{}` at {display}:{}",
                    fields[index],
                    line_index + 1
                ));
            }
            report.registry_rows += 1;
        }
    }

    let dependency = root.join("registries/dependency_policy.tsv");
    if let Ok(text) = fs::read_to_string(dependency) {
        for required in ["asupersync", "tokio*", "libgit2*", "upstream-git"] {
            if !text
                .lines()
                .any(|line| line.split('\t').nth(1) == Some(required))
            {
                report.error(format!(
                    "dependency registry lacks required constitutional row `{required}`"
                ));
            }
        }
    }
    check_evidence_packs(root, report);
    check_attack_matrix(root, report);
    check_degradation_modes(root, report);
    check_compatibility_ledger(root, report);
    check_compatibility_tiers(root, report);
    check_artifact_inventory(root, report);
    check_negative_evidence_ledger_parity(root, report);
    check_release_profiles(root, report);
    check_performance_targets(root, report);
    let _ = load_plane_only_runtime_rules(root, report, false);
    claims::check(root, report);
}

/// Validates `registries/performance_targets.tsv` (`frankengit-root-doctrine-x2mv.4.63`).
///
/// Enforces that every single-node performance/unit-economics target row:
/// - carries a strictly shaped `PERF-NNN` identifier;
/// - stays within benchmark/SLO claim classes (`CLAIM-006` or `CLAIM-005`) and
///   never inflates a benchmark into a proof/model/invariant (`CLAIM-001..004`);
/// - declares explicit hash format (`sha1`/`sha256`), hot/cold state, percentile,
///   quantitative comparator threshold, and non-placeholder equivalence oracle;
/// - points to an existing benchmark suite (`fge_kind benchmark`); and
/// - binds at least one writer-throughput row to `frankengit-root-doctrine-x2mv.4.9`
///   and covers both SHA-1 and SHA-256 hash domains.
fn check_performance_targets(root: &Path, report: &mut Report) {
    let path = root.join("registries/performance_targets.tsv");
    let display = relative(root, &path);
    let Ok(text) = fs::read_to_string(&path) else {
        return; // The generic registry gate reports the missing file.
    };
    let mut in_header = true;
    let mut row_count = 0usize;
    let mut saw_sha1 = false;
    let mut saw_sha256 = false;
    let mut saw_x2mv49_writer_row = false;
    for (line_index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if in_header {
            in_header = false;
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 14 {
            continue; // The generic registry gate reports the column count.
        }
        row_count += 1;
        let at = line_index + 1;
        let (
            id,
            metric,
            _workload,
            _corpus,
            object_format,
            _hw,
            hot_cold,
            percentile,
            threshold,
            claim_class,
            oracle,
            owner_bead,
            owning_suite,
            _status,
        ) = (
            fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6], fields[7],
            fields[8], fields[9], fields[10], fields[11], fields[12], fields[13],
        );

        let valid_id = id
            .strip_prefix("PERF-")
            .is_some_and(|digits| digits.len() == 3 && digits.bytes().all(|b| b.is_ascii_digit()));
        if !valid_id {
            report.error(format!(
                "performance target row `{id}` at {display}:{at} must use `PERF-NNN` identifier"
            ));
        }
        match object_format {
            "sha1" => saw_sha1 = true,
            "sha256" => saw_sha256 = true,
            "sha1,sha256" => {
                saw_sha1 = true;
                saw_sha256 = true;
            }
            _ => report.error(format!(
                "performance target row `{id}` at {display}:{at} has invalid object_format `{object_format}`"
            )),
        }
        if !matches!(hot_cold, "hot" | "warm" | "cold" | "hot,cold") {
            report.error(format!(
                "performance target row `{id}` at {display}:{at} has invalid hot_cold_state `{hot_cold}`"
            ));
        }
        if !matches!(percentile, "p50" | "p95" | "p99" | "exact" | "ratio") {
            report.error(format!(
                "performance target row `{id}` at {display}:{at} has invalid percentile `{percentile}`"
            ));
        }
        if !(threshold.contains("<=") || threshold.contains(">=") || threshold.contains('=')) {
            report.error(format!(
                "performance target row `{id}` at {display}:{at} threshold `{threshold}` must state an explicit bound (`<=`, `>=`, or `=`)"
            ));
        }
        if !matches!(claim_class, "CLAIM-006" | "CLAIM-005") {
            report.error(format!(
                "performance target row `{id}` at {display}:{at} uses forbidden claim_class `{claim_class}`; performance targets must not exceed CLAIM-005/CLAIM-006"
            ));
        }
        let oracle_lower = oracle.trim().to_ascii_lowercase();
        if oracle_lower.is_empty() || matches!(oracle_lower.as_str(), "-" | "none" | "tbd" | "todo")
        {
            report.error(format!(
                "performance target row `{id}` at {display}:{at} must declare a concrete equivalence_oracle"
            ));
        }
        if metric.contains("writer_throughput") && owner_bead == "frankengit-root-doctrine-x2mv.4.9"
        {
            saw_x2mv49_writer_row = true;
        }
        match fs::read_to_string(root.join(owning_suite)) {
            Err(_) => report.error(format!(
                "performance target row `{id}` at {display}:{at} names non-existent owning_suite `{owning_suite}`"
            )),
            Ok(source) => {
                if !source
                    .lines()
                    .any(|line| line.trim() == "fge_kind benchmark")
                {
                    report.error(format!(
                        "performance target row `{id}` at {display}:{at}: owning_suite `{owning_suite}` must declare `fge_kind benchmark`"
                    ));
                }
            }
        }
    }
    if row_count == 0 {
        report.error(format!(
            "{display} must declare at least one performance target row"
        ));
        return;
    }
    if !saw_sha1 || !saw_sha256 {
        report.error(format!(
            "{display} must cover both sha1 and sha256 object formats"
        ));
    }
    if !saw_x2mv49_writer_row {
        report.error(format!(
            "{display} must bind a writer_throughput row to owner_bead `frankengit-root-doctrine-x2mv.4.9`"
        ));
    }
}

/// Validates `registries/release_profiles.tsv` against its profile documents and
/// expected-suite manifests (`frankengit-epic-zy8q.56`).
///
/// Every row must declare `kept` (with `non_claim == "-"`) or `excluded` (with
/// a concrete non-claim text). For `single-node`, every excluded owner and its
/// published non-claim must appear in `docs/SINGLE_NODE_RELEASE_PROFILE.md`, and
/// the distinct `owning_bead` set of `required` rows in
/// `scripts/e2e/manifests/single-node.tsv` must equal the `kept` owner set.
fn check_release_profiles(root: &Path, report: &mut Report) {
    let path = root.join("registries/release_profiles.tsv");
    let display = relative(root, &path);
    let Ok(text) = fs::read_to_string(&path) else {
        return;
    };
    let mut kept_single_node = BTreeSet::new();
    let mut excluded_single_node: Vec<(String, String)> = Vec::new();
    let mut saw_header = false;
    for (line_index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !saw_header {
            saw_header = true;
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 4 {
            continue;
        }
        let profile = fields[0].trim();
        let owner_bead = fields[1].trim();
        let disposition = fields[2].trim();
        let non_claim = fields[3].trim();
        match disposition {
            "kept" => {
                if non_claim != "-" {
                    report.error(format!(
                        "{display}:{}: kept owner `{owner_bead}` must use `-` for non_claim, observed `{non_claim}`",
                        line_index + 1
                    ));
                }
                if profile == "single-node" {
                    kept_single_node.insert(owner_bead.to_owned());
                }
            }
            "excluded" => {
                if non_claim.is_empty() || non_claim == "-" {
                    report.error(format!(
                        "{display}:{}: excluded owner `{owner_bead}` must state an explicit non_claim",
                        line_index + 1
                    ));
                }
                if profile == "single-node" {
                    excluded_single_node.push((owner_bead.to_owned(), non_claim.to_owned()));
                }
            }
            other => {
                report.error(format!(
                    "{display}:{}: invalid release profile disposition `{other}` for `{owner_bead}`; expected `kept` or `excluded`",
                    line_index + 1
                ));
            }
        }
    }

    if kept_single_node.is_empty() {
        report.error(format!(
            "{display}: profile `single-node` declares no `kept` owner rows"
        ));
        return;
    }

    let doc_path = root.join("docs/SINGLE_NODE_RELEASE_PROFILE.md");
    match fs::read_to_string(&doc_path) {
        Ok(doc) => {
            for (owner_bead, non_claim) in &excluded_single_node {
                if !doc.contains(owner_bead) {
                    report.error(format!(
                        "docs/SINGLE_NODE_RELEASE_PROFILE.md omits excluded single-node owner `{owner_bead}` from {display}"
                    ));
                }
                if !doc.contains(non_claim) {
                    report.error(format!(
                        "docs/SINGLE_NODE_RELEASE_PROFILE.md omits non-claim text for excluded single-node owner `{owner_bead}`"
                    ));
                }
            }
        }
        Err(error) => {
            report.error(format!(
                "cannot read docs/SINGLE_NODE_RELEASE_PROFILE.md required by {display}: {error}"
            ));
        }
    }

    let manifest_path = root.join("scripts/e2e/manifests/single-node.tsv");
    match fs::read_to_string(&manifest_path) {
        Ok(manifest) => {
            let mut manifest_required_owners = BTreeSet::new();
            for (line_index, line) in manifest.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let fields = line.split('\t').collect::<Vec<_>>();
                if fields.len() != 8 {
                    report.error(format!(
                        "scripts/e2e/manifests/single-node.tsv:{}: expected 8 tab-separated columns, observed {}",
                        line_index + 1,
                        fields.len()
                    ));
                    continue;
                }
                if fields[5].trim() == "required" {
                    manifest_required_owners.insert(fields[1].trim().to_owned());
                }
            }
            for missing in kept_single_node.difference(&manifest_required_owners) {
                report.error(format!(
                    "scripts/e2e/manifests/single-node.tsv missing required suite row for kept owner `{missing}`"
                ));
            }
            for extra in manifest_required_owners.difference(&kept_single_node) {
                report.error(format!(
                    "scripts/e2e/manifests/single-node.tsv declares required owner `{extra}` not listed as `kept` in {display}"
                ));
            }
        }
        Err(error) => {
            report.error(format!(
                "cannot read scripts/e2e/manifests/single-node.tsv required by {display}: {error}"
            ));
        }
    }
}

/// The four classes that VERIFY_SPEC §4 makes a closed per-pack declaration.
///
/// This is intentionally a protocol vocabulary in the checker, rather than a
/// free-form registry field: admitting a fifth spelling or omitting one would
/// make a pack's declared replay contract ambiguous at the release gate.
const REPLAY_COMPLETENESS_CLASSES: [&str; 4] = [
    "replayable",
    "structural-replay",
    "verifiable-with-named-artifacts",
    "audit-only",
];

/// Refuses an evidence-pack registry row unless it names the body that emits
/// it, the required canonical field, and exactly the four closed replay
/// classes. It also checks the body source, so a registry row cannot keep the
/// gate green after the encoder stops carrying that declaration.
fn check_evidence_packs(root: &Path, report: &mut Report) {
    let registry_path = root.join("registries/evidence_packs.tsv");
    let display = relative(root, &registry_path);
    let registry = match fs::read_to_string(&registry_path) {
        Ok(value) => value,
        Err(_) => return, // The generic registry gate reports the missing file.
    };
    let mut registered = BTreeMap::<String, String>::new();
    let expected_classes = REPLAY_COMPLETENESS_CLASSES
        .iter()
        .map(|class| (*class).to_owned())
        .collect::<BTreeSet<_>>();

    for (line_index, line) in registry.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') || line.starts_with("id\t")
        {
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 6 {
            continue; // The generic registry gate reports the malformed row.
        }
        let family = fields[1].trim();
        let source_path = fields[2].trim();
        let field = fields[3].trim();
        let classes = fields[4]
            .split(',')
            .map(str::trim)
            .filter(|class| !class.is_empty())
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        let line_number = line_index + 1;

        if field != "replay_completeness" {
            report.error(format!(
                "evidence pack `{family}` at {display}:{line_number} declares completeness field `{field}`, \
                 but every evidence pack must declare `replay_completeness`"
            ));
        }
        if classes != expected_classes {
            report.error(format!(
                "evidence pack `{family}` at {display}:{line_number} must declare exactly replay classes {:?}, observed {:?}",
                expected_classes, classes
            ));
        }

        let relative_source = Path::new(source_path);
        if relative_source.is_absolute()
            || relative_source
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
            || !relative_source.starts_with("crates/fgit-evidence/src/")
        {
            report.error(format!(
                "evidence pack `{family}` at {display}:{line_number} has invalid fgit-evidence source path `{source_path}`"
            ));
            continue;
        }
        let source = root.join(relative_source);
        let source_text = match fs::read_to_string(&source) {
            Ok(value) => value,
            Err(error) => {
                report.error(format!(
                    "evidence pack `{family}` at {display}:{line_number} cannot read {source_path}: {error}"
                ));
                continue;
            }
        };
        let family_marker =
            format!("const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static(\"{family}\");");
        if !source_text.contains(&family_marker) {
            report.error(format!(
                "evidence pack `{family}` at {display}:{line_number} is not emitted by `{source_path}`"
            ));
        }
        for marker in [
            "pub enum ReplayCompleteness",
            "Replayable",
            "Structural",
            "VerifiableIfSupplied",
            "AuditOnly",
            "replay_completeness: ReplayCompleteness",
            "out.write_raw_byte(self.context.replay_completeness.code())",
            "ReplayCompleteness::from_code(",
        ] {
            if !source_text.contains(marker) {
                report.error(format!(
                    "evidence pack `{family}` at {display}:{line_number} source `{source_path}` \
                     does not encode required replay completeness marker `{marker}`"
                ));
            }
        }
        registered.insert(family.to_owned(), source_path.to_owned());
    }

    let mut emitted = BTreeSet::new();
    let mut sources = Vec::new();
    collect_files(&root.join("crates/fgit-evidence/src"), &mut sources);
    sources.sort();
    for source in sources.into_iter().filter(|source| {
        source
            .extension()
            .and_then(OsStr::to_str)
            .is_some_and(|extension| extension == "rs")
    }) {
        let source_display = relative(root, &source);
        let source_text = match fs::read_to_string(&source) {
            Ok(value) => value,
            Err(_) => continue,
        };
        for family in canonical_body_families(&source_text, &source_display, report) {
            emitted.insert(family);
        }
    }
    let registered_families = registered.keys().cloned().collect::<BTreeSet<_>>();
    for family in emitted.difference(&registered_families) {
        report.error(format!(
            "fgit-evidence emits canonical evidence pack family `{family}` without a replay-completeness declaration in registries/evidence_packs.tsv"
        ));
    }
    for family in registered.keys() {
        if !emitted.contains(family) {
            report.error(format!(
                "registries/evidence_packs.tsv declares `{family}`, but its source does not emit that canonical evidence pack"
            ));
        }
    }
}

/// Extract direct `CanonicalBody` family literals from one evidence source.
/// A body whose family is indirect is refused: the registry must bind the
/// concrete family used in its canonical frame, not an alias a textual gate
/// cannot prove belongs to this body.
fn canonical_body_families(source: &str, display: &str, report: &mut Report) -> BTreeSet<String> {
    const IMPLEMENTATION: &str = "impl CanonicalBody for";
    const FAMILY: &str = "const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static(\"";
    let mut families = BTreeSet::new();
    let mut remainder = source;
    while let Some(offset) = remainder.find(IMPLEMENTATION) {
        remainder = &remainder[offset + IMPLEMENTATION.len()..];
        let Some(end) = remainder.find("fn write_payload") else {
            report.error(format!(
                "canonical evidence body in {display} has no write_payload implementation"
            ));
            break;
        };
        let implementation = &remainder[..end];
        let Some(family_offset) = implementation.find(FAMILY) else {
            report.error(format!(
                "canonical evidence body in {display} has no direct SCHEMA_FAMILY literal"
            ));
            continue;
        };
        let literal = &implementation[family_offset + FAMILY.len()..];
        let Some(end) = literal.find("\")") else {
            report.error(format!(
                "canonical evidence body in {display} has an unterminated SCHEMA_FAMILY literal"
            ));
            continue;
        };
        families.insert(literal[..end].to_owned());
    }
    families
}

/// How many threat controls `SECURITY_THREAT_MODEL.md` section 7 declares.
const THREAT_MODEL_SECTION_7_COUNT: usize = 15;

/// The closed set of threat controls, parsed from SECURITY_THREAT_MODEL.md section 7.
fn security_threat_model_controls(root: &Path, report: &mut Report) -> BTreeSet<String> {
    let path = root.join("SECURITY_THREAT_MODEL.md");
    let display = relative(root, &path);
    let mut controls = BTreeSet::new();
    let text = match fs::read_to_string(&path) {
        Ok(value) => value,
        Err(error) => {
            report.error(format!("cannot read {display}: {error}"));
            return controls;
        }
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("### 7.") {
            let section_num = match rest.split_once(' ') {
                Some((num, _)) => format!("7.{num}"),
                None => format!("7.{rest}"),
            };
            controls.insert(section_num);
        }
    }
    if controls.len() != THREAT_MODEL_SECTION_7_COUNT {
        report.error(format!(
            "expected {THREAT_MODEL_SECTION_7_COUNT} threat controls in {display} section 7, parsed {}; \
             the attack_matrix completeness check would be vacuous",
            controls.len()
        ));
    }
    controls
}

/// Returns true if a Rust source file declares a function named `symbol`.
fn rust_source_declares_fn(source: &str, symbol: &str) -> bool {
    let needle = format!("fn {symbol}(");
    source.lines().any(|line| {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            return false;
        }
        trimmed.contains(&needle)
            || trimmed.starts_with(&format!("pub fn {symbol}("))
            || trimmed.starts_with(&format!("async fn {symbol}("))
            || trimmed.starts_with(&format!("pub async fn {symbol}("))
    })
}

/// Returns true if a shell suite script references `symbol` on a non-comment line.
fn shell_suite_declares_symbol(source: &str, symbol: &str) -> bool {
    source.lines().any(|line| {
        let trimmed = line.trim_start();
        !trimmed.starts_with('#') && trimmed.contains(symbol)
    })
}

/// Validates that every attack row in `registries/attack_matrix.tsv` binds to a
/// declared threat control in `SECURITY_THREAT_MODEL.md`, names real existing
/// suite file(s) with non-zero Rust tests, semantically verifies every declared
/// symbol in `required_test_symbols` against the bound suite file(s), and that
/// every threat control has >= 1 attack row (completeness).
fn check_attack_matrix(root: &Path, report: &mut Report) {
    let expected_controls = security_threat_model_controls(root, report);
    let path = root.join("registries/attack_matrix.tsv");
    let display = relative(root, &path);
    let text = match fs::read_to_string(&path) {
        Ok(value) => value,
        Err(_) => return, // The generic registry gate reports the missing file.
    };
    let mut covered_controls = BTreeSet::new();
    let mut in_header = true;
    for (line_index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if in_header {
            in_header = false;
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 6 {
            continue;
        }
        let row_id = fields[0].trim();
        let threat_ref = fields[1].trim();
        let suites_raw = fields[3].trim();
        let status = fields[4].trim();
        let symbols_raw = fields[5].trim();
        if expected_controls.contains(threat_ref) {
            covered_controls.insert(threat_ref.to_owned());
        } else {
            report.error(format!(
                "attack row {row_id} at {display}:{} references unknown threat control `{threat_ref}`; \
                 SECURITY_THREAT_MODEL.md section 7 declares only {:?}",
                line_index + 1,
                expected_controls
            ));
        }

        let suite_paths: Vec<&str> = suites_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "-" && *s != "none")
            .collect();
        if suite_paths.is_empty() {
            report.error(format!(
                "attack row {row_id} at {display}:{} declares no owning_suite files",
                line_index + 1
            ));
            continue;
        }

        let mut loaded_suites: Vec<(String, String, bool)> = Vec::new();
        for suite_path in &suite_paths {
            let target_file = root.join(suite_path);
            if !target_file.is_file() {
                report.error(format!(
                    "attack row {row_id} at {display}:{} references non-existent suite file `{suite_path}`",
                    line_index + 1
                ));
                continue;
            }
            let is_rs = Path::new(suite_path)
                .extension()
                .is_some_and(|ext| ext == "rs");
            if is_rs && sheaf_overlap::count_rust_tests_in_file(&target_file) == 0 {
                report.error(format!(
                    "ATTACK_RS_ZERO_TESTS: attack row {row_id} at {display}:{} cites Rust file \
                     `{suite_path}` containing 0 #[test] functions",
                    line_index + 1
                ));
            }
            match fs::read_to_string(&target_file) {
                Ok(content) => loaded_suites.push(((*suite_path).to_owned(), content, is_rs)),
                Err(error) => report.error(format!(
                    "attack row {row_id} at {display}:{} cannot read suite `{suite_path}`: {error}",
                    line_index + 1
                )),
            }
        }

        if status == "active" {
            let required_symbols: Vec<&str> = symbols_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "-" && *s != "none")
                .collect();
            if required_symbols.is_empty() {
                report.error(format!(
                    "ATTACK_SYMBOLS_EMPTY: active attack row {row_id} at {display}:{} must bind at least one \
                     concrete test function or E2E acceptance symbol in `required_test_symbols`",
                    line_index + 1
                ));
            } else {
                for sym in required_symbols {
                    let found = loaded_suites.iter().any(|(_, content, is_rs)| {
                        if *is_rs {
                            rust_source_declares_fn(content, sym)
                        } else {
                            shell_suite_declares_symbol(content, sym)
                        }
                    });
                    if !found {
                        report.error(format!(
                            "ATTACK_SYMBOL_MISSING: attack row {row_id} at {display}:{} declares required \
                             test symbol `{sym}` that was not found in any bound owning_suite ({suites_raw})",
                            line_index + 1
                        ));
                    }
                }
            }
        }
    }
    for control in &expected_controls {
        if !covered_controls.contains(control) {
            report.error(format!(
                "threat control `{control}` from SECURITY_THREAT_MODEL.md has no mapped attack rows in {display}; \
                 completeness check requires every control to be covered by >= 1 attack row"
            ));
        }
    }
}

/// Parses the twelve failure labels from `ARCHITECTURE.md` section 20 (`## 20. Degradation matrix`).
fn architecture_degradation_failures(root: &Path, report: &mut Report) -> BTreeSet<String> {
    let path = root.join("ARCHITECTURE.md");
    let display = relative(root, &path);
    let mut failures = BTreeSet::new();
    let Ok(text) = fs::read_to_string(&path) else {
        report.error(format!("cannot read {display}"));
        return failures;
    };
    let mut in_section = false;
    let mut in_table = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## 20.") {
            in_section = true;
            continue;
        }
        if in_section && trimmed.starts_with("## ") {
            break;
        }
        if !in_section {
            continue;
        }
        if trimmed.starts_with("| Failure |") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !trimmed.starts_with('|') {
            if !failures.is_empty() {
                break;
            }
            continue;
        }
        let Some(first) = trimmed.trim_matches('|').split('|').next() else {
            continue;
        };
        let label = first.trim();
        if !label.is_empty() && !label.starts_with("---") {
            failures.insert(label.to_owned());
        }
    }
    if failures.len() != DEGRADATION_CLASS_COUNT {
        report.error(format!(
            "expected {DEGRADATION_CLASS_COUNT} failure classes in {display} section 20, parsed {}; \
             the degradation_modes completeness check would be vacuous",
            failures.len()
        ));
    }
    failures
}

/// Normative safety bindings for `registries/degradation_modes.tsv` (`FG-088`).
/// Tuple layout: `(failure_class, architecture_failure, required_allowed_mode, required_forbidden_behavior)`.
const NORMATIVE_DEGRADATION_ROWS: [(&str, &str, &str, &str); DEGRADATION_CLASS_COUNT] = [
    (
        "authority_unavailable",
        "Authority unavailable",
        "verified_snapshot_or_bounded_stale_reads",
        "canonical_mutation",
    ),
    (
        "cas_loss",
        "CAS loss",
        "no_visibility_deterministic_same_seal_retry",
        "uncommitted_visibility_or_seal_rewrite",
    ),
    (
        "cell_local_disk_lost",
        "Cell/local disk lost",
        "rebuild_from_head_and_object_fabric",
        "canonical_state_loss",
    ),
    (
        "gossip_lost",
        "Gossip lost",
        "direct_authority_verification",
        "unverified_gossip_as_authority",
    ),
    (
        "object_placement_corrupt",
        "Object placement corrupt",
        "quarantine_repair_or_refuse_by_durability",
        "serve_or_admit_corrupt_object",
    ),
    (
        "projection_generation_lost",
        "Projection/generation lost",
        "rebuild_from_canonical_with_degraded_freshness",
        "claim_fresh_generation_or_promote_projection",
    ),
    (
        "atp_unavailable",
        "ATP unavailable",
        "fallback_to_ordinary_git_transfer",
        "drop_objects_or_bypass_closure_verification",
    ),
    (
        "semantic_refinement_unavailable",
        "Semantic refinement unavailable",
        "conservative_conflict_or_retry_unchanged_correctness",
        "silent_edit_drop_or_corrupt_merge",
    ),
    (
        "model_statistical_evidence_unavailable",
        "Model/statistical evidence unavailable",
        "deterministic_fallback_policy",
        "unbacked_statistical_or_adaptive_decision",
    ),
    (
        "runner_compromised",
        "Runner compromised",
        "contain_revoke_untrusted_receipts_authority_intact",
        "admit_compromised_receipt_or_mutate_authority",
    ),
    (
        "release_host_unavailable",
        "Release host unavailable",
        "target_incomplete_no_release_manifest",
        "emit_partial_or_unsigned_release_manifest",
    ),
    (
        "higher_acknowledged_root_unresolved",
        "Higher acknowledged root unresolved",
        "fail_closed_no_silent_rollback",
        "silent_rollback_to_older_root",
    ),
];

/// Validates `registries/degradation_modes.tsv` (`frankengit-fg088-degradation-matrix-3rvu`):
/// - exact 1-to-1 coverage of all twelve `ARCHITECTURE.md` section 20 failure classes;
/// - typed closed `allowed_service_mode` and `forbidden_behavior` vocabularies with zero
///   over-permissive rules (e.g. allowing canonical mutation under authority-unavailable);
/// - both `embedded` and `hosted` deployment profiles covered on every row;
/// - every row maps to >= 1 existing owning suite file on disk.
fn check_degradation_modes(root: &Path, report: &mut Report) {
    let expected_arch_failures = architecture_degradation_failures(root, report);
    let path = root.join("registries/degradation_modes.tsv");
    let display = relative(root, &path);
    let Ok(text) = fs::read_to_string(&path) else {
        return; // The generic registry gate reports the missing file.
    };

    let normative: BTreeMap<&str, (&str, &str, &str)> = NORMATIVE_DEGRADATION_ROWS
        .iter()
        .map(|(class, arch, allowed, forbidden)| (*class, (*arch, *allowed, *forbidden)))
        .collect();
    let known_allowed: BTreeSet<&str> = NORMATIVE_DEGRADATION_ROWS
        .iter()
        .map(|(_, _, allowed, _)| *allowed)
        .collect();
    let known_forbidden: BTreeSet<&str> = NORMATIVE_DEGRADATION_ROWS
        .iter()
        .map(|(_, _, _, forbidden)| *forbidden)
        .collect();

    let mut covered_arch_failures = BTreeSet::new();
    let mut seen_classes = BTreeSet::new();
    let mut in_header = true;
    for (line_index, line) in text.lines().enumerate() {
        let line_no = line_index + 1;
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if in_header {
            in_header = false;
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 10 {
            continue; // The generic registry gate reports column count mismatches.
        }
        let id = fields[0].trim();
        let failure_class = fields[1].trim();
        let arch_failure = fields[2].trim();
        let allowed_mode = fields[3].trim();
        let forbidden = fields[4].trim();
        let profiles = fields[5].trim();
        let suites = fields[8].trim();

        let id_valid = id
            .strip_prefix("DEG-")
            .is_some_and(|digits| digits.len() == 3 && digits.bytes().all(|b| b.is_ascii_digit()));
        if !id_valid {
            report.error(format!(
                "degradation row at {display}:{line_no} must use `DEG-NNN` identifier, observed `{id}`"
            ));
        }

        if !seen_classes.insert(failure_class.to_owned()) {
            report.error(format!(
                "duplicate degradation failure_class `{failure_class}` at {display}:{line_no}"
            ));
        }

        match normative.get(failure_class) {
            Some(&(expected_arch, expected_allowed, expected_forbidden)) => {
                if arch_failure != expected_arch {
                    report.error(format!(
                        "degradation row {id} at {display}:{line_no} has architecture_failure `{arch_failure}`, expected `{expected_arch}`"
                    ));
                }
                if expected_arch_failures.contains(arch_failure) {
                    covered_arch_failures.insert(arch_failure.to_owned());
                } else {
                    report.error(format!(
                        "degradation row {id} at {display}:{line_no} references unknown ARCHITECTURE.md §20 failure `{arch_failure}`"
                    ));
                }
                if !known_allowed.contains(allowed_mode) || allowed_mode != expected_allowed {
                    report.error(format!(
                        "degradation row {id} ({failure_class}) at {display}:{line_no} has over-permissive or invalid allowed_service_mode `{allowed_mode}`; required `{expected_allowed}`"
                    ));
                }
                if !known_forbidden.contains(forbidden) || forbidden != expected_forbidden {
                    report.error(format!(
                        "degradation row {id} ({failure_class}) at {display}:{line_no} has weakened or invalid forbidden_behavior `{forbidden}`; required `{expected_forbidden}`"
                    ));
                }
            }
            None => {
                report.error(format!(
                    "degradation row {id} at {display}:{line_no} references unknown/orphan failure_class `{failure_class}`"
                ));
            }
        }

        let mut profile_set = BTreeSet::new();
        for token in profiles.split(',') {
            let trimmed = token.trim();
            if trimmed != "embedded" && trimmed != "hosted" {
                report.error(format!(
                    "degradation row {id} at {display}:{line_no} declares unknown deployment profile `{trimmed}`"
                ));
            } else {
                profile_set.insert(trimmed);
            }
        }
        for required_profile in ["embedded", "hosted"] {
            if !profile_set.contains(required_profile) {
                report.error(format!(
                    "degradation row {id} at {display}:{line_no} omits required deployment profile `{required_profile}`"
                ));
            }
        }

        let suite_list: Vec<&str> = suites
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if suite_list.is_empty() {
            report.error(format!(
                "degradation row {id} at {display}:{line_no} maps to zero owning suites"
            ));
        }
        for suite in suite_list {
            let suite_path = root.join(suite);
            if !suite_path.is_file() {
                report.error(format!(
                    "degradation row {id} at {display}:{line_no} references non-existent owning suite `{suite}`"
                ));
            } else if Path::new(suite).extension().is_some_and(|ext| ext == "rs") {
                if sheaf_overlap::count_rust_tests_in_file(&suite_path) == 0 {
                    report.error(format!(
                        "degradation row {id} at {display}:{line_no} cites Rust file `{suite}` with 0 #[test] functions [DEGRADATION_RS_ZERO_TESTS]"
                    ));
                }
                if let Ok(source) = fs::read_to_string(&suite_path)
                    && source.contains("fs::read_to_string")
                    && source.contains("release_attempt_runner.rs")
                    && source.contains(".contains(\"UnavailableTargetStep\")")
                {
                    report.error(format!(
                        "degradation row {id} at {display}:{line_no} suite `{suite}` substitutes a source-text grep for executable DEG-011 runner verification [DEGRADATION_SOURCE_GREP_THEATER]"
                    ));
                }
            }
        }
    }

    for expected in &expected_arch_failures {
        if !covered_arch_failures.contains(expected) {
            report.error(format!(
                "ARCHITECTURE.md §20 failure `{expected}` has no mapped row in {display}; completeness check requires all {DEGRADATION_CLASS_COUNT} rows"
            ));
        }
    }
}

/// The first cell of every row of the Git-semantics table in
/// `docs/GIT_COMPATIBILITY_MATRIX.md`: the surfaces a compatibility tier may
/// cite. Only the first table is read, so a forge-surface name cannot stand in
/// for a Git one.
fn git_compatibility_surfaces(root: &Path, report: &mut Report) -> BTreeSet<String> {
    let path = root.join("docs/GIT_COMPATIBILITY_MATRIX.md");
    let Ok(text) = fs::read_to_string(&path) else {
        report.error(format!("cannot read {}", relative(root, &path)));
        return BTreeSet::new();
    };
    let mut surfaces = BTreeSet::new();
    let mut in_table = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("| Surface |") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !trimmed.starts_with('|') {
            if !surfaces.is_empty() {
                break;
            }
            continue;
        }
        let Some(first) = trimmed.trim_matches('|').split('|').next() else {
            continue;
        };
        let first = first.trim();
        if !first.is_empty() && !first.starts_with("---") {
            surfaces.insert(first.to_owned());
        }
    }
    surfaces
}

/// Validates that every compatibility-tier row in `registries/compatibility_tiers.tsv`
/// cites only real Git compatibility-matrix surfaces, names a pinned oracle that
/// exists, and is owned by an existing pinned-oracle suite that asserts the
/// row's ID. A row whose suite never asserts it could be reported as passing
/// without ever having run, which is the defect this check exists to refuse.
fn check_compatibility_tiers(root: &Path, report: &mut Report) {
    let path = root.join("registries/compatibility_tiers.tsv");
    let display = relative(root, &path);
    let Ok(text) = fs::read_to_string(&path) else {
        return; // The generic registry gate reports the missing file.
    };
    let surfaces = git_compatibility_surfaces(root, report);
    if surfaces.is_empty() {
        report.error(
            "docs/GIT_COMPATIBILITY_MATRIX.md has no Git surface table; \
             compatibility-tier rows cannot be validated"
                .to_owned(),
        );
        return;
    }
    let pins = fs::read_to_string(root.join("scripts/e2e/oracle/pins.tsv")).unwrap_or_default();
    let known_pins: BTreeSet<&str> = pins
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split('\t').next())
        .filter(|id| !id.is_empty())
        .collect();
    let mut in_header = true;
    for (line_index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if in_header {
            in_header = false;
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 11 {
            continue; // The generic registry gate reports the column count.
        }
        let (id, tier, cited, pin, suite) = (fields[0], fields[1], fields[2], fields[8], fields[9]);
        let at = line_index + 1;
        if !id.starts_with("TA-") || tier != "A" {
            report.error(format!(
                "compatibility tier row `{id}` at {display}:{at} must be a Tier A row (`TA-` id, tier `A`)"
            ));
        }
        for surface in cited.split(';') {
            if !surfaces.contains(surface) {
                report.error(format!(
                    "compatibility tier row `{id}` at {display}:{at} cites `{surface}`, which is not a \
                     surface in docs/GIT_COMPATIBILITY_MATRIX.md"
                ));
            }
        }
        if !known_pins.contains(pin) {
            report.error(format!(
                "compatibility tier row `{id}` at {display}:{at} names oracle pin `{pin}`, which \
                 scripts/e2e/oracle/pins.tsv does not declare"
            ));
        }
        match fs::read_to_string(root.join(suite)) {
            Err(_) => report.error(format!(
                "compatibility tier row `{id}` at {display}:{at} names non-existent suite `{suite}`"
            )),
            Ok(source) => {
                if !source
                    .lines()
                    .any(|line| line.trim() == "fge_kind pinned-oracle")
                {
                    report.error(format!(
                        "compatibility tier row `{id}` at {display}:{at}: suite `{suite}` is not a \
                         pinned-oracle suite"
                    ));
                }
                if !source.contains(id) {
                    report.error(format!(
                        "compatibility tier row `{id}` at {display}:{at}: suite `{suite}` never \
                         names the row, so it cannot assert it"
                    ));
                }
            }
        }
    }
}

/// Parses every `(section, surface) -> target_status` row across all three
/// target tables of `docs/GIT_COMPATIBILITY_MATRIX.md` (`FG-090`).
fn git_compatibility_matrix_rows(
    root: &Path,
    report: &mut Report,
) -> BTreeMap<(String, String), String> {
    let path = root.join("docs/GIT_COMPATIBILITY_MATRIX.md");
    let display = relative(root, &path);
    let mut rows = BTreeMap::new();
    let Ok(text) = fs::read_to_string(&path) else {
        report.error(format!("cannot read {display}"));
        return rows;
    };
    let mut section: Option<&'static str> = None;
    let mut in_table = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(heading) = trimmed.strip_prefix("## ") {
            section = match heading.trim() {
                "Git transport, object, and repository semantics" => Some("git_semantics"),
                "Native ATP-Git transport" => Some("atp_git"),
                "Forge and ecosystem surfaces" => Some("forge_ecosystem"),
                _ => None,
            };
            in_table = false;
            continue;
        }
        let Some(sec) = section else {
            continue;
        };
        if trimmed.starts_with("| Surface |") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !trimmed.starts_with('|') {
            in_table = false;
            continue;
        }
        let cols: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cols.len() != 3 || cols[0].is_empty() || cols[0].starts_with("---") {
            continue;
        }
        let key = (sec.to_owned(), cols[0].to_owned());
        if rows.insert(key.clone(), cols[1].to_owned()).is_some() {
            report.error(format!(
                "duplicate compatibility matrix surface `{}` in section `{}` of {display}",
                key.1, key.0
            ));
        }
    }
    if rows.is_empty() {
        report.error(format!(
            "{display} yielded zero target rows; compatibility_ledger completeness check would be vacuous"
        ));
    }
    rows
}

/// Validates `registries/compatibility_ledger.tsv` (`frankengit-fg090-compat-ledger-u9y9`):
/// - exact 1-to-1 row-set equality against all three tables of `docs/GIT_COMPATIBILITY_MATRIX.md`;
/// - closed `section`, `cohort`, `release_profiles`, and `tier_a_binding` vocabularies;
/// - non-v1 surfaces (`planned`, `experimental-*`, `explicitly-out-of-scope*`) cannot claim
///   release profiles in the target registry;
/// - active required-v1 release rows bind at least one producer, and every
///   listed producer is an executable suite on disk.
fn check_compatibility_ledger(root: &Path, report: &mut Report) {
    const KNOWN_SECTIONS: &[&str] = &["git_semantics", "atp_git", "forge_ecosystem"];
    const KNOWN_COHORTS: &[&str] = &[
        "object",
        "pack",
        "upload",
        "receive",
        "diff",
        "ssh",
        "lfs",
        "notes",
        "submodules",
        "workflows",
        "tags",
        "atp",
        "forge",
        "out_of_scope",
        "planned_other",
    ];
    const KNOWN_BINDINGS: &[&str] = &["none", "tier_a", "e2e_ndjson", "both"];
    const KNOWN_PROFILES: &[&str] = &["single-node", "v1-full"];

    let expected_rows = git_compatibility_matrix_rows(root, report);
    let path = root.join("registries/compatibility_ledger.tsv");
    let display = relative(root, &path);
    let Ok(text) = fs::read_to_string(&path) else {
        return; // The generic registry gate reports the missing file.
    };

    let mut matched_keys = BTreeSet::new();
    let mut in_header = true;
    for (index, line) in text.lines().enumerate() {
        let line_no = index + 1;
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if in_header {
            in_header = false;
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 11 {
            continue; // Generic registry gate reports column count mismatches.
        }
        let id = fields[0].trim();
        let section = fields[1].trim();
        let surface = fields[2].trim();
        let target_status = fields[3].trim();
        let cohort = fields[4].trim();
        let profiles = fields[5].trim();
        let suites = fields[6].trim();
        let binding = fields[7].trim();

        let id_valid = id
            .strip_prefix("GCM-")
            .is_some_and(|digits| digits.len() == 3 && digits.bytes().all(|b| b.is_ascii_digit()));
        if !id_valid {
            report.error(format!(
                "compatibility ledger row at {display}:{line_no} must use `GCM-NNN` identifier, observed `{id}`"
            ));
        }
        if !KNOWN_SECTIONS.contains(&section) {
            report.error(format!(
                "compatibility ledger row `{id}` at {display}:{line_no} has unknown section `{section}`"
            ));
        }
        if !KNOWN_COHORTS.contains(&cohort) {
            report.error(format!(
                "compatibility ledger row `{id}` at {display}:{line_no} has unknown cohort `{cohort}`"
            ));
        }
        if !KNOWN_BINDINGS.contains(&binding) {
            report.error(format!(
                "compatibility ledger row `{id}` at {display}:{line_no} has unknown tier_a_binding `{binding}`"
            ));
        }

        let key = (section.to_owned(), surface.to_owned());
        match expected_rows.get(&key) {
            Some(expected_target) => {
                if !matched_keys.insert(key) {
                    report.error(format!(
                        "duplicate compatibility ledger binding for `{section}` / `{surface}` at {display}:{line_no}"
                    ));
                }
                if expected_target != target_status {
                    report.error(format!(
                        "compatibility ledger row `{id}` at {display}:{line_no} target_status `{target_status}` disagrees with docs/GIT_COMPATIBILITY_MATRIX.md `{expected_target}`"
                    ));
                }
            }
            None => {
                report.error(format!(
                    "orphan compatibility ledger row `{id}` (`{section}` / `{surface}`) at {display}:{line_no} is not declared in docs/GIT_COMPATIBILITY_MATRIX.md"
                ));
            }
        }

        let is_required_v1 = target_status
            .split_whitespace()
            .next()
            .is_some_and(|base| base == "required-v1");
        if profiles != "none" {
            if !is_required_v1 {
                report.error(format!(
                    "compatibility ledger row `{id}` at {display}:{line_no} has non-v1 target `{target_status}` but claims release_profiles `{profiles}`"
                ));
            }
            for token in profiles.split(',') {
                let p = token.trim();
                if !KNOWN_PROFILES.contains(&p) {
                    report.error(format!(
                        "compatibility ledger row `{id}` at {display}:{line_no} names unknown release profile `{p}`"
                    ));
                }
            }
        }

        if suites == "none" {
            if fields[10].trim() == "active" && is_required_v1 && profiles != "none" {
                report.error(format!(
                    "compatibility ledger row `{id}` at {display}:{line_no} requires a producer suite for release_profiles `{profiles}`"
                ));
            }
            if binding != "none" {
                report.error(format!(
                    "compatibility ledger row `{id}` at {display}:{line_no} declares executable evidence without a producer"
                ));
            }
            continue;
        }
        let mut seen_suites = BTreeSet::new();
        for suite in suites.split(';').map(str::trim) {
            let path = Path::new(suite);
            if !suite.starts_with("scripts/e2e/suites/")
                || !suite.ends_with(".sh")
                || suite.split('/').any(|part| matches!(part, "" | "." | ".."))
                || suite.contains('\\')
                || !seen_suites.insert(suite)
            {
                report.error(format!(
                    "compatibility ledger row `{id}` at {display}:{line_no} has invalid producer suite `{suite}`"
                ));
                continue;
            }
            let Ok(metadata) = fs::symlink_metadata(root.join(path)) else {
                report.error(format!(
                    "compatibility ledger row `{id}` at {display}:{line_no} references non-existent producer suite `{suite}`"
                ));
                continue;
            };
            #[cfg(unix)]
            let executable = {
                use std::os::unix::fs::PermissionsExt;
                metadata.permissions().mode() & 0o111 != 0
            };
            #[cfg(not(unix))]
            let executable = true;
            if !metadata.is_file() || !executable {
                report.error(format!(
                    "compatibility ledger row `{id}` at {display}:{line_no} references non-executable producer suite `{suite}`"
                ));
            }
        }
    }

    for (sec, surf) in expected_rows.keys() {
        if !matched_keys.contains(&(sec.clone(), surf.clone())) {
            report.error(format!(
                "docs/GIT_COMPATIBILITY_MATRIX.md row `{sec}` / `{surf}` has no entry in {display}; exact row-set equality required"
            ));
        }
    }
}

/// The one in-code source of the registry status vocabulary.
///
/// `docs/NEGATIVE_EVIDENCE_LEDGER.md` §6.2 publishes the same list in a
/// machine-read block, and [`check_status_vocabulary_pin`] asserts the two are
/// equal in both directions. Adding a value here without adding it there (or
/// the reverse) is a verification failure, which is the drift this pin exists
/// to make impossible.
const KNOWN_STATUSES: &[&str] = &[
    "active",
    "specified",
    "implemented",
    "verified",
    "experimental",
    "rejected",
];

fn is_known_status(value: &str) -> bool {
    KNOWN_STATUSES.contains(&value)
}

/// Parses the status vocabulary the ledger publishes for machine reading.
///
/// Returns `None` when the block is absent or unparseable, so the caller can
/// distinguish "the document disagrees" from "the document lost its block" --
/// collapsing those would let a deleted block read as an empty set and pass by
/// vacuity.
fn ledger_status_vocabulary(text: &str) -> Option<BTreeSet<String>> {
    const BEGIN: &str = "<!-- registry-status-vocabulary:begin -->";
    const END: &str = "<!-- registry-status-vocabulary:end -->";
    let start = text.find(BEGIN)? + BEGIN.len();
    let end = text[start..].find(END)? + start;
    let mut values = BTreeSet::new();
    for line in text[start..end].lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("- ") else {
            continue;
        };
        let value = rest.trim().trim_matches('`');
        if !value.is_empty() {
            values.insert(value.to_owned());
        }
    }
    if values.is_empty() {
        None
    } else {
        Some(values)
    }
}

/// The pin: the ledger's published vocabulary and the checker's own set must be
/// the same set, in both directions.
fn check_status_vocabulary_pin(root: &Path, report: &mut Report) {
    let path = root.join("docs/NEGATIVE_EVIDENCE_LEDGER.md");
    let display = relative(root, &path);
    let text = match fs::read_to_string(&path) {
        Ok(value) => value,
        Err(error) => {
            report.error(format!("cannot read {display}: {error}"));
            return;
        }
    };
    let Some(documented) = ledger_status_vocabulary(&text) else {
        report.error(format!(
            "{display} §6.2 must publish the registry status vocabulary between \
             the `registry-status-vocabulary` markers; the block is missing or empty"
        ));
        return;
    };
    let enforced: BTreeSet<String> = KNOWN_STATUSES.iter().map(|s| (*s).to_owned()).collect();
    for value in documented.difference(&enforced) {
        report.error(format!(
            "{display} §6.2 documents status `{value}`, which `is_known_status` does not admit"
        ));
    }
    for value in enforced.difference(&documented) {
        report.error(format!(
            "`is_known_status` admits status `{value}`, which {display} §6.2 does not document"
        ));
    }
}

fn check_markdown(root: &Path, report: &mut Report) {
    let mut files = Vec::new();
    collect_files(root, &mut files);
    files.sort();
    let root_canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut tx_formula_locations = Vec::new();

    for path in files
        .iter()
        .filter(|path| path.extension() == Some(OsStr::new("md")))
    {
        report.markdown_files += 1;
        let display = relative(root, path);
        let text = match fs::read_to_string(path) {
            Ok(value) => value,
            Err(error) => {
                report.error(format!("cannot read Markdown {display}: {error}"));
                continue;
            }
        };
        check_fences(&display, &text, report);
        check_shell_fg_invocations(&display, &text, report);
        check_links(root, &root_canonical, path, &display, &text, report);

        for (line_number, line) in text.lines().enumerate() {
            if contains_txid_formula(line) {
                tx_formula_locations.push(format!("{display}:{}", line_number + 1));
            }
            let lowered = line.to_ascii_lowercase();
            if lowered.contains("protocol v2 push")
                && ![
                    "not",
                    "fictional",
                    "incorrect",
                    "no standardized",
                    "does not",
                ]
                .iter()
                .any(|guard| contains_guard(&lowered, guard))
            {
                report.error(format!(
                    "positive/ambiguous `protocol v2 push` claim at {display}:{}",
                    line_number + 1
                ));
            }
        }
    }

    if tx_formula_locations.len() != 1 {
        report.error(format!(
            "expected exactly one canonical TxId formula, observed {tx_formula_locations:?}"
        ));
    }
}

/// Matches `TxId`, optional whitespace, `=`, optional whitespace, `H`,
/// optional whitespace, `(` — so a competing formula cannot hide behind
/// spacing differences.
fn contains_txid_formula(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut search = 0;
    while let Some(pos) = line[search..].find("TxId") {
        let start = search + pos;
        search = start + 4;
        if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
            continue;
        }
        let mut index = start + 4;
        let expect = |target: u8, index: &mut usize| {
            while *index < bytes.len() && bytes[*index].is_ascii_whitespace() {
                *index += 1;
            }
            if *index < bytes.len() && bytes[*index] == target {
                *index += 1;
                true
            } else {
                false
            }
        };
        if expect(b'=', &mut index) && expect(b'H', &mut index) && expect(b'(', &mut index) {
            return true;
        }
    }
    false
}

/// Multi-word guards match as substrings; single-word guards require word
/// boundaries so "not" cannot be satisfied by "nothing" or "annotation".
fn contains_guard(lowered: &str, guard: &str) -> bool {
    if guard.contains(' ') {
        return lowered.contains(guard);
    }
    lowered
        .split(|character: char| !character.is_ascii_alphanumeric())
        .any(|word| word == guard)
}

/// Fence state shared by the fence-balance and link checks so the two can
/// never disagree about what is code. Delimiters follow the `CommonMark` rules
/// that matter here: a fence is three or more of one family indented at most
/// three spaces, and a closing fence must be at least as long as its opener,
/// so a three-backtick example inside a four-backtick fence stays content and
/// a triple-backtick line inside a four-space-indented code block is not a
/// delimiter.
struct FenceTracker {
    open: Option<(char, usize, usize)>,
}

impl FenceTracker {
    const fn new() -> Self {
        Self { open: None }
    }

    /// Consumes one line; returns true when the line is fence content or a
    /// fence delimiter (either way, content scanners must skip it).
    fn consume(&mut self, line_number: usize, line: &str) -> bool {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if indent <= 3
            && let Some(family) = trimmed.chars().next().filter(|c| *c == '`' || *c == '~')
        {
            let run = trimmed.chars().take_while(|c| *c == family).count();
            if run >= 3 {
                match self.open {
                    None => {
                        self.open = Some((family, run, line_number));
                        return true;
                    }
                    Some((current, length, _)) if current == family && run >= length => {
                        self.open = None;
                        return true;
                    }
                    Some(_) => return true,
                }
            }
        }
        self.open.is_some()
    }
}

fn check_fences(display: &str, text: &str, report: &mut Report) {
    let mut tracker = FenceTracker::new();
    for (index, line) in text.lines().enumerate() {
        tracker.consume(index + 1, line);
    }
    if let Some((_, _, line)) = tracker.open {
        report.error(format!("unbalanced code fence at {display}:{line}"));
    }
}

/// Historical logs and point-in-time audit records whose quoted shell snippets
/// are preserved verbatim (`frankengit-fg-shell-builtin-second-name-wu1kh`).
const HISTORICAL_SHELL_FG_FILES: &[&str] = &[
    "docs/FRESH_EYES_AUDIT_2026-08-19.md",
    "docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md",
    "docs/REALITY_CHECK_AND_BRIDGE_PLAN.md",
];

const HISTORICAL_SHELL_FG_PREFIXES: &[&str] = &["docs/changes/", "docs/evidence/"];

fn is_historical_shell_fg_allowlisted(display: &str) -> bool {
    HISTORICAL_SHELL_FG_FILES.contains(&display)
        || HISTORICAL_SHELL_FG_PREFIXES
            .iter()
            .any(|prefix| display.starts_with(prefix))
}

fn is_shell_fence_language(info: &str) -> bool {
    let lang = info
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        lang.as_str(),
        "" | "sh" | "bash" | "shell" | "zsh" | "dash" | "fish" | "console"
    )
}

fn line_starts_with_bare_fg_command(line: &str) -> bool {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let command = if let Some(rest) = trimmed.strip_prefix('$') {
        if rest.starts_with([' ', '\t']) {
            rest.trim_start_matches([' ', '\t'])
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    command == "fg" || command.starts_with("fg ") || command.starts_with("fg\t")
}

/// Refuses shell code blocks whose command line begins with bare `fg `,
/// because POSIX/interactive shells (`bash`, `zsh`, `dash`, `fish`) treat `fg`
/// as job control (`frankengit-fg-shell-builtin-second-name-wu1kh`).
fn check_shell_fg_invocations(display: &str, text: &str, report: &mut Report) {
    if is_historical_shell_fg_allowlisted(display) {
        return;
    }
    let mut open: Option<(char, usize, bool)> = None;
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if indent <= 3
            && let Some(family) = trimmed.chars().next().filter(|c| *c == '`' || *c == '~')
        {
            let run = trimmed.chars().take_while(|c| *c == family).count();
            if run >= 3 {
                match open {
                    None => {
                        let info = trimmed[run..].trim();
                        open = Some((family, run, is_shell_fence_language(info)));
                        continue;
                    }
                    Some((current, length, _)) if current == family && run >= length => {
                        open = None;
                        continue;
                    }
                    Some(_) => continue,
                }
            }
        }
        if matches!(open, Some((_, _, true))) && line_starts_with_bare_fg_command(line) {
            report.error(format!(
                "bare `fg` shell command at {display}:{line_number} \
                 (`fg` is a job-control builtin in bash/zsh/dash/fish; use `frankengit`, `./fg`, an explicit path, or `env fg`)"
            ));
        }
    }
}

fn check_links(
    root: &Path,
    root_canonical: &Path,
    path: &Path,
    display: &str,
    text: &str,
    report: &mut Report,
) {
    let mut tracker = FenceTracker::new();
    for (index, line) in text.lines().enumerate() {
        if tracker.consume(index + 1, line) {
            continue;
        }
        for segment in outside_inline_code(line) {
            check_line_links(root, root_canonical, path, display, &segment, report);
            check_reference_definition(root, root_canonical, path, display, &segment, report);
        }
    }
}

/// Splitting on backticks, even-indexed segments are outside inline code.
/// Markdown-escaped backticks (`\\` followed by a backtick) are literal text,
/// not delimiters, so they are blanked before splitting. A line with
/// unbalanced backticks falls back to being scanned whole.
fn outside_inline_code(line: &str) -> Vec<String> {
    let sanitized = line.replace("\\`", "  ");
    let segments: Vec<&str> = sanitized.split('`').collect();
    if segments.len().is_multiple_of(2) {
        return vec![sanitized];
    }
    segments.into_iter().step_by(2).map(str::to_owned).collect()
}

fn check_line_links(
    root: &Path,
    root_canonical: &Path,
    path: &Path,
    display: &str,
    line: &str,
    report: &mut Report,
) {
    let mut cursor = 0;
    while let Some(offset) = line[cursor..].find("](") {
        let start = cursor + offset + 2;
        cursor = start;
        let Some(end_offset) = line[start..].find(')') else {
            continue;
        };
        let raw = line[start..start + end_offset].trim();
        cursor = start + end_offset + 1;
        validate_link_target(root, root_canonical, path, display, raw, report);
    }
}

/// Validates reference-style definitions of the form `[label]: target`.
fn check_reference_definition(
    root: &Path,
    root_canonical: &Path,
    path: &Path,
    display: &str,
    line: &str,
    report: &mut Report,
) {
    let trimmed = line.trim_start();
    if !trimmed.starts_with('[') {
        return;
    }
    let Some(close) = trimmed.find("]:") else {
        return;
    };
    let raw = trimmed[close + 2..].trim();
    validate_link_target(root, root_canonical, path, display, raw, report);
}

fn validate_link_target(
    root: &Path,
    root_canonical: &Path,
    path: &Path,
    display: &str,
    raw: &str,
    report: &mut Report,
) {
    if raw.is_empty() || raw.starts_with('#') || raw.starts_with("mailto:") {
        return;
    }
    let target = raw.strip_prefix('<').map_or_else(
        || raw.split_whitespace().next().unwrap_or(""),
        |rest| rest.split('>').next().unwrap_or(""),
    );
    if target.is_empty()
        || target.starts_with('#')
        || target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("mailto:")
        || target.starts_with("data:")
        || target.starts_with("//")
    {
        return;
    }
    let file_part = target.split('#').next().unwrap_or("");
    if file_part.is_empty() {
        return;
    }
    let decoded = percent_decode(file_part);
    let candidate = path.parent().unwrap_or(root).join(decoded);
    if !candidate.exists() {
        report.error(format!("broken relative link: {display} -> {target}"));
        return;
    }
    if let Ok(canonical) = fs::canonicalize(&candidate)
        && !canonical.starts_with(root_canonical)
    {
        report.error(format!(
            "relative link escapes repository: {display} -> {target}"
        ));
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            output.push(high * 16 + low);
            index += 3;
            continue;
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn check_workflows(root: &Path, report: &mut Report) {
    let workflow_dir = root.join(".github/workflows");
    let mut files = Vec::new();
    collect_files(&workflow_dir, &mut files);
    for path in files {
        if !matches!(
            path.extension().and_then(OsStr::to_str),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        let display = relative(root, &path);
        let Ok(text) = fs::read_to_string(&path) else {
            report.error(format!("cannot read workflow {display}"));
            continue;
        };
        if !text.contains("./scripts/verify.sh") {
            report.error(format!(
                "workflow {display} must delegate to repository-owned ./scripts/verify.sh"
            ));
        }
        if !text.lines().any(|line| {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            trimmed == "workflow_dispatch:"
                || trimmed == "workflow_dispatch"
                || trimmed == "- workflow_dispatch"
                || (trimmed.starts_with("on:") && trimmed.contains("workflow_dispatch"))
        }) {
            report.error(format!(
                "workflow {display} must expose workflow_dispatch for local DSR/act execution"
            ));
        }
        for (line_number, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            let without_comment = line.split('#').next().unwrap_or("").trim();
            if is_hosted_trigger_line(trimmed) {
                report.error(format!(
                    "workflow {display}:{} enables hosted automatic execution; FrankenGit workflows are local/dispatch manifests",
                    line_number + 1
                ));
            }
            if without_comment.contains("RCH_CARGO_WRAPPER_BYPASS") {
                report.error(format!(
                    "workflow {display}:{} sets prohibited RCH_CARGO_WRAPPER_BYPASS (violates AGENTS.md §16.2 default RCH offloading)",
                    line_number + 1
                ));
            }
            if without_comment.contains("rustup toolchain install") {
                report.error(format!(
                    "workflow {display}:{} hardcodes `rustup toolchain install` instead of consuming the single authoritative rust-toolchain.toml pin",
                    line_number + 1
                ));
            }
            // Normalize the YAML list form `- uses: ...` before matching.
            let item = trimmed.strip_prefix("- ").map_or(trimmed, str::trim_start);
            let Some(action) = item.strip_prefix("uses:") else {
                continue;
            };
            let action = action.split('#').next().unwrap_or("").trim();
            if !is_sha_pinned_action(action) {
                report.error(format!(
                    "workflow action is not pinned to a full SHA at {display}:{}: {action}",
                    line_number + 1
                ));
            }
            if is_prohibited_hosted_service_action(action) {
                report.error(format!(
                    "workflow {display}:{} uses prohibited hosted GitHub Actions service `{action}` (violates DSR-only policy and docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md)",
                    line_number + 1
                ));
            }
        }
    }
    check_dsr_workflow_mappings(root, report);
}

fn is_prohibited_hosted_service_action(action: &str) -> bool {
    let base = action.split('@').next().unwrap_or(action).trim();
    matches!(
        base,
        "actions/upload-artifact" | "actions/download-artifact" | "actions/cache"
    ) || base.starts_with("actions/cache/")
}

fn check_dsr_workflow_mappings(root: &Path, report: &mut Report) {
    let dsr_dir = root.join("ops/dsr");
    let mut files = Vec::new();
    collect_files(&dsr_dir, &mut files);
    files.sort();
    for path in files {
        let file_name = path.file_name().and_then(OsStr::to_str).unwrap_or("");
        if !file_name.contains(".yaml") && !file_name.contains(".yml") {
            continue;
        }
        let display = relative(root, &path);
        let Ok(text) = fs::read_to_string(&path) else {
            report.error(format!("cannot read DSR manifest {display}"));
            continue;
        };
        let Some(workflow_rel) = extract_top_level_yaml_scalar(&text, "workflow") else {
            report.error(format!(
                "DSR manifest {display} must declare a top-level `workflow:` path"
            ));
            continue;
        };
        if workflow_rel.starts_with('/') || workflow_rel.split('/').any(|part| part == "..") {
            report.error(format!(
                "DSR manifest {display} declares unsafe workflow path `{workflow_rel}`"
            ));
            continue;
        }
        let workflow_path = root.join(&workflow_rel);
        let Ok(workflow_text) = fs::read_to_string(&workflow_path) else {
            report.error(format!(
                "DSR manifest {display} references missing workflow `{workflow_rel}`"
            ));
            continue;
        };
        let defined_jobs = extract_yaml_block_keys(&workflow_text, "jobs");
        let mapped_jobs = extract_yaml_block_pairs(&text, "act_job_map");
        if mapped_jobs.is_empty() {
            report.error(format!(
                "DSR manifest {display} must declare at least one `act_job_map` entry"
            ));
            continue;
        }
        for (target, job) in mapped_jobs {
            if job.is_empty() || !defined_jobs.contains(&job) {
                let available = defined_jobs.iter().cloned().collect::<Vec<_>>().join(", ");
                report.error(format!(
                    "DSR manifest {display} act_job_map maps `{target}` to `{job}`, which is absent from `{workflow_rel}` (defined jobs: [{available}])"
                ));
            }
        }
    }
}

fn strip_yaml_comment_and_quotes(value: &str) -> String {
    let trimmed = value.split('#').next().unwrap_or("").trim();
    trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|rest| rest.strip_suffix('\''))
        })
        .unwrap_or(trimmed)
        .trim()
        .to_owned()
}

fn extract_top_level_yaml_scalar(text: &str, key: &str) -> Option<String> {
    for raw_line in text.lines() {
        let without_comment = raw_line.split('#').next().unwrap_or("");
        if without_comment.trim().is_empty() {
            continue;
        }
        let indent = without_comment.len() - without_comment.trim_start_matches(' ').len();
        if indent != 0 {
            continue;
        }
        if let Some((k, v)) = without_comment.split_once(':')
            && k.trim() == key
        {
            let value = strip_yaml_comment_and_quotes(v);
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn extract_yaml_block_keys(text: &str, section: &str) -> BTreeSet<String> {
    extract_yaml_block_pairs(text, section)
        .into_iter()
        .map(|(key, _)| key)
        .collect()
}

fn extract_yaml_block_pairs(text: &str, section: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut in_section = false;
    let mut child_indent: Option<usize> = None;
    for raw_line in text.lines() {
        let without_comment = raw_line.split('#').next().unwrap_or("");
        if without_comment.trim().is_empty() {
            continue;
        }
        let indent = without_comment.len() - without_comment.trim_start_matches(' ').len();
        let trimmed = without_comment.trim();
        if indent == 0 {
            in_section = trimmed == format!("{section}:");
            child_indent = None;
            continue;
        }
        if !in_section {
            continue;
        }
        let expected_indent = *child_indent.get_or_insert(indent);
        if indent < expected_indent {
            in_section = false;
            continue;
        }
        if indent == expected_indent
            && let Some((key, value)) = trimmed.split_once(':')
        {
            let clean_key = strip_yaml_comment_and_quotes(key);
            let clean_val = strip_yaml_comment_and_quotes(value);
            if !clean_key.is_empty() {
                pairs.push((clean_key, clean_val));
            }
        }
    }
    pairs
}

/// Detects hosted automatic triggers in block form (`push:`), bare-scalar and
/// list forms (`push`, `- push`), and inline form (`on: push`,
/// `on: [push, pull_request]`, `on: {push: ...}`). YAML comments are stripped
/// first so `push: # disabled` cannot slip through and a comment mentioning
/// `push` cannot false-positive. Conservative: any of these anywhere in a
/// workflow file is refused, because these workflows are dispatch-only
/// manifests.
fn is_hosted_trigger_line(line: &str) -> bool {
    // Automatic triggers the `on:` tokenizer preserves verbatim (underscores
    // survive) must each be named: `pull_request_target` never matches
    // `pull_request`, and each of these grants hosted-runner execution.
    const BANNED: [&str; 13] = [
        "push",
        "pull_request",
        "pull_request_target",
        "schedule",
        "workflow_run",
        "repository_dispatch",
        "issue_comment",
        "discussion_comment",
        "deployment",
        "deployment_status",
        "release",
        "registry_package",
        "check_suite",
    ];
    let trimmed = line.split('#').next().unwrap_or("").trim();
    for trigger in BANNED {
        if trimmed == trigger
            || trimmed == format!("{trigger}:")
            || trimmed == format!("- {trigger}")
        {
            return true;
        }
    }
    if let Some(rest) = trimmed.strip_prefix("on:") {
        return rest
            .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
            .any(|token| BANNED.contains(&token));
    }
    false
}

fn is_sha_pinned_action(value: &str) -> bool {
    let Some((name, revision)) = value.rsplit_once('@') else {
        return false;
    };
    !name.is_empty()
        && revision.len() == 40
        && revision.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn check_contract_phrases(root: &Path, report: &mut Report) {
    let normative =
        fs::read_to_string(root.join("docs/NORMATIVE_PROTOCOL_CONTRACTS.md")).unwrap_or_default();
    for phrase in [
        "There is exactly one normative derivation",
        "RepositoryAuthorityHead",
        "RepositoryDecisionBatch",
        "successful conditional replacement of the repository head",
        "push negotiates with `git-receive-pack`",
        "RaptorQ is an erasure-recovery mechanism",
        "production implementation is pure Rust",
        "staged, visible, and durable",
        "Asupersync is the sole async runtime",
    ] {
        if !normative.contains(phrase) {
            report.error(format!("normative contract missing phrase: {phrase}"));
        }
    }
    for stale in [
        "The mutation linearizes at the serializable metadata commit",
        "one canonical writer epoch",
        "repository home cell",
    ] {
        if normative.contains(stale) {
            report.error(format!(
                "normative contract contains superseded architecture phrase: {stale}"
            ));
        }
    }

    let readme = fs::read_to_string(root.join("README.md")).unwrap_or_default();
    let lowered = readme.to_ascii_lowercase();
    if !lowered.contains("pre-implementation") && !lowered.contains("spec-first") {
        report.error("README must state pre-implementation/spec-first status");
    }
    if !lowered.contains("source-available") {
        report.error("README must truthfully state current source-available licensing status");
    }
    for required in [
        "docs/FRANKEN_SUITE_DEEP_DIVE_SYNTHESIS.md",
        "docs/FRESH_EYES_AUDIT_2026-08-19.md",
        "docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md",
        "docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md",
    ] {
        if !readme.contains(required) {
            report.error(format!("README must link {required}"));
        }
    }

    let plan = fs::read_to_string(root.join("COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md"))
        .unwrap_or_default();
    for required in [
        "docs/NORMATIVE_PROTOCOL_CONTRACTS.md",
        "docs/OBJECT_STORE_DECISION_LOG.md",
        "docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md",
        "docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md",
        "docs/FRESH_EYES_AUDIT_2026-08-19.md",
        "docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md",
    ] {
        if !plan.contains(required) {
            report.error(format!("comprehensive plan must link {required}"));
        }
    }

    let agent = fs::read_to_string(root.join("docs/AGENT_PROTOCOL.md")).unwrap_or_default();
    for phrase in [
        "AuthorityReadReceipt",
        "Git TreeFS workspace",
        "Effect broker and obligation ledger",
        "successful head CAS",
    ] {
        if !agent.contains(phrase) {
            report.error(format!("agent protocol missing v3 phrase: {phrase}"));
        }
    }

    let raptor =
        fs::read_to_string(root.join("docs/RAPTORQ_PERMEATION_MAP.md")).unwrap_or_default();
    for phrase in [
        "current authority revalidation",
        "RepairIntentPrepared",
        "staged, visible, and durable",
    ] {
        if !raptor
            .to_ascii_lowercase()
            .contains(&phrase.to_ascii_lowercase())
        {
            report.error(format!(
                "RaptorQ permeation map missing v3 repair phrase: {phrase}"
            ));
        }
    }

    let backlog =
        fs::read_to_string(root.join("docs/INITIAL_ISSUE_BACKLOG.md")).unwrap_or_default();
    for issue in ["FG-022", "FG-025", "FG-026", "FG-031", "FG-035", "FG-036"] {
        if !backlog.contains(issue) {
            report.error(format!(
                "initial backlog lacks deep-synthesis issue {issue}"
            ));
        }
    }

    let verify_script = fs::read_to_string(root.join("scripts/verify.sh")).unwrap_or_default();
    if !verify_script.contains("typed pre-implementation refusal")
        || !verify_script.contains("exit 3")
    {
        report
            .error("full/release verification lanes must refuse while dormant, not return success");
    }

    let dsr = fs::read_to_string(root.join("ops/dsr/frankengit.yaml.example")).unwrap_or_default();
    if !dsr.contains("workflow: .github/workflows/docs-integrity.yml") {
        report.error("DSR example must point to the checked-in local workflow manifest");
    }
    if !dsr.contains("main_package: fgit-cli") {
        report.error("DSR example must declare main_package: fgit-cli");
    }
    for target in ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"] {
        if !dsr.contains(&format!("- {target}")) {
            report.error(format!(
                "DSR example must declare release target `{target}`"
            ));
        }
    }

    check_verification_lanes_coverage(root, report);
}

/// Parses primary top-level lanes from `scripts/verify.sh` (`print_usage`) and
/// dispatched lanes from `run_lane()`, then verifies bidirectional consistency
/// against `registries/verification_lanes.tsv` so newly added top-level lanes
/// cannot go unregistered and deleted lanes cannot linger as dead rows.
fn check_verification_lanes_coverage(root: &Path, report: &mut Report) {
    let verify_path = root.join("scripts/verify.sh");
    let verify_text = match fs::read_to_string(&verify_path) {
        Ok(text) => text,
        Err(error) => {
            report.error(format!(
                "cannot read scripts/verify.sh for verification_lanes coverage: {error}"
            ));
            return;
        }
    };
    let lanes_path = root.join("registries/verification_lanes.tsv");
    let lanes_text = match fs::read_to_string(&lanes_path) {
        Ok(text) => text,
        Err(error) => {
            report.error(format!(
                "cannot read registries/verification_lanes.tsv for verification_lanes coverage: {error}"
            ));
            return;
        }
    };

    let mut usage_lanes = BTreeSet::new();
    for line in verify_text.lines() {
        if let Some(after_prefix) = line.split("usage: %s [--no-artifact] {").nth(1)
            && let Some((inside, _)) = after_prefix.split_once('}')
        {
            for lane in inside.split('|') {
                let lane = lane.trim();
                if !lane.is_empty() {
                    usage_lanes.insert(lane.to_owned());
                }
            }
            break;
        }
    }
    if usage_lanes.is_empty() {
        report.error(
            "scripts/verify.sh: failed to parse primary top-level lanes from print_usage(); \
             verification_lanes coverage check would be vacuous",
        );
        return;
    }

    let mut dispatched_lanes = BTreeSet::new();
    let mut in_run_lane_case = false;
    for line in verify_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("run_lane()") {
            in_run_lane_case = true;
            continue;
        }
        if !in_run_lane_case {
            continue;
        }
        if trimmed == "esac" {
            break;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("case ") {
            continue;
        }
        if let Some((pattern, _)) = trimmed.split_once(')') {
            let pattern = pattern.trim();
            if pattern == "*" || pattern.contains(' ') || pattern.contains('$') {
                continue;
            }
            for arm in pattern.split('|') {
                let arm = arm.trim();
                if !arm.is_empty()
                    && arm
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
                {
                    dispatched_lanes.insert(arm.to_owned());
                }
            }
        }
    }
    if dispatched_lanes.is_empty() {
        report.error(
            "scripts/verify.sh: failed to parse dispatched lanes from run_lane(); \
             verification_lanes coverage check would be vacuous",
        );
        return;
    }

    let mut registered_verify_lanes = BTreeSet::new();
    let mut saw_header = false;
    for line in lanes_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !saw_header {
            saw_header = true;
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if let Some(command) = fields.get(1)
            && let Some(rest) = command.trim().strip_prefix("./scripts/verify.sh ")
            && let Some(lane) = rest.split_whitespace().next()
        {
            registered_verify_lanes.insert(lane.to_owned());
        }
    }

    let mut required_lanes = usage_lanes;
    for cross_cutting in ["tier-a", "lab-admission", "release-single-node"] {
        if dispatched_lanes.contains(cross_cutting) {
            required_lanes.insert(cross_cutting.to_owned());
        }
    }

    for lane in &required_lanes {
        if !dispatched_lanes.contains(lane) {
            report.error(format!(
                "scripts/verify.sh print_usage() advertises lane `{lane}` missing from run_lane()"
            ));
        }
        if !registered_verify_lanes.contains(lane) {
            report.error(format!(
                "registries/verification_lanes.tsv missing row for scripts/verify.sh lane `{lane}`"
            ));
        }
    }
    for lane in &registered_verify_lanes {
        if !dispatched_lanes.contains(lane) {
            report.error(format!(
                "registries/verification_lanes.tsv references unknown scripts/verify.sh lane `{lane}`"
            ));
        }
    }
}

/// Runs the focused first-party crate-graph scan. It is also the implementation
/// that the constitution lane adopts once every existing workspace member is
/// known to satisfy its concrete findings; keeping the command separately
/// invocable makes that transition observable rather than silently weakening
/// the new checks around in-progress crates.
fn check_workspace_crate_graph(root: &Path, report: &mut Report) {
    for manifest in workspace_manifest_paths(root, report) {
        let crate_dir = manifest.parent().unwrap_or(root);
        let crate_display = relative(root, crate_dir);
        let source_dir = crate_dir.join("src");
        let sources = production_rust_source_files(&source_dir);
        if sources.is_empty() {
            report.error(format!(
                "workspace crate `{crate_display}` has no production Rust target under {crate_display}/src"
            ));
            continue;
        }

        let mut has_production_item = false;
        let mut has_cfg_test_item = false;
        let mut lib_is_reexport_only = false;
        for path in &sources {
            let display = relative(root, path);
            let Ok(text) = fs::read_to_string(path) else {
                report.error(format!("cannot read first-party Rust source {display}"));
                continue;
            };
            let assessment = assess_first_party_source(&text);
            has_production_item |= assessment.has_production_item();
            has_cfg_test_item |= assessment.has_cfg_test_item();
            if path.file_name() == Some(OsStr::new("lib.rs"))
                && assessment.has_item()
                && !assessment.has_non_reexport_item()
            {
                lib_is_reexport_only = true;
            }
            for placeholder in assessment.placeholders {
                report.error(format!(
                    "placeholder `{placeholder}` in non-test first-party source {display}"
                ));
            }
            if let Some(relaxation) = assessment.lint_relaxation {
                report.error(format!(
                    "forbidden first-party lint relaxation `{relaxation}` in {display}"
                ));
            }
        }
        if !has_production_item {
            let reason = if has_cfg_test_item {
                "contains only cfg(test)-gated behavior"
            } else {
                "contains no real production item"
            };
            report.error(format!("workspace crate `{crate_display}` {reason}"));
        }
        if lib_is_reexport_only {
            report.error(format!(
                "workspace crate `{crate_display}` lib.rs only re-exports symbols and contains no implementation item"
            ));
        }
    }
}

#[derive(Debug, Default)]
struct SourceAssessment {
    item_flags: u8,
    placeholders: Vec<String>,
    lint_relaxation: Option<String>,
}

impl SourceAssessment {
    const HAS_ITEM: u8 = 1;
    const HAS_NON_REEXPORT_ITEM: u8 = 1 << 1;
    const HAS_PRODUCTION_ITEM: u8 = 1 << 2;
    const HAS_CFG_TEST_ITEM: u8 = 1 << 3;

    const fn contains(&self, flag: u8) -> bool {
        self.item_flags & flag != 0
    }

    const fn has_item(&self) -> bool {
        self.contains(Self::HAS_ITEM)
    }

    const fn has_non_reexport_item(&self) -> bool {
        self.contains(Self::HAS_NON_REEXPORT_ITEM)
    }

    const fn has_production_item(&self) -> bool {
        self.contains(Self::HAS_PRODUCTION_ITEM)
    }

    const fn has_cfg_test_item(&self) -> bool {
        self.contains(Self::HAS_CFG_TEST_ITEM)
    }
}

fn production_rust_source_files(source_dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_files(source_dir, &mut files);
    files.retain(|path| {
        path.extension() == Some(OsStr::new("rs")) && !is_test_only_rust_path(source_dir, path)
    });
    files.sort();
    files
}

fn is_test_only_rust_path(source_dir: &Path, path: &Path) -> bool {
    path.strip_prefix(source_dir).is_ok_and(|relative_path| {
        relative_path.components().any(|component| {
            matches!(
                component.as_os_str().to_str(),
                Some("tests" | "examples" | "benches")
            )
        })
    })
}

fn assess_first_party_source(text: &str) -> SourceAssessment {
    let production_text = strip_cfg_test_items(text);
    let code = strip_rust_comments(&production_text);
    let mut assessment = SourceAssessment {
        item_flags: u8::from(text.contains("#[cfg(test)]")) * SourceAssessment::HAS_CFG_TEST_ITEM,
        placeholders: find_placeholder_constructs(&code),
        lint_relaxation: find_forbidden_lint_relaxation(&code),
    };
    for line in code.lines().map(str::trim) {
        let Some(item) = source_item_kind(line) else {
            continue;
        };
        assessment.item_flags |= SourceAssessment::HAS_ITEM;
        if item == SourceItemKind::Reexport {
            continue;
        }
        assessment.item_flags |=
            SourceAssessment::HAS_NON_REEXPORT_ITEM | SourceAssessment::HAS_PRODUCTION_ITEM;
    }
    assessment
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceItemKind {
    Reexport,
    Implementation,
}

fn source_item_kind(line: &str) -> Option<SourceItemKind> {
    let line = line
        .strip_prefix("pub(crate) ")
        .or_else(|| line.strip_prefix("pub "))
        .unwrap_or(line);
    if line.starts_with("use ") {
        return Some(SourceItemKind::Reexport);
    }
    for prefix in [
        "mod ",
        "struct ",
        "enum ",
        "trait ",
        "fn ",
        "const ",
        "static ",
        "type ",
        "impl",
        "macro_rules!",
    ] {
        if line.starts_with(prefix) {
            return Some(SourceItemKind::Implementation);
        }
    }
    None
}

/// Removes straightforward `cfg(test)` items before the production-source
/// pass. This is intentionally a detector, not a Rust parser: nested or
/// conditional macro-generated items remain a human-review obligation. It
/// nevertheless carries a small lexical state while skipping an item so a
/// brace in a string or comment cannot end a test module early.
fn strip_cfg_test_items(text: &str) -> String {
    let mut output = String::new();
    let mut pending_cfg_test = false;
    let mut skipped_item: Option<SkippedCfgTestItem> = None;
    for raw_line in text.lines() {
        if let Some(item) = skipped_item.as_mut() {
            if item.consume(raw_line) {
                skipped_item = None;
            }
            continue;
        }
        let line = raw_line.trim();
        if let Some(tail) = cfg_test_attribute_tail(line) {
            pending_cfg_test = true;
            if !tail.trim().is_empty() {
                let mut item = SkippedCfgTestItem::default();
                if !item.consume(tail) {
                    skipped_item = Some(item);
                }
                pending_cfg_test = false;
            }
            continue;
        }
        if pending_cfg_test {
            if line.is_empty()
                || line.starts_with("#[")
                || line.starts_with("//")
                || line.starts_with("///")
            {
                continue;
            }
            let mut item = SkippedCfgTestItem::default();
            if !item.consume(raw_line) {
                skipped_item = Some(item);
            }
            pending_cfg_test = false;
            continue;
        }
        output.push_str(raw_line);
        output.push('\n');
    }
    output
}

fn cfg_test_attribute_tail(line: &str) -> Option<&str> {
    line.strip_prefix("#[cfg(test)]").filter(|tail| {
        tail.is_empty()
            || tail.starts_with("#[")
            || tail.chars().next().is_some_and(char::is_whitespace)
    })
}

#[derive(Default)]
struct SkippedCfgTestItem {
    lexical_state: RustLexicalState,
    brace_depth: usize,
    opened_brace: bool,
}

impl SkippedCfgTestItem {
    /// Returns true only after the whole item is skipped. A declaration with
    /// no body ends at its top-level semicolon; a body ends when its lexical
    /// brace depth returns to zero.
    fn consume(&mut self, line: &str) -> bool {
        let delimiters = scan_rust_item_delimiters(line, &mut self.lexical_state);
        self.brace_depth = self
            .brace_depth
            .saturating_add(delimiters.open_braces)
            .saturating_sub(delimiters.close_braces);
        self.opened_brace |= delimiters.open_braces > 0;
        (self.opened_brace && self.brace_depth == 0)
            || (!self.opened_brace && delimiters.top_level_semicolon)
    }
}

#[derive(Default)]
struct RustItemDelimiters {
    open_braces: usize,
    close_braces: usize,
    top_level_semicolon: bool,
}

#[derive(Default)]
enum RustLexicalState {
    #[default]
    Code,
    BlockComment {
        depth: usize,
    },
    String {
        escaped: bool,
    },
    Character {
        escaped: bool,
    },
    RawString {
        hashes: usize,
    },
}

/// Counts item delimiters only while Rust is in code. It deliberately covers
/// ordinary/raw strings and nested block comments, which are enough to keep a
/// lexical production check from treating test-only text as an item boundary.
fn scan_rust_item_delimiters(line: &str, state: &mut RustLexicalState) -> RustItemDelimiters {
    let bytes = line.as_bytes();
    let mut delimiters = RustItemDelimiters::default();
    let mut index = 0;
    while index < bytes.len() {
        match state {
            RustLexicalState::Code => match bytes[index] {
                b'/' if bytes.get(index + 1) == Some(&b'/') => break,
                b'/' if bytes.get(index + 1) == Some(&b'*') => {
                    *state = RustLexicalState::BlockComment { depth: 1 };
                    index += 2;
                }
                b'"' => {
                    *state = RustLexicalState::String { escaped: false };
                    index += 1;
                }
                b'\''
                    if !bytes
                        .get(index + 1)
                        .is_some_and(|next| next.is_ascii_alphanumeric() || *next == b'_') =>
                {
                    *state = RustLexicalState::Character { escaped: false };
                    index += 1;
                }
                b'r' if let Some(hashes) = raw_string_hashes(bytes, index) => {
                    *state = RustLexicalState::RawString { hashes };
                    index += hashes + 2;
                }
                b'{' => {
                    delimiters.open_braces = delimiters.open_braces.saturating_add(1);
                    index += 1;
                }
                b'}' => {
                    delimiters.close_braces = delimiters.close_braces.saturating_add(1);
                    index += 1;
                }
                b';' => {
                    delimiters.top_level_semicolon = true;
                    index += 1;
                }
                _ => index += 1,
            },
            RustLexicalState::BlockComment { depth } => {
                if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
                    *depth = depth.saturating_add(1);
                    index += 2;
                } else if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                    if *depth == 1 {
                        *state = RustLexicalState::Code;
                    } else {
                        *depth = depth.saturating_sub(1);
                    }
                    index += 2;
                } else {
                    index += 1;
                }
            }
            RustLexicalState::String { escaped } => {
                if *escaped {
                    *escaped = false;
                } else if bytes[index] == b'\\' {
                    *escaped = true;
                } else if bytes[index] == b'"' {
                    *state = RustLexicalState::Code;
                }
                index += 1;
            }
            RustLexicalState::Character { escaped } => {
                if *escaped {
                    *escaped = false;
                } else if bytes[index] == b'\\' {
                    *escaped = true;
                } else if bytes[index] == b'\'' {
                    *state = RustLexicalState::Code;
                }
                index += 1;
            }
            RustLexicalState::RawString { hashes } => {
                let closing_hashes = *hashes;
                if bytes[index] == b'"'
                    && bytes[index + 1..]
                        .iter()
                        .take_while(|byte| **byte == b'#')
                        .count()
                        == closing_hashes
                {
                    *state = RustLexicalState::Code;
                    index += closing_hashes.saturating_add(1);
                } else {
                    index += 1;
                }
            }
        }
    }
    delimiters
}

fn raw_string_hashes(bytes: &[u8], index: usize) -> Option<usize> {
    let mut cursor = index.saturating_add(1);
    while bytes.get(cursor) == Some(&b'#') {
        cursor = cursor.saturating_add(1);
    }
    (bytes.get(cursor) == Some(&b'"')).then_some(cursor.saturating_sub(index + 1))
}

/// Removes line and block comments while retaining quoted messages, which are
/// needed to distinguish `panic!(\"TODO\")` from an ordinary panic. It is
/// deliberately lexical and reports its limits through the check description.
fn strip_rust_comments(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    let mut block_depth = 0usize;
    while let Some(character) = characters.next() {
        if block_depth > 0 {
            if character == '*' && characters.peek() == Some(&'/') {
                characters.next();
                block_depth -= 1;
            } else if character == '/' && characters.peek() == Some(&'*') {
                characters.next();
                block_depth += 1;
            } else if character == '\n' {
                output.push('\n');
            }
            continue;
        }
        if in_string {
            output.push(character);
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        if character == '\'' {
            output.push(character);
            // Preserve char literals like `'"'` or `'\''` without letting an
            // embedded `"` toggle `in_string`, while leaving lifetimes (`'a`) untouched.
            if let Some(&next) = characters.peek() {
                if next == '\\' {
                    output.push(characters.next().unwrap_or(next));
                    for ch in characters.by_ref() {
                        output.push(ch);
                        if ch == '\'' {
                            break;
                        }
                    }
                } else if next == '"' {
                    output.push(characters.next().unwrap_or(next));
                    if characters.peek() == Some(&'\'') {
                        output.push(characters.next().unwrap_or('\''));
                    }
                }
            }
            continue;
        }
        if character == '"' {
            in_string = true;
            output.push(character);
        } else if character == '/' && characters.peek() == Some(&'/') {
            characters.next();
            for next in characters.by_ref() {
                if next == '\n' {
                    output.push('\n');
                    break;
                }
            }
        } else if character == '/' && characters.peek() == Some(&'*') {
            characters.next();
            block_depth = 1;
        } else {
            output.push(character);
        }
    }
    output
}

fn find_placeholder_constructs(text: &str) -> Vec<String> {
    let mut constructs = Vec::new();
    for (name, marker) in [
        ("todo", concat!("to", "do!")),
        ("unimplemented", concat!("un", "implemented!")),
    ] {
        if contains_macro_invocation(text, marker) {
            constructs.push(format!("{name}!"));
        }
    }
    for name in ["panic", "unreachable"] {
        if contains_todo_message(text, name) {
            constructs.push(format!("{name}!(\"TODO…\")"));
        }
    }
    constructs
}

fn contains_macro_invocation(text: &str, marker: &str) -> bool {
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(found) = text[offset..].find(marker) {
        let start = offset + found;
        let end = start + marker.len();
        offset = end;
        let before_is_ident =
            start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if !before_is_ident {
            return true;
        }
    }
    false
}

fn contains_todo_message(text: &str, macro_name: &str) -> bool {
    let marker = format!("{macro_name}!");
    let mut offset = 0usize;
    while let Some(found) = text[offset..].find(&marker) {
        let start = offset + found;
        offset = start + marker.len();
        let tail = text[offset..].trim_start();
        let Some(tail) = tail.strip_prefix('(') else {
            continue;
        };
        let tail = tail.trim_start();
        if tail.starts_with("\"TODO") {
            return true;
        }
    }
    false
}

/// First attribute opener, outer `#[` or inner `#![`, whichever comes first.
///
/// Inner attributes were previously invisible to this scan: `"#!["` does not
/// contain the `"#["` needle, so a crate-root `#![allow(clippy::everything)]`
/// bypassed the relaxation gate entirely.
fn position_of_attribute_open(text: &str) -> Option<usize> {
    match (text.find("#["), text.find("#![")) {
        (Some(outer), Some(inner)) => Some(outer.min(inner)),
        (outer, inner) => outer.or(inner),
    }
}

fn find_forbidden_lint_relaxation(text: &str) -> Option<String> {
    let mut remaining = text;
    while let Some(open) = position_of_attribute_open(remaining) {
        let attribute = &remaining[open..];
        let Some(close) = attribute.find(']') else {
            return Some("unterminated attribute".to_owned());
        };
        let attribute = &attribute[..=close];
        remaining = &remaining[open + close + 1..];
        // `expect(` relaxes a lint exactly as `allow(` does; only the workspace lint
        // table may widen a lint (x2mv.4.15). `should_panic(expected = ...)` has no
        // `expect(` and stays out of scope.
        if !attribute.contains("allow") && !attribute.contains("expect(") {
            continue;
        }
        if attribute.contains("unsafe_code") {
            return Some("unsafe_code".to_owned());
        }
        if let Some(position) = attribute.find("clippy::") {
            let tail = &attribute[position..];
            let lint = tail
                .trim_end_matches(']')
                .trim_end_matches(')')
                .split(',')
                .next()
                .unwrap_or(tail)
                .trim();
            return Some(lint.to_owned());
        }
    }
    None
}

fn check_rust_sources(root: &Path, report: &mut Report) {
    let plane_only_rules = load_plane_only_runtime_rules(root, report, false);
    let mut files = Vec::new();
    collect_files(root, &mut files);
    for path in files
        .iter()
        .filter(|path| path.extension() == Some(OsStr::new("rs")))
    {
        report.rust_files += 1;
        let display = relative(root, path);
        let text = match fs::read_to_string(path) {
            Ok(value) => value,
            Err(error) => {
                report.error(format!("cannot read Rust source {display}: {error}"));
                continue;
            }
        };
        if path.file_name() == Some(OsStr::new("build.rs")) {
            report.error(format!(
                "first-party build script requires an explicit constitutional exception: {display}"
            ));
            check_plane_only_build_script(&display, &text, &plane_only_rules, report);
        }
        let is_named_root = matches!(
            path.file_name().and_then(OsStr::to_str),
            Some("main.rs" | "lib.rs")
        );
        let is_bin_root = path.parent().and_then(Path::file_name) == Some(OsStr::new("bin"))
            && path
                .parent()
                .and_then(Path::parent)
                .and_then(Path::file_name)
                == Some(OsStr::new("src"));
        if (is_named_root || is_bin_root)
            && !text
                .lines()
                .take(20)
                .any(|line| line.contains("#![forbid(unsafe_code)]"))
        {
            report.error(format!(
                "crate root lacks #![forbid(unsafe_code)]: {display}"
            ));
        }
        // Production source only. `tests/` is NOT swept today because
        // `crates/fgit-pack/tests/writer_benchmark.rs` computes percentiles in
        // `f64` -- measurement, not canonical bytes, and legitimate. Permitting
        // it by path would be a hardcoded exemption; permitting `tests/`
        // wholesale would miss the case this check exists for, a mechanism's own
        // unit test accumulating in float. Scoping to `src/` is the honest first
        // slice, and the gap is named rather than papered over.
        if is_production_source(root, path)
            && let Some(token) = find_floating_point_construct(&text)
        {
            report.error(format!(
                "floating point is excluded from canonical scalars; \
                 forbidden construct `{token}` in {display}"
            ));
        }
        if let Some(token) = find_unsafe_construct(&text) {
            report.error(format!("forbidden Rust construct `{token}` in {display}"));
        }
        if let Some(token) = find_inline_assembly_construct(&text) {
            report.error(format!("forbidden Rust construct `{token}` in {display}"));
        }
        // Quote-free patterns are split with concat! so this checker's own
        // source does not contain the forbidden byte sequences it scans for.
        for forbidden in [
            concat!("#!", "[allow(uns", "afe_code)]"),
            concat!("#", "[allow(uns", "afe_code)]"),
        ] {
            if text.contains(forbidden) {
                report.error(format!(
                    "forbidden Rust construct `{forbidden}` in {display}"
                ));
            }
        }
        if let Some(ffi_construct) = find_forbidden_ffi_construct(&text) {
            report.error(format!(
                "forbidden Rust construct `{ffi_construct}` [FORBIDDEN_FFI_CONSTRUCT] in {display}"
            ));
        }
        if is_production_source(root, path)
            && let Some(vcs_call) = find_forbidden_vcs_subprocess(&text)
        {
            report.error(format!(
                "forbidden Rust construct `{vcs_call}` [FORBIDDEN_VCS_SUBPROCESS] in {display}"
            ));
        }
    }
}

/// Comment- and string-literal-aware scan for raw FFI ABI blocks/functions
/// (C, C-unwind, system, cdecl, system-unwind, cdecl-unwind) and native-link
/// attributes.
fn find_forbidden_ffi_construct(text: &str) -> Option<String> {
    let code = strip_rust_comments(text);
    let bytes = code.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        // Skip char literals (`'"'`, `b'"'`, `'\''`) before checking `"` so
        // quote char literals never flip string parity.
        if bytes[i] == b'\''
            && let Some(end) = try_skip_char_literal(bytes, i)
        {
            i = end;
            continue;
        }
        // Skip ordinary and raw string literals so doc/test string data is not
        // misread as live FFI syntax.
        if bytes[i] == b'"' {
            i = skip_quoted_string(bytes, i);
            continue;
        }
        if bytes[i] == b'r'
            && let Some(end) = try_skip_raw_string(bytes, i)
        {
            i = end;
            continue;
        }
        if bytes[i] == b'#' {
            let mut j = i + 1;
            if j < len && bytes[j] == b'!' {
                j += 1;
            }
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'[' {
                j += 1;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes[j..].starts_with(b"link") {
                    let after_link = j + 4;
                    let is_boundary = after_link >= len
                        || !(bytes[after_link].is_ascii_alphanumeric()
                            || bytes[after_link] == b'_');
                    if is_boundary {
                        let mut k = after_link;
                        while k < len && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k < len && bytes[k] == b'(' {
                            return Some(concat!("#[", "link(").to_owned());
                        }
                    }
                }
            }
        }
        if bytes[i..].starts_with(b"extern") {
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let end = i + 6;
            let next_is_ident =
                end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if !prev_is_ident && !next_is_ident {
                let mut j = end;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && bytes[j] == b'"' {
                    let close = skip_quoted_string(bytes, j);
                    if close > j + 1
                        && let Ok(abi) = std::str::from_utf8(&bytes[j + 1..close - 1])
                        && matches!(
                            abi,
                            "C" | "C-unwind"
                                | "system"
                                | "system-unwind"
                                | "cdecl"
                                | "cdecl-unwind"
                        )
                    {
                        return Some(format!("extern \"{abi}\""));
                    }
                    i = close;
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

/// Comment-aware, whitespace-tolerant scan for production subprocess execution
/// of foreign VCS binaries (`git`, `git.exe`, `libgit2`, `hg`, `jj`, `svn`) or
/// `GIT*` / `LIBGIT2*` constants passed to `Command::new(...)`.
fn find_forbidden_vcs_subprocess(text: &str) -> Option<String> {
    let code = strip_rust_comments(text);
    let bytes = code.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'\''
            && let Some(end) = try_skip_char_literal(bytes, i)
        {
            i = end;
            continue;
        }
        if bytes[i] == b'"' {
            i = skip_quoted_string(bytes, i);
            continue;
        }
        if bytes[i] == b'r'
            && let Some(end) = try_skip_raw_string(bytes, i)
        {
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"Command") {
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_is_ident {
                i += 1;
                continue;
            }
            let mut j = i + "Command".len();
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if !bytes[j..].starts_with(b"::") {
                i += 1;
                continue;
            }
            j += 2;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if !bytes[j..].starts_with(b"new") {
                i += 1;
                continue;
            }
            j += 3;
            let after_new_ident = j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
            if after_new_ident {
                i += 1;
                continue;
            }
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= len || bytes[j] != b'(' {
                i += 1;
                continue;
            }
            j += 1;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let close = skip_quoted_string(bytes, j);
                if close > j + 1
                    && let Ok(arg) = std::str::from_utf8(&bytes[j + 1..close - 1])
                    && is_forbidden_vcs_binary_literal(arg)
                {
                    return Some(format!("Command::new(\"{arg}\")"));
                }
            } else if j < len {
                let mut k = j;
                while k < len && (bytes[k] == b'&' || bytes[k].is_ascii_whitespace()) {
                    k += 1;
                }
                let expr_start = k;
                while k < len
                    && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_' || bytes[k] == b':')
                {
                    k += 1;
                }
                if let Ok(expr) = std::str::from_utf8(&bytes[expr_start..k]) {
                    let leaf = expr.rsplit("::").next().unwrap_or(expr);
                    if is_forbidden_vcs_const_ident(leaf) {
                        return Some(format!("Command::new({expr})"));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn try_skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if start + 2 >= len || bytes[start] != b'\'' {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        let mut i = start + 2;
        if i < len {
            i += 1;
        }
        while i < len && bytes[i] != b'\'' && bytes[i] != b'\n' {
            i += 1;
        }
        return (i < len && bytes[i] == b'\'').then_some(i + 1);
    }
    if bytes[start + 2] == b'\'' {
        return Some(start + 3);
    }
    None
}

fn is_forbidden_vcs_binary_literal(arg: &str) -> bool {
    let trimmed = arg.trim();
    let basename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    matches!(
        basename.as_str(),
        "git" | "git.exe" | "libgit2" | "hg" | "hg.exe" | "jj" | "jj.exe" | "svn" | "svn.exe"
    )
}

fn is_forbidden_vcs_const_ident(ident: &str) -> bool {
    if ident.is_empty()
        || !ident.as_bytes()[0].is_ascii_uppercase()
        || !ident
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return false;
    }
    ident == "GIT"
        || ident.starts_with("GIT_")
        || ident.ends_with("_GIT")
        || ident.contains("_GIT_")
        || ident.contains("LIBGIT2")
        || matches!(ident, "HG_BIN" | "JJ_BIN" | "SVN_BIN")
}

fn skip_quoted_string(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
        } else if bytes[i] == b'\\' {
            escaped = true;
        } else if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn try_skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        return None;
    }
    let mut i = start + 1;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes
                && i + 1 + matched < bytes.len()
                && bytes[i + 1 + matched] == b'#'
            {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(bytes.len())
}

/// Whether `path` is production source for the float gate: some component of
/// its path RELATIVE TO `root` is `src`. Classifying by the absolute path made
/// the answer depend on where the repository is checked out: under any
/// ancestor directory named `src`, every `tests/` file counted as production
/// source (frankengit-4p13).
fn is_production_source(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .any(|component| component.as_os_str() == OsStr::new("src"))
}

/// Scans production Rust for floating-point, which `CanonicalScalar` excludes
/// by construction so canonical bytes never depend on rounding mode, NaN
/// payload, signed zero, or host width.
///
/// COMMENT-AWARE ON PURPOSE. This repository documents the prohibition in
/// prose -- `fgit-types`, `fgit-witness` and `fgit-statistics` all carry doc
/// comments that NAME `f64` in order to forbid it. A line scan would flag every
/// one of them, and a checker whose output is mostly false positives gets muted
/// or weakened, which is how enforcement dies. So comments are stripped before
/// the scan rather than filtered out of its results, reusing the existing
/// [`strip_rust_comments`] rather than adding a second stripper -- that one is
/// already string-aware and handles nested blocks, which a fresh one would have
/// had to relearn.
///
/// DELIBERATELY NOT A FLOAT-LITERAL CHECK. `33.4` is lexically identical to a
/// float literal, and this codebase cites clauses like that constantly
/// (`section 33.4`, `16.1`, `5.2`) -- in a crate whose clause density is
/// increasing. A literal scan needs real token positions; until it has them it
/// would produce noise, not evidence. The type and the arithmetic are what a
/// mechanism accumulating in float actually needs, and both are caught here.
fn find_floating_point_construct(text: &str) -> Option<String> {
    let code = strip_rust_comments(text);
    let bytes = code.as_bytes();
    // Split with concat! for the same reason the forbidden-construct list above
    // is: `strip_rust_comments` deliberately keeps string literals, so a needle
    // written whole would make this function trip on its own source. It did,
    // on the first run.
    for needle in [concat!("f", "64"), concat!("f", "32")] {
        let mut search = 0;
        while let Some(pos) = code[search..].find(needle) {
            let start = search + pos;
            let end = start + needle.len();
            search = end;
            let prev_is_ident =
                start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            let next_is_ident =
                end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if prev_is_ident || next_is_ident {
                continue;
            }
            return Some(needle.to_owned());
        }
    }
    // Transcendental and power arithmetic reaches the same place by another
    // road: a mechanism can hold its state in an integer newtype and still
    // accumulate through `sqrt`/`ln`/`exp`, which are float-only.
    for method in [
        concat!(".sq", "rt()"),
        concat!(".", "ln()"),
        concat!(".e", "xp()"),
        concat!(".po", "wf("),
        concat!(".lo", "g2()"),
        concat!(".lo", "g10()"),
        concat!(".ln", "_1p()"),
        concat!(".ex", "p_m1()"),
        concat!(".cb", "rt()"),
        concat!(".hy", "pot("),
    ] {
        if code.contains(method) {
            return Some(method.to_owned());
        }
    }
    None
}

/// Whitespace-tolerant scan for the `unsafe` keyword introducing a block,
/// function, impl, trait, or extern item. The needle is concat!-split so this
/// file does not contain it; identifier continuations (as in the phrase
/// checks above) are skipped via word-boundary tests.
fn find_unsafe_construct(text: &str) -> Option<String> {
    const NEEDLE: &str = concat!("uns", "afe");
    let bytes = text.as_bytes();
    let mut search = 0;
    while let Some(pos) = text[search..].find(NEEDLE) {
        let start = search + pos;
        let end = start + NEEDLE.len();
        search = end;
        let prev_is_ident =
            start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let next_is_ident =
            end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if prev_is_ident || next_is_ident {
            continue;
        }
        let mut index = end;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let rest = &text[index..];
        for follower in ["{", "fn", "impl", "trait", "extern"] {
            if rest.starts_with(follower) {
                return Some(format!("{NEEDLE} {follower}"));
            }
        }
    }
    None
}

fn find_inline_assembly_construct(text: &str) -> Option<String> {
    for (name, marker) in [
        ("asm", concat!("as", "m!")),
        ("global_asm", concat!("global_as", "m!")),
    ] {
        if contains_macro_invocation(text, marker) {
            return Some(format!("{name}!"));
        }
    }
    None
}

fn check_manifests(root: &Path, report: &mut Report) {
    check_duplicate_active_dependency_patterns(root, report);
    let allowed_rules = load_allowed_dependency_rules(root, report);
    let plane_only_rules = load_plane_only_runtime_rules(root, report, true);
    let allowed = allowed_rules
        .iter()
        .map(|rule| rule.crate_pattern.clone())
        .collect::<Vec<_>>();
    let workspace_manifests = workspace_manifest_paths(root, report)
        .into_iter()
        .collect::<BTreeSet<_>>();
    let mut files = Vec::new();
    collect_files(root, &mut files);

    for path in files
        .iter()
        .filter(|path| path.file_name() == Some(OsStr::new("Cargo.toml")))
    {
        let display = relative(root, path);
        let Ok(text) = fs::read_to_string(path) else {
            report.error(format!("cannot read manifest {display}"));
            continue;
        };

        check_first_party_manifest_declarations(&display, &text, report);

        check_manifest_overrides(&display, &text, report);

        if path == &root.join("Cargo.toml") || workspace_manifests.contains(path) {
            check_manifest_dependency_sources(root, path, &display, &text, report);
        }

        let mut reported_plane_rows = BTreeSet::new();
        for dependency in manifest_dependency_names(&text) {
            if let Some(rule) = find_plane_runtime_in_dependency(&plane_only_rules, &dependency) {
                reported_plane_rows.insert(rule.id.clone());
                report.error(format!(
                    "first-party manifest {display} depends on plane-only runtime `{dependency}` governed by `{}` (`{}`); plane-only runtimes may never enter fg",
                    rule.id, rule.crate_pattern
                ));
                continue;
            }
            match governing_allowed_dependency_rule(&allowed_rules, &dependency) {
                None => {
                    report.error(format!(
                        "unregistered Cargo dependency `{dependency}` in {display}; add an explicit active allow row to registries/dependency_policy.tsv"
                    ));
                }
                Some(rule) if !decision_permits_direct_manifest_dependency(&rule.decision) => {
                    report.error(format!(
                        "direct Cargo dependency `{dependency}` in {display} is governed only by transitive row `{}` (`{}`); promote it to `allow_direct_first_party` in registries/dependency_policy.tsv or remove the direct manifest edge",
                        rule.id, rule.decision
                    ));
                }
                Some(_) => {}
            }
        }
        check_plane_only_manifest_references(
            &display,
            &text,
            &plane_only_rules,
            &reported_plane_rows,
            report,
        );
    }

    check_lockfile(root, &allowed, report);
}

fn check_first_party_manifest_declarations(display: &str, text: &str, report: &mut Report) {
    if text.lines().any(|line| {
        let line = line.trim();
        line.starts_with("build =") || line.starts_with("links =") || line == "proc-macro = true"
    }) {
        report.error(format!(
            "manifest {display} declares a build script, native links, or first-party proc macro without a registered constitutional exception"
        ));
    }
}

fn check_manifest_overrides(display: &str, text: &str, report: &mut Report) {
    for line in text.lines().map(str::trim) {
        if line.starts_with("[patch") || line.starts_with("[replace") {
            report.error(format!(
                "manifest {display} declares a [patch]/[replace] section, which bypasses the closed dependency universe"
            ));
        }
    }
}

/// The focused E2E command exercises only release-source and override
/// prohibitions. The normal `constitution` command remains the authoritative
/// whole-tree lane and additionally enforces every registered dependency.
fn check_constellation_manifests(root: &Path, report: &mut Report) {
    let mut paths = workspace_manifest_paths(root, report);
    paths.push(root.join("Cargo.toml"));
    for path in paths {
        let display = relative(root, &path);
        let Ok(text) = fs::read_to_string(&path) else {
            report.error(format!("cannot read manifest {display}"));
            continue;
        };
        check_manifest_overrides(&display, &text, report);
        check_manifest_dependency_sources(root, &path, &display, &text, report);
    }
}

/// Refuse every local or floating Git dependency in a release-facing
/// manifest. Cargo accepts these forms, but neither can be represented as a
/// reproducible, registry-resolvable release source. This is deliberately a
/// manifest check as `Cargo.lock` erases ordinary `path =` edges.
fn check_manifest_dependency_sources(
    root: &Path,
    manifest_path: &Path,
    display: &str,
    text: &str,
    report: &mut Report,
) {
    let mut in_workspace_dependencies = false;
    let mut in_dependency_section = false;
    let mut table_dependency: Option<DependencySource> = None;
    for (line_number, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(dependency) = table_dependency.take() {
                check_dependency_source(root, manifest_path, display, &dependency, report);
            }
            let section = line.trim_matches(['[', ']']);
            in_workspace_dependencies = section == "workspace.dependencies"
                || section.starts_with("workspace.dependencies.");
            in_dependency_section = is_dependency_section(section);
            table_dependency = dependency_table_alias(section).map(|name| DependencySource {
                name: name.to_owned(),
                in_workspace_dependencies,
                path: None,
                path_line: None,
                git: None,
                git_line: None,
                rev: None,
            });
            continue;
        }
        if let Some(dependency) = table_dependency.as_mut() {
            dependency.capture_table_field(line, line_number + 1);
            continue;
        }
        if !in_dependency_section || !looks_like_dependency_declaration(line) {
            continue;
        }
        let Some((raw_name, value)) = line.split_once('=') else {
            continue;
        };
        let name = raw_name.trim().trim_matches('"');
        check_dependency_source(
            root,
            manifest_path,
            display,
            &DependencySource {
                name: name.to_owned(),
                in_workspace_dependencies,
                path: extract_inline_string_field(value, "path"),
                path_line: Some(line_number + 1),
                git: extract_inline_string_field(value, "git"),
                git_line: Some(line_number + 1),
                rev: extract_inline_string_field(value, "rev"),
            },
            report,
        );
    }
    if let Some(dependency) = table_dependency.take() {
        check_dependency_source(root, manifest_path, display, &dependency, report);
    }
}

#[derive(Debug, Clone)]
struct DependencySource {
    name: String,
    in_workspace_dependencies: bool,
    path: Option<String>,
    path_line: Option<usize>,
    git: Option<String>,
    git_line: Option<usize>,
    rev: Option<String>,
}

impl DependencySource {
    fn capture_table_field(&mut self, line: &str, line_number: usize) {
        let Some((raw_key, value)) = line.split_once('=') else {
            return;
        };
        let key = raw_key.trim().trim_matches('"');
        let Some(value) = extract_string_value(value) else {
            return;
        };
        match key {
            "path" => {
                self.path = Some(value);
                self.path_line = Some(line_number);
            }
            "git" => {
                self.git = Some(value);
                self.git_line = Some(line_number);
            }
            "rev" => self.rev = Some(value),
            _ => {}
        }
    }
}

fn check_dependency_source(
    root: &Path,
    manifest_path: &Path,
    display: &str,
    dependency: &DependencySource,
    report: &mut Report,
) {
    if let Some(path) = dependency.path.as_deref()
        && !is_first_party_workspace_path(
            root,
            manifest_path,
            dependency.in_workspace_dependencies,
            &dependency.name,
            path,
        )
    {
        report.error(format!(
            "unpublished path dependency `{path}` in {display}:{}; release-facing dependencies must resolve from a pinned release source",
            dependency.path_line.unwrap_or(0)
        ));
    }
    if let Some(git) = dependency.git.as_deref()
        && (!git.starts_with("https://") || dependency.rev.is_none())
    {
        report.error(format!(
            "unresolved Git dependency `{git}` in {display}:{}; require HTTPS plus an exact rev or use a registry release",
            dependency.git_line.unwrap_or(0)
        ));
    }
}

fn is_dependency_section(section: &str) -> bool {
    matches!(
        section,
        "dependencies" | "dev-dependencies" | "build-dependencies" | "workspace.dependencies"
    ) || section.ends_with(".dependencies")
        || section.ends_with(".dev-dependencies")
        || section.ends_with(".build-dependencies")
        || dependency_table_alias(section).is_some()
}

/// Cargo permits a dependency to use its own table, including inside a target
/// dependency section. Keep this deliberately lexical parser aligned with the
/// forms accepted by Cargo so a `path` or `git` source cannot hide below a
/// table header that the closed-world checker treats as unrelated metadata.
fn dependency_table_alias(section: &str) -> Option<&str> {
    for prefix in [
        "workspace.dependencies.",
        "dependencies.",
        "dev-dependencies.",
        "build-dependencies.",
    ] {
        if let Some(candidate) = section
            .strip_prefix(prefix)
            .map(|tail| tail.trim_matches('"'))
            && !candidate.is_empty()
        {
            return Some(candidate);
        }
    }
    if !section.starts_with("target.") {
        return None;
    }
    for marker in ["dependencies.", "dev-dependencies.", "build-dependencies."] {
        if let Some(index) = section.rfind(marker) {
            let candidate = section[index + marker.len()..].trim_matches('"');
            if !candidate.is_empty() {
                return Some(candidate);
            }
        }
    }
    None
}

/// A first-party workspace package is not an unpublished external sibling:
/// the root manifest owns the one internal path edge, and member manifests use
/// `.workspace = true`. This narrow exemption does not allow arbitrary member
/// paths, external sibling checkouts, absolute paths, or nested overrides.
fn is_first_party_workspace_path(
    root: &Path,
    manifest_path: &Path,
    in_workspace_dependencies: bool,
    local_name: &str,
    path: &str,
) -> bool {
    if manifest_path != root.join("Cargo.toml")
        || !in_workspace_dependencies
        || !local_name.starts_with("fgit-")
        || Path::new(path).is_absolute()
    {
        return false;
    }
    let Ok(root_crates) = fs::canonicalize(root.join("crates")) else {
        return false;
    };
    let Ok(candidate) = fs::canonicalize(root.join(path)) else {
        return false;
    };
    if !candidate.starts_with(root_crates) || !candidate.join("Cargo.toml").is_file() {
        return false;
    }
    let Ok(root_manifest) = fs::read_to_string(root.join("Cargo.toml")) else {
        return false;
    };
    workspace_member_path_is_declared(
        &extract_workspace_string_list(&root_manifest, "members"),
        path,
    )
}

/// Cargo workspace globs are legitimate only for direct child crate
/// directories here. Supporting exactly that documented shape keeps the
/// first-party path exemption narrow while allowing the root's `crates/*`
/// membership form to mean the same thing as its expanded member list.
fn workspace_member_path_is_declared(members: &[String], path: &str) -> bool {
    members.iter().any(|member| {
        if member == path {
            return true;
        }
        let Some(parent) = member.strip_suffix("/*") else {
            return false;
        };
        path.strip_prefix(parent)
            .and_then(|tail| tail.strip_prefix('/'))
            .is_some_and(|tail| !tail.is_empty() && !tail.contains('/'))
    })
}

fn looks_like_dependency_declaration(line: &str) -> bool {
    inline_field_value(line, "path").is_some() || inline_field_value(line, "git").is_some()
}

/// Closed-world check over the full resolved graph: every package in
/// Cargo.lock — including transitive dependencies, which manifests alone
/// cannot reveal — must match an active allow row.
fn check_lockfile(root: &Path, allowed: &[String], report: &mut Report) {
    let Ok(text) = fs::read_to_string(root.join("Cargo.lock")) else {
        report.error("cannot read Cargo.lock for closed-world dependency verification");
        return;
    };
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("name") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let name = rest.trim().trim_matches('"');
        if name.is_empty() {
            continue;
        }
        if !allowed
            .iter()
            .any(|pattern| dependency_pattern_matches(pattern, name))
        {
            report.error(format!(
                "unregistered resolved dependency `{name}` in Cargo.lock; the closed dependency universe covers the transitive graph"
            ));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    dependencies: Vec<String>,
}

/// Cargo.lock is TOML, but this deliberately handles only its package-array
/// shape. The checker fails closed if a package omits a name or version rather
/// than silently accepting a future lockfile grammar change.
fn parse_lock_packages(text: &str) -> Result<Vec<LockPackage>, String> {
    let mut packages = Vec::new();
    let mut current: Option<LockPackage> = None;
    let mut reading_dependencies = false;

    for (line_number, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line == "[[package]]" {
            if let Some(package) = current.take() {
                if package.name.is_empty() || package.version.is_empty() {
                    return Err(format!(
                        "Cargo.lock package before line {} lacks a name or version",
                        line_number + 1
                    ));
                }
                packages.push(package);
            }
            current = Some(LockPackage {
                name: String::new(),
                version: String::new(),
                source: None,
                checksum: None,
                dependencies: Vec::new(),
            });
            reading_dependencies = false;
            continue;
        }
        let Some(package) = current.as_mut() else {
            continue;
        };
        if reading_dependencies {
            if line == "]" {
                reading_dependencies = false;
                continue;
            }
            if let Some(value) = extract_string_value(line.trim_end_matches(',')) {
                package
                    .dependencies
                    .push(lock_dependency_name(&value).to_owned());
            }
            continue;
        }
        if line == "dependencies = [" {
            reading_dependencies = true;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let Some(value) = extract_string_value(value) else {
            continue;
        };
        match key.trim() {
            "name" => package.name = value,
            "version" => package.version = value,
            "source" => package.source = Some(value),
            "checksum" => package.checksum = Some(value),
            _ => {}
        }
    }
    if let Some(package) = current {
        if package.name.is_empty() || package.version.is_empty() {
            return Err("Cargo.lock final package lacks a name or version".to_owned());
        }
        packages.push(package);
    }
    Ok(packages)
}

fn lock_dependency_name(value: &str) -> &str {
    value.split_ascii_whitespace().next().unwrap_or(value)
}

/// Emits deterministic, reviewable policy rows for an exact admitted closure.
/// It deliberately emits rows rather than editing the registry: a reviewer can
/// inspect every generated rationale and policy before the rows are applied
/// under the registry reservation.
fn generate_admission_ledger(root: &Path, command: CheckSet) -> Result<String, String> {
    let lock_text = fs::read_to_string(root.join("Cargo.lock"))
        .map_err(|error| format!("cannot read Cargo.lock: {error}"))?;
    let packages = parse_lock_packages(&lock_text)?;
    let runtime = packages
        .iter()
        .filter(|package| package.name == "asupersync")
        .collect::<Vec<_>>();
    if runtime.len() != 1 || runtime[0].version != "0.5.0" {
        return Err(format!(
            "expected exactly one asupersync 0.5.0 package before ledger generation, observed {:?}",
            runtime
                .iter()
                .map(|package| package.version.as_str())
                .collect::<Vec<_>>()
        ));
    }
    if command == CheckSet::LedgerConstellation {
        let mut report = Report::new();
        let dependencies = workspace_dependencies(root, &mut report);
        if let Some(error) = report.errors.into_iter().next() {
            return Err(format!(
                "cannot derive workspace dependency evidence for constellation ledger: {error}"
            ));
        }
        return generate_constellation_ledger(&packages, &cargo_metadata(root)?, &dependencies);
    }
    if command == CheckSet::LedgerUnsafe {
        return generate_unsafe_ledger(root, &packages, &cargo_metadata(root)?);
    }
    let config = admission_ledger_config(command)
        .ok_or_else(|| "requested command does not emit admission policy rows".to_owned())?;
    let roots = packages
        .iter()
        .filter(|package| package.name == config.root_package)
        .collect::<Vec<_>>();
    if roots.len() != 1 || roots[0].version != config.root_version {
        return Err(format!(
            "expected exactly one {} {} package before ledger generation, observed {:?}",
            config.root_package,
            config.root_version,
            roots
                .iter()
                .map(|package| package.version.as_str())
                .collect::<Vec<_>>()
        ));
    }
    let closure = dependency_closure(&packages, config.root_package);
    let baseline_allowed = baseline_dependency_patterns(root, config.decision)?;
    let metadata = cargo_metadata(root)?;
    let parent_edges = direct_parent_edges(&packages, &closure);
    let unresolved = packages
        .iter()
        .filter(|package| closure.contains(&package.name))
        .filter(|package| package.source.is_some())
        .filter(|package| {
            !baseline_allowed
                .iter()
                .any(|pattern| dependency_pattern_matches(pattern, &package.name))
        })
        .map(|package| package.name.clone())
        .collect::<BTreeSet<_>>();
    let surface = enabled_macros::resolve_enabled_surface(root)?;
    let mut output = String::new();
    for (next_id, name) in
        (next_admission_policy_id(root, config, unresolved.len())?..).zip(&unresolved)
    {
        let packages_for_name = packages
            .iter()
            .filter(|package| package.name == *name)
            .collect::<Vec<_>>();
        let feature_policy = resolved_feature_policy(&packages_for_name, &metadata);
        let parent = parent_edges
            .get(name)
            .map_or(config.root_package, String::as_str);
        let proc_macro = packages_for_name
            .iter()
            .any(|package| metadata.proc_macros.contains(&package.name));
        let unsafe_policy = generated_unsafe_policy(name, proc_macro);
        let ffi_policy = generated_ffi_policy(name, proc_macro);
        // FG-069: a generated row must be born with the same values the
        // enumeration gate will demand of it. Emitting a placeholder here would
        // make every freshly admitted dependency fail the lane on its first run,
        // which trains people to hand-patch generated rows.
        let build_script_state = enabled_macros::observed_state_for(
            std::slice::from_ref(name),
            &surface.build_scripts,
            &metadata.build_scripts,
        );
        let proc_macro_state = enabled_macros::observed_state_for(
            std::slice::from_ref(name),
            &surface.proc_macros,
            &metadata.proc_macros,
        );
        writeln!(
            output,
            "DEP-{next_id:03}\t{name}\tproduction\t{}\t{}\t{}_{}_transitive_direct_parent_{parent}\t{feature_policy}\t{unsafe_policy}\t{ffi_policy}\tactive\t{}\t{}",
            config.decision,
            config.owner,
            config.root_package,
            config.root_version,
            build_script_state.as_registry_word(),
            proc_macro_state.as_registry_word(),
        )
        .map_err(|error| format!("cannot render policy row: {error}"))?;
    }
    Ok(output)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AdmissionLedgerConfig {
    root_package: &'static str,
    root_version: &'static str,
    decision: &'static str,
    owner: &'static str,
}

const fn admission_ledger_config(command: CheckSet) -> Option<AdmissionLedgerConfig> {
    match command {
        CheckSet::LedgerPolicy => Some(AdmissionLedgerConfig {
            root_package: "asupersync",
            root_version: "0.5.0",
            decision: "allow_transitive_admitted_runtime",
            owner: "concurrency",
        }),
        CheckSet::LedgerFsqlitePolicy => Some(AdmissionLedgerConfig {
            root_package: "fsqlite",
            root_version: "0.4.13",
            decision: "allow_transitive_admitted_fsqlite",
            owner: "storage",
        }),
        CheckSet::LedgerSqlmodelPolicy => Some(AdmissionLedgerConfig {
            root_package: "sqlmodel-frankensqlite",
            root_version: "0.5.0",
            decision: "allow_transitive_admitted_sqlmodel",
            owner: "projection",
        }),
        CheckSet::LedgerTuiPolicy => Some(AdmissionLedgerConfig {
            root_package: "ftui-runtime",
            root_version: "0.10.0",
            decision: "allow_transitive_admitted_tui",
            owner: "tui",
        }),
        _ => None,
    }
}

/// Generated rows must remain reproducible after they have been admitted. The
/// baseline is therefore every active allow row except the generator's own
/// decision; using the full active registry would make a second invocation
/// emit nothing and hide drift.
fn baseline_dependency_patterns(
    root: &Path,
    generated_decision: &str,
) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(root.join("registries/dependency_policy.tsv"))
        .map_err(|error| format!("cannot read dependency policy registry: {error}"))?;
    let mut patterns = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') || line.starts_with("id\t") {
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != DEPENDENCY_POLICY_COLUMNS {
            continue;
        }
        if fields[9] == "active"
            && fields[3].starts_with("allow")
            && fields[3] != generated_decision
        {
            patterns.push(fields[1].to_owned());
        }
    }
    Ok(patterns)
}

fn dependency_closure(packages: &[LockPackage], root_name: &str) -> BTreeSet<String> {
    let mut by_name = BTreeMap::<String, Vec<&LockPackage>>::new();
    for package in packages {
        by_name
            .entry(package.name.clone())
            .or_default()
            .push(package);
    }
    let mut closure = BTreeSet::from([root_name.to_owned()]);
    let mut pending = vec![root_name.to_owned()];
    while let Some(name) = pending.pop() {
        for package in by_name.get(&name).into_iter().flatten() {
            for dependency in &package.dependencies {
                if closure.insert(dependency.clone()) {
                    pending.push(dependency.clone());
                }
            }
        }
    }
    closure
}

fn direct_parent_edges(
    packages: &[LockPackage],
    closure: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut parents = BTreeMap::new();
    for package in packages {
        if !closure.contains(&package.name) {
            continue;
        }
        for dependency in &package.dependencies {
            if closure.contains(dependency) {
                parents
                    .entry(dependency.clone())
                    .or_insert_with(|| package.name.clone());
            }
        }
    }
    parents
}

/// A generated admission block retains its first assigned ID even if a later,
/// unrelated policy row is appended. On a fresh registry it starts at the next
/// free ID; once present it is identified by its exact closure identity rather
/// than by the registry tail.
fn next_admission_policy_id(
    root: &Path,
    config: AdmissionLedgerConfig,
    generated_row_count: usize,
) -> Result<usize, String> {
    let text = fs::read_to_string(root.join("registries/dependency_policy.tsv"))
        .map_err(|error| format!("cannot read dependency policy registry: {error}"))?;
    let rows = text
        .lines()
        .filter_map(dependency_policy_fields)
        .filter_map(|fields| {
            fields[0]
                .strip_prefix("DEP-")
                .and_then(|number| number.parse::<usize>().ok())
                .map(|id| (id, admission_policy_row_matches_config(&fields, config)))
        })
        .collect::<Vec<_>>();
    let generated_start = rows
        .iter()
        .filter_map(|(id, matches_config)| (*matches_config).then_some(*id))
        .min();
    if let Some(start) = generated_start {
        let end = start
            .checked_add(generated_row_count)
            .ok_or_else(|| "admission policy ID range overflows usize".to_owned())?;
        for next in start..end {
            if rows
                .iter()
                .any(|(id, matches_config)| *id == next && !*matches_config)
            {
                return Err(format!(
                    "cannot regenerate admission policy rows: DEP-{next:03} is occupied by an unrelated policy; reserve a fresh contiguous ID range before regeneration"
                ));
            }
        }
        return Ok(start);
    }
    let largest = rows.iter().map(|(id, _)| *id).max().unwrap_or(0);
    Ok(largest + 1)
}

fn admission_policy_row_matches_config(
    fields: &[&str; DEPENDENCY_POLICY_COLUMNS],
    config: AdmissionLedgerConfig,
) -> bool {
    fields[3] == config.decision
        && fields[4] == config.owner
        && fields[5].starts_with(&format!(
            "{}_{}_transitive_direct_parent_",
            config.root_package, config.root_version
        ))
}

fn dependency_policy_fields(line: &str) -> Option<[&str; 12]> {
    let fields = line.split('\t').collect::<Vec<_>>();
    (fields.len() == DEPENDENCY_POLICY_COLUMNS).then(|| {
        [
            fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6], fields[7],
            fields[8], fields[9], fields[10], fields[11],
        ]
    })
}

fn resolved_feature_policy(packages: &[&LockPackage], metadata: &MetadataSnapshot) -> String {
    let mut features = BTreeSet::new();
    for package in packages {
        if let Some(resolved) = metadata
            .feature_closures
            .get(&(package.name.clone(), package.version.clone()))
        {
            features.extend(resolved.iter().cloned());
        }
    }
    if features.is_empty() {
        "resolved_none".to_owned()
    } else {
        format!(
            "resolved_{}",
            features.into_iter().collect::<Vec<_>>().join("+")
        )
    }
}

fn generated_unsafe_policy(name: &str, proc_macro: bool) -> String {
    expected_unsafe_policy(name, proc_macro)
}

fn generated_ffi_policy(name: &str, proc_macro: bool) -> &'static str {
    if generated_unsafe_policy(name, proc_macro) == "os_abi" {
        "os_abi_shim_no_foreign_engine"
    } else {
        "no_foreign_engine_declared"
    }
}

/// Renders the four currently resolved `FrankenSuite` rows from `Cargo`'s lock and
/// metadata rather than accepting human-invented evidence digests. The public
/// contract fingerprint is a canonical source-level inventory of public-item
/// candidates; it is deliberately not a claim that this lexical pass is a
/// semantic `Rust` API proof. The unsafe digest similarly records a canonical
/// lexical inventory over the package's resolved transitive closure.
fn generate_constellation_ledger(
    packages: &[LockPackage],
    metadata: &MetadataSnapshot,
    dependencies: &[WorkspaceDependency],
) -> Result<String, String> {
    let mut output = String::new();
    for package in packages
        .iter()
        .filter(|package| is_constellation_package(&package.name))
    {
        let source = package.source.as_deref().ok_or_else(|| {
            format!(
                "constellation package `{}` has no release source",
                package.name
            )
        })?;
        if !source.starts_with("registry+") {
            return Err(format!(
                "constellation package `{}` is not a registry release: `{source}`",
                package.name
            ));
        }
        let checksum = package
            .checksum
            .as_deref()
            .filter(|checksum| is_hex_digest(checksum, 64))
            .ok_or_else(|| {
                format!(
                    "constellation package `{}` has no 64-hex checksum",
                    package.name
                )
            })?;
        let package_source = metadata
            .package_sources
            .get(&(package.name.clone(), package.version.clone()))
            .ok_or_else(|| {
                format!(
                    "cargo metadata lacks source evidence for constellation package `{}` {}",
                    package.name, package.version
                )
            })?;
        let license = package_license_evidence(package_source).map_err(|error| {
            format!(
                "cargo metadata lacks license evidence for constellation package `{}` {}: {error}",
                package.name, package.version
            )
        })?;
        let features = metadata
            .feature_closures
            .get(&(package.name.clone(), package.version.clone()))
            .ok_or_else(|| {
                format!(
                    "cargo metadata lacks resolved features for constellation package `{}` {}",
                    package.name, package.version
                )
            })?;
        let public_contract_fingerprint = public_contract_fingerprint(package, metadata)?;
        let transitive_unsafe_digest = transitive_unsafe_digest(package, packages, metadata)?;
        let build_scripts = if metadata.build_scripts.contains(&package.name) {
            "enabled"
        } else {
            "disabled"
        };
        let proc_macros = if metadata.proc_macros.contains(&package.name) {
            "enabled"
        } else {
            "disabled"
        };
        let default_features = constellation_default_features(package, dependencies)?;
        let features = canonical_feature_list(features);
        writeln!(
            output,
            "{}\t{source}\t{}\tnot_applicable\t{checksum}\t{features}\t{default_features}\t{public_contract_fingerprint}\tall-cargo-lock-targets\t{}\t{build_scripts}\t{proc_macros}\t{transitive_unsafe_digest}\tadmitted\tdocs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md#7-dependency-admission-procedure",
            package.name, package.version, license,
        )
        .map_err(|error| format!("cannot render constellation row: {error}"))?;
    }
    if output.is_empty() {
        return Err("Cargo.lock has no resolved constellation package".to_owned());
    }
    Ok(output)
}

fn constellation_default_features(
    package: &LockPackage,
    dependencies: &[WorkspaceDependency],
) -> Result<String, String> {
    let direct_dependencies = dependencies
        .iter()
        .filter(|dependency| dependency.package == package.name)
        .collect::<Vec<_>>();
    let states = direct_dependencies
        .iter()
        .map(|dependency| dependency.default_features.as_str())
        .collect::<BTreeSet<_>>();
    match states.len() {
        0 => Ok("not_applicable".to_owned()),
        1 => states
            .first()
            .map(|state| (*state).to_owned())
            .ok_or_else(|| "default-feature state collection unexpectedly empty".to_owned()),
        _ => Err(format!(
            "constellation package `{}` has conflicting direct default-feature states: {:?}; declarations: {}",
            package.name,
            states,
            direct_dependencies
                .iter()
                .map(|dependency| format!(
                    "{}@{}={}",
                    dependency.manifest,
                    dependency.version.as_deref().unwrap_or("unversioned"),
                    dependency.default_features
                ))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn canonical_feature_list(features: &BTreeSet<String>) -> String {
    if features.is_empty() {
        "none".to_owned()
    } else {
        features.iter().cloned().collect::<Vec<_>>().join(",")
    }
}

fn public_contract_fingerprint(
    package: &LockPackage,
    metadata: &MetadataSnapshot,
) -> Result<String, String> {
    let source = package_source(package, metadata)?;
    let source_root = source_root(source)?;
    let files = rust_source_files(&source_root)?;
    let mut inventory = format!(
        "frankengit.public-contract-candidate-inventory.v1\n{}@{}\n",
        package.name, package.version
    );
    for path in files {
        let text = fs::read_to_string(&path)
            .map_err(|error| format!("cannot read source `{}`: {error}", path.display()))?;
        let display = relative(&source_root, &path);
        for (line_number, line) in text.lines().enumerate() {
            let candidate = line.trim();
            if is_public_contract_candidate(candidate) {
                writeln!(inventory, "{display}:{}:{candidate}", line_number + 1)
                    .map_err(|error| format!("cannot render public inventory: {error}"))?;
            }
        }
    }
    Ok(sha256_hex(inventory.as_bytes()))
}

fn transitive_unsafe_digest(
    package: &LockPackage,
    packages: &[LockPackage],
    metadata: &MetadataSnapshot,
) -> Result<String, String> {
    let closure = dependency_closure(packages, &package.name);
    let mut inventory = format!(
        "frankengit.transitive-lexical-unsafe-inventory.v1\nroot={}@{}\n",
        package.name, package.version
    );
    for dependency in packages
        .iter()
        .filter(|dependency| closure.contains(&dependency.name))
    {
        let source = dependency.source.as_deref().unwrap_or("workspace");
        let checksum = dependency.checksum.as_deref().unwrap_or("not_applicable");
        writeln!(
            inventory,
            "package={}@{}\tsource={source}\tchecksum={checksum}",
            dependency.name, dependency.version
        )
        .map_err(|error| format!("cannot render unsafe inventory package: {error}"))?;
        let source_root = source_root(package_source(dependency, metadata)?)?;
        for path in rust_source_files(&source_root)? {
            let text = fs::read_to_string(&path)
                .map_err(|error| format!("cannot read source `{}`: {error}", path.display()))?;
            let display = relative(&source_root, &path);
            for (line_number, line) in text.lines().enumerate() {
                if let Some(token) = find_unsafe_construct(line) {
                    writeln!(
                        inventory,
                        "lexical-candidate={}@{}:{display}:{}:{token}",
                        dependency.name,
                        dependency.version,
                        line_number + 1
                    )
                    .map_err(|error| format!("cannot render unsafe inventory item: {error}"))?;
                }
            }
        }
    }
    Ok(sha256_hex(inventory.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveDependencyPolicy {
    id: String,
    crate_pattern: String,
    unsafe_policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UnsafeLedgerRow {
    name: String,
    version: String,
    source: String,
    checksum: String,
    rust_files: usize,
    unsafe_tokens: usize,
    build_script: bool,
    proc_macro: bool,
    expected_policy: String,
    registry_policy: String,
}

/// Emits the resolved-lock lexical unsafe inventory. It is evidence about the
/// source tree Cargo selected, not a reachability or soundness proof: generated
/// expansion and target-specific dead code remain explicitly visible limits.
fn generate_unsafe_ledger(
    root: &Path,
    packages: &[LockPackage],
    metadata: &MetadataSnapshot,
) -> Result<String, String> {
    let policies = load_active_dependency_policies(root)?;
    let rows = unsafe_ledger_rows(packages, metadata, &policies)?;
    let mut output = String::from(
        "# franken-unsafe-ledger-v1\npackage\tversion\tsource\tchecksum\trust_files\tunsafe_tokens\tbuild_script\tproc_macro\texpected_unsafe_policy\tregistry_unsafe_policy\tpolicy_match\n",
    );
    for row in rows {
        let policy_match = unsafe_policy_matches(&row.expected_policy, &row.registry_policy);
        writeln!(
            output,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            row.name,
            row.version,
            row.source,
            row.checksum,
            row.rust_files,
            row.unsafe_tokens,
            bool_word(row.build_script),
            bool_word(row.proc_macro),
            row.expected_policy,
            row.registry_policy,
            bool_word(policy_match),
        )
        .map_err(|error| format!("cannot render unsafe ledger row: {error}"))?;
    }
    Ok(output)
}

/// Treats unsafe-policy drift as a constitutional finding. The emitted ledger
/// remains separately reviewable, while this gate makes an unacknowledged
/// resolved package incapable of passing the constitution lane.
fn check_unsafe_ledger_policies(root: &Path, report: &mut Report) {
    let lock_text = match fs::read_to_string(root.join("Cargo.lock")) {
        Ok(value) => value,
        Err(error) => {
            report.error(format!(
                "cannot read Cargo.lock for unsafe ledger verification: {error}"
            ));
            return;
        }
    };
    let packages = match parse_lock_packages(&lock_text) {
        Ok(value) => value,
        Err(error) => {
            report.error(error);
            return;
        }
    };
    let metadata = match cargo_metadata(root) {
        Ok(value) => value,
        Err(error) => {
            report.error(error);
            return;
        }
    };
    let policies = match load_active_dependency_policies(root) {
        Ok(value) => value,
        Err(error) => {
            report.error(error);
            return;
        }
    };
    let rows = match unsafe_ledger_rows(&packages, &metadata, &policies) {
        Ok(value) => value,
        Err(error) => {
            report.error(error);
            return;
        }
    };
    report_unsafe_ledger_policy_mismatches(&rows, report);
}

fn report_unsafe_ledger_policy_mismatches(rows: &[UnsafeLedgerRow], report: &mut Report) {
    for row in rows {
        if !unsafe_policy_matches(&row.expected_policy, &row.registry_policy) {
            report.error(format!(
                "unsafe ledger policy mismatch for resolved package `{} {}`: expected `{}`, registry declares `{}`",
                row.name, row.version, row.expected_policy, row.registry_policy
            ));
        }
        if unsafe_policy_requires_zero_unsafe(&row.registry_policy) && row.unsafe_tokens > 0 {
            report.error(format!(
                "unsafe ledger violation [UNSAFE_TOKEN_EMERGENCE] for resolved package `{} {}`: policy `{}` requires 0 unsafe constructs, observed {}",
                row.name, row.version, row.registry_policy, row.unsafe_tokens
            ));
        }
    }
}

fn unsafe_policy_requires_zero_unsafe(policy: &str) -> bool {
    matches!(
        policy,
        "must_forbid_first_party_unsafe" | "forbid_or_zero_unsafe" | "zero_unsafe" | "none"
    )
}

fn load_active_dependency_policies(root: &Path) -> Result<Vec<ActiveDependencyPolicy>, String> {
    let text = fs::read_to_string(root.join("registries/dependency_policy.tsv"))
        .map_err(|error| format!("cannot read dependency policy registry: {error}"))?;
    let mut policies = Vec::new();
    let mut seen_patterns = BTreeMap::<String, String>::new();
    for (line_number, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') || line.starts_with("id\t") {
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != DEPENDENCY_POLICY_COLUMNS {
            return Err(format!(
                "dependency policy line {} has {} columns; expected {DEPENDENCY_POLICY_COLUMNS}",
                line_number + 1,
                fields.len()
            ));
        }
        if fields[9] == "active" {
            if let Some(previous_id) =
                seen_patterns.insert(fields[1].to_owned(), fields[0].to_owned())
            {
                return Err(format!(
                    "duplicate active dependency policy crate_pattern `{}` on rows `{previous_id}` and `{}`; consolidate into one governing row",
                    fields[1], fields[0]
                ));
            }
            policies.push(ActiveDependencyPolicy {
                id: fields[0].to_owned(),
                crate_pattern: fields[1].to_owned(),
                unsafe_policy: fields[7].to_owned(),
            });
        }
    }
    policies.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(policies)
}

fn unsafe_ledger_rows(
    packages: &[LockPackage],
    metadata: &MetadataSnapshot,
    policies: &[ActiveDependencyPolicy],
) -> Result<Vec<UnsafeLedgerRow>, String> {
    let mut ordered = packages.to_vec();
    ordered.sort_by(|left, right| {
        (&left.name, &left.version, &left.source).cmp(&(&right.name, &right.version, &right.source))
    });
    let mut rows = Vec::with_capacity(ordered.len());
    for package in &ordered {
        let policy = active_policy_for_package(policies, &package.name).ok_or_else(|| {
            format!(
                "unsafe ledger lacks an active dependency policy for resolved package `{}` {}",
                package.name, package.version
            )
        })?;
        let package_source = package_source(package, metadata)?;
        let source_root = source_root(package_source)?;
        let source_files = rust_source_files(&source_root)?;
        let mut unsafe_tokens = 0usize;
        for path in &source_files {
            let text = fs::read_to_string(path)
                .map_err(|error| format!("cannot read source `{}`: {error}", path.display()))?;
            unsafe_tokens = unsafe_tokens.saturating_add(count_unsafe_constructs(&text));
        }
        let proc_macro = metadata.proc_macros.contains(&package.name);
        let expected_policy = expected_unsafe_policy(&package.name, proc_macro);
        rows.push(UnsafeLedgerRow {
            name: package.name.clone(),
            version: package.version.clone(),
            source: package
                .source
                .clone()
                .unwrap_or_else(|| "workspace".to_owned()),
            checksum: package
                .checksum
                .clone()
                .unwrap_or_else(|| "not_applicable".to_owned()),
            rust_files: source_files.len(),
            unsafe_tokens,
            build_script: metadata.build_scripts.contains(&package.name),
            proc_macro,
            expected_policy,
            registry_policy: policy.unsafe_policy.clone(),
        });
    }
    Ok(rows)
}

fn active_policy_for_package<'a>(
    policies: &'a [ActiveDependencyPolicy],
    package: &str,
) -> Option<&'a ActiveDependencyPolicy> {
    policies
        .iter()
        .filter(|policy| dependency_pattern_matches(&policy.crate_pattern, package))
        .min_by(|left, right| {
            let left_exact = left.crate_pattern == package;
            let right_exact = right.crate_pattern == package;
            right_exact
                .cmp(&left_exact)
                .then_with(|| right.crate_pattern.len().cmp(&left.crate_pattern.len()))
                .then_with(|| left.id.cmp(&right.id))
        })
}

fn expected_unsafe_policy(package: &str, proc_macro: bool) -> String {
    if package.starts_with("fgit-") {
        "must_forbid_first_party_unsafe".to_owned()
    } else if package.starts_with("franken-")
        || package.starts_with("franken_")
        || package == "fsqlite"
        || package.starts_with("fsqlite-")
        || package == "frankensqlite"
    {
        "must_match_sibling_contract".to_owned()
    } else if proc_macro
        || package.starts_with("wasm-bindgen")
        || matches!(package, "proc-macro2" | "quote" | "syn" | "tinyvec_macros")
    {
        "proc_macro_transitive".to_owned()
    } else if matches!(
        package,
        "dispatch2"
            | "hermit-abi"
            | "libc"
            | "nix"
            | "ntapi"
            | "r-efi"
            | "redox_syscall"
            | "rustix"
            | "socket2"
            | "wasi"
            | "windows"
            | "windows-sys"
            | "winapi"
    ) || package.starts_with("windows-")
        || package.starts_with("winapi")
        || package.starts_with("objc2")
    {
        "os_abi".to_owned()
    } else {
        "ledgered_transitive".to_owned()
    }
}

fn unsafe_policy_matches(expected: &str, observed: &str) -> bool {
    expected == observed
}

fn count_unsafe_constructs(text: &str) -> usize {
    let mut remaining = text;
    let mut count = 0usize;
    while let Some(token) = find_unsafe_construct(remaining) {
        count = count.saturating_add(1);
        let marker = token.split_ascii_whitespace().next().unwrap_or_default();
        let Some(position) = remaining.find(marker) else {
            break;
        };
        remaining = &remaining[position + marker.len()..];
    }
    count
}

const fn bool_word(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn package_source<'a>(
    package: &LockPackage,
    metadata: &'a MetadataSnapshot,
) -> Result<&'a PackageSource, String> {
    metadata
        .package_sources
        .get(&(package.name.clone(), package.version.clone()))
        .ok_or_else(|| {
            format!(
                "cargo metadata lacks source evidence for package `{}` {}",
                package.name, package.version
            )
        })
}

fn source_root(source: &PackageSource) -> Result<PathBuf, String> {
    let root = source
        .manifest_path
        .parent()
        .ok_or_else(|| {
            format!(
                "manifest `{}` has no parent",
                source.manifest_path.display()
            )
        })?
        .join("src");
    if !root.is_dir() {
        return Err(format!(
            "package source directory `{}` is missing",
            root.display()
        ));
    }
    Ok(root)
}

fn rust_source_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    collect_files(root, &mut files);
    files.retain(|path| path.extension() == Some(OsStr::new("rs")));
    files.sort();
    if files.is_empty() {
        return Err(format!(
            "package source directory `{}` has no Rust files",
            root.display()
        ));
    }
    Ok(files)
}

fn is_public_contract_candidate(line: &str) -> bool {
    line.starts_with("pub ") || line.starts_with("pub(")
}

const SHA256_INITIAL: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_hex(bytes: &[u8]) -> String {
    let bit_length = u64::try_from(bytes.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let mut padded = bytes.to_vec();
    padded.push(0x80);
    while padded.len().rem_euclid(64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_length.to_be_bytes());

    let mut state = SHA256_INITIAL;
    let (blocks, trailing_bytes) = padded.as_chunks::<64>();
    assert!(
        trailing_bytes.is_empty(),
        "SHA-256 padding must be block-aligned"
    );
    for chunk in blocks {
        let mut words = [0_u32; 64];
        let (initial_words, trailing_bytes) = chunk.as_chunks::<4>();
        assert!(
            trailing_bytes.is_empty(),
            "SHA-256 block must split into 32-bit words"
        );
        for (index, bytes) in initial_words.iter().enumerate() {
            words[index] = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        for index in 16..words.len() {
            let sigma0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let sigma1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(sigma0)
                .wrapping_add(words[index - 7])
                .wrapping_add(sigma1);
        }
        let [
            mut hash_a,
            mut hash_b,
            mut hash_c,
            mut hash_d,
            mut hash_e,
            mut hash_f,
            mut hash_g,
            mut hash_h,
        ] = state;
        for (index, constant) in SHA256_ROUND_CONSTANTS.iter().enumerate() {
            let sigma1 = hash_e.rotate_right(6) ^ hash_e.rotate_right(11) ^ hash_e.rotate_right(25);
            let choose = (hash_e & hash_f) ^ ((!hash_e) & hash_g);
            let temp1 = hash_h
                .wrapping_add(sigma1)
                .wrapping_add(choose)
                .wrapping_add(*constant)
                .wrapping_add(words[index]);
            let sigma0 = hash_a.rotate_right(2) ^ hash_a.rotate_right(13) ^ hash_a.rotate_right(22);
            let majority = (hash_a & hash_b) ^ (hash_a & hash_c) ^ (hash_b & hash_c);
            let temp2 = sigma0.wrapping_add(majority);
            hash_h = hash_g;
            hash_g = hash_f;
            hash_f = hash_e;
            hash_e = hash_d.wrapping_add(temp1);
            hash_d = hash_c;
            hash_c = hash_b;
            hash_b = hash_a;
            hash_a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(hash_a);
        state[1] = state[1].wrapping_add(hash_b);
        state[2] = state[2].wrapping_add(hash_c);
        state[3] = state[3].wrapping_add(hash_d);
        state[4] = state[4].wrapping_add(hash_e);
        state[5] = state[5].wrapping_add(hash_f);
        state[6] = state[6].wrapping_add(hash_g);
        state[7] = state[7].wrapping_add(hash_h);
    }
    let mut output = String::with_capacity(64);
    for word in state {
        write!(output, "{word:08x}").expect("writing to a String cannot fail");
    }
    output
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConstellationState {
    Dormant,
    Candidate,
    Admitted,
}

impl ConstellationState {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "dormant" => Ok(Self::Dormant),
            "candidate" => Ok(Self::Candidate),
            "admitted" => Ok(Self::Admitted),
            other => Err(format!(
                "constellation.lock state `{other}` is invalid; expected dormant, candidate, or admitted"
            )),
        }
    }
}

const CONSTELLATION_COLUMNS: [&str; 15] = [
    "package",
    "source",
    "version",
    "revision",
    "checksum",
    "features",
    "default_features",
    "public_contract_fingerprint",
    "target_support",
    "license",
    "build_scripts",
    "proc_macros",
    "transitive_unsafe_digest",
    "evidence_class",
    "removal_update_path",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConstellationEntry {
    package: String,
    source: String,
    version: String,
    revision: String,
    checksum: String,
    features: BTreeSet<String>,
    default_features: String,
    public_contract_fingerprint: String,
    target_support: String,
    license: String,
    build_scripts: String,
    proc_macros: String,
    transitive_unsafe_digest: String,
    evidence_class: String,
    removal_update_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConstellationLock {
    state: ConstellationState,
    entries: BTreeMap<String, ConstellationEntry>,
}

fn parse_constellation_lock(text: &str) -> Result<ConstellationLock, String> {
    let meaningful = text
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>();
    if meaningful.is_empty() {
        return Err("constellation.lock is empty".to_owned());
    }
    if !text.lines().any(|line| line.trim() == CONSTELLATION_MARKER) {
        return Err(format!(
            "constellation.lock marker mismatch; expected `{CONSTELLATION_MARKER}`"
        ));
    }
    if meaningful.len() < 2 {
        return Err("constellation.lock lacks state or header".to_owned());
    }
    let (state_line, state) = meaningful[0];
    let Some((key, value)) = state.split_once('\t') else {
        return Err(format!(
            "constellation.lock:{} must declare `state<TAB>...`",
            state_line + 1
        ));
    };
    if key != "state" {
        return Err(format!(
            "constellation.lock:{} must start with `state`",
            state_line + 1
        ));
    }
    let state = ConstellationState::parse(value)?;
    let (header_line, header) = meaningful[1];
    let observed = header.split('\t').collect::<Vec<_>>();
    if observed != CONSTELLATION_COLUMNS {
        return Err(format!(
            "constellation.lock:{} header mismatch: expected {:?}, observed {:?}",
            header_line + 1,
            CONSTELLATION_COLUMNS,
            observed
        ));
    }

    let mut entries = BTreeMap::new();
    for (line_number, line) in meaningful.into_iter().skip(2) {
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != CONSTELLATION_COLUMNS.len() {
            return Err(format!(
                "constellation.lock:{} column count mismatch: expected {}, observed {}",
                line_number + 1,
                CONSTELLATION_COLUMNS.len(),
                fields.len()
            ));
        }
        for (index, value) in fields.iter().enumerate() {
            if value.trim().is_empty() {
                return Err(format!(
                    "constellation.lock:{} empty `{}` evidence field",
                    line_number + 1,
                    CONSTELLATION_COLUMNS[index]
                ));
            }
        }
        let entry = ConstellationEntry {
            package: fields[0].to_owned(),
            source: fields[1].to_owned(),
            version: fields[2].to_owned(),
            revision: fields[3].to_owned(),
            checksum: fields[4].to_owned(),
            features: parse_canonical_list(fields[5], "features", line_number + 1)?,
            default_features: fields[6].to_owned(),
            public_contract_fingerprint: fields[7].to_owned(),
            target_support: fields[8].to_owned(),
            license: fields[9].to_owned(),
            build_scripts: fields[10].to_owned(),
            proc_macros: fields[11].to_owned(),
            transitive_unsafe_digest: fields[12].to_owned(),
            evidence_class: fields[13].to_owned(),
            removal_update_path: fields[14].to_owned(),
        };
        if entries.insert(entry.package.clone(), entry).is_some() {
            return Err(format!(
                "constellation.lock:{} duplicates a package row",
                line_number + 1
            ));
        }
    }
    Ok(ConstellationLock { state, entries })
}

fn parse_canonical_list(
    value: &str,
    field: &str,
    line_number: usize,
) -> Result<BTreeSet<String>, String> {
    if value == "none" {
        return Ok(BTreeSet::new());
    }
    let values = value.split(',').map(str::to_owned).collect::<Vec<_>>();
    if values.iter().any(|item| item.is_empty()) {
        return Err(format!(
            "constellation.lock:{line_number} `{field}` has an empty list item"
        ));
    }
    let canonical = values.iter().collect::<BTreeSet<_>>();
    if canonical.len() != values.len() || values.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(format!(
            "constellation.lock:{line_number} `{field}` must be sorted, unique, comma-separated values or `none`"
        ));
    }
    Ok(values.into_iter().collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CrateLayer {
    L0,
    L1,
    L2,
    L3,
    L4,
}

impl CrateLayer {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "L0" => Some(Self::L0),
            "L1" => Some(Self::L1),
            "L2" => Some(Self::L2),
            "L3" => Some(Self::L3),
            "L4" => Some(Self::L4),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::L0 => "L0",
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CrateLayerEntry {
    crate_name: String,
    layer: CrateLayer,
    allowed_dependency_layers: BTreeSet<CrateLayer>,
    owner: String,
    status: String,
}

#[derive(Debug, Default)]
struct CrateLayerRegistry {
    entries: BTreeMap<String, CrateLayerEntry>,
}

#[derive(Debug, Default)]
struct LayerReport {
    rows: Vec<String>,
}

impl LayerReport {
    fn render(&self) -> String {
        let mut output = String::from(LAYER_REPORT_MARKER);
        output.push('\n');
        output.push_str(
            "record\tcrate\tlayer\towner\tstatus\tdependency\tdependency_layer\tallowed_dependency_layers\toutcome\n",
        );
        for row in &self.rows {
            output.push_str(row);
            output.push('\n');
        }
        output
    }
}

fn evaluate_crate_layers(root: &Path, report: &mut Report) -> LayerReport {
    let registry = load_crate_layer_registry(root, report);
    let workspace_crates = workspace_crate_names(root, report);
    let mut layer_report = LayerReport::default();

    for (crate_name, manifest) in &workspace_crates {
        if !registry.entries.contains_key(crate_name) {
            report.error(format!(
                "crate-layer registry lacks workspace crate `{crate_name}` declared by {manifest}"
            ));
        }
    }
    for crate_name in registry.entries.keys() {
        if !workspace_crates.contains_key(crate_name) {
            report.error(format!(
                "crate-layer registry declares non-workspace crate `{crate_name}`"
            ));
        }
    }

    for entry in registry.entries.values() {
        layer_report.rows.push(format!(
            "crate\t{}\t{}\t{}\t{}\t-\t-\t{}\tregistered",
            entry.crate_name,
            entry.layer.as_str(),
            entry.owner,
            entry.status,
            render_allowed_layers(&entry.allowed_dependency_layers)
        ));
    }

    let mut edges = workspace_declared_dependency_edges(root, &workspace_crates, report)
        .into_iter()
        .filter(|(_, dependency)| registry.entries.contains_key(dependency))
        .collect::<Vec<_>>();
    edges.sort();
    edges.dedup();

    for (source, dependency) in edges {
        let Some(source_entry) = registry.entries.get(&source) else {
            continue;
        };
        let Some(dependency_entry) = registry.entries.get(&dependency) else {
            continue;
        };
        let allowed = render_allowed_layers(&source_entry.allowed_dependency_layers);
        let outcome = if dependency_entry.layer > source_entry.layer {
            report.error(format!(
                "crate-layer violation `{source}` ({}) -> `{dependency}` ({}): a crate may not depend on a higher layer; raise the source crate layer to at least {}",
                source_entry.layer.as_str(),
                dependency_entry.layer.as_str(),
                dependency_entry.layer.as_str(),
            ));
            "upward_layer_violation"
        } else if source_entry.layer == CrateLayer::L3 && dependency_entry.layer == CrateLayer::L3 {
            report.error(format!(
                "crate-layer violation `{source}` (L3) -> `{dependency}` (L3): L3 siblings may not depend on one another"
            ));
            "l3_sibling_violation"
        } else if !source_entry
            .allowed_dependency_layers
            .contains(&dependency_entry.layer)
        {
            report.error(format!(
                "crate-layer violation `{source}` ({}) -> `{dependency}` ({}): target layer is absent from declared allowed layers `{allowed}`",
                source_entry.layer.as_str(),
                dependency_entry.layer.as_str(),
            ));
            "undeclared_layer_violation"
        } else {
            "permitted"
        };
        layer_report.rows.push(format!(
            "edge\t{source}\t{}\t{}\t{}\t{dependency}\t{}\t{allowed}\t{outcome}",
            source_entry.layer.as_str(),
            source_entry.owner,
            source_entry.status,
            dependency_entry.layer.as_str(),
        ));
    }

    layer_report
}

fn workspace_declared_dependency_edges(
    root: &Path,
    workspace_crates: &BTreeMap<String, String>,
    report: &mut Report,
) -> Vec<(String, String)> {
    let mut edges = Vec::new();
    for (crate_name, manifest) in workspace_crates {
        let path = root.join(manifest);
        let Ok(text) = fs::read_to_string(&path) else {
            report.error(format!("cannot read workspace manifest {manifest}"));
            continue;
        };
        edges.extend(
            manifest_dependency_names(&text)
                .into_iter()
                .map(|dependency| (crate_name.clone(), dependency)),
        );
    }
    edges
}

fn load_crate_layer_registry(root: &Path, report: &mut Report) -> CrateLayerRegistry {
    let path = root.join(CRATE_LAYERS_FILE);
    let display = relative(root, &path);
    let Ok(text) = fs::read_to_string(&path) else {
        report.error(format!("cannot read crate-layer registry {display}"));
        return CrateLayerRegistry::default();
    };
    let mut non_empty = text
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty());
    let Some((marker_line, marker)) = non_empty.next() else {
        report.error(format!("empty crate-layer registry {display}"));
        return CrateLayerRegistry::default();
    };
    let expected_marker = registry_marker_for("crate_layers.tsv");
    if marker.trim() != expected_marker {
        report.error(format!(
            "crate-layer registry marker mismatch at {display}:{}: expected `{expected_marker}`",
            marker_line + 1
        ));
    }
    let Some((header_line, header)) =
        non_empty.find(|(_, line)| !line.trim_start().starts_with('#'))
    else {
        report.error(format!("crate-layer registry has no header: {display}"));
        return CrateLayerRegistry::default();
    };
    let observed_header = header.split('\t').collect::<Vec<_>>();
    if observed_header != CRATE_LAYERS_COLUMNS {
        report.error(format!(
            "crate-layer registry header mismatch at {display}:{}: expected {:?}, observed {:?}",
            header_line + 1,
            CRATE_LAYERS_COLUMNS,
            observed_header
        ));
        return CrateLayerRegistry::default();
    }

    let mut registry = CrateLayerRegistry::default();
    let mut previous_name: Option<String> = None;
    for (line_index, line) in text.lines().enumerate().skip(header_line + 1) {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != CRATE_LAYERS_COLUMNS.len() {
            report.error(format!(
                "crate-layer registry column count mismatch at {display}:{}: expected {}, observed {}",
                line_index + 1,
                CRATE_LAYERS_COLUMNS.len(),
                fields.len()
            ));
            continue;
        }
        if fields.iter().any(|field| field.trim().is_empty()) {
            report.error(format!(
                "crate-layer registry has an empty field at {display}:{}",
                line_index + 1
            ));
            continue;
        }
        let crate_name = fields[0].to_owned();
        if !crate_name.starts_with("fgit-") {
            report.error(format!(
                "crate-layer registry crate `{crate_name}` at {display}:{} is not first-party",
                line_index + 1
            ));
        }
        if let Some(previous) = &previous_name
            && crate_name <= *previous
        {
            report.error(format!(
                "crate-layer registry crate names are not strictly sorted at {display}:{}: `{crate_name}` follows `{previous}`",
                line_index + 1
            ));
        }
        previous_name = Some(crate_name.clone());
        let Some(layer) = CrateLayer::parse(fields[1]) else {
            report.error(format!(
                "crate-layer registry `{crate_name}` at {display}:{} has unknown layer `{}`",
                line_index + 1,
                fields[1]
            ));
            continue;
        };
        let allowed_dependency_layers = match parse_allowed_layers(fields[2]) {
            Ok(value) => value,
            Err(error) => {
                report.error(format!(
                    "crate-layer registry `{crate_name}` at {display}:{} {error}",
                    line_index + 1
                ));
                continue;
            }
        };
        if layer == CrateLayer::L3 && allowed_dependency_layers.contains(&CrateLayer::L3) {
            report.error(format!(
                "crate-layer registry `{crate_name}` at {display}:{} forbids `L3` in allowed_dependency_layers for an L3 crate [L3_SELF_LAYER_FORBIDDEN]",
                line_index + 1
            ));
        }
        if !is_known_status(fields[4]) {
            report.error(format!(
                "crate-layer registry `{crate_name}` at {display}:{} has unknown status `{}`",
                line_index + 1,
                fields[4]
            ));
        }
        let entry = CrateLayerEntry {
            crate_name: crate_name.clone(),
            layer,
            allowed_dependency_layers,
            owner: fields[3].to_owned(),
            status: fields[4].to_owned(),
        };
        if registry.entries.insert(crate_name, entry).is_some() {
            report.error(format!(
                "crate-layer registry duplicates a crate row at {display}:{}",
                line_index + 1
            ));
        }
    }
    registry
}

fn parse_allowed_layers(value: &str) -> Result<BTreeSet<CrateLayer>, String> {
    if value == "none" {
        return Ok(BTreeSet::new());
    }
    let mut layers = BTreeSet::new();
    for raw_layer in value.split(',') {
        let Some(layer) = CrateLayer::parse(raw_layer) else {
            return Err(format!(
                "has unknown allowed dependency layer `{raw_layer}`"
            ));
        };
        if !layers.insert(layer) {
            return Err(format!("duplicates allowed dependency layer `{raw_layer}`"));
        }
    }
    if render_allowed_layers(&layers) != value {
        return Err("allowed dependency layers must be sorted and comma-separated".to_owned());
    }
    Ok(layers)
}

fn render_allowed_layers(layers: &BTreeSet<CrateLayer>) -> String {
    if layers.is_empty() {
        "none".to_owned()
    } else {
        layers
            .iter()
            .map(|layer| layer.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn workspace_crate_names(root: &Path, report: &mut Report) -> BTreeMap<String, String> {
    let mut crates = BTreeMap::new();
    for path in workspace_manifest_paths(root, report) {
        let display = relative(root, &path);
        let Ok(text) = fs::read_to_string(&path) else {
            report.error(format!("cannot read workspace manifest {display}"));
            continue;
        };
        let Some(crate_name) = parse_manifest_package_name(&text) else {
            report.error(format!(
                "workspace manifest {display} lacks a package name for crate-layer validation"
            ));
            continue;
        };
        if let Some(previous) = crates.insert(crate_name.clone(), display.clone()) {
            report.error(format!(
                "workspace crate `{crate_name}` has duplicate manifests `{previous}` and `{display}`"
            ));
        }
    }
    crates
}

fn parse_manifest_package_name(text: &str) -> Option<String> {
    let mut in_package = false;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() == "name" {
            return extract_string_value(value);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkspaceDependency {
    package: String,
    manifest: String,
    version: Option<String>,
    default_features: String,
    declared_features: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkspaceDependencyTemplate {
    package: String,
    version: Option<String>,
    default_features: String,
    declared_features: BTreeSet<String>,
}

/// Only manifests actually listed in the root workspace define the
/// release-facing graph. This prevents an untracked sibling worktree or a
/// checker fixture from turning the shared constitutional lane red before its
/// owner has joined it to the workspace and resolved its lockfile.
fn workspace_manifest_paths(root: &Path, report: &mut Report) -> Vec<PathBuf> {
    let root_manifest = root.join("Cargo.toml");
    let Ok(text) = fs::read_to_string(&root_manifest) else {
        report.error("cannot read root Cargo.toml for workspace membership");
        return Vec::new();
    };
    let mut members = extract_workspace_string_list(&text, "members");
    members.sort();
    members.dedup();
    let mut manifests = Vec::new();
    for member in members {
        if let Some(parent) = member.strip_suffix("/*") {
            let directory = root.join(parent);
            let Ok(entries) = fs::read_dir(&directory) else {
                report.error(format!(
                    "workspace member glob directory cannot be read: {}",
                    relative(root, &directory)
                ));
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path().join("Cargo.toml");
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) && path.is_file() {
                    manifests.push(path);
                }
            }
            continue;
        }
        let path = root.join(member).join("Cargo.toml");
        if path.is_file() {
            manifests.push(path);
        } else {
            report.error(format!(
                "workspace member lacks Cargo.toml: {}",
                relative(root, &path)
            ));
        }
    }
    manifests.sort();
    manifests.dedup();
    manifests
}

fn extract_workspace_string_list(text: &str, key: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut collecting = false;
    let mut body = String::new();
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line == "[workspace]" {
            collecting = true;
            continue;
        }
        if collecting && line.starts_with('[') {
            break;
        }
        if !collecting {
            continue;
        }
        if body.is_empty() {
            let Some(value) = line
                .strip_prefix(key)
                .and_then(|rest| rest.trim_start().strip_prefix('='))
            else {
                continue;
            };
            body.push_str(value);
        } else {
            body.push(' ');
            body.push_str(line);
        }
        if !body.contains(']') {
            continue;
        }
        let Some(open) = body.find('[') else {
            return result;
        };
        let Some(close) = body.rfind(']') else {
            return result;
        };
        let values = &body[open + 1..close];
        for item in values.split(',') {
            if let Some(value) = extract_string_value(item) {
                result.push(value);
            }
        }
        return result;
    }
    result
}

fn workspace_dependencies(root: &Path, report: &mut Report) -> Vec<WorkspaceDependency> {
    let root_dependencies = workspace_dependency_templates(root, report);
    let mut dependencies = Vec::new();
    for path in workspace_manifest_paths(root, report) {
        let display = relative(root, &path);
        let Ok(text) = fs::read_to_string(&path) else {
            report.error(format!("cannot read workspace manifest {display}"));
            continue;
        };
        dependencies.extend(parse_manifest_dependencies(
            &display,
            &text,
            &root_dependencies,
            report,
        ));
    }
    dependencies
}

fn workspace_dependency_templates(
    root: &Path,
    report: &mut Report,
) -> BTreeMap<String, WorkspaceDependencyTemplate> {
    let path = root.join("Cargo.toml");
    let Ok(text) = fs::read_to_string(&path) else {
        report.error("cannot read root Cargo.toml for workspace dependency inheritance");
        return BTreeMap::new();
    };
    parse_workspace_dependency_templates(&text, report)
}

fn parse_workspace_dependency_templates(
    text: &str,
    report: &mut Report,
) -> BTreeMap<String, WorkspaceDependencyTemplate> {
    let mut templates = BTreeMap::new();
    let mut in_workspace_dependencies = false;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_workspace_dependencies = line == "[workspace.dependencies]";
            continue;
        }
        if !in_workspace_dependencies || line.is_empty() {
            continue;
        }
        let Some((raw_name, value)) = line.split_once('=') else {
            continue;
        };
        let name = raw_name.trim().trim_matches('"');
        if name.is_empty() {
            continue;
        }
        let template = dependency_template(name, value);
        if templates.insert(name.to_owned(), template).is_some() {
            report.error(format!(
                "root [workspace.dependencies] declares `{name}` more than once"
            ));
        }
    }
    templates
}

fn parse_manifest_dependencies(
    display: &str,
    text: &str,
    root_dependencies: &BTreeMap<String, WorkspaceDependencyTemplate>,
    report: &mut Report,
) -> Vec<WorkspaceDependency> {
    let mut dependencies = Vec::new();
    let mut in_dependencies = false;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            let section = &line[1..line.len() - 1];
            in_dependencies = is_dependency_section(section);
            continue;
        }
        if !in_dependencies || line.is_empty() {
            continue;
        }
        let Some((raw_name, value)) = line.split_once('=') else {
            continue;
        };
        let raw_name = raw_name.trim().trim_matches('"');
        let (name, dotted_workspace) = raw_name
            .strip_suffix(".workspace")
            .map_or((raw_name, false), |name| (name, true));
        if name.is_empty() {
            continue;
        }
        let inherited = dotted_workspace && extract_bool_value(value) == Some(true)
            || extract_inline_bool_field(value, "workspace") == Some(true);
        let template = if inherited {
            match root_dependencies.get(name) {
                Some(template) => template.clone(),
                None => {
                    report.error(format!(
                        "workspace dependency `{name}` in {display} is absent from root [workspace.dependencies]"
                    ));
                    continue;
                }
            }
        } else {
            dependency_template(name, value)
        };
        let mut declared_features = template.declared_features;
        if inherited {
            declared_features.extend(extract_inline_string_list(value, "features"));
        }
        dependencies.push(WorkspaceDependency {
            package: template.package,
            manifest: display.to_owned(),
            version: template.version,
            default_features: template.default_features,
            declared_features,
        });
    }
    dependencies
}

fn dependency_template(name: &str, value: &str) -> WorkspaceDependencyTemplate {
    WorkspaceDependencyTemplate {
        package: extract_inline_string_field(value, "package").unwrap_or_else(|| name.to_owned()),
        version: extract_inline_string_field(value, "version")
            .or_else(|| extract_string_value(value)),
        default_features: if extract_inline_bool_field(value, "default-features") == Some(false) {
            "disabled".to_owned()
        } else {
            "enabled".to_owned()
        },
        declared_features: extract_inline_string_list(value, "features"),
    }
}

fn extract_bool_value(value: &str) -> Option<bool> {
    match value.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn extract_inline_bool_field(value: &str, field: &str) -> Option<bool> {
    let tail = inline_field_value(value, field)?;
    extract_bool_value(tail.split([',', '}']).next()?)
}

fn extract_inline_string_list(value: &str, field: &str) -> BTreeSet<String> {
    let Some(after_equals) = inline_field_value(value, field) else {
        return BTreeSet::new();
    };
    let Some(open) = after_equals.find('[') else {
        return BTreeSet::new();
    };
    let Some(close) = after_equals[open + 1..].find(']') else {
        return BTreeSet::new();
    };
    after_equals[open + 1..open + 1 + close]
        .split(',')
        .filter_map(extract_string_value)
        .collect()
}

fn is_constellation_package(name: &str) -> bool {
    name == "asupersync"
        || name == "fsqlite"
        || name == "frankensqlite"
        || name.starts_with("franken-")
        || name.starts_with("franken_")
        || name.starts_with("fastapi")
        || name.starts_with("sqlmodel")
        || name.starts_with("frankentui")
        || name.starts_with("ftui")
}

fn is_alternate_runtime(name: &str) -> bool {
    matches!(
        name,
        "async-std" | "smol" | "glommio" | "monoio" | "executor-lite" | "futures-executor"
    ) || name == "tokio"
        || name.starts_with("tokio-")
}

fn is_forbidden_sqlmodel_backend(name: &str, features: &BTreeSet<String>) -> bool {
    // `frankensqlite` contains the `sqlite` needle as a substring, so the name
    // scan below would refuse the ONE backend ADR-0012 admits. Exempt it
    // first; every other sqlmodel* package matching a backend needle, and any
    // sqlmodel* crate requesting a C-backend feature closure, stays refused.
    if name.starts_with("sqlmodel") && name.contains("frankensqlite") {
        return false;
    }
    let forbidden_name = ["sqlite", "postgres", "mysql", "c-sqlite", "native"]
        .iter()
        .any(|needle| name.starts_with("sqlmodel") && name.contains(needle));
    let forbidden_feature = features.iter().any(|feature| {
        matches!(
            feature.as_str(),
            "sqlite" | "postgres" | "mysql" | "c-sqlite" | "native-sqlite"
        )
    });
    forbidden_name || forbidden_feature
}

fn is_forbidden_ftui_surface(name: &str, features: &BTreeSet<String>) -> bool {
    (name.starts_with("ftui") || name.starts_with("frankentui"))
        && (name.contains("demo")
            || name.contains("showcase")
            || name.contains("extras")
            || features.iter().any(|feature| {
                matches!(
                    feature.as_str(),
                    "demo" | "showcase" | "extras" | "telemetry"
                )
            }))
}

/// Telemetry exporters that open their own egress path out of a truth process.
///
/// FG-094a excludes "blocking telemetry exporters" from the `FrankenTUI` kernel
/// closure. The rule is deliberately narrow: it names the OpenTelemetry export
/// family only. `tracing`, `tracing-core` and `log` are pure-Rust facades
/// already resolved in this workspace and are NOT exporters, so banning them
/// would break the shared checkout to punish the wrong thing.
/// `tracing-subscriber` is likewise not an exporter; the `telemetry` feature
/// that pulls it is refused by [`is_forbidden_ftui_surface`] instead, which
/// catches the whole set at the manifest rather than one crate at the lock.
fn is_forbidden_telemetry_exporter(name: &str) -> bool {
    name.starts_with("opentelemetry") || name == "tracing-opentelemetry"
}

/// GPU, windowing, and native font shims that a terminal kernel must not drag in.
///
/// Every entry links a C or system library, so each is already an `AGENTS.md`
/// section 3.1 violation; this rule is what makes that sentence enforceable for
/// the FG-094a closure. Pure-Rust image codecs are deliberately absent: whether
/// `png` or `image` belongs in the universe is a policy question for an ADR,
/// not a refusal to smuggle in behind a TUI admission bead.
fn is_forbidden_native_media(name: &str) -> bool {
    matches!(
        name,
        "wgpu"
            | "wgpu-core"
            | "wgpu-hal"
            | "glutin"
            | "glow"
            | "skia-safe"
            | "cairo-sys-rs"
            | "freetype-sys"
            | "fontconfig-sys"
            | "servo-fontconfig"
            | "servo-fontconfig-sys"
    )
}

/// Alternate HTTP runtimes, reactors, and native TLS/compression backends that
/// must never enter the resolved closure, whichever sibling drags them in.
///
/// `AGENTS.md` section 3.1 already forbids linking C/C++ libraries to obtain
/// TLS or compression behaviour, and section 3.2 forbids a second runtime.
/// Before this rule those sentences were enforced only for the handful of
/// names [`is_alternate_runtime`] happens to list, so a reactor arriving under
/// a different name -- `hyper`, `actix-rt` -- or a C backend arriving as
/// `openssl-sys` passed the preflight. A gateway framework is the realistic
/// way such a package enters, so the constellation preflight is where it is
/// caught, before any per-entry bookkeeping runs.
///
/// Pure-Rust compression is admissible and deliberately absent here:
/// `miniz_oxide` and `flate2`'s default backend are not forbidden; only the
/// `-sys` shims that link a C library are.
fn is_forbidden_native_transport(name: &str) -> bool {
    matches!(
        name,
        "hyper"
            | "hyper-util"
            | "h2"
            | "axum"
            | "axum-core"
            | "warp"
            | "tide"
            | "rocket"
            | "salvo"
            | "poem"
            | "ntex"
            | "native-tls"
            | "openssl"
            | "openssl-sys"
            | "openssl-probe"
            | "schannel"
            | "security-framework"
            | "security-framework-sys"
            | "libz-sys"
            | "libz-ng-sys"
            | "zlib-ng"
            | "bzip2-sys"
            | "lzma-sys"
            | "zstd-sys"
    ) || name.starts_with("actix")
}

/// fastapi surfaces refused even once the family is otherwise admitted.
///
/// Demo and example packages carry sample servers that would become a second
/// unowned entrypoint. The feature names are the ones that switch fastapi onto
/// a foreign reactor or a native TLS/compression backend; refusing the feature
/// closure catches the switch at the manifest, where the resulting package may
/// not yet be in `Cargo.lock`.
fn is_forbidden_fastapi_surface(name: &str, features: &BTreeSet<String>) -> bool {
    if !name.starts_with("fastapi") {
        return false;
    }
    name.contains("demo")
        || name.contains("example")
        || name.contains("showcase")
        || features.iter().any(|feature| {
            matches!(
                feature.as_str(),
                "tokio" | "hyper" | "native-tls" | "default-tls" | "compression-native"
            )
        })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MetadataSnapshot {
    feature_closures: BTreeMap<(String, String), BTreeSet<String>>,
    build_scripts: BTreeSet<String>,
    proc_macros: BTreeSet<String>,
    package_sources: BTreeMap<(String, String), PackageSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PackageSource {
    manifest_path: PathBuf,
    license: String,
    license_file: Option<PathBuf>,
}

const MIT_OPENAI_ANTHROPIC_RIDER: &str = "LicenseRef-MIT-OpenAI-Anthropic-Rider";
/// The repository-canonical LICENSE carries a leading
/// `SPDX-License-Identifier: LicenseRef-MIT-OpenAI-Anthropic-Rider` marker
/// line; crates.io-published family members ship the identical rider text
/// without that repository-local line. Both forms are byte-pinned.
const MIT_OPENAI_ANTHROPIC_RIDER_SHA256: &str =
    "bbcd5ea29292d9d5df0bb055ceed2ddd846731717ff294d32ddd1349d541ef42";
const MIT_OPENAI_ANTHROPIC_RIDER_CRATES_IO_SHA256: &str =
    "32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509";

/// Cargo permits a package to state its license through `license-file` instead
/// of the SPDX-like `license` metadata field. The constellation schema keeps
/// an explicit identifier, so file evidence is accepted only for a byte-pinned
/// known license text; every other file fails closed pending an explicit
/// admission decision.
fn package_license_evidence(source: &PackageSource) -> Result<String, String> {
    if source.license != "missing" {
        return Ok(source.license.clone());
    }
    let license_file = source
        .license_file
        .as_deref()
        .ok_or_else(|| "metadata supplies neither `license` nor `license_file`".to_owned())?;
    if license_file.is_absolute()
        || license_file
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(format!(
            "license-file `{}` is not a package-relative file",
            license_file.display()
        ));
    }
    let package_root = source.manifest_path.parent().ok_or_else(|| {
        format!(
            "manifest `{}` has no parent for license-file evidence",
            source.manifest_path.display()
        )
    })?;
    let license_path = package_root.join(license_file);
    let license_bytes = fs::read(&license_path).map_err(|error| {
        format!(
            "cannot read license-file `{}`: {error}",
            license_path.display()
        )
    })?;
    let digest = sha256_hex(&license_bytes);
    if digest == MIT_OPENAI_ANTHROPIC_RIDER_SHA256
        || digest == MIT_OPENAI_ANTHROPIC_RIDER_CRATES_IO_SHA256
    {
        return Ok(MIT_OPENAI_ANTHROPIC_RIDER.to_owned());
    }
    Err(format!(
        "license-file `{}` has unrecognized SHA-256 `{digest}`; require an explicit licensed admission",
        license_path.display()
    ))
}

fn cargo_metadata(root: &Path) -> Result<MetadataSnapshot, String> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--locked", "--offline", "--format-version=1"])
        .current_dir(root)
        .output()
        .map_err(|error| format!("cannot execute cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata --locked --offline failed (status {}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|error| format!("cargo metadata emitted non-UTF-8 JSON: {error}"))?;
    parse_cargo_metadata(&text)
}

/// Cargo metadata is JSON, but adding a general-purpose JSON dependency would
/// contradict the checker's deliberately std-only dependency surface. These
/// bounded extractors handle the three stable arrays this gate needs and reject
/// malformed JSON rather than guessing.
fn parse_cargo_metadata(text: &str) -> Result<MetadataSnapshot, String> {
    let mut snapshot = MetadataSnapshot::default();
    for package in json_array_objects(text, "packages")? {
        let name = json_string_field(package, "name")
            .ok_or_else(|| "cargo metadata package lacks name".to_owned())?;
        let version = json_string_field(package, "version")
            .ok_or_else(|| format!("cargo metadata package `{name}` lacks version"))?;
        let manifest_path = json_string_field(package, "manifest_path")
            .ok_or_else(|| format!("cargo metadata package `{name}` lacks manifest_path"))?;
        let license = json_string_field(package, "license").unwrap_or_else(|| "missing".to_owned());
        let license_file = json_string_field(package, "license_file").map(PathBuf::from);
        snapshot.package_sources.insert(
            (name.clone(), version),
            PackageSource {
                manifest_path: PathBuf::from(manifest_path),
                license,
                license_file,
            },
        );
        for target in json_array_objects(package, "targets")? {
            let kinds = json_string_array_field(target, "kind")?;
            if kinds.contains("custom-build") {
                snapshot.build_scripts.insert(name.clone());
            }
            if kinds.contains("proc-macro") {
                snapshot.proc_macros.insert(name.clone());
            }
        }
    }
    for node in json_array_objects(text, "nodes")? {
        let id = json_string_field(node, "id")
            .ok_or_else(|| "cargo metadata resolve node lacks id".to_owned())?;
        let Some((package, version)) = package_name_and_version_from_metadata_id(&id) else {
            continue;
        };
        snapshot.feature_closures.insert(
            (package, version),
            json_string_array_field(node, "features")?,
        );
    }
    Ok(snapshot)
}

fn package_name_and_version_from_metadata_id(id: &str) -> Option<(String, String)> {
    let (_, tail) = id.rsplit_once('#')?;
    let (package, version) = tail.rsplit_once('@')?;
    if package.is_empty() || version.is_empty() {
        return None;
    }
    Some((package.to_owned(), version.to_owned()))
}

fn json_array_objects<'a>(text: &'a str, key: &str) -> Result<Vec<&'a str>, String> {
    let needle = format!("\"{key}\"");
    let Some(start) = text.find(&needle) else {
        return Ok(Vec::new());
    };
    let after_key = &text[start + needle.len()..];
    let Some(colon) = after_key.find(':') else {
        return Err(format!("cargo metadata JSON key `{key}` lacks colon"));
    };
    let after_colon = after_key[colon + 1..].trim_start();
    if !after_colon.starts_with('[') {
        return Err(format!("cargo metadata JSON key `{key}` is not an array"));
    }
    let mut objects = Vec::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut object_start = None;
    for (offset, character) in after_colon.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        match character {
            '"' => in_string = true,
            '{' => {
                if depth == 0 {
                    object_start = Some(offset);
                }
                depth += 1;
            }
            '}' => {
                if depth == 0 {
                    return Err(format!("cargo metadata JSON key `{key}` has unmatched }}"));
                }
                depth -= 1;
                if depth == 0 {
                    let Some(object_start) = object_start.take() else {
                        return Err(format!(
                            "cargo metadata JSON key `{key}` has no object start"
                        ));
                    };
                    objects.push(&after_colon[object_start..=offset]);
                }
            }
            ']' if depth == 0 => return Ok(objects),
            _ => {}
        }
    }
    Err(format!(
        "cargo metadata JSON key `{key}` has an unclosed array"
    ))
}

fn json_string_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = text.find(&needle)? + needle.len();
    let tail = text[start..].trim_start();
    let tail = tail.strip_prefix(':')?.trim_start();
    let quoted = tail.strip_prefix('"')?;
    let mut output = String::new();
    let mut escaped = false;
    for character in quoted.chars() {
        if escaped {
            output.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            return Some(output);
        } else {
            output.push(character);
        }
    }
    None
}

fn json_string_array_field(text: &str, key: &str) -> Result<BTreeSet<String>, String> {
    let needle = format!("\"{key}\"");
    let Some(start) = text.find(&needle) else {
        return Ok(BTreeSet::new());
    };
    let tail = text[start + needle.len()..].trim_start();
    let Some(tail) = tail.strip_prefix(':') else {
        return Err(format!("cargo metadata JSON key `{key}` lacks colon"));
    };
    let tail = tail.trim_start();
    let Some(tail) = tail.strip_prefix('[') else {
        return Err(format!(
            "cargo metadata JSON key `{key}` is not a string array"
        ));
    };
    let Some(close) = tail.find(']') else {
        return Err(format!(
            "cargo metadata JSON key `{key}` has an unclosed array"
        ));
    };
    let mut values = BTreeSet::new();
    for raw in tail[..close].split(',') {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        let Some(value) = extract_string_value(value) else {
            return Err(format!(
                "cargo metadata JSON key `{key}` contains a non-string value"
            ));
        };
        values.insert(value);
    }
    Ok(values)
}

fn check_constellation(root: &Path, report: &mut Report) {
    let path = root.join("constellation.lock");
    let Ok(text) = fs::read_to_string(&path) else {
        report.error("cannot read constellation.lock");
        return;
    };
    let constellation = match parse_constellation_lock(&text) {
        Ok(value) => value,
        Err(error) => {
            report.error(error);
            return;
        }
    };
    let lock_text = match fs::read_to_string(root.join("Cargo.lock")) {
        Ok(value) => value,
        Err(error) => {
            report.error(format!(
                "cannot read Cargo.lock for constellation verification: {error}"
            ));
            return;
        }
    };
    let packages = match parse_lock_packages(&lock_text) {
        Ok(value) => value,
        Err(error) => {
            report.error(error);
            return;
        }
    };
    let dependencies = workspace_dependencies(root, report);
    let error_count_before_preflight = report.errors.len();
    check_runtime_universe(&packages, report);
    check_forbidden_constellation_surfaces(&packages, &dependencies, report);
    if report.errors.len() > error_count_before_preflight {
        return;
    }
    let metadata = if constellation.state == ConstellationState::Dormant {
        None
    } else {
        match cargo_metadata(root) {
            Ok(value) => Some(value),
            Err(error) => {
                report.error(error);
                return;
            }
        }
    };
    check_constellation_model(
        &constellation,
        &packages,
        &dependencies,
        metadata.as_ref(),
        report,
    );
}

fn check_constellation_model(
    constellation: &ConstellationLock,
    packages: &[LockPackage],
    dependencies: &[WorkspaceDependency],
    metadata: Option<&MetadataSnapshot>,
    report: &mut Report,
) {
    let selected = packages
        .iter()
        .filter(|package| is_constellation_package(&package.name))
        .collect::<Vec<_>>();
    let linked = dependencies
        .iter()
        .filter(|dependency| is_constellation_package(&dependency.package))
        .collect::<Vec<_>>();
    check_runtime_universe(packages, report);
    check_forbidden_constellation_surfaces(packages, dependencies, report);

    if constellation.state == ConstellationState::Dormant {
        if selected.is_empty() && linked.is_empty() && constellation.entries.is_empty() {
            report
                .notes
                .push("constellation.lock is explicitly dormant: no workspace-resolved adopted sibling is linked".to_owned());
        } else {
            report.error(
                "constellation.lock is dormant while an adopted dependency is linked; add exact candidate/admitted rows after upstream convergence"
                    .to_owned(),
            );
        }
        return;
    }
    if selected.is_empty() && linked.is_empty() {
        report.error(
            "constellation.lock has candidate/admitted rows but no workspace-resolved adopted dependency; use state=dormant"
                .to_owned(),
        );
        return;
    }
    if constellation.state == ConstellationState::Candidate {
        report.error(
            "constellation.lock state=candidate is not a release admission; required sibling convergence remains blocked"
                .to_owned(),
        );
    }
    let Some(metadata) = metadata else {
        report.error(
            "constellation metadata is required for candidate/admitted feature and code-generation verification"
                .to_owned(),
        );
        return;
    };
    check_sqlmodel_substrate_feature_profile(packages, metadata, report);
    check_constellation_exact(constellation, packages, dependencies, metadata, report);
    check_generated_constellation_evidence(constellation, packages, metadata, dependencies, report);
}

/// Admission records are not arbitrary digest-shaped strings: whenever `Cargo`
/// supplied package source paths, reconstruct the deterministic evidence and
/// require the checked-in rows to match it exactly. Hand-built unit metadata
/// deliberately omits package paths, so those small model tests exercise the
/// independent schema checks without depending on the local Cargo cache.
fn check_generated_constellation_evidence(
    constellation: &ConstellationLock,
    packages: &[LockPackage],
    metadata: &MetadataSnapshot,
    dependencies: &[WorkspaceDependency],
    report: &mut Report,
) {
    if constellation.state != ConstellationState::Admitted || metadata.package_sources.is_empty() {
        return;
    }
    let rows = match generate_constellation_ledger(packages, metadata, dependencies) {
        Ok(rows) => rows,
        Err(error) => {
            report.error(format!(
                "cannot reconstruct constellation admission evidence: {error}"
            ));
            return;
        }
    };
    let generated = format!(
        "{CONSTELLATION_MARKER}\nstate\tadmitted\n{}\n{rows}",
        CONSTELLATION_COLUMNS.join("\t")
    );
    let expected = match parse_constellation_lock(&generated) {
        Ok(lock) => lock,
        Err(error) => {
            report.error(format!(
                "generated constellation admission evidence is malformed: {error}"
            ));
            return;
        }
    };
    for (package, expected_entry) in expected.entries {
        match constellation.entries.get(&package) {
            Some(actual) if actual == &expected_entry => {}
            Some(_) => report.error(format!(
                "constellation generated-evidence drift for `{package}`; rerun `fgit-registry-check ledger-constellation`"
            )),
            None => {}
        }
    }
}

fn check_runtime_universe(packages: &[LockPackage], report: &mut Report) {
    let runtime_versions = packages
        .iter()
        .filter(|package| package.name == "asupersync")
        .map(|package| package.version.clone())
        .collect::<BTreeSet<_>>();
    if runtime_versions.len() > 1 {
        report.error(format!(
            "multiple Asupersync 0.x type universes resolved in Cargo.lock: {:?}; exactly one version is permitted",
            runtime_versions
        ));
    }
    for package in packages {
        if is_alternate_runtime(&package.name) {
            report.error(format!(
                "alternate async runtime `{}` resolved in Cargo.lock; Asupersync is the sole runtime",
                package.name
            ));
        }
    }
}

fn check_forbidden_constellation_surfaces(
    packages: &[LockPackage],
    dependencies: &[WorkspaceDependency],
    report: &mut Report,
) {
    for package in packages {
        if is_forbidden_sqlmodel_backend(&package.name, &BTreeSet::new()) {
            report.error(format!(
                "forbidden sqlmodel backend `{}` resolved in Cargo.lock; only the FrankenSQLite projection closure is admissible",
                package.name
            ));
        }
        if is_forbidden_ftui_surface(&package.name, &BTreeSet::new()) {
            report.error(format!(
                "forbidden ftui demo/showcase package `{}` resolved in Cargo.lock",
                package.name
            ));
        }
        if is_forbidden_fastapi_surface(&package.name, &BTreeSet::new()) {
            report.error(format!(
                "forbidden fastapi demo/example package `{}` resolved in Cargo.lock",
                package.name
            ));
        }
        if is_forbidden_native_transport(&package.name) {
            report.error(format!(
                "forbidden native transport `{}` resolved in Cargo.lock; Asupersync owns the reactor and TLS/compression must be pure Rust",
                package.name
            ));
        }
        if is_forbidden_telemetry_exporter(&package.name) {
            report.error(format!(
                "forbidden telemetry exporter `{}` resolved in Cargo.lock; a truth process does not own its own egress path",
                package.name
            ));
        }
        if is_forbidden_native_media(&package.name) {
            report.error(format!(
                "forbidden native media/GPU dependency `{}` resolved in Cargo.lock",
                package.name
            ));
        }
    }
    for dependency in dependencies {
        if is_forbidden_sqlmodel_backend(&dependency.package, &dependency.declared_features) {
            report.error(format!(
                "forbidden sqlmodel backend feature closure for `{}` in {}",
                dependency.package, dependency.manifest
            ));
        }
        if is_forbidden_ftui_surface(&dependency.package, &dependency.declared_features) {
            report.error(format!(
                "forbidden ftui demo/showcase feature closure for `{}` in {}",
                dependency.package, dependency.manifest
            ));
        }
        if is_forbidden_fastapi_surface(&dependency.package, &dependency.declared_features) {
            report.error(format!(
                "forbidden fastapi feature closure for `{}` in {}",
                dependency.package, dependency.manifest
            ));
        }
        if is_forbidden_native_transport(&dependency.package) {
            report.error(format!(
                "forbidden native transport dependency `{}` declared in {}",
                dependency.package, dependency.manifest
            ));
        }
        if is_forbidden_telemetry_exporter(&dependency.package) {
            report.error(format!(
                "forbidden telemetry exporter dependency `{}` declared in {}",
                dependency.package, dependency.manifest
            ));
        }
        if is_forbidden_native_media(&dependency.package) {
            report.error(format!(
                "forbidden native media/GPU dependency `{}` declared in {}",
                dependency.package, dependency.manifest
            ));
        }
    }
}

/// FrankenSQLite surface markers that ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md
/// §3.2 keeps off unless a named consumer proves marginal need: the extension
/// set and session support. Matched as exact resolved feature names against
/// every `fsqlite*` package closure.
///
/// `linux-asupersync-uring` is deliberately NOT in this list. §3.2 classifies
/// io_uring as "a target-specific profile, not an unconditional semantic
/// dependency", and upstream `fsqlite-vfs` 0.3.x makes `native` imply it
/// unconditionally, so the admitted authority-adapter closure (`fsqlite` with
/// `async-api,native`) already resolves it in production. Refusing the
/// projection substrate for that same closure would prove too much while the
/// semantic surfaces below still catch every real defaults-widening.
const FSQLITE_CALLER_PROFILE_EXCLUSIONS: [&str; 8] = [
    "extensions",
    "json",
    "fts5",
    "rtree",
    "icu",
    "misc",
    "session",
    "wasm",
];

/// The sqlmodel projection substrate may enter only alongside the minimal
/// FrankenSQLite caller profile. The published `sqlmodel-frankensqlite` up to
/// 0.4.0 requested the fsqlite family WITHOUT `default-features = false`, so
/// wiring it silently widened every workspace consumer's resolved fsqlite
/// surface -- including the authority adapter pinned at DEP-176..218 -- to
/// json/fts5/rtree/icu/misc. Cargo has no consumer-side feature downgrade, so
/// this gate turns that widening into a typed refusal naming the upstream
/// prerequisite instead of unnoticed evidence drift, and goes quiet on its own
/// the moment upstream publishes minimal-profile requests; no checker edit
/// ships with the fix. (0.4.1 published 2026-08-25 requests the family with
/// `default-features = false` + `{native, async-api}`; the semantic exclusions
/// above stay armed against regressions.)
fn check_sqlmodel_substrate_feature_profile(
    packages: &[LockPackage],
    metadata: &MetadataSnapshot,
    report: &mut Report,
) {
    let substrate_linked = packages
        .iter()
        .any(|package| package.name == "sqlmodel-frankensqlite");
    if !substrate_linked {
        return;
    }
    let exclusions: BTreeSet<&str> = FSQLITE_CALLER_PROFILE_EXCLUSIONS.into_iter().collect();
    for package in packages {
        if !package.name.starts_with("fsqlite") {
            continue;
        }
        let Some(resolved) = metadata
            .feature_closures
            .get(&(package.name.clone(), package.version.clone()))
        else {
            continue;
        };
        // Iterating the sorted resolved set keeps diagnostics deterministic.
        for feature in resolved {
            if exclusions.contains(feature.as_str()) {
                report.error(format!(
                    "sqlmodel projection substrate requires the minimal FrankenSQLite caller \
                     profile: `{}` resolved with excluded feature `{feature}`; integration \
                     profile §3.2 keeps the extension and session surfaces off unless a named \
                     consumer proves need, so sqlmodel-frankensqlite must request the fsqlite \
                     family with default-features = false",
                    package.name
                ));
            }
        }
    }
}

fn check_constellation_exact(
    constellation: &ConstellationLock,
    packages: &[LockPackage],
    dependencies: &[WorkspaceDependency],
    metadata: &MetadataSnapshot,
    report: &mut Report,
) {
    let selected = packages
        .iter()
        .filter(|package| is_constellation_package(&package.name))
        .collect::<Vec<_>>();
    let selected_names = selected
        .iter()
        .map(|package| package.name.clone())
        .collect::<BTreeSet<_>>();
    for package in &selected_names {
        if !constellation.entries.contains_key(package) {
            report.error(format!(
                "constellation.lock lacks a row for resolved adopted package `{package}`"
            ));
        }
    }
    for package in constellation.entries.keys() {
        if !selected_names.contains(package) {
            report.error(format!(
                "constellation.lock records `{package}`, but Cargo.lock has no resolved adopted package by that name"
            ));
        }
    }
    for dependency in dependencies
        .iter()
        .filter(|dependency| is_constellation_package(&dependency.package))
    {
        if !selected_names.contains(&dependency.package) {
            report.error(format!(
                "adopted dependency `{}` in {} is absent from Cargo.lock; resolve the exact release source before admission",
                dependency.package, dependency.manifest
            ));
        }
    }

    for package in selected {
        let Some(entry) = constellation.entries.get(&package.name) else {
            continue;
        };
        check_constellation_entry(entry, package, packages, dependencies, metadata, report);
    }
}

fn check_constellation_entry(
    entry: &ConstellationEntry,
    package: &LockPackage,
    packages: &[LockPackage],
    dependencies: &[WorkspaceDependency],
    metadata: &MetadataSnapshot,
    report: &mut Report,
) {
    if entry.version != package.version {
        report.error(format!(
            "constellation version drift for `{}`: lock has `{}`, constellation records `{}`",
            package.name, package.version, entry.version
        ));
    }
    let source = package.source.as_deref().unwrap_or("workspace");
    if entry.source != source {
        report.error(format!(
            "constellation source drift for `{}`: lock has `{source}`, constellation records `{}`",
            package.name, entry.source
        ));
    }
    if source.starts_with("path+") || source == "workspace" {
        report.error(format!(
            "adopted package `{}` has unpublished source `{source}` in Cargo.lock",
            package.name
        ));
    }
    if source.starts_with("git+") {
        let revision = source.rsplit('#').next().unwrap_or("");
        if !is_hex_digest(revision, 40) || entry.revision != revision {
            report.error(format!(
                "constellation revision drift for `{}`: Git source requires exact revision `{revision}`",
                package.name
            ));
        }
        if entry.checksum != "not_applicable" {
            report.error(format!(
                "constellation checksum for Git package `{}` must be `not_applicable`",
                package.name
            ));
        }
    } else if source.starts_with("registry+") {
        if entry.revision != "not_applicable" {
            report.error(format!(
                "constellation revision for registry package `{}` must be `not_applicable`",
                package.name
            ));
        }
        let checksum = package.checksum.as_deref().unwrap_or("");
        if !is_hex_digest(checksum, 64) || entry.checksum != checksum {
            report.error(format!(
                "constellation checksum drift for `{}`: registry source must match Cargo.lock exactly",
                package.name
            ));
        }
    } else {
        report.error(format!(
            "adopted package `{}` uses non-release source `{source}`",
            package.name
        ));
    }

    match metadata
        .feature_closures
        .get(&(package.name.clone(), package.version.clone()))
    {
        Some(actual) if actual != &entry.features => report.error(format!(
            "constellation feature closure drift for `{}`: metadata {:?}, constellation {:?}",
            package.name, actual, entry.features
        )),
        None => report.error(format!(
            "cargo metadata lacks the resolved feature closure for `{}` {}",
            package.name, package.version
        )),
        _ => {}
    }
    for dependency in dependencies
        .iter()
        .filter(|dependency| dependency.package == package.name)
    {
        if entry.default_features != dependency.default_features {
            report.error(format!(
                "constellation default-feature drift for `{}` in {}: manifest is {}, constellation is {}",
                package.name,
                dependency.manifest,
                dependency.default_features,
                entry.default_features
            ));
        }
    }
    let expected_build_script = if metadata.build_scripts.contains(&package.name) {
        "enabled"
    } else {
        "disabled"
    };
    if entry.build_scripts != expected_build_script {
        report.error(format!(
            "constellation build-script evidence drift for `{}`: metadata is {expected_build_script}, constellation is {}",
            package.name, entry.build_scripts
        ));
    }
    let expected_proc_macro = if metadata.proc_macros.contains(&package.name) {
        "enabled"
    } else {
        "disabled"
    };
    if entry.proc_macros != expected_proc_macro {
        report.error(format!(
            "constellation proc-macro evidence drift for `{}`: metadata is {expected_proc_macro}, constellation is {}",
            package.name, entry.proc_macros
        ));
    }
    check_entry_evidence(entry, package, report);
    if !metadata.package_sources.is_empty() && is_hex_digest(&entry.transitive_unsafe_digest, 64) {
        match transitive_unsafe_digest(package, packages, metadata) {
            Ok(observed) if observed != entry.transitive_unsafe_digest => {
                report.error(format!(
                    "constellation transitive-unsafe digest drift [UNSAFE_DIGEST_DRIFT] for `{}`: observed `{observed}`, constellation records `{}`",
                    package.name, entry.transitive_unsafe_digest
                ));
            }
            Err(error) => {
                report.error(format!(
                    "cannot recompute constellation transitive-unsafe digest for `{}`: {error}",
                    package.name
                ));
            }
            Ok(_) => {}
        }
    }
}

fn check_entry_evidence(entry: &ConstellationEntry, package: &LockPackage, report: &mut Report) {
    if !matches!(
        entry.default_features.as_str(),
        "enabled" | "disabled" | "not_applicable"
    ) {
        report.error(format!(
            "constellation default_features for `{}` must be enabled, disabled, or not_applicable",
            package.name
        ));
    }
    if !matches!(entry.build_scripts.as_str(), "enabled" | "disabled") {
        report.error(format!(
            "constellation build_scripts for `{}` must be enabled or disabled",
            package.name
        ));
    }
    if !matches!(entry.proc_macros.as_str(), "enabled" | "disabled") {
        report.error(format!(
            "constellation proc_macros for `{}` must be enabled or disabled",
            package.name
        ));
    }
    if !is_hex_digest(&entry.public_contract_fingerprint, 64) {
        report.error(format!(
            "constellation public-contract fingerprint for `{}` must be a 64-hex digest",
            package.name
        ));
    }
    if entry.target_support == "unknown" || entry.target_support == "missing" {
        report.error(format!(
            "constellation target-support evidence is missing for `{}`",
            package.name
        ));
    }
    if entry.license == "unknown" || entry.license == "missing" {
        report.error(format!(
            "constellation license evidence is missing for `{}`",
            package.name
        ));
    }
    if !is_hex_digest(&entry.transitive_unsafe_digest, 64) {
        report.error(format!(
            "constellation transitive-unsafe evidence for `{}` must be a 64-hex inventory digest",
            package.name
        ));
    }
    if !matches!(entry.evidence_class.as_str(), "reviewed" | "admitted") {
        report.error(format!(
            "constellation evidence_class for `{}` must be reviewed or admitted",
            package.name
        ));
    }
    if entry.removal_update_path == "missing" || entry.removal_update_path == "unknown" {
        report.error(format!(
            "constellation removal/update path is missing for `{}`",
            package.name
        ));
    }
}

fn is_hex_digest(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Debug, Clone)]
struct AllowedDependencyRule {
    id: String,
    crate_pattern: String,
    decision: String,
}

fn load_allowed_dependency_rules(root: &Path, report: &mut Report) -> Vec<AllowedDependencyRule> {
    let path = root.join("registries/dependency_policy.tsv");
    let Ok(text) = fs::read_to_string(&path) else {
        report.error("cannot read dependency policy registry");
        return Vec::new();
    };
    let mut rules = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') || line.starts_with("id\t") {
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() < DEPENDENCY_POLICY_COLUMNS {
            continue;
        }
        let decision = fields[3];
        let status = fields[9];
        if status == "active" && decision.starts_with("allow") {
            rules.push(AllowedDependencyRule {
                id: fields[0].to_owned(),
                crate_pattern: fields[1].to_owned(),
                decision: decision.to_owned(),
            });
        }
    }
    rules
}

fn governing_allowed_dependency_rule<'a>(
    rules: &'a [AllowedDependencyRule],
    dependency: &str,
) -> Option<&'a AllowedDependencyRule> {
    rules
        .iter()
        .filter(|rule| dependency_pattern_matches(&rule.crate_pattern, dependency))
        .min_by(|left, right| {
            let left_exact = left.crate_pattern == dependency;
            let right_exact = right.crate_pattern == dependency;
            right_exact
                .cmp(&left_exact)
                .then_with(|| right.crate_pattern.len().cmp(&left.crate_pattern.len()))
                .then_with(|| left.id.cmp(&right.id))
        })
}

fn decision_permits_direct_manifest_dependency(decision: &str) -> bool {
    decision.starts_with("allow") && !decision.starts_with("allow_transitive_")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlaneOnlyRuntimeRule {
    id: String,
    crate_pattern: String,
}

fn load_plane_only_runtime_rules(
    root: &Path,
    report: &mut Report,
    require_file: bool,
) -> Vec<PlaneOnlyRuntimeRule> {
    let path = root.join("registries/dependency_policy.tsv");
    let Ok(text) = fs::read_to_string(&path) else {
        if require_file {
            report.error("cannot read dependency policy registry");
        }
        return Vec::new();
    };
    let mut rules = Vec::new();
    for (line_index, line) in text.lines().enumerate() {
        let Some(fields) = dependency_policy_fields(line) else {
            continue;
        };
        if fields[9] != "active" || fields[2] != "plane_only" {
            continue;
        }
        if fields[3] != "external_tool" {
            report.error(format!(
                "registries/dependency_policy.tsv:{}: plane_only row `{}` (`{}`) must use decision `external_tool`, observed `{}`",
                line_index + 1,
                fields[0],
                fields[1],
                fields[3]
            ));
        }
        rules.push(PlaneOnlyRuntimeRule {
            id: fields[0].to_owned(),
            crate_pattern: fields[1].to_owned(),
        });
    }
    rules
}

fn plane_runtime_tokens(crate_pattern: &str) -> Vec<String> {
    let base = crate_pattern.trim_end_matches('*').to_ascii_lowercase();
    let mut tokens = Vec::new();
    if !base.is_empty() {
        tokens.push(base.clone());
        let underscored = base.replace('-', "_");
        if underscored != base {
            tokens.push(underscored);
        }
    }
    if base == "cloudflare-workers" {
        tokens.push("workerd".to_owned());
        tokens.push("wrangler".to_owned());
    }
    tokens
}

fn find_plane_runtime_in_dependency<'a>(
    rules: &'a [PlaneOnlyRuntimeRule],
    dependency: &str,
) -> Option<&'a PlaneOnlyRuntimeRule> {
    let lowered = dependency.to_ascii_lowercase();
    rules.iter().find(|rule| {
        let pattern = rule.crate_pattern.to_ascii_lowercase();
        if dependency_pattern_matches(&pattern, &lowered) {
            return true;
        }
        // Cloudflare's official crates.io Workers SDK crates are named
        // `worker`, `worker-build`, `worker-sys`, and `worker-macros`. Match
        // them as Cargo dependency names only (not prose tokens) so normal
        // comments or identifiers containing "worker" never false-positive.
        if pattern == "cloudflare-workers"
            && matches!(
                lowered.as_str(),
                "worker" | "worker-build" | "worker-sys" | "worker-macros"
            )
        {
            return true;
        }
        plane_runtime_tokens(&rule.crate_pattern)
            .iter()
            .any(|token| {
                lowered == *token
                    || lowered.starts_with(&format!("{token}-"))
                    || lowered.starts_with(&format!("{token}_"))
            })
    })
}

fn contains_bounded_token(haystack: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let lowered = haystack.to_ascii_lowercase();
    let bytes = lowered.as_bytes();
    let mut search = 0;
    while let Some(offset) = lowered[search..].find(token) {
        let start = search + offset;
        let end = start + token.len();
        search = start + lowered[start..].chars().next().map_or(1, char::len_utf8);
        let prev_is_alnum = start > 0 && bytes[start - 1].is_ascii_alphanumeric();
        let next_is_alnum = end < bytes.len() && bytes[end].is_ascii_alphanumeric();
        if !prev_is_alnum && !next_is_alnum {
            return true;
        }
    }
    false
}

fn strip_toml_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut in_multi_double = false;
    let mut in_multi_single = false;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    while index < bytes.len() {
        let rest = &text[index..];
        let ch = rest.chars().next().expect("valid UTF-8 char");
        let ch_len = ch.len_utf8();
        if in_multi_double {
            if escaped {
                out.push(ch);
                escaped = false;
                index += ch_len;
            } else if rest.starts_with("\"\"\"") {
                out.push_str("\"\"\"");
                in_multi_double = false;
                index += 3;
            } else {
                if ch == '\\' {
                    escaped = true;
                }
                out.push(ch);
                index += ch_len;
            }
        } else if in_multi_single {
            if rest.starts_with("'''") {
                out.push_str("'''");
                in_multi_single = false;
                index += 3;
            } else {
                out.push(ch);
                index += ch_len;
            }
        } else if in_double {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' || ch == '\n' {
                in_double = false;
            }
            index += ch_len;
        } else if in_single {
            out.push(ch);
            if ch == '\'' || ch == '\n' {
                in_single = false;
            }
            index += ch_len;
        } else if ch == '#' {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
        } else if rest.starts_with("\"\"\"") {
            out.push_str("\"\"\"");
            in_multi_double = true;
            index += 3;
        } else if rest.starts_with("'''") {
            out.push_str("'''");
            in_multi_single = true;
            index += 3;
        } else {
            if ch == '"' {
                in_double = true;
            } else if ch == '\'' {
                in_single = true;
            }
            out.push(ch);
            index += ch_len;
        }
    }
    out
}

fn check_plane_only_manifest_references(
    display: &str,
    text: &str,
    rules: &[PlaneOnlyRuntimeRule],
    already_reported_rows: &BTreeSet<String>,
    report: &mut Report,
) {
    if rules.is_empty() {
        return;
    }
    let stripped = strip_toml_comments(text);
    for rule in rules {
        if already_reported_rows.contains(&rule.id) {
            continue;
        }
        for token in plane_runtime_tokens(&rule.crate_pattern) {
            if contains_bounded_token(&stripped, &token) {
                report.error(format!(
                    "first-party manifest {display} references plane-only runtime `{token}` governed by `{}` (`{}`); plane-only runtimes may never enter fg",
                    rule.id, rule.crate_pattern
                ));
                break;
            }
        }
    }
}

fn check_plane_only_build_script(
    display: &str,
    text: &str,
    rules: &[PlaneOnlyRuntimeRule],
    report: &mut Report,
) {
    if rules.is_empty() {
        return;
    }
    let code = strip_rust_comments(text);
    for rule in rules {
        for token in plane_runtime_tokens(&rule.crate_pattern) {
            if contains_bounded_token(&code, &token) {
                report.error(format!(
                    "first-party build script {display} references plane-only runtime `{token}` governed by `{}` (`{}`); plane-only runtimes may never enter fg",
                    rule.id, rule.crate_pattern
                ));
                break;
            }
        }
    }
}

fn check_duplicate_active_dependency_patterns(root: &Path, report: &mut Report) {
    let path = root.join("registries/dependency_policy.tsv");
    let Ok(text) = fs::read_to_string(&path) else {
        return;
    };
    let mut active_by_pattern = BTreeMap::<String, (String, usize)>::new();
    for (line_index, line) in text.lines().enumerate() {
        let Some(fields) = dependency_policy_fields(line) else {
            continue;
        };
        if fields[9] != "active" {
            continue;
        }
        let id = fields[0];
        let pattern = fields[1];
        if let Some((previous_id, previous_line)) =
            active_by_pattern.insert(pattern.to_owned(), (id.to_owned(), line_index + 1))
        {
            report.error(format!(
                "registries/dependency_policy.tsv:{}: duplicate active crate_pattern `{pattern}` on `{id}` shadows/collides with `{previous_id}` (line {previous_line}); consolidate into a single active governing row",
                line_index + 1
            ));
        }
    }
}

fn dependency_pattern_matches(pattern: &str, dependency: &str) -> bool {
    pattern.strip_suffix('*').map_or_else(
        || dependency == pattern,
        |prefix| dependency.starts_with(prefix),
    )
}

fn manifest_dependency_names(text: &str) -> BTreeSet<String> {
    let mut dependencies = BTreeSet::new();
    let mut in_dependency_section = false;
    // A `[dependencies.NAME]` table registers NAME, but a `package = "real"`
    // key inside it renames the dependency; the real crate is what the
    // closed-world policy must see, not the local alias.
    let mut pending_table_alias: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(name) = pending_table_alias.take() {
                dependencies.insert(name);
            }
            let section = &line[1..line.len() - 1];
            in_dependency_section = section == "dependencies"
                || section == "dev-dependencies"
                || section == "build-dependencies"
                || section == "workspace.dependencies"
                || section.ends_with(".dependencies")
                || section.ends_with(".dev-dependencies")
                || section.ends_with(".build-dependencies");

            for marker in ["dependencies.", "dev-dependencies.", "build-dependencies."] {
                if let Some(index) = section.rfind(marker) {
                    let name = section[index + marker.len()..].trim_matches('"');
                    if !name.is_empty() {
                        pending_table_alias = Some(name.to_owned());
                    }
                }
            }
            continue;
        }
        if pending_table_alias.is_some() {
            if let Some((key, value)) = line.split_once('=')
                && key.trim().trim_matches('"') == "package"
                && let Some(package) = extract_string_value(value)
            {
                pending_table_alias = Some(package);
            }
            continue;
        }
        if !in_dependency_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let raw_alias = key.trim().trim_matches('"');
        let alias = raw_alias.strip_suffix(".workspace").unwrap_or(raw_alias);
        if let Some(package) = extract_inline_string_field(value, "package") {
            dependencies.insert(package);
        } else if !alias.is_empty() {
            dependencies.insert(alias.to_owned());
        }
    }
    if let Some(name) = pending_table_alias.take() {
        dependencies.insert(name);
    }

    dependencies
}

fn extract_inline_string_field(value: &str, field: &str) -> Option<String> {
    extract_string_value(inline_field_value(value, field)?)
}

fn inline_field_value<'a>(value: &'a str, field: &str) -> Option<&'a str> {
    let bytes = value.as_bytes();
    let mut search = 0;
    while let Some(pos) = value[search..].find(field) {
        let start = search + pos;
        search = start + field.len();
        let boundary_before = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric()
                || bytes[start - 1] == b'_'
                || bytes[start - 1] == b'-');
        if !boundary_before {
            continue;
        }
        let after = value[start + field.len()..].trim_start();
        if let Some(rest) = after.strip_prefix('=') {
            return Some(rest.trim_start());
        }
    }
    None
}

fn extract_string_value(value: &str) -> Option<String> {
    let quoted = value.trim_start().strip_prefix('"')?;
    let end = quoted.find('"')?;
    Some(quoted[..end].to_owned())
}

fn is_dated_nightly_channel_literal(raw: &str) -> bool {
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    let Some(date) = inner.strip_prefix("nightly-") else {
        return false;
    };
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = date[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = date[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = date[8..10].parse::<u32>() else {
        return false;
    };
    if !(2020..=2100).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn check_toolchain(root: &Path, report: &mut Report) {
    let text = fs::read_to_string(root.join("rust-toolchain.toml")).unwrap_or_default();
    let mut channel_pinned = false;
    let mut components_line = String::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(value) = line.strip_prefix("channel")
            && let Some(value) = value.trim_start().strip_prefix('=')
            && is_dated_nightly_channel_literal(value.trim())
        {
            channel_pinned = true;
        }
        if line.starts_with("components") {
            line.clone_into(&mut components_line);
        }
    }
    if !channel_pinned {
        report.error(
            "rust-toolchain.toml must pin a dated nightly channel (expected \"nightly-YYYY-MM-DD\") [INVALID_TOOLCHAIN_PIN]",
        );
    }
    for component in ["rustfmt", "clippy"] {
        if !components_line.contains(component) {
            report.error(format!("rust-toolchain.toml lacks component `{component}`"));
        }
    }
    check_no_hardcoded_production_nightly_pins(root, report);
}

fn check_adr0010_standing_policy(root: &Path, report: &mut Report) {
    let adr_path = root.join("docs/ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md");
    let Ok(text) = fs::read_to_string(&adr_path) else {
        report.error("docs/ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md is missing");
        return;
    };
    let lowered = text.to_ascii_lowercase();
    for forbidden in [
        "evaluated in a branch",
        "evaluate in a branch",
        "candidate in a branch",
        "git worktree add",
    ] {
        if lowered.contains(forbidden) {
            report.error(format!(
                "docs/ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md contradicts AGENTS.md Standing Policy via forbidden branch/worktree phrase `{forbidden}`"
            ));
        }
    }
    for required in [
        "zero-branch",
        "rustup_toolchain",
        "standing policy",
        "determinism",
    ] {
        if !lowered.contains(required) {
            report.error(format!(
                "docs/ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md lacks required reconciliation marker `{required}`"
            ));
        }
    }
}

fn contains_dated_nightly_literal(line: &str) -> bool {
    let bytes = line.as_bytes();
    let needle = b"nightly-20";
    if bytes.len() < needle.len() + 8 {
        return false;
    }
    let mut index = 0;
    while index + needle.len() + 8 <= bytes.len() {
        if &bytes[index..index + needle.len()] == needle {
            let tail = &bytes[index + needle.len()..index + needle.len() + 8];
            if tail[0].is_ascii_digit()
                && tail[1].is_ascii_digit()
                && tail[2] == b'-'
                && tail[3].is_ascii_digit()
                && tail[4].is_ascii_digit()
                && tail[5] == b'-'
                && tail[6].is_ascii_digit()
                && tail[7].is_ascii_digit()
            {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn check_no_hardcoded_production_nightly_pins(root: &Path, report: &mut Report) {
    let crates_dir = root.join("crates");
    let Ok(entries) = fs::read_dir(&crates_dir) else {
        return;
    };
    let mut crate_dirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            crate_dirs.push(path);
        }
    }
    crate_dirs.sort();
    for crate_dir in crate_dirs {
        let src_dir = crate_dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let mut stack = vec![src_dir];
        while let Some(dir) = stack.pop() {
            let Ok(children) = fs::read_dir(&dir) else {
                continue;
            };
            let mut paths: Vec<PathBuf> = children.flatten().map(|e| e.path()).collect();
            paths.sort();
            for path in paths {
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                    continue;
                }
                let file_name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                if file_name == "tests.rs" || file_name.ends_with("_tests.rs") {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                let prod = text
                    .find("#[cfg(test)]")
                    .map_or(text.as_str(), |pos| &text[..pos]);
                let rel = path
                    .strip_prefix(root)
                    .map_or_else(|_| path.display().to_string(), |p| p.display().to_string());
                for (line_idx, raw_line) in prod.lines().enumerate() {
                    let trimmed = raw_line.trim_start();
                    if trimmed.starts_with("//") {
                        continue;
                    }
                    if contains_dated_nightly_literal(trimmed) {
                        report.error(format!(
                            "{rel}:{} hardcodes a dated nightly toolchain literal in production code; derive it from rust-toolchain.toml instead",
                            line_idx + 1
                        ));
                    }
                }
            }
        }
    }
}

fn parse_semver_prefix(value: &str) -> Option<&str> {
    let end = value.find('_').unwrap_or(value.len());
    let candidate = &value[..end];
    let core = candidate
        .split_once(['-', '+'])
        .map_or(candidate, |(prefix, _)| prefix);
    let mut parts = core.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if [major, minor, patch]
        .iter()
        .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    if !candidate
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
    {
        return None;
    }
    Some(candidate)
}

fn is_valid_crate_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && token.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

fn extract_rationale_crate_versions(
    rationale: &str,
    lock_crates: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let tokens: Vec<&str> = rationale
        .split(|character: char| matches!(character, ';' | ',') || character.is_ascii_whitespace())
        .map(|token| {
            token.trim_matches(|character: char| {
                matches!(character, '(' | ')' | ':' | '\'' | '"' | '`')
            })
        })
        .filter(|token| !token.is_empty())
        .collect();

    for (index, raw_token) in tokens.iter().enumerate() {
        let token = raw_token.trim_start_matches('_').trim_end_matches('.');
        for (offset, character) in token.char_indices() {
            if character != '_' {
                continue;
            }
            let crate_name = &token[..offset];
            let rest = &token[offset + 1..];
            if is_valid_crate_token(crate_name)
                && let Some(semver) = parse_semver_prefix(rest)
            {
                pairs.push((crate_name.to_owned(), semver.to_owned()));
                break;
            }
        }
        if index > 0 {
            let prev = tokens[index - 1].trim_matches('_');
            let curr = token;
            if is_valid_crate_token(prev)
                && lock_crates.contains_key(prev)
                && parse_semver_prefix(curr) == Some(curr)
            {
                pairs.push((prev.to_owned(), curr.to_owned()));
            }
        }
    }
    pairs
}

fn check_dependency_policy_rationale_versions(root: &Path, report: &mut Report) {
    let lock_path = root.join("Cargo.lock");
    let policy_path = root.join("registries/dependency_policy.tsv");
    let Ok(lock_text) = fs::read_to_string(&lock_path) else {
        return;
    };
    let Ok(packages) = parse_lock_packages(&lock_text) else {
        return;
    };
    let Ok(policy_text) = fs::read_to_string(&policy_path) else {
        return;
    };

    let mut lock_versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for package in &packages {
        lock_versions
            .entry(package.name.clone())
            .or_default()
            .insert(package.version.clone());
    }

    check_duplicate_active_dependency_patterns(root, report);
    for (line_index, line) in policy_text.lines().enumerate() {
        let Some(fields) = dependency_policy_fields(line) else {
            continue;
        };
        let id = fields[0];
        let pattern = fields[1];
        let scope = fields[2];
        let decision = fields[3];
        let rationale = fields[5];
        let status = fields[9];
        if status != "active" {
            continue;
        }
        if scope == "production"
            && (decision == "allow" || decision.starts_with("allow_"))
            && pattern != "std"
        {
            let matches_lock = packages
                .iter()
                .any(|package| dependency_pattern_matches(pattern, &package.name));
            if !matches_lock {
                report.error(format!(
                    "registries/dependency_policy.tsv:{}: active production allow row `{id}` (`{pattern}`) matches zero packages in Cargo.lock; mark unlinked rows `specified` or `rejected`",
                    line_index + 1
                ));
            }
        }
        for (crate_name, semver) in extract_rationale_crate_versions(rationale, &lock_versions) {
            let resolved = lock_versions.get(&crate_name);
            if !resolved.is_some_and(|versions| versions.contains(&semver)) {
                let actual = resolved.map_or_else(
                    || "absent".to_owned(),
                    |versions| versions.iter().cloned().collect::<Vec<_>>().join(", "),
                );
                report.error(format!(
                    "registries/dependency_policy.tsv:{}: active row `{id}` (`{pattern}`) rationale cites `{crate_name}_{semver}`, which is absent from Cargo.lock (resolved: {actual})",
                    line_index + 1
                ));
            }
        }
    }
}

fn check_negative_evidence_ledger_parity(root: &Path, report: &mut Report) {
    let tsv_path = root.join("registries/negative_evidence.tsv");
    let md_path = root.join("docs/NEGATIVE_EVIDENCE_LEDGER.md");
    let Ok(tsv_text) = fs::read_to_string(&tsv_path) else {
        return;
    };
    let Ok(md_text) = fs::read_to_string(&md_path) else {
        return;
    };

    let mut tsv_ids = BTreeSet::new();
    for line in tsv_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("id\t") {
            continue;
        }
        if let Some(id) = line.split('\t').next()
            && id.starts_with("NEG-")
        {
            tsv_ids.insert(id.to_owned());
        }
    }

    let mut md_entry_ids = BTreeSet::new();
    for line in md_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("### NEG-") {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() {
                md_entry_ids.insert(format!("NEG-{digits}"));
            }
        }
        let mut cursor = trimmed;
        while let Some(index) = cursor.find("(`NEG-") {
            let after = &cursor[index + "(`NEG-".len()..];
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() && after[digits.len()..].starts_with("`)") {
                md_entry_ids.insert(format!("NEG-{digits}"));
            }
            cursor = &after[digits.len()..];
        }
    }

    for missing in tsv_ids.difference(&md_entry_ids) {
        report.error(format!(
            "registries/negative_evidence.tsv declares `{missing}`, which lacks a dedicated entry in docs/NEGATIVE_EVIDENCE_LEDGER.md"
        ));
    }
    for extra in md_entry_ids.difference(&tsv_ids) {
        report.error(format!(
            "docs/NEGATIVE_EVIDENCE_LEDGER.md documents `{extra}`, which is absent from registries/negative_evidence.tsv"
        ));
    }
}

fn check_artifact_inventory(root: &Path, report: &mut Report) {
    let path = root.join("registries/artifact_inventory.tsv");
    let display = relative(root, &path);
    let text = match fs::read_to_string(&path) {
        Ok(value) => value,
        Err(error) => {
            report.error(format!("cannot read {display}: {error}"));
            return;
        }
    };
    let mut files = Vec::new();
    collect_files(root, &mut files);
    let relative_files: Vec<String> = files.iter().map(|file| relative(root, file)).collect();

    for (line_index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("id\t") {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 6 {
            continue;
        }
        let id = fields[0];
        let pattern = fields[1];
        let classification = fields[2];
        let disposition = fields[3];
        let status = fields[5];
        if !matches!(
            classification,
            "product_input" | "historical_evidence" | "transport_debris"
        ) {
            report.error(format!(
                "unknown artifact classification `{classification}` for `{id}` at {display}:{}",
                line_index + 1
            ));
        }
        if !matches!(disposition, "keep" | "relocate" | "archive" | "remove") {
            report.error(format!(
                "unknown artifact disposition `{disposition}` for `{id}` at {display}:{}",
                line_index + 1
            ));
        }
        let matches_any = relative_files
            .iter()
            .any(|candidate| artifact_pattern_matches(pattern, candidate));
        if disposition == "keep" && status == "active" && !matches_any {
            report.error(format!(
                "{display}: active keep row `{id}` (`{pattern}`) matches zero files on disk"
            ));
        }
        if disposition == "remove" {
            if status != "rejected" {
                report.error(format!(
                    "{display}: remove row `{id}` (`{pattern}`) must have status `rejected`, found `{status}`"
                ));
            }
            if matches_any {
                report.error(format!(
                    "{display}: prohibited artifact row `{id}` (`{pattern}`) still matches file(s) on disk"
                ));
            }
        }
    }
}

fn load_registered_keep_patterns(root: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(root.join("registries/artifact_inventory.tsv")) else {
        return Vec::new();
    };
    let mut patterns = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("id\t") {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() == 6 && fields[3] == "keep" && fields[5] == "active" {
            patterns.push(fields[1].to_owned());
        }
    }
    patterns
}

fn artifact_pattern_matches(pattern: &str, candidate: &str) -> bool {
    if pattern == candidate {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        return candidate
            .strip_prefix(prefix)
            .and_then(|tail| tail.strip_prefix('/'))
            .is_some_and(|tail| !tail.is_empty());
    }
    if let Some(prefix) = pattern.strip_suffix("/*.yml") {
        return candidate
            .strip_prefix(prefix)
            .and_then(|tail| tail.strip_prefix('/'))
            .is_some_and(|tail| {
                !tail.is_empty()
                    && !tail.contains('/')
                    && Path::new(tail)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("yml"))
            });
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return candidate
            .strip_prefix(prefix)
            .and_then(|tail| tail.strip_prefix('/'))
            .is_some_and(|tail| !tail.is_empty() && !tail.contains('/'));
    }
    false
}

fn is_patch_transport_debris_name(name: &str) -> bool {
    if Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("b64"))
    {
        return true;
    }
    for prefix in ["part", "chunk"] {
        if let Some(rest) = name.strip_prefix(prefix)
            && rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            return true;
        }
    }
    if let Some(index) = name.find(".part") {
        let rest = &name[index + ".part".len()..];
        if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return true;
        }
    }
    false
}

fn check_forbidden_artifacts(root: &Path, report: &mut Report) {
    let mut files = Vec::new();
    collect_files(root, &mut files);
    let registered_keeps = load_registered_keep_patterns(root);
    let workspace_members = fs::read_to_string(root.join("Cargo.toml"))
        .map(|manifest| extract_workspace_string_list(&manifest, "members"))
        .unwrap_or_else(|_| vec!["tools/registry-check".to_owned()]);

    for path in files {
        let display = relative(root, &path);
        let name = path.file_name().and_then(OsStr::to_str).unwrap_or("");
        if matches!(name, ".DS_Store" | "Thumbs.db" | "Desktop.ini") {
            report.error(format!("forbidden platform artifact: {display}"));
        }
        if display == "scripts/verify_docs.py" {
            report.error("superseded Python verifier must be removed; use fgit-registry-check");
        }
        if display == "bootstrap_github_repo.sh" {
            report.error("bootstrap_github_repo.sh is a transfer artifact, not repository source");
        }
        if name == "Cargo.lock" && display != "Cargo.lock" {
            report.error(format!(
                "nested lockfile {display}: the workspace has exactly one root Cargo.lock"
            ));
        }

        let is_registered = registered_keeps
            .iter()
            .any(|pattern| artifact_pattern_matches(pattern, &display));
        if is_registered {
            continue;
        }

        if display.starts_with(".visibility-payload/") {
            report.error(format!("forbidden staging payload artifact: {display}"));
        }
        if let Some(tail) = display.strip_prefix(".github/") {
            let valid_workflow = tail.strip_prefix("workflows/").is_some_and(|file| {
                !file.is_empty()
                    && !file.contains('/')
                    && Path::new(file)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("yml"))
            });
            let valid_template = tail
                .strip_prefix("ISSUE_TEMPLATE/")
                .is_some_and(|file| !file.is_empty() && !file.contains('/'));
            if !valid_workflow && !valid_template {
                report.error(format!(
                    "unregistered .github artifact {display}; register product inputs in registries/artifact_inventory.tsv"
                ));
            }
        }
        if let Some(tail) = display.strip_prefix("tools/") {
            let member_dir = tail
                .split('/')
                .next()
                .map(|segment| format!("tools/{segment}"))
                .unwrap_or_else(|| "tools".to_owned());
            if !tail.contains('/')
                || !workspace_member_path_is_declared(&workspace_members, &member_dir)
            {
                report.error(format!(
                    "unregistered tools artifact {display}; only declared workspace members or registered product inputs in registries/artifact_inventory.tsv are permitted under tools/"
                ));
            }
        }
        if is_patch_transport_debris_name(name) {
            report.error(format!(
                "patch-transport debris artifact {display}; register legitimate inputs in registries/artifact_inventory.tsv"
            ));
        }
        if Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
            && !display.starts_with("scripts/")
            && !display.starts_with("crates/")
        {
            report.error(format!(
                "unregistered Python script outside scripts/ or crates/: {display}; relocate or register in registries/artifact_inventory.tsv"
            ));
        }
    }
}

fn collect_files(root: &Path, output: &mut Vec<PathBuf>) {
    if !root.exists() {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == OsStr::new(".git")
            || name == OsStr::new("target")
            // Generated compliance-audit scratch is gitignored by the
            // skill's own hard rule, but its reports carry relative links
            // into per-pass artifacts and broke this lane twice on
            // 2026-08-23. Scratch trees are not review surface.
            || name == OsStr::new("beads_compliance_audit")
            // RCH rewrites TMPDIR to `<remote-checkout>/.rch-tmp` on workers.
            // Skip ONLY the active worker TMPDIR matching `.rch-tmp` so
            // parallel tests creating/removing temp workspaces do not race
            // live repository scans, while any unrelated committed `.rch-tmp`
            // directory is still audited.
            || is_active_rch_tmpdir(&path)
            || is_registry_checker_fixture_dir(&path)
        {
            continue;
        }
        if entry
            .file_type()
            .map(|file_type| file_type.is_symlink())
            .unwrap_or(true)
        {
            continue;
        }
        if path.is_dir() {
            collect_files(&path, output);
        } else if path.is_file() {
            output.push(path);
        }
    }
}

/// Checker fixtures intentionally contain malformed Cargo manifests, locks,
/// and Rust snippets. They are executable test data, never production source,
/// so the live self-check must not interpret their planted violations as a
/// violation in the `FrankenGit` tree.
fn is_active_rch_tmpdir(path: &Path) -> bool {
    is_matching_rch_tmpdir(path, &std::env::temp_dir())
}

fn is_matching_rch_tmpdir(path: &Path, active_tmpdir: &Path) -> bool {
    if path.file_name() != Some(OsStr::new(".rch-tmp"))
        || active_tmpdir.file_name() != Some(OsStr::new(".rch-tmp"))
    {
        return false;
    }
    if path == active_tmpdir {
        return true;
    }
    matches!(
        (fs::canonicalize(path), fs::canonicalize(active_tmpdir)),
        (Ok(left), Ok(right)) if left == right
    )
}

fn is_registry_checker_fixture_dir(path: &Path) -> bool {
    path.file_name() == Some(OsStr::new("fixtures"))
        && path.parent().and_then(Path::file_name) == Some(OsStr::new("tests"))
        && path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            == Some(OsStr::new("registry-check"))
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn print_human(report: &Report) {
    if report.errors.is_empty() {
        println!(
            "FrankenGit constitutional verification passed: {} Markdown files, {} registry rows, {} Rust files.",
            report.markdown_files, report.registry_rows, report.rust_files
        );
    } else {
        eprintln!("FrankenGit constitutional verification FAILED:");
        for error in &report.errors {
            eprintln!("  - {error}");
        }
    }
    for note in &report.notes {
        eprintln!("note: {note}");
    }
    for line in &report.linkage_log {
        eprintln!("{line}");
    }
}

fn print_json(report: &Report) {
    let errors = report
        .errors
        .iter()
        .map(|value| format!("\"{}\"", json_escape(value)))
        .collect::<Vec<_>>()
        .join(",");
    let notes = report
        .notes
        .iter()
        .map(|value| format!("\"{}\"", json_escape(value)))
        .collect::<Vec<_>>()
        .join(",");
    let linkage_log = report.linkage_log.join(",");
    println!(
        "{{\"ok\":{},\"markdown_files\":{},\"registry_rows\":{},\"rust_files\":{},\"errors\":[{}],\"notes\":[{}],\"linkage_log\":[{}]}}",
        report.errors.is_empty(),
        report.markdown_files,
        report.registry_rows,
        report.rust_files,
        errors,
        notes,
        linkage_log
    );
}

fn json_escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            control if control.is_control() => {
                let _ = write!(output, "\\u{:04x}", u32::from(control));
            }
            other => output.push(other),
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

    struct FixtureWorkspace {
        root: PathBuf,
    }

    impl Drop for FixtureWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn fixture_workspace(name: &str) -> FixtureWorkspace {
        fixture_workspace_in("constellation", name)
    }

    fn fixture_workspace_in(group: &str, name: &str) -> FixtureWorkspace {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/constellation")
            .parent()
            .expect("fixture group parent")
            .join(group)
            .join(name);
        let nonce = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock precedes epoch")
            .as_nanos();
        let root = env::temp_dir().join(format!("fgit-registry-check-{nanos}-{nonce}"));
        copy_tree(&source, &root);
        FixtureWorkspace { root }
    }

    fn copy_tree(source: &Path, destination: &Path) {
        fs::create_dir_all(destination).expect("create fixture destination");
        for entry in fs::read_dir(source).expect("read fixture source").flatten() {
            let from = entry.path();
            let file_name = entry.file_name();
            let fixture_name = file_name.to_string_lossy();
            let target_name = fixture_name
                .strip_suffix(".fixture")
                .unwrap_or(&fixture_name);
            let to = destination.join(target_name);
            if from.is_dir() {
                copy_tree(&from, &to);
            } else {
                fs::copy(&from, &to).expect("copy fixture file");
            }
        }
    }

    fn matching_metadata() -> MetadataSnapshot {
        let mut snapshot = MetadataSnapshot::default();
        snapshot.feature_closures.insert(
            ("asupersync".to_owned(), "0.4.9".to_owned()),
            BTreeSet::new(),
        );
        snapshot
    }

    fn report_for_fixture(
        workspace: &FixtureWorkspace,
        metadata: Option<&MetadataSnapshot>,
    ) -> Report {
        let constellation = parse_constellation_lock(
            &fs::read_to_string(workspace.root.join("constellation.lock"))
                .expect("read fixture constellation"),
        )
        .expect("parse fixture constellation");
        let packages = parse_lock_packages(
            &fs::read_to_string(workspace.root.join("Cargo.lock")).expect("read fixture lock"),
        )
        .expect("parse fixture lock");
        let mut report = Report::new();
        let dependencies = workspace_dependencies(&workspace.root, &mut report);
        check_constellation_model(
            &constellation,
            &packages,
            &dependencies,
            metadata,
            &mut report,
        );
        report
    }

    fn assert_error(report: &Report, expected: &str) {
        assert!(
            report.errors.iter().any(|error| error.contains(expected)),
            "expected diagnostic containing `{expected}`, observed {:?}",
            report.errors
        );
    }

    fn evidence_pack_fixture(source: &str, allowed_classes: &str) -> FixtureWorkspace {
        let nonce = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock precedes epoch")
            .as_nanos();
        let root = env::temp_dir().join(format!("fgit-evidence-pack-{nanos}-{nonce}"));
        let source_path = root.join("crates/fgit-evidence/src");
        fs::create_dir_all(&source_path).expect("create evidence pack fixture source");
        fs::create_dir_all(root.join("registries")).expect("create evidence pack fixture registry");
        fs::write(
            root.join("registries/evidence_packs.tsv"),
            [
                "# franken-registry-v1\n",
                "id\tbody_family\tsource_path\tcompleteness_field\tallowed_classes\tstatus\n",
                &format!(
                    "EVID-001\tevidence-record\tcrates/fgit-evidence/src/lib.rs\t\
                     replay_completeness\t{allowed_classes}\tactive\n"
                ),
            ]
            .concat(),
        )
        .expect("write evidence pack fixture registry");
        fs::write(source_path.join("lib.rs"), source).expect("write evidence pack fixture source");
        FixtureWorkspace { root }
    }

    #[test]
    fn evidence_pack_registry_refuses_a_pack_without_replay_completeness() {
        const COMPLETE_BODY: &str = r#"
pub enum ReplayCompleteness { Replayable, Structural, VerifiableIfSupplied, AuditOnly }
pub struct EvidenceContext { replay_completeness: ReplayCompleteness }
pub struct EvidenceRecordBody { context: EvidenceContext }
impl CanonicalBody for EvidenceRecordBody {
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("evidence-record");
    fn write_payload(&self, out: &mut Encoder) {
        out.write_raw_byte(self.context.replay_completeness.code());
    }
    fn read_payload(input: &mut Decoder<'_>) {
        ReplayCompleteness::from_code(input.read_raw_byte("replay_completeness"), 0);
    }
}
"#;
        const CLASSES: &str =
            "replayable,structural-replay,verifiable-with-named-artifacts,audit-only";

        let permitted = evidence_pack_fixture(COMPLETE_BODY, CLASSES);
        let mut permitted_report = Report::new();
        check_evidence_packs(&permitted.root, &mut permitted_report);
        assert!(
            permitted_report.errors.is_empty(),
            "a complete evidence pack must be admitted: {:?}",
            permitted_report.errors
        );

        let missing = COMPLETE_BODY.replace(
            "out.write_raw_byte(self.context.replay_completeness.code());",
            "out.write_raw_byte(0);",
        );
        let refused = evidence_pack_fixture(&missing, CLASSES);
        let mut refused_report = Report::new();
        check_evidence_packs(&refused.root, &mut refused_report);
        assert_error(
            &refused_report,
            "does not encode required replay completeness marker",
        );

        let unknown_class = evidence_pack_fixture(
            COMPLETE_BODY,
            "replayable,structural-replay,verifiable-with-named-artifacts,hashes-logged",
        );
        let mut unknown_class_report = Report::new();
        check_evidence_packs(&unknown_class.root, &mut unknown_class_report);
        assert_error(&unknown_class_report, "must declare exactly replay classes");
    }

    fn compatibility_tier_fixture(row: &str, suite: &str) -> FixtureWorkspace {
        let nonce = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock precedes epoch")
            .as_nanos();
        let root = env::temp_dir().join(format!("fgit-compatibility-tier-{nanos}-{nonce}"));
        for directory in [
            "registries",
            "docs",
            "scripts/e2e/oracle",
            "scripts/e2e/suites/tier-a",
        ] {
            fs::create_dir_all(root.join(directory)).expect("create compatibility tier fixture");
        }
        fs::write(
            root.join("docs/GIT_COMPATIBILITY_MATRIX.md"),
            "# Matrix\n\n| Surface | V1 target | Oracle |\n|---|---:|---|\n\
             | Git protocol v0/v1 fetch | required-v1 | legacy |\n\
             | SHA-1 repositories | required-v1 | exact |\n\n\
             | Surface | V1 target | Oracle |\n|---|---:|---|\n| Issues | required-v1 | forge |\n",
        )
        .expect("write fixture matrix");
        fs::write(
            root.join("scripts/e2e/oracle/pins.tsv"),
            "# fgit-git-oracle-pins-v1\ngit-2.54.0\t2.54.0\n",
        )
        .expect("write fixture pins");
        fs::write(
            root.join("registries/compatibility_tiers.tsv"),
            format!(
                "# franken-registry-v1\nid\ttier\tgcm_surfaces\tservice\ttransport\tprotocol\t\
                 object_format\toperation\toracle_pin\towning_suite\tstatus\n{row}\n"
            ),
        )
        .expect("write fixture tier registry");
        fs::write(
            root.join("scripts/e2e/suites/tier-a/differential.sh"),
            suite,
        )
        .expect("write fixture suite");
        FixtureWorkspace { root }
    }

    #[test]
    fn compatibility_tier_rows_must_cite_real_surfaces_and_be_asserted_by_an_oracle_suite() {
        const SUITE: &str = "fge_kind pinned-oracle\nROWS=(TA-FETCH-V0-SHA1)\n";
        let row = |surfaces: &str, pin: &str| {
            format!(
                "TA-FETCH-V0-SHA1\tA\t{surfaces}\tgit-upload-pack\tgit://\tv0\tsha1\tfetch\t\
                 {pin}\tscripts/e2e/suites/tier-a/differential.sh\tactive"
            )
        };
        let permitted = compatibility_tier_fixture(
            &row("Git protocol v0/v1 fetch;SHA-1 repositories", "git-2.54.0"),
            SUITE,
        );
        let mut report = Report::new();
        check_compatibility_tiers(&permitted.root, &mut report);
        assert!(
            report.errors.is_empty(),
            "a well-formed Tier A row must be admitted: {:?}",
            report.errors
        );

        for (surfaces, pin, suite, expected) in [
            // A forge surface from the matrix's second table is not a Git surface.
            ("Issues", "git-2.54.0", SUITE, "is not a surface"),
            (
                "Git protocol v0/v1 fetch;SHA-2 repositories",
                "git-2.54.0",
                SUITE,
                "is not a surface",
            ),
            ("SHA-1 repositories", "git-9.9.9", SUITE, "does not declare"),
            (
                "SHA-1 repositories",
                "git-2.54.0",
                "fge_kind e2e-binary\nROWS=(TA-FETCH-V0-SHA1)\n",
                "is not a pinned-oracle suite",
            ),
            (
                "SHA-1 repositories",
                "git-2.54.0",
                "fge_kind pinned-oracle\nROWS=(TA-FETCH-V1-SHA1)\n",
                "never names the row",
            ),
        ] {
            let refused = compatibility_tier_fixture(&row(surfaces, pin), suite);
            let mut report = Report::new();
            check_compatibility_tiers(&refused.root, &mut report);
            assert_error(&report, expected);
        }
    }

    #[test]
    fn live_compatibility_tier_registry_is_consistent() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("registry checker lives under the workspace tools directory");
        let mut report = Report::new();
        check_compatibility_tiers(root, &mut report);
        assert!(
            report.errors.is_empty(),
            "the committed Tier A registry must cite real surfaces and asserting suites: {:?}",
            report.errors
        );
    }

    #[test]
    fn live_evidence_pack_registry_covers_every_emitted_body() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("registry checker lives under the workspace tools directory");
        let mut report = Report::new();
        check_evidence_packs(root, &mut report);
        assert!(
            report.errors.is_empty(),
            "the committed evidence-pack registry must cover the live fgit-evidence emitters: {:?}",
            report.errors
        );
    }

    #[test]
    fn crate_graph_fixture_with_a_real_vertical_slice_proceeds() {
        let workspace = fixture_workspace_in("crate_graph", "clean");
        let mut report = Report::new();
        check_workspace_crate_graph(&workspace.root, &mut report);
        assert!(
            report.errors.is_empty(),
            "unexpected crate-graph errors: {:?}",
            report.errors
        );
    }

    #[test]
    fn planted_empty_and_reexport_only_crates_are_refused() {
        for (fixture, expected) in [
            ("empty", "contains no real production item"),
            (
                "reexport_only",
                "lib.rs only re-exports symbols and contains no implementation item",
            ),
        ] {
            let workspace = fixture_workspace_in("crate_graph", fixture);
            let mut report = Report::new();
            check_workspace_crate_graph(&workspace.root, &mut report);
            assert_error(&report, expected);
        }
    }

    #[test]
    fn planted_placeholder_cfg_test_only_and_lint_relaxation_are_refused() {
        for (fixture, expected) in [
            ("placeholders", concat!("placeholder `to", "do!`")),
            ("placeholders", concat!("placeholder `un", "implemented!`")),
            ("placeholders", "placeholder `panic!(\"TODO…\")`"),
            ("placeholders", "placeholder `unreachable!(\"TODO…\")`"),
            ("cfg_test_only", "contains only cfg(test)-gated behavior"),
            ("lint_relaxation", "clippy::too_many_arguments"),
            // `#[expect(...)]` relaxes a lint as surely as `#[allow(...)]`; a reason string
            // and a multi-line layout do not make it a workspace lint (x2mv.4.15).
            ("lint_relaxation_expect", "clippy::manual_async_fn"),
        ] {
            let workspace = fixture_workspace_in("crate_graph", fixture);
            let mut report = Report::new();
            check_workspace_crate_graph(&workspace.root, &mut report);
            assert_error(&report, expected);
        }
    }

    #[test]
    fn cfg_test_items_with_spacing_attributes_and_lexical_braces_are_not_production() {
        for source in [
            concat!(
                "#[cfg(test)]\n",
                "\n",
                "#[allow(dead_code)]\n",
                "mod tests {\n",
                "    const BRACES: &str = \"} ignored {\";\n",
                "    /* } ignored { */\n",
                "    fn runs() {}\n",
                "}\n"
            ),
            concat!(
                "#[cfg(test)] mod tests {\n",
                "    const RAW: &str = r#\"} ignored {\"#;\n",
                "    // } ignored {\n",
                "    fn runs() {}\n",
                "}\n"
            ),
        ] {
            let assessment = assess_first_party_source(source);
            assert!(
                assessment.has_cfg_test_item(),
                "the fixture must exercise cfg(test) recognition"
            );
            assert!(
                !assessment.has_production_item(),
                "test-only item leaked into the production assessment: {source}"
            );
        }
    }

    #[test]
    fn layer_registry_fixture_with_downward_edges_emits_a_deterministic_report() {
        let workspace = fixture_workspace_in("layers", "clean");
        let mut report = Report::new();
        let layer_report = evaluate_crate_layers(&workspace.root, &mut report);
        assert!(
            report.errors.is_empty(),
            "unexpected layer errors: {:?}",
            report.errors
        );
        assert_eq!(
            layer_report.render(),
            concat!(
                "# franken-layer-report-v1\n",
                "record\tcrate\tlayer\towner\tstatus\tdependency\tdependency_layer\tallowed_dependency_layers\toutcome\n",
                "crate\tfgit-derived\tL3\tderived\tactive\t-\t-\tL0,L1,L2\tregistered\n",
                "crate\tfgit-engine\tL2\tengine\tactive\t-\t-\tL0,L1,L2\tregistered\n",
                "crate\tfgit-foundation\tL0\tfoundation\tactive\t-\t-\tnone\tregistered\n",
                "crate\tfgit-product\tL4\tproduct\tactive\t-\t-\tL0,L1,L2,L3,L4\tregistered\n",
                "crate\tfgit-protocol\tL1\tprotocol\tactive\t-\t-\tL0,L1\tregistered\n",
                "edge\tfgit-derived\tL3\tderived\tactive\tfgit-engine\tL2\tL0,L1,L2\tpermitted\n",
                "edge\tfgit-engine\tL2\tengine\tactive\tfgit-protocol\tL1\tL0,L1,L2\tpermitted\n",
                "edge\tfgit-product\tL4\tproduct\tactive\tfgit-derived\tL3\tL0,L1,L2,L3,L4\tpermitted\n",
                "edge\tfgit-protocol\tL1\tprotocol\tactive\tfgit-foundation\tL0\tL0,L1\tpermitted\n"
            )
        );
    }

    #[test]
    fn planted_upward_and_l3_sibling_edges_are_refused() {
        for (fixture, expected) in [
            ("upward", "`fgit-engine` (L2) -> `fgit-derived` (L3)"),
            ("l3_sibling", "`fgit-alpha` (L3) -> `fgit-beta` (L3)"),
        ] {
            let workspace = fixture_workspace_in("layers", fixture);
            let mut report = Report::new();
            let layer_report = evaluate_crate_layers(&workspace.root, &mut report);
            assert_error(&report, expected);
            assert!(
                layer_report.render().contains("violation"),
                "layer report must retain the failing edge: {}",
                layer_report.render()
            );
        }
    }

    #[test]
    fn layer_diagnostics_name_the_rule_that_refused_the_edge() {
        let upward = fixture_workspace_in("layers", "upward");
        let mut upward_report = Report::new();
        let _ = evaluate_crate_layers(&upward.root, &mut upward_report);
        let upward_error = upward_report
            .errors
            .iter()
            .find(|error| error.contains("`fgit-engine` (L2) -> `fgit-derived` (L3)"))
            .expect("upward edge must be refused");
        assert!(
            upward_error.contains("raise the source crate layer to at least L3"),
            "upward diagnostic must name the source-layer remedy: {upward_error}"
        );
        assert!(
            !upward_error.contains("declared allowed layers"),
            "upward diagnostic must not name an unconsulted field: {upward_error}"
        );

        let undeclared = fixture_workspace_in("layers", "clean");
        let registry_path = undeclared.root.join(CRATE_LAYERS_FILE);
        let registry = fs::read_to_string(&registry_path).expect("read clean layer registry");
        let narrowed = registry.replace(
            "fgit-engine\tL2\tL0,L1,L2\tengine\tactive",
            "fgit-engine\tL2\tL0\tengine\tactive",
        );
        assert_ne!(
            registry, narrowed,
            "fixture must narrow only fgit-engine's allowed layers"
        );
        fs::write(&registry_path, narrowed).expect("write narrowed layer registry");

        let mut undeclared_report = Report::new();
        let _ = evaluate_crate_layers(&undeclared.root, &mut undeclared_report);
        let undeclared_error = undeclared_report
            .errors
            .iter()
            .find(|error| error.contains("`fgit-engine` (L2) -> `fgit-protocol` (L1)"))
            .expect("same-or-lower edge outside allowed layers must be refused");
        assert!(
            undeclared_error.contains("target layer is absent from declared allowed layers `L0`"),
            "undeclared-layer diagnostic must name the consulted field: {undeclared_error}"
        );
        assert!(
            !undeclared_error.contains("raise the source crate layer"),
            "undeclared-layer diagnostic must not claim an upward-edge remedy: {undeclared_error}"
        );
    }

    #[test]
    fn layer_registry_requires_an_explicit_row_for_every_workspace_crate() {
        let workspace = fixture_workspace_in("layers", "clean");
        let path = workspace.root.join(CRATE_LAYERS_FILE);
        let registry = fs::read_to_string(&path).expect("read layer registry fixture");
        let without_product = registry
            .lines()
            .filter(|line| !line.starts_with("fgit-product\t"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&path, format!("{without_product}\n")).expect("write incomplete layer registry");

        let mut report = Report::new();
        let _ = evaluate_crate_layers(&workspace.root, &mut report);
        assert_error(
            &report,
            "crate-layer registry lacks workspace crate `fgit-product`",
        );
    }

    #[test]
    fn layer_registry_refuses_an_orphaned_first_party_row() {
        let workspace = fixture_workspace_in("layers", "clean");
        let path = workspace.root.join(CRATE_LAYERS_FILE);
        let registry = fs::read_to_string(&path).expect("read layer registry fixture");
        let with_orphan = registry.replace(
            "fgit-product\tL4\tL0,L1,L2,L3,L4\tproduct\tactive\n",
            concat!(
                "fgit-orphan\tL0\tnone\torphan\tactive\n",
                "fgit-product\tL4\tL0,L1,L2,L3,L4\tproduct\tactive\n"
            ),
        );
        fs::write(&path, with_orphan).expect("write over-complete layer registry");

        let mut report = Report::new();
        let _ = evaluate_crate_layers(&workspace.root, &mut report);
        assert_error(
            &report,
            "crate-layer registry declares non-workspace crate `fgit-orphan`",
        );
    }

    #[test]
    fn planted_unsafe_ffi_assembly_build_proc_and_nested_lock_are_refused() {
        let workspace = fixture_workspace_in("crate_graph", "forbidden_surfaces");
        let mut report = Report::new();
        check_rust_sources(&workspace.root, &mut report);
        check_forbidden_artifacts(&workspace.root, &mut report);
        let manifest = fs::read_to_string(workspace.root.join("crates/forbidden/Cargo.toml"))
            .expect("read planted manifest");
        check_first_party_manifest_declarations(
            "crates/forbidden/Cargo.toml",
            &manifest,
            &mut report,
        );
        for expected in [
            concat!("uns", "afe {"),
            concat!("extern ", "\"C\""),
            concat!("as", "m!"),
            "first-party build script",
            "nested lockfile",
            "first-party proc macro",
        ] {
            assert_error(&report, expected);
        }
        assert_eq!(
            find_inline_assembly_construct(concat!("global_as", "m!(\"nop\");")),
            Some(concat!("global_as", "m!").to_owned())
        );
    }

    /// The workspace root, derived from this crate's manifest directory.
    /// The needle this suite plants, assembled rather than written. This file
    /// lives under `tools/registry-check/src/`, so the check under test scans
    /// it: a fixture containing the literal token would make the constitution
    /// lane fail on its own test suite. Proving that is awkward is part of
    /// proving the check works.
    fn planted_float_type() -> String {
        concat!("f", "64").to_owned()
    }

    #[test]
    fn a_planted_float_type_in_production_source_is_refused() {
        let source = format!(
            "pub fn ratio(numerator: u64) -> {} {{ 0.0 }}",
            planted_float_type()
        );
        assert!(
            find_floating_point_construct(&source).is_some(),
            "a float type in production source must be refused"
        );
    }

    #[test]
    fn float_arithmetic_is_refused_even_when_the_type_is_never_named() {
        // The escape hatch worth closing: state can live in an integer newtype
        // and still accumulate through transcendental methods, which are
        // float-only. Naming no float type must not buy a pass.
        let source = format!("let bound = variance{};", concat!(".sq", "rt()"));
        assert!(
            find_floating_point_construct(&source).is_some(),
            "transcendental arithmetic must be refused on its own"
        );
    }

    #[test]
    fn a_doc_comment_forbidding_floats_is_permitted() {
        // THE PAIRED PERMITTED CASE, and the one that decides whether this
        // check survives contact. `fgit-types`, `fgit-witness` and
        // `fgit-statistics` all document the prohibition by NAMING the type.
        // A checker that flagged those would be reverted within the hour.
        let source = format!(
            "//! No floating point. `{}` and `{}` do not implement the trait.\npub fn width() -> u64 {{ 8 }}",
            planted_float_type(),
            concat!("f", "32")
        );
        assert!(
            find_floating_point_construct(&source).is_none(),
            "prose that forbids a float must not be read as a use of one"
        );
    }

    #[test]
    fn production_source_is_decided_by_the_path_below_the_checkout_root() {
        // A checkout whose own ancestor is named `src` (a verifier export such
        // as `/build/v/src`) must not turn every `tests/` file into production
        // source: the check is about the repository's layout, not its location.
        let root = Path::new("/build/verifier/src");
        assert!(
            !is_production_source(
                root,
                &root.join("crates/fgit-pack/tests/writer_benchmark.rs")
            ),
            "a tests/ file is not production source because an ancestor is named src"
        );
        // Twin under the same root: real crate source is still swept.
        assert!(
            is_production_source(root, &root.join("crates/fgit-pack/src/lib.rs")),
            "crate src/ under a src-named ancestor is still production source"
        );
        assert!(
            !is_production_source(
                Path::new("/data/projects/frankengit"),
                Path::new("/data/projects/frankengit/crates/fgit-pack/tests/writer_benchmark.rs")
            ),
            "an ordinary checkout keeps tests/ outside the sweep"
        );
    }

    #[test]
    fn an_identifier_that_merely_contains_the_token_is_permitted() {
        // Word-boundary check. Without it, `parse_f64_from_text` or a field
        // named `f64_disabled` would be refused, and the first person to hit
        // that would weaken the check rather than rename the field.
        let source = format!(
            "struct Limits {{ {}_disabled: bool }} fn parse_{}_text() {{}}",
            planted_float_type(),
            planted_float_type()
        );
        assert!(
            find_floating_point_construct(&source).is_none(),
            "an identifier containing the token is not a float use"
        );
    }

    #[test]
    fn the_float_check_runs_over_a_non_empty_tree_and_the_tree_is_clean() {
        // Non-vacuity plus the live result. If the walker stopped finding Rust
        // files, every assertion above would still pass while the gate scanned
        // nothing -- the decorative-gate failure this whole lane exists to
        // prevent one layer down.
        let root = calm_repo_root();
        let mut report = Report::new();
        check_rust_sources(&root, &mut report);
        assert!(
            report.rust_files > 100,
            "expected a substantial Rust tree, saw {}",
            report.rust_files
        );
        let floats: Vec<&String> = report
            .errors
            .iter()
            .filter(|error| error.contains("floating point is excluded"))
            .collect();
        assert!(
            floats.is_empty(),
            "first-party production source must carry no floating point: {floats:?}"
        );
    }

    /// Builds a ledger fragment carrying the machine-read vocabulary block.
    fn vocabulary_block(values: &[&str]) -> String {
        let mut out = String::from("<!-- registry-status-vocabulary:begin -->\n");
        for value in values {
            out.push_str("- `");
            out.push_str(value);
            out.push_str("`\n");
        }
        out.push_str("<!-- registry-status-vocabulary:end -->\n");
        out
    }

    #[test]
    fn the_documented_vocabulary_parses_to_exactly_the_listed_values() {
        let parsed = ledger_status_vocabulary(&vocabulary_block(&["active", "rejected"]))
            .expect("a well-formed block parses");
        assert_eq!(parsed.len(), 2);
        assert!(parsed.contains("active") && parsed.contains("rejected"));
    }

    #[test]
    fn a_missing_or_empty_block_is_refused_rather_than_read_as_an_empty_set() {
        // The vacuity guard. If a deleted block parsed as an empty set, the
        // difference comparison would find no disagreement and the pin would
        // pass while enforcing nothing.
        assert!(ledger_status_vocabulary("no markers here at all").is_none());
        assert!(ledger_status_vocabulary(&vocabulary_block(&[])).is_none());
    }

    #[test]
    fn the_pin_detects_drift_in_both_directions() {
        // Presence case: the comparison must actually fire. Direction one --
        // the document naming a value the checker does not admit.
        let doc_only =
            ledger_status_vocabulary(&vocabulary_block(&["active", "superseded"])).expect("parses");
        let enforced: BTreeSet<String> = KNOWN_STATUSES.iter().map(|s| (*s).to_owned()).collect();
        assert!(
            doc_only.difference(&enforced).any(|v| v == "superseded"),
            "a documented value the checker rejects must be detected"
        );

        // Direction two -- the checker admitting a value the document omits.
        let short = ledger_status_vocabulary(&vocabulary_block(&["active"])).expect("parses");
        assert!(
            enforced.difference(&short).count() > 0,
            "an enforced value the document omits must be detected"
        );
    }

    #[test]
    fn the_pin_is_reached_by_both_the_registry_and_constitution_lanes() {
        // The lane-coverage regression guard. The pin was originally called
        // only from `check_registries`, so `verify.sh constitution` was blind
        // to a divergence -- measured at the time as constitution exit 0 while
        // docs exited 1. That matters because `KNOWN_STATUSES` is a RUST source
        // constant: whoever adds a seventh value is editing Rust and reaches
        // for the Rust lane, which is the one that stayed quiet.
        //
        // Asserting the predicates rather than the call site, because the call
        // site is what a future refactor moves and the predicates are what
        // decide whether it runs.
        assert!(
            CheckSet::Constitution.includes_constitution(),
            "the constitution lane must reach the pin"
        );
        assert!(
            CheckSet::Registries.includes_registries(),
            "the registry lane must reach the pin"
        );
        assert!(
            CheckSet::All.includes_registries() && CheckSet::All.includes_constitution(),
            "`all` satisfies both predicates, which is why the dispatch guards \
             them with `||` rather than calling the pin in each branch -- \
             otherwise `all` would report every divergence twice"
        );
        // And the paired negative, so this is not merely asserting that
        // everything is included: a lane genuinely outside both must stay out.
        assert!(
            !CheckSet::CrateGraph.includes_registries()
                && !CheckSet::CrateGraph.includes_constitution(),
            "a lane outside both predicates must not reach the pin"
        );
    }

    #[test]
    fn the_shipped_ledger_and_the_checker_agree_and_the_set_is_non_empty() {
        // The live assertion, plus non-vacuity: a vocabulary that had shrunk to
        // nothing would satisfy set equality trivially.
        let root = calm_repo_root();
        let mut report = Report::new();
        check_status_vocabulary_pin(&root, &mut report);
        assert!(
            report.errors.is_empty(),
            "ledger §6.2 and is_known_status must agree: {:?}",
            report.errors
        );
        assert_eq!(
            KNOWN_STATUSES.len(),
            6,
            "the vocabulary is six values; changing it requires changing the ledger in the same commit"
        );
    }

    #[test]
    fn is_known_status_still_admits_exactly_the_documented_set() {
        // The refactor from `matches!` to a slice must not have changed
        // behaviour: every listed value passes, and a near-miss does not.
        for value in KNOWN_STATUSES {
            assert!(is_known_status(value), "{value} must be admitted");
        }
        for planted in ["superseded", "Active", "act", "", "retired"] {
            assert!(
                !is_known_status(planted),
                "`{planted}` must not be admitted"
            );
        }
    }

    fn calm_repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("tools/registry-check sits two levels under the workspace root")
            .to_path_buf()
    }

    #[test]
    fn calm_classes_are_parsed_from_the_authoritative_document() {
        // The closed set must come from the document, not from this checker.
        let root = calm_repo_root();
        let mut report = Report::new();
        let classes = calm_coordination_classes(&root, &mut report);
        assert_eq!(
            classes.len(),
            CALM_CLASS_COUNT,
            "section 1 must declare exactly {CALM_CLASS_COUNT} classes; parsed {classes:?}"
        );
        for expected in [
            "monotone_with_authentication",
            "monotone_scoped",
            "commutative_but_bounded",
            "local_deterministic",
            "ordered_projection",
            "head_cas_required",
            "exclusive_external_effect",
        ] {
            assert!(
                classes.contains(expected),
                "`{expected}` missing from the parsed closed set: {classes:?}"
            );
        }
        assert!(
            report.errors.is_empty(),
            "parsing the authoritative document must not itself report errors: {:?}",
            report.errors
        );
    }

    #[test]
    fn every_registry_coordination_class_is_declared() {
        // The PRESENCE half: the shipped registry satisfies the closed set.
        // Without this, the rejection test below could pass against a registry
        // that was already broken.
        let root = calm_repo_root();
        let mut report = Report::new();
        let classes = calm_coordination_classes(&root, &mut report);
        let text = fs::read_to_string(root.join("registries/calm_operations.tsv"))
            .expect("the calm operations registry must be readable");
        let mut checked = 0_usize;
        for line in text.lines() {
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let fields = line.split('\t').collect::<Vec<_>>();
            if fields.first().copied() == Some("id") {
                continue;
            }
            let Some(value) = fields.get(2) else { continue };
            checked += 1;
            assert!(
                classes.contains(value.trim()),
                "registry row uses undeclared class `{}`",
                value.trim()
            );
        }
        assert!(
            checked > 0,
            "no registry rows were checked; this assertion would be vacuous"
        );
    }

    #[test]
    fn an_undeclared_coordination_class_is_rejected() {
        // The ABSENCE half. A closed-set check nobody has watched reject
        // something is not known to constrain anything.
        let root = calm_repo_root();
        let mut report = Report::new();
        let classes = calm_coordination_classes(&root, &mut report);
        for planted in [
            "monotone",                    // a plausible truncation
            "head_cas",                    // the near-homonym of the obligation type
            "monotone_with_authorisation", // one-letter spelling drift
            "totally_ordered_broadcast",   // an invented eighth class
        ] {
            assert!(
                !classes.contains(planted),
                "planted class `{planted}` must not be accepted as declared"
            );
        }
    }

    #[test]
    fn unsafe_ledger_policy_classes_are_specific_and_stable() {
        assert_eq!(
            expected_unsafe_policy("fgit-vertical", false),
            "must_forbid_first_party_unsafe"
        );
        assert_eq!(
            expected_unsafe_policy("franken-evidence", false),
            "must_match_sibling_contract"
        );
        assert_eq!(
            expected_unsafe_policy("pin-project-internal", true),
            "proc_macro_transitive"
        );
        assert_eq!(expected_unsafe_policy("rustix", false), "os_abi");
        assert!(unsafe_policy_matches(
            "ledgered_transitive",
            "ledgered_transitive"
        ));
        assert!(!unsafe_policy_matches(
            "ledgered_transitive",
            "ledgered_transitive_unaudited"
        ));
        assert!(!unsafe_policy_matches(
            "proc_macro_transitive",
            "ledgered_transitive_unaudited"
        ));
    }

    #[test]
    fn unsafe_ledger_rows_are_deterministic_and_count_lexical_constructs() {
        let workspace = fixture_workspace_in("crate_graph", "clean");
        let package = LockPackage {
            name: "fgit-vertical".to_owned(),
            version: "0.0.1".to_owned(),
            source: None,
            checksum: None,
            dependencies: Vec::new(),
        };
        let mut metadata = MetadataSnapshot::default();
        metadata.package_sources.insert(
            (package.name.clone(), package.version.clone()),
            PackageSource {
                manifest_path: workspace.root.join("crates/vertical/Cargo.toml"),
                license: "not_applicable".to_owned(),
                license_file: None,
            },
        );
        let policies = vec![ActiveDependencyPolicy {
            id: "DEP-013".to_owned(),
            crate_pattern: "fgit-*".to_owned(),
            unsafe_policy: "must_forbid_first_party_unsafe".to_owned(),
        }];
        let first = unsafe_ledger_rows(std::slice::from_ref(&package), &metadata, &policies)
            .expect("render first unsafe ledger row");
        let second = unsafe_ledger_rows(&[package], &metadata, &policies)
            .expect("render second unsafe ledger row");
        assert_eq!(first, second);
        assert_eq!(first[0].rust_files, 1);
        assert_eq!(first[0].unsafe_tokens, 0);
        assert_eq!(
            count_unsafe_constructs(concat!("uns", "afe { let value = 1_u8; let _ = value; }")),
            1
        );
    }

    #[test]
    fn planted_generated_wasm_policy_drift_is_refused() {
        let workspace = fixture_workspace_in("crate_graph", "clean");
        let package = LockPackage {
            name: "wasm-bindgen".to_owned(),
            version: "0.2.0".to_owned(),
            source: None,
            checksum: None,
            dependencies: Vec::new(),
        };
        let mut metadata = MetadataSnapshot::default();
        metadata.package_sources.insert(
            (package.name.clone(), package.version.clone()),
            PackageSource {
                manifest_path: workspace.root.join("crates/vertical/Cargo.toml"),
                license: "not_applicable".to_owned(),
                license_file: None,
            },
        );
        let policies = vec![ActiveDependencyPolicy {
            id: "DEP-WASM".to_owned(),
            crate_pattern: "wasm-bindgen".to_owned(),
            unsafe_policy: "ledgered_transitive".to_owned(),
        }];
        let rows = unsafe_ledger_rows(&[package], &metadata, &policies)
            .expect("render planted WASM ledger row");
        assert_eq!(rows[0].expected_policy, "proc_macro_transitive");
        let mut mismatch_report = Report::new();
        report_unsafe_ledger_policy_mismatches(&rows, &mut mismatch_report);
        assert_error(&mismatch_report, "unsafe ledger policy mismatch");

        let mut admitted_row = rows[0].clone();
        admitted_row.registry_policy = admitted_row.expected_policy.clone();
        let mut admitted_report = Report::new();
        report_unsafe_ledger_policy_mismatches(&[admitted_row], &mut admitted_report);
        assert!(
            admitted_report.errors.is_empty(),
            "near-identical admitted package must proceed: {:?}",
            admitted_report.errors
        );
    }

    fn replace_fixture_file(workspace: &FixtureWorkspace, relative: &str, from: &str, to: &str) {
        let path = workspace.root.join(relative);
        let text = fs::read_to_string(&path).expect("read fixture file");
        assert!(
            text.contains(from),
            "fixture did not contain replacement source"
        );
        fs::write(path, text.replacen(from, to, 1)).expect("write fixture file");
    }

    #[test]
    fn dormant_fixture_is_an_explicit_vacuous_pass() {
        let workspace = fixture_workspace("dormant");
        let report = report_for_fixture(&workspace, None);
        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("explicitly dormant"))
        );
    }

    #[test]
    fn admitted_fixture_matches_exact_lock_metadata_and_evidence() {
        let workspace = fixture_workspace("admitted");
        let metadata = matching_metadata();
        let report = report_for_fixture(&workspace, Some(&metadata));
        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );
    }

    #[test]
    fn planted_second_asupersync_is_a_type_universe_failure() {
        let workspace = fixture_workspace("admitted");
        let addition = "\n[[package]]\nname = \"asupersync\"\nversion = \"0.3.9\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\"\n";
        let path = workspace.root.join("Cargo.lock");
        let text = fs::read_to_string(&path).expect("read lock");
        fs::write(path, format!("{text}{addition}")).expect("write lock");
        let metadata = matching_metadata();
        assert_error(
            &report_for_fixture(&workspace, Some(&metadata)),
            "multiple Asupersync 0.x type universes",
        );
    }

    #[test]
    fn planted_tokio_is_a_typed_second_runtime_failure() {
        let workspace = fixture_workspace("admitted");
        let path = workspace.root.join("Cargo.lock");
        let text = fs::read_to_string(&path).expect("read lock");
        fs::write(
            path,
            format!("{text}\n[[package]]\nname = \"tokio\"\nversion = \"1.0.0\"\n"),
        )
        .expect("write lock");
        let metadata = matching_metadata();
        assert_error(
            &report_for_fixture(&workspace, Some(&metadata)),
            "alternate async runtime `tokio`",
        );
    }

    #[test]
    fn planted_source_version_and_checksum_drift_are_diagnosed() {
        let workspace = fixture_workspace("admitted");
        replace_fixture_file(
            &workspace,
            "constellation.lock",
            "registry+https://github.com/rust-lang/crates.io-index",
            "registry+https://example.invalid/index",
        );
        let metadata = matching_metadata();
        assert_error(
            &report_for_fixture(&workspace, Some(&metadata)),
            "constellation source drift",
        );

        let workspace = fixture_workspace("admitted");
        replace_fixture_file(&workspace, "constellation.lock", "\t0.4.9\t", "\t0.4.8\t");
        let metadata = matching_metadata();
        assert_error(
            &report_for_fixture(&workspace, Some(&metadata)),
            "constellation version drift",
        );

        let workspace = fixture_workspace("admitted");
        let expected_checksum = "a".repeat(64);
        let replacement_checksum = "d".repeat(64);
        let expected_field = format!("\t{expected_checksum}\tnone");
        let replacement_field = format!("\t{replacement_checksum}\tnone");
        replace_fixture_file(
            &workspace,
            "constellation.lock",
            &expected_field,
            &replacement_field,
        );
        let metadata = matching_metadata();
        assert_error(
            &report_for_fixture(&workspace, Some(&metadata)),
            "constellation checksum drift",
        );
    }

    #[test]
    fn planted_missing_row_and_default_feature_drift_are_diagnosed() {
        let workspace = fixture_workspace("admitted");
        let path = workspace.root.join("constellation.lock");
        let text = fs::read_to_string(&path).expect("read constellation");
        fs::write(&path, text.lines().take(3).collect::<Vec<_>>().join("\n"))
            .expect("write constellation");
        let metadata = matching_metadata();
        assert_error(
            &report_for_fixture(&workspace, Some(&metadata)),
            "lacks a row for resolved adopted package `asupersync`",
        );

        let workspace = fixture_workspace("admitted");
        replace_fixture_file(
            &workspace,
            "constellation.lock",
            "\tdisabled\t",
            "\tenabled\t",
        );
        let metadata = matching_metadata();
        assert_error(
            &report_for_fixture(&workspace, Some(&metadata)),
            "constellation default-feature drift",
        );
    }

    #[test]
    fn planted_path_and_patch_dependency_forms_are_refused() {
        let mut report = Report::new();
        check_manifest_dependency_sources(
            Path::new("/fixture"),
            Path::new("/fixture/Cargo.toml"),
            "fixtures/Cargo.toml",
            "[dependencies]\ndep = { version = \"1\", path = \"/absolute/unpublished\" }",
            &mut report,
        );
        assert_error(
            &report,
            "unpublished path dependency `/absolute/unpublished`",
        );

        let mut report = Report::new();
        check_manifest_dependency_sources(
            Path::new("/fixture"),
            Path::new("/fixture/Cargo.toml"),
            "fixtures/Cargo.toml",
            concat!(
                "[dependencies]\n",
                "compact-path={version=\"1\",path=\"/absolute/compact\"}\n",
                "compact-git={version=\"1\",git=\"https://example.invalid/compact.git\"}\n"
            ),
            &mut report,
        );
        assert_error(&report, "unpublished path dependency `/absolute/compact`");
        assert_error(
            &report,
            "unresolved Git dependency `https://example.invalid/compact.git`",
        );

        let workspace = fixture_workspace("admitted");
        let mut report = Report::new();
        check_manifest_dependency_sources(
            &workspace.root,
            &workspace.root.join("Cargo.toml"),
            "Cargo.toml",
            "[workspace.dependencies]\nfgit-runtime = { path = \"crates/fgit-runtime\" }",
            &mut report,
        );
        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );

        let mut report = Report::new();
        check_manifest_overrides("fixtures/Cargo.toml", "[patch.crates-io]", &mut report);
        assert_error(&report, "[patch]/[replace]");

        let mut report = Report::new();
        check_manifest_dependency_sources(
            Path::new("/fixture"),
            Path::new("/fixture/Cargo.toml"),
            "fixtures/Cargo.toml",
            "[[test]]\npath = \"tests/suite/main.rs\"",
            &mut report,
        );
        assert!(
            report.errors.is_empty(),
            "test target path is not a dependency: {:?}",
            report.errors
        );
    }

    #[test]
    fn dependency_table_headers_cannot_hide_path_or_unpinned_git_sources() {
        let workspace = fixture_workspace_in("workspace_inheritance", "table_header");
        let root_manifest = workspace.root.join("Cargo.toml");
        let root_text = fs::read_to_string(&root_manifest).expect("read root fixture manifest");
        let mut report = Report::new();
        check_manifest_dependency_sources(
            &workspace.root,
            &root_manifest,
            "Cargo.toml",
            &root_text,
            &mut report,
        );
        assert!(
            report.errors.is_empty(),
            "first-party workspace table dependency should be admitted: {:?}",
            report.errors
        );
        assert!(
            manifest_dependency_names(&root_text).contains("fgit-table-header"),
            "table-form workspace dependency must remain visible to the policy parser"
        );

        let manifest = workspace.root.join("crates/table/Cargo.toml");
        let text = fs::read_to_string(&manifest).expect("read member fixture manifest");
        let mut report = Report::new();
        check_manifest_dependency_sources(
            &workspace.root,
            &manifest,
            "crates/table/Cargo.toml",
            &text,
            &mut report,
        );
        assert_error(
            &report,
            "unpublished path dependency `/absolute/unpublished`",
        );
        assert_error(
            &report,
            "unresolved Git dependency `https://example.invalid/unpinned.git`",
        );
        assert_eq!(
            report.errors.len(),
            2,
            "the table-form dependency with an exact HTTPS revision must be accepted: {:?}",
            report.errors
        );
        assert_eq!(
            manifest_dependency_names(&text),
            BTreeSet::from([
                "path-smuggle".to_owned(),
                "pinned-git".to_owned(),
                "unpinned-git".to_owned(),
            ])
        );

        let mut report = Report::new();
        check_manifest_dependency_sources(
            Path::new("/fixture"),
            Path::new("/fixture/Cargo.toml"),
            "fixtures/Cargo.toml",
            "[package.metadata.dependencies.provenance]\npath = \"/not/a/dependency\"",
            &mut report,
        );
        assert!(
            report.errors.is_empty(),
            "metadata containing the word dependencies is not a Cargo dependency table: {:?}",
            report.errors
        );
    }

    #[test]
    fn planted_sqlmodel_backend_and_ftui_demo_are_refused() {
        let workspace = fixture_workspace("admitted");
        let path = workspace.root.join("Cargo.lock");
        let text = fs::read_to_string(&path).expect("read lock");
        fs::write(
            path,
            format!("{text}\n[[package]]\nname = \"sqlmodel-postgres\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"ftui-showcase\"\nversion = \"0.1.0\"\n"),
        )
        .expect("write lock");
        let metadata = matching_metadata();
        let report = report_for_fixture(&workspace, Some(&metadata));
        assert_error(&report, "forbidden sqlmodel backend `sqlmodel-postgres`");
        assert_error(
            &report,
            "forbidden ftui demo/showcase package `ftui-showcase`",
        );
    }

    #[test]
    fn sqlmodel_backend_predicate_admits_only_the_frankensqlite_backend() {
        let no_features = BTreeSet::new();
        assert!(!is_forbidden_sqlmodel_backend(
            "sqlmodel-frankensqlite",
            &no_features
        ));
        assert!(is_forbidden_sqlmodel_backend(
            "sqlmodel-sqlite",
            &no_features
        ));
        assert!(is_forbidden_sqlmodel_backend(
            "sqlmodel-postgres",
            &no_features
        ));
        assert!(is_forbidden_sqlmodel_backend(
            "sqlmodel-mysql",
            &no_features
        ));
        assert!(is_forbidden_sqlmodel_backend(
            "sqlmodel-core",
            &BTreeSet::from(["c-sqlite".to_owned()])
        ));
    }

    #[test]
    fn sqlmodel_substrate_with_default_feature_fsqlite_is_refused() {
        let packages = vec![
            lock_package("sqlmodel-frankensqlite"),
            lock_package("fsqlite"),
        ];
        let mut metadata = MetadataSnapshot::default();
        metadata.feature_closures.insert(
            ("fsqlite".to_owned(), "0.0.0".to_owned()),
            BTreeSet::from([
                "async-api".to_owned(),
                "native".to_owned(),
                "json".to_owned(),
                "linux-asupersync-uring".to_owned(),
            ]),
        );
        let mut report = Report::new();
        check_sqlmodel_substrate_feature_profile(&packages, &metadata, &mut report);
        assert_error(&report, "`fsqlite` resolved with excluded feature `json`");
        // §3.2 classifies io_uring as a target-specific profile, not a
        // semantic surface, and the admitted authority-adapter closure
        // (`async-api,native`) already resolves it; only semantic widening
        // refuses.
        assert_no_error(&report, "excluded feature `linux-asupersync-uring`");
        assert_no_error(&report, "excluded feature `native`");
        assert_no_error(&report, "excluded feature `async-api`");
    }

    #[test]
    fn fsqlite_extension_features_without_substrate_stay_admitted() {
        // The rule targets the indirect widening vector only: a direct
        // consumer with its own admission decision must not start failing
        // because of the substrate gate.
        let packages = vec![lock_package("fsqlite")];
        let mut metadata = MetadataSnapshot::default();
        metadata.feature_closures.insert(
            ("fsqlite".to_owned(), "0.0.0".to_owned()),
            BTreeSet::from(["json".to_owned()]),
        );
        let mut report = Report::new();
        check_sqlmodel_substrate_feature_profile(&packages, &metadata, &mut report);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }

    #[test]
    fn sqlmodel_substrate_with_minimal_profile_fsqlite_stays_silent() {
        // The shape upstream must publish: default-features = false with the
        // minimal native async set. The gate must not fire against it, so the
        // future admission attempt fails (if anywhere) on evidence rows, not
        // here.
        let packages = vec![
            lock_package("sqlmodel-frankensqlite"),
            lock_package("fsqlite"),
            lock_package("fsqlite-types"),
        ];
        let mut metadata = MetadataSnapshot::default();
        metadata.feature_closures.insert(
            ("fsqlite".to_owned(), "0.0.0".to_owned()),
            BTreeSet::from(["async-api".to_owned(), "native".to_owned()]),
        );
        metadata.feature_closures.insert(
            ("fsqlite-types".to_owned(), "0.0.0".to_owned()),
            BTreeSet::from(["native".to_owned()]),
        );
        let mut report = Report::new();
        check_sqlmodel_substrate_feature_profile(&packages, &metadata, &mut report);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }

    #[test]
    fn sqlmodel_substrate_vfs_uring_parity_closure_stays_silent() {
        // The exact closure production already admits: fsqlite-vfs derives
        // `linux-asupersync-uring` from its own `native` profile (upstream
        // recursion through 0.3.9), so refusing the substrate for it would
        // refuse what the authority adapter runs today.
        let packages = vec![
            lock_package("sqlmodel-frankensqlite"),
            lock_package("fsqlite"),
            lock_package("fsqlite-vfs"),
        ];
        let mut metadata = MetadataSnapshot::default();
        metadata.feature_closures.insert(
            ("fsqlite".to_owned(), "0.3.7".to_owned()),
            BTreeSet::from(["async-api".to_owned(), "native".to_owned()]),
        );
        metadata.feature_closures.insert(
            ("fsqlite-vfs".to_owned(), "0.3.7".to_owned()),
            BTreeSet::from(["native".to_owned(), "linux-asupersync-uring".to_owned()]),
        );
        let mut report = Report::new();
        check_sqlmodel_substrate_feature_profile(&packages, &metadata, &mut report);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }

    #[test]
    fn sqlmodel_substrate_wasm_surface_stays_fail_closed() {
        // The unsupported-target half of the acceptance line: a `wasm`
        // feature resolving on any fsqlite* node while the substrate is
        // linked is refused for the semantic-surface reason, independent of
        // the constellation target-support column.
        let packages = vec![
            lock_package("sqlmodel-frankensqlite"),
            lock_package("fsqlite-vfs"),
        ];
        let mut metadata = MetadataSnapshot::default();
        metadata.feature_closures.insert(
            ("fsqlite-vfs".to_owned(), "0.0.0".to_owned()),
            BTreeSet::from(["native".to_owned(), "wasm".to_owned()]),
        );
        let mut report = Report::new();
        check_sqlmodel_substrate_feature_profile(&packages, &metadata, &mut report);
        assert_error(
            &report,
            "`fsqlite-vfs` resolved with excluded feature `wasm`",
        );
    }

    fn assert_no_error(report: &Report, unexpected: &str) {
        assert!(
            !report.errors.iter().any(|error| error.contains(unexpected)),
            "diagnostic containing `{unexpected}` must not fire, observed {:?}",
            report.errors
        );
    }

    fn lock_with_extra_packages(workspace: &FixtureWorkspace, packages: &[(&str, &str)]) {
        let path = workspace.root.join("Cargo.lock");
        let mut text = fs::read_to_string(&path).expect("read lock");
        for (name, version) in packages {
            write!(
                text,
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n"
            )
            .expect("write in-memory Cargo.lock fixture");
        }
        fs::write(path, text).expect("write lock");
    }

    fn lock_package(name: &str) -> LockPackage {
        LockPackage {
            name: name.to_owned(),
            version: "0.0.0".to_owned(),
            source: None,
            checksum: None,
            dependencies: Vec::new(),
        }
    }

    fn workspace_dependency(package: &str, features: &[&str]) -> WorkspaceDependency {
        WorkspaceDependency {
            package: package.to_owned(),
            manifest: "crates/fgit-fixture/Cargo.toml".to_owned(),
            version: None,
            default_features: "not_applicable".to_owned(),
            declared_features: features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
        }
    }

    #[test]
    fn forbidden_constellation_classifiers_keep_explicit_permitted_boundaries() {
        assert!(is_forbidden_telemetry_exporter("opentelemetry-otlp"));
        assert!(is_forbidden_telemetry_exporter("tracing-opentelemetry"));
        assert!(!is_forbidden_telemetry_exporter("tracing"));
        assert!(!is_forbidden_telemetry_exporter("tracing-core"));
        assert!(!is_forbidden_telemetry_exporter("tracing-subscriber"));
        assert!(!is_forbidden_telemetry_exporter("log"));

        assert!(is_forbidden_native_media("wgpu"));
        assert!(is_forbidden_native_media("freetype-sys"));
        assert!(!is_forbidden_native_media("png"));
        assert!(!is_forbidden_native_media("image"));

        assert!(is_forbidden_native_transport("hyper"));
        assert!(is_forbidden_native_transport("actix"));
        assert!(!is_forbidden_native_transport("miniz_oxide"));

        assert!(is_forbidden_fastapi_surface(
            "fastapi-demo",
            &BTreeSet::new()
        ));
        assert!(is_forbidden_fastapi_surface(
            "fastapi-core",
            &BTreeSet::from(["tokio".to_owned()])
        ));
        assert!(!is_forbidden_fastapi_surface(
            "fastapi-core",
            &BTreeSet::from(["json".to_owned()])
        ));
        assert!(!is_forbidden_fastapi_surface(
            "fgit-api",
            &BTreeSet::from(["tokio".to_owned()])
        ));
    }

    #[test]
    fn forbidden_constellation_preflight_checks_the_lock_package_loop() {
        let packages = vec![
            lock_package("fastapi-demo"),
            lock_package("hyper"),
            lock_package("opentelemetry-otlp"),
            lock_package("wgpu"),
        ];
        let mut report = Report::new();

        check_forbidden_constellation_surfaces(&packages, &[], &mut report);

        assert_error(
            &report,
            "forbidden fastapi demo/example package `fastapi-demo`",
        );
        assert_error(
            &report,
            "forbidden native transport `hyper` resolved in Cargo.lock",
        );
        assert_error(
            &report,
            "forbidden telemetry exporter `opentelemetry-otlp` resolved in Cargo.lock",
        );
        assert_error(
            &report,
            "forbidden native media/GPU dependency `wgpu` resolved in Cargo.lock",
        );
    }

    #[test]
    fn forbidden_constellation_preflight_checks_the_workspace_feature_loop() {
        let dependencies = vec![
            workspace_dependency("fastapi-core", &["tokio"]),
            workspace_dependency("hyper", &[]),
            workspace_dependency("opentelemetry-sdk", &[]),
            workspace_dependency("glow", &[]),
        ];
        let mut report = Report::new();

        check_forbidden_constellation_surfaces(&[], &dependencies, &mut report);

        assert_error(
            &report,
            "forbidden fastapi feature closure for `fastapi-core` in crates/fgit-fixture/Cargo.toml",
        );
        assert_error(
            &report,
            "forbidden native transport dependency `hyper` declared in crates/fgit-fixture/Cargo.toml",
        );
        assert_error(
            &report,
            "forbidden telemetry exporter dependency `opentelemetry-sdk` declared in crates/fgit-fixture/Cargo.toml",
        );
        assert_error(
            &report,
            "forbidden native media/GPU dependency `glow` declared in crates/fgit-fixture/Cargo.toml",
        );
    }

    #[test]
    fn planted_gateway_transport_surfaces_are_refused() {
        let workspace = fixture_workspace("admitted");
        lock_with_extra_packages(
            &workspace,
            &[
                ("hyper", "1.4.0"),
                ("openssl-sys", "0.9.0"),
                ("actix-rt", "2.9.0"),
                ("libz-sys", "1.1.0"),
                ("fastapi-demo", "0.4.3"),
            ],
        );
        let metadata = matching_metadata();
        let report = report_for_fixture(&workspace, Some(&metadata));
        for package in ["hyper", "openssl-sys", "actix-rt", "libz-sys"] {
            assert_error(
                &report,
                &format!("forbidden native transport `{package}` resolved in Cargo.lock"),
            );
        }
        assert_error(
            &report,
            "forbidden fastapi demo/example package `fastapi-demo`",
        );
    }

    /// The permitted twin for [`planted_gateway_transport_surfaces_are_refused`].
    ///
    /// Without this, a rule that refused every package would pass that test for
    /// entirely the wrong reason.
    #[test]
    fn the_admitted_closure_carries_no_forbidden_transport() {
        let workspace = fixture_workspace("admitted");
        let metadata = matching_metadata();
        let report = report_for_fixture(&workspace, Some(&metadata));
        assert_no_error(&report, "forbidden native transport");
        assert_no_error(&report, "forbidden fastapi");
    }

    /// Pure-Rust compression is admissible; only the `-sys` shims that link a C
    /// library are refused. A rule matching on "compression" rather than on the
    /// exact backend names would fail here.
    #[test]
    fn pure_rust_compression_is_not_mistaken_for_a_native_backend() {
        let workspace = fixture_workspace("admitted");
        lock_with_extra_packages(
            &workspace,
            &[("flate2", "1.0.30"), ("miniz_oxide", "0.7.3")],
        );
        let metadata = matching_metadata();
        let report = report_for_fixture(&workspace, Some(&metadata));
        assert_no_error(&report, "forbidden native transport `flate2`");
        assert_no_error(&report, "forbidden native transport `miniz_oxide`");
    }

    /// Records the reason FG-048c cannot admit `fastapi_rust` today.
    ///
    /// Every published fastapi-core 0.4.x (0.4.0 through 0.4.3, each checked
    /// separately) carries a non-optional `futures-executor` dependency, and
    /// `futures-executor` is an alternate runtime. This test encodes that
    /// upstream fact, and is expected to keep failing to admit until the
    /// upstream owner drops the dependency -- at which point the planted lock
    /// below stops resembling reality and this test should be revisited.
    #[test]
    fn planted_ftui_extras_telemetry_and_gpu_surfaces_are_refused() {
        let workspace = fixture_workspace("admitted");
        lock_with_extra_packages(
            &workspace,
            &[
                ("ftui-extras", "0.5.0"),
                ("opentelemetry-otlp", "0.27.0"),
                ("tracing-opentelemetry", "0.28.0"),
                ("wgpu", "22.1.0"),
                ("freetype-sys", "0.20.1"),
            ],
        );
        let metadata = matching_metadata();
        let report = report_for_fixture(&workspace, Some(&metadata));
        assert_error(
            &report,
            "forbidden ftui demo/showcase package `ftui-extras`",
        );
        for exporter in ["opentelemetry-otlp", "tracing-opentelemetry"] {
            assert_error(
                &report,
                &format!("forbidden telemetry exporter `{exporter}` resolved in Cargo.lock"),
            );
        }
        for media in ["wgpu", "freetype-sys"] {
            assert_error(
                &report,
                &format!("forbidden native media/GPU dependency `{media}` resolved in Cargo.lock"),
            );
        }
    }

    /// The permitted twin. `tracing`, `tracing-core` and `log` are pure-Rust
    /// facades already resolved in this workspace: a telemetry rule that matched
    /// on the substring "tracing" rather than on the exporter family would break
    /// every pane, and this is the case that would have caught it.
    #[test]
    fn the_tracing_facade_is_not_a_telemetry_exporter() {
        let workspace = fixture_workspace("admitted");
        lock_with_extra_packages(
            &workspace,
            &[
                ("tracing", "0.1.41"),
                ("tracing-core", "0.1.33"),
                ("log", "0.4.22"),
                ("tracing-subscriber", "0.3.19"),
            ],
        );
        let metadata = matching_metadata();
        let report = report_for_fixture(&workspace, Some(&metadata));
        for facade in ["tracing", "tracing-core", "log", "tracing-subscriber"] {
            assert_no_error(&report, &format!("forbidden telemetry exporter `{facade}`"));
        }
    }

    /// A plain ftui kernel crate carries no forbidden surface; only the
    /// demo/showcase/extras names and the extras/telemetry features do.
    #[test]
    fn the_ftui_kernel_names_are_not_themselves_forbidden() {
        assert!(!is_forbidden_ftui_surface("ftui-core", &BTreeSet::new()));
        assert!(!is_forbidden_ftui_surface("ftui-runtime", &BTreeSet::new()));
        assert!(!is_forbidden_ftui_surface("ftui-render", &BTreeSet::new()));
        assert!(is_forbidden_ftui_surface("ftui-extras", &BTreeSet::new()));
        let telemetry = BTreeSet::from(["telemetry".to_owned()]);
        assert!(is_forbidden_ftui_surface("ftui-runtime", &telemetry));
        let extras = BTreeSet::from(["extras".to_owned()]);
        assert!(is_forbidden_ftui_surface("ftui", &extras));
    }

    #[test]
    fn published_fastapi_zero_four_x_is_refused_for_its_bundled_executor() {
        let workspace = fixture_workspace("admitted");
        lock_with_extra_packages(
            &workspace,
            &[
                ("fastapi-rust", "0.4.3"),
                ("fastapi-core", "0.4.3"),
                ("futures-executor", "0.3.31"),
            ],
        );
        let metadata = matching_metadata();
        let report = report_for_fixture(&workspace, Some(&metadata));
        assert_error(
            &report,
            "alternate async runtime `futures-executor` resolved in Cargo.lock",
        );
    }

    #[test]
    fn planted_feature_build_proc_unsafe_and_license_drift_are_refused() {
        let workspace = fixture_workspace("admitted");
        let mut metadata = matching_metadata();
        metadata
            .feature_closures
            .get_mut(&("asupersync".to_owned(), "0.4.9".to_owned()))
            .expect("fixture feature closure")
            .insert("unexpected".to_owned());
        metadata.build_scripts.insert("asupersync".to_owned());
        metadata.proc_macros.insert("asupersync".to_owned());
        let report = report_for_fixture(&workspace, Some(&metadata));
        assert_error(&report, "constellation feature closure drift");
        assert_error(&report, "constellation build-script evidence drift");
        assert_error(&report, "constellation proc-macro evidence drift");

        replace_fixture_file(
            &workspace,
            "constellation.lock",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "missing",
        );
        replace_fixture_file(
            &workspace,
            "constellation.lock",
            "MIT OR Apache-2.0",
            "missing",
        );
        let report = report_for_fixture(&workspace, Some(&matching_metadata()));
        assert_error(&report, "transitive-unsafe evidence");
        assert_error(&report, "license evidence is missing");
    }

    #[test]
    fn candidate_state_and_malformed_schema_fail_closed() {
        let workspace = fixture_workspace("admitted");
        replace_fixture_file(
            &workspace,
            "constellation.lock",
            "state\tadmitted",
            "state\tcandidate",
        );
        let metadata = matching_metadata();
        assert_error(
            &report_for_fixture(&workspace, Some(&metadata)),
            "state=candidate is not a release admission",
        );
        assert!(parse_constellation_lock("# wrong\nstate\tdormant\n").is_err());
    }

    #[test]
    fn cargo_metadata_parser_extracts_feature_and_codegen_closures() {
        let metadata = parse_cargo_metadata(
            r#"{"packages":[{"name":"asupersync","version":"0.4.9","manifest_path":"/registry/asupersync/Cargo.toml","license":"MIT","targets":[{"kind":["lib"]},{"kind":["custom-build"]}]},{"name":"file-license","version":"1.0.0","manifest_path":"/registry/file-license/Cargo.toml","license":null,"license_file":"LICENSE","targets":[{"kind":["lib"]}]},{"name":"derive-risk","version":"1.0.0","manifest_path":"/registry/derive-risk/Cargo.toml","license":"Apache-2.0","targets":[{"kind":["proc-macro"]}]}],"resolve":{"nodes":[{"id":"registry+https://index#asupersync@0.4.9","features":["lab","net"]}]}}"#,
        )
        .expect("parse metadata");
        assert_eq!(
            metadata
                .feature_closures
                .get(&("asupersync".to_owned(), "0.4.9".to_owned())),
            Some(&BTreeSet::from(["lab".to_owned(), "net".to_owned()]))
        );
        assert!(metadata.build_scripts.contains("asupersync"));
        assert!(metadata.proc_macros.contains("derive-risk"));
        assert_eq!(
            metadata
                .package_sources
                .get(&("asupersync".to_owned(), "0.4.9".to_owned()))
                .map(|source| source.license.as_str()),
            Some("MIT")
        );
        assert_eq!(
            metadata
                .package_sources
                .get(&("file-license".to_owned(), "1.0.0".to_owned()))
                .and_then(|source| source.license_file.as_deref()),
            Some(Path::new("LICENSE"))
        );
    }

    #[test]
    fn exact_license_file_evidence_is_recognized_and_unknown_files_fail_closed() {
        let workspace = fixture_workspace_in("crate_graph", "clean");
        let known_license = workspace.root.join("LICENSE");
        fs::write(&known_license, include_str!("../../../LICENSE")).expect("write known license");
        let source = PackageSource {
            manifest_path: workspace.root.join("Cargo.toml"),
            license: "missing".to_owned(),
            license_file: Some(PathBuf::from("LICENSE")),
        };
        assert_eq!(
            package_license_evidence(&source),
            Ok(MIT_OPENAI_ANTHROPIC_RIDER.to_owned())
        );

        fs::write(&known_license, "unknown license evidence\n").expect("write unknown license");
        assert!(
            package_license_evidence(&source)
                .expect_err("unknown license must fail closed")
                .contains("unrecognized SHA-256")
        );
    }

    #[test]
    fn admission_inventory_hash_is_standard_sha256() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn generated_policy_classification_marks_os_and_wasm_surfaces() {
        assert_eq!(generated_unsafe_policy("libc", false), "os_abi");
        assert_eq!(generated_unsafe_policy("windows-sys", false), "os_abi");
        assert_eq!(
            generated_unsafe_policy("wasm-bindgen", false),
            "proc_macro_transitive"
        );
        assert_eq!(
            generated_ffi_policy("windows-sys", false),
            "os_abi_shim_no_foreign_engine"
        );
        assert_eq!(
            generated_unsafe_policy("tracing-attributes", true),
            "proc_macro_transitive"
        );
        assert_eq!(
            generated_unsafe_policy("fsqlite-vfs", false),
            "must_match_sibling_contract"
        );
    }

    #[test]
    fn fsqlite_ledger_command_routes_to_generation_instead_of_ordinary_checks() {
        let invocation = parse_invocation(vec!["ledger-fsqlite-policy".to_owned()])
            .expect("the documented FSQLite ledger command parses");
        assert_eq!(invocation.check_set, CheckSet::LedgerFsqlitePolicy);
        assert!(
            invocation.check_set.is_ledger(),
            "main must emit ledger rows instead of reporting ordinary check success"
        );
        assert!(!CheckSet::Constitution.is_ledger());
    }

    #[test]
    fn fsqlite_admission_ledger_configuration_is_exact_and_distinct() {
        let config = admission_ledger_config(CheckSet::LedgerFsqlitePolicy)
            .expect("fsqlite policy generator must have a configuration");
        assert_eq!(config.root_package, "fsqlite");
        assert_eq!(config.root_version, "0.4.13");
        assert_eq!(config.decision, "allow_transitive_admitted_fsqlite");
        assert_eq!(config.owner, "storage");
        assert_ne!(
            config,
            admission_ledger_config(CheckSet::LedgerPolicy)
                .expect("runtime policy generator must have a configuration")
        );
    }

    #[test]
    fn sqlmodel_admission_ledger_configuration_is_exact_and_distinct() {
        let config = admission_ledger_config(CheckSet::LedgerSqlmodelPolicy)
            .expect("sqlmodel policy generator must have a configuration");
        assert_eq!(config.root_package, "sqlmodel-frankensqlite");
        assert_eq!(config.root_version, "0.5.0");
        assert_eq!(config.decision, "allow_transitive_admitted_sqlmodel");
        assert_eq!(config.owner, "projection");
        assert_ne!(
            config,
            admission_ledger_config(CheckSet::LedgerFsqlitePolicy)
                .expect("storage policy generator must have a configuration")
        );
        assert_ne!(
            config,
            admission_ledger_config(CheckSet::LedgerPolicy)
                .expect("runtime policy generator must have a configuration")
        );
    }

    #[test]
    fn tui_admission_ledger_configuration_is_exact_and_distinct() {
        let config = admission_ledger_config(CheckSet::LedgerTuiPolicy)
            .expect("tui policy generator must have a configuration");
        assert_eq!(config.root_package, "ftui-runtime");
        assert_eq!(config.root_version, "0.10.0");
        assert_eq!(config.decision, "allow_transitive_admitted_tui");
        assert_eq!(config.owner, "tui");
        assert_ne!(
            config,
            admission_ledger_config(CheckSet::LedgerSqlmodelPolicy)
                .expect("projection policy generator must have a configuration")
        );
        assert_ne!(
            config,
            admission_ledger_config(CheckSet::LedgerFsqlitePolicy)
                .expect("storage policy generator must have a configuration")
        );
        assert_ne!(
            config,
            admission_ledger_config(CheckSet::LedgerPolicy)
                .expect("runtime policy generator must have a configuration")
        );
    }

    #[test]
    fn dependency_policy_schema_marker_is_versioned_independently() {
        assert_eq!(
            registry_marker_for("dependency_policy.tsv"),
            DEPENDENCY_POLICY_MARKER_V2
        );
        assert_eq!(registry_marker_for("crate_layers.tsv"), REGISTRY_MARKER_V1);
        assert_eq!(
            registry_marker_for("verification_lanes.tsv"),
            REGISTRY_MARKER_V1
        );
    }

    #[test]
    fn constellation_default_features_follow_direct_workspace_edges() {
        let fsqlite = LockPackage {
            name: "fsqlite".to_owned(),
            version: "0.3.7".to_owned(),
            source: Some("registry+https://example.invalid/index".to_owned()),
            checksum: Some("a".repeat(64)),
            dependencies: Vec::new(),
        };
        let disabled = vec![WorkspaceDependency {
            package: "fsqlite".to_owned(),
            manifest: "crates/fgit-authority-fsqlite/Cargo.toml".to_owned(),
            version: Some("0.3.7".to_owned()),
            default_features: "disabled".to_owned(),
            declared_features: BTreeSet::new(),
        }];
        assert_eq!(
            constellation_default_features(&fsqlite, &disabled),
            Ok("disabled".to_owned())
        );
        assert_eq!(
            constellation_default_features(&fsqlite, &[]),
            Ok("not_applicable".to_owned())
        );
        let mut conflicting = disabled;
        conflicting.push(WorkspaceDependency {
            package: "fsqlite".to_owned(),
            manifest: "crates/another-adapter/Cargo.toml".to_owned(),
            version: Some("0.3.7".to_owned()),
            default_features: "enabled".to_owned(),
            declared_features: BTreeSet::new(),
        });
        assert!(
            constellation_default_features(&fsqlite, &conflicting)
                .expect_err("conflicting direct feature policy must fail closed")
                .contains("conflicting direct default-feature states")
        );
    }

    #[test]
    fn workspace_inherited_dependency_uses_root_version_features_and_default_state() {
        let workspace = fixture_workspace_in("workspace_inheritance", "inherited_disabled");
        let mut report = Report::new();
        let dependencies = workspace_dependencies(&workspace.root, &mut report);
        assert!(
            report.errors.is_empty(),
            "workspace inheritance fixture had parser errors: {:?}",
            report.errors
        );
        assert_eq!(dependencies.len(), 1);
        let dependency = &dependencies[0];
        assert_eq!(dependency.package, "asupersync");
        assert_eq!(dependency.version.as_deref(), Some("0.4.9"));
        assert_eq!(dependency.default_features, "disabled");
        assert_eq!(
            dependency.declared_features,
            BTreeSet::from(["root-feature".to_owned()])
        );

        let asupersync = LockPackage {
            name: "asupersync".to_owned(),
            version: "0.4.9".to_owned(),
            source: Some("registry+https://example.invalid/index".to_owned()),
            checksum: Some("a".repeat(64)),
            dependencies: Vec::new(),
        };
        assert_eq!(
            constellation_default_features(&asupersync, &dependencies),
            Ok("disabled".to_owned())
        );
    }

    #[test]
    fn direct_enabled_dependency_conflicts_with_inherited_disabled_root_policy() {
        let workspace = fixture_workspace_in("workspace_inheritance", "direct_conflict");
        let mut report = Report::new();
        let dependencies = workspace_dependencies(&workspace.root, &mut report);
        assert!(
            report.errors.is_empty(),
            "workspace inheritance fixture had parser errors: {:?}",
            report.errors
        );
        let asupersync = LockPackage {
            name: "asupersync".to_owned(),
            version: "0.4.9".to_owned(),
            source: Some("registry+https://example.invalid/index".to_owned()),
            checksum: Some("a".repeat(64)),
            dependencies: Vec::new(),
        };
        assert!(
            constellation_default_features(&asupersync, &dependencies)
                .expect_err(
                    "a direct enabled declaration must conflict with root-disabled inheritance"
                )
                .contains("conflicting direct default-feature states")
        );
    }

    #[test]
    fn generated_policy_block_keeps_its_first_id_after_later_admission() {
        let workspace = fixture_workspace("dormant");
        let registry = workspace.root.join("registries");
        fs::create_dir_all(&registry).expect("create registry fixture");
        fs::write(
            registry.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-013\tfgit-*\tproduction\tallow_first_party\tarchitecture\tfirst-party\tworkspace_pinned\tsafe\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-014\taead\tproduction\tallow_transitive_admitted_runtime\tconcurrency\tasupersync_0.5.0_transitive_direct_parent_aes-gcm\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-175\tbubblewrap\ttooling\texternal_tool\trelease\toracle sandbox\tnot_linked\tnot_in_binary\texternal_process\tactive\tnot_applicable\tnot_applicable\n"
            ),
        )
        .expect("write registry fixture");
        assert_eq!(
            next_admission_policy_id(
                &workspace.root,
                admission_ledger_config(CheckSet::LedgerPolicy).expect("runtime config"),
                1,
            ),
            Ok(14)
        );
    }

    #[test]
    fn generated_policy_block_refuses_an_unrelated_occupied_successor_id() {
        let workspace = fixture_workspace("dormant");
        let registry = workspace.root.join("registries");
        fs::create_dir_all(&registry).expect("create registry fixture");
        fs::write(
            registry.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-014\taead\tproduction\tallow_transitive_admitted_runtime\tconcurrency\tasupersync_0.5.0_transitive_direct_parent_aes-gcm\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-015\tunrelated\tproduction\tallow_transitive_admitted_other\tother\tunrelated\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n"
            ),
        )
        .expect("write registry fixture");
        let error = next_admission_policy_id(
            &workspace.root,
            admission_ledger_config(CheckSet::LedgerPolicy).expect("runtime config"),
            2,
        )
        .expect_err("an unrelated successor must not be reused by regeneration");
        assert!(
            error.contains("DEP-015 is occupied by an unrelated policy"),
            "unexpected occupied-ID refusal: {error}"
        );
    }

    #[test]
    fn workspace_member_parser_accepts_multiline_membership_lists() {
        let manifest = "[workspace]\nmembers = [\n  \"crates/fgit-types\",\n  \"tools/registry-check\",\n]\ndefault-members = [\n  \"crates/fgit-types\",\n]\n";
        assert_eq!(
            extract_workspace_string_list(manifest, "members"),
            vec!["crates/fgit-types", "tools/registry-check"]
        );
        assert_eq!(
            extract_workspace_string_list(manifest, "default-members"),
            vec!["crates/fgit-types"]
        );
    }

    #[test]
    fn direct_crate_glob_membership_permits_only_one_child_segment() {
        let members = vec!["crates/*".to_owned()];
        assert!(workspace_member_path_is_declared(
            &members,
            "crates/fgit-runtime"
        ));
        assert!(!workspace_member_path_is_declared(
            &members,
            "crates/fgit-runtime/nested"
        ));
        assert!(!workspace_member_path_is_declared(
            &members,
            "outside/fgit-runtime"
        ));
    }

    #[test]
    fn invocation_parser_accepts_a_single_fixture_root_override() {
        let invocation = parse_invocation(vec![
            "constitution".to_owned(),
            "--json".to_owned(),
            "--root".to_owned(),
            "/tmp/constellation-fixture".to_owned(),
        ])
        .expect("parse invocation");
        assert_eq!(invocation.check_set, CheckSet::Constitution);
        assert!(invocation.json);
        assert_eq!(
            invocation.root_override,
            Some(PathBuf::from("/tmp/constellation-fixture"))
        );
        assert_eq!(
            parse_invocation(vec!["--root".to_owned()]),
            Err("--root requires a directory path".to_owned())
        );
    }

    fn empty_fixture_workspace(label: &str) -> FixtureWorkspace {
        let nonce = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock precedes epoch")
            .as_nanos();
        let root = env::temp_dir().join(format!("fgit-registry-check-{label}-{nanos}-{nonce}"));
        fs::create_dir_all(&root).expect("create empty fixture workspace");
        FixtureWorkspace { root }
    }

    #[test]
    fn dsr_act_job_map_cross_checks_referenced_workflow_jobs() {
        let workspace = empty_fixture_workspace("dsr-job-map");
        let workflows = workspace.root.join(".github/workflows");
        let dsr_dir = workspace.root.join("ops/dsr");
        fs::create_dir_all(&workflows).expect("create workflows dir");
        fs::create_dir_all(&dsr_dir).expect("create dsr dir");
        fs::write(
            workflows.join("docs-integrity.yml"),
            concat!(
                "name: Documentation and Registry Integrity\n",
                "on:\n",
                "  workflow_dispatch:\n",
                "jobs:\n",
                "  docs-integrity:\n",
                "    runs-on: ubuntu-latest\n",
                "    steps:\n",
                "      - run: ./scripts/verify.sh docs\n",
            ),
        )
        .expect("write workflow fixture");

        // Permitted twin: act_job_map names docs-integrity matching the workflow.
        fs::write(
            dsr_dir.join("frankengit.yaml.example"),
            concat!(
                "tool_name: frankengit\n",
                "main_package: fgit-cli\n",
                "workflow: .github/workflows/docs-integrity.yml\n",
                "act_job_map:\n",
                "  linux/amd64: docs-integrity\n",
            ),
        )
        .expect("write valid dsr fixture");
        let mut valid_report = Report::new();
        check_workflows(&workspace.root, &mut valid_report);
        assert!(
            valid_report.errors.is_empty(),
            "permitted DSR workflow mapping must pass: {:?}",
            valid_report.errors
        );

        // Near-identical forbidden twin: act_job_map names verify-docs (absent from workflow).
        fs::write(
            dsr_dir.join("frankengit.yaml.example"),
            concat!(
                "tool_name: frankengit\n",
                "main_package: fgit-cli\n",
                "workflow: .github/workflows/docs-integrity.yml\n",
                "act_job_map:\n",
                "  linux/amd64: verify-docs\n",
            ),
        )
        .expect("write mismatched dsr fixture");
        let mut invalid_report = Report::new();
        check_workflows(&workspace.root, &mut invalid_report);
        assert!(
            invalid_report.errors.iter().any(|err| {
                err.contains("act_job_map maps `linux/amd64` to `verify-docs`")
                    && err.contains(".github/workflows/docs-integrity.yml")
            }),
            "mismatched DSR job mapping must be refused: {:?}",
            invalid_report.errors
        );
    }

    #[test]
    fn planted_patch_transport_debris_under_tools_is_refused_while_registered_twin_passes() {
        let workspace = fixture_workspace_in("crate_graph", "clean");
        let planted = workspace.root.join("tools/foo/part01.b64");
        fs::create_dir_all(planted.parent().expect("tools/foo parent")).expect("create tools/foo");
        fs::write(&planted, b"cGF0Y2g=\n").expect("write planted b64 shard");

        // Unregistered case: both the unregistered tools/ directory check and
        // the patch-transport debris filename check refuse `tools/foo/part01.b64`.
        let mut refused = Report::new();
        check_forbidden_artifacts(&workspace.root, &mut refused);
        assert_error(&refused, "unregistered tools artifact tools/foo/part01.b64");
        assert_error(
            &refused,
            "patch-transport debris artifact tools/foo/part01.b64",
        );

        // Near-identical permitted twin: registering `tools/foo/part01.b64` in
        // `registries/artifact_inventory.tsv` satisfies both the forbidden-artifact
        // gate and the artifact-inventory registry gate.
        let registries_dir = workspace.root.join("registries");
        fs::create_dir_all(&registries_dir).expect("create registries dir");
        fs::write(
            registries_dir.join("artifact_inventory.tsv"),
            concat!(
                "# franken-registry-v1\n",
                "id\tpath\tclassification\tdisposition\trationale\tstatus\n",
                "ART-001\ttools/foo/part01.b64\tproduct_input\tkeep\texplicitly registered fixture twin\tactive\n",
                "ART-002\t.visibility-payload/**\ttransport_debris\tremove\tprohibited root payload debris\trejected\n",
            ),
        )
        .expect("write artifact_inventory.tsv");

        let mut permitted = Report::new();
        check_forbidden_artifacts(&workspace.root, &mut permitted);
        check_artifact_inventory(&workspace.root, &mut permitted);
        assert!(
            permitted.errors.is_empty(),
            "registered twin must pass without errors: {:?}",
            permitted.errors
        );

        // Reintroducing a rejected `remove` path on disk must also be refused.
        let visibility_file = workspace.root.join(".visibility-payload/apply.py");
        fs::create_dir_all(visibility_file.parent().expect("visibility parent"))
            .expect("create .visibility-payload");
        fs::write(&visibility_file, b"print('debris')\n").expect("write visibility debris");
        let mut reintroduced = Report::new();
        check_forbidden_artifacts(&workspace.root, &mut reintroduced);
        check_artifact_inventory(&workspace.root, &mut reintroduced);
        assert_error(
            &reintroduced,
            "forbidden staging payload artifact: .visibility-payload/apply.py",
        );
        assert_error(
            &reintroduced,
            "prohibited artifact row `ART-002` (`.visibility-payload/**`) still matches file(s) on disk",
        );
    }

    #[test]
    fn active_dependency_rationale_citing_version_absent_from_lockfile_is_refused() {
        let workspace = fixture_workspace("admitted");
        let registries_dir = workspace.root.join("registries");
        fs::create_dir_all(&registries_dir).expect("create registries dir");

        // Fixture Cargo.lock resolves asupersync 0.4.9. An active row citing
        // asupersync_0.4.8 (or an unlinked active crate) must fail closed.
        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-001\tasupersync\tproduction\tallow_transitive_admitted_runtime\tconcurrency\tasupersync_0.4.8_transitive_direct_parent_asupersync\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-002\tftui-runtime\tproduction\tallow_transitive_admitted_tui\ttui\tftui-runtime_0.10.0_transitive_direct_parent_ftui-runtime\tresolved_none\tledgered\tno_ffi\tactive\tnot_applicable\tnot_applicable\n",
            ),
        )
        .expect("write mismatched dependency_policy.tsv");

        let mut refused = Report::new();
        check_dependency_policy_rationale_versions(&workspace.root, &mut refused);
        assert_error(
            &refused,
            "active row `DEP-001` (`asupersync`) rationale cites `asupersync_0.4.8`, which is absent from Cargo.lock (resolved: 0.4.9)",
        );
        assert_error(
            &refused,
            "active production allow row `DEP-002` (`ftui-runtime`) matches zero packages in Cargo.lock",
        );

        // Near-identical permitted twin: DEP-001 cites the resolved 0.4.9 version
        // and the unlinked ftui-runtime row is marked `specified`.
        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-001\tasupersync\tproduction\tallow_transitive_admitted_runtime\tconcurrency\tasupersync_0.4.9_transitive_direct_parent_asupersync\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-002\tftui-runtime\tproduction\tallow_transitive_admitted_tui\ttui\tftui-runtime_0.10.0_transitive_direct_parent_ftui-runtime\tresolved_none\tledgered\tno_ffi\tspecified\tnot_applicable\tnot_applicable\n",
            ),
        )
        .expect("write aligned dependency_policy.tsv");

        let mut permitted = Report::new();
        check_dependency_policy_rationale_versions(&workspace.root, &mut permitted);
        assert!(
            permitted.errors.is_empty(),
            "aligned rationale versions and specified unlinked rows must pass: {:?}",
            permitted.errors
        );
    }

    #[test]
    fn negative_evidence_ledger_and_tsv_must_maintain_one_to_one_id_parity() {
        let workspace = fixture_workspace_in("crate_graph", "clean");
        let registries_dir = workspace.root.join("registries");
        let docs_dir = workspace.root.join("docs");
        fs::create_dir_all(&registries_dir).expect("create registries dir");
        fs::create_dir_all(&docs_dir).expect("create docs dir");

        fs::write(
            registries_dir.join("negative_evidence.tsv"),
            concat!(
                "# franken-registry-v1\n",
                "id\tclass\thypothesis\tdisposition\tevidence\trevisit_condition\tstatus\n",
                "NEG-001\tperformance\th1\trefuted\te1\tr1\tactive\n",
                "NEG-002\tverification\th2\trefuted\te2\tr2\tactive\n",
            ),
        )
        .expect("write negative_evidence.tsv");
        fs::write(
            docs_dir.join("NEGATIVE_EVIDENCE_LEDGER.md"),
            "1. First entry (`NEG-001`) — refuted.\n",
        )
        .expect("write incomplete NEGATIVE_EVIDENCE_LEDGER.md");

        let mut refused = Report::new();
        check_negative_evidence_ledger_parity(&workspace.root, &mut refused);
        assert_error(
            &refused,
            "registries/negative_evidence.tsv declares `NEG-002`, which lacks a dedicated entry in docs/NEGATIVE_EVIDENCE_LEDGER.md",
        );

        fs::write(
            docs_dir.join("NEGATIVE_EVIDENCE_LEDGER.md"),
            "1. First entry (`NEG-001`) — refuted.\n\n### NEG-002 — Second entry\n\nRefuted.\n",
        )
        .expect("write complete NEGATIVE_EVIDENCE_LEDGER.md");

        let mut permitted = Report::new();
        check_negative_evidence_ledger_parity(&workspace.root, &mut permitted);
        assert!(
            permitted.errors.is_empty(),
            "1:1 negative-evidence parity must pass: {:?}",
            permitted.errors
        );
    }

    #[test]
    fn duplicate_active_dependency_patterns_fail_closed_instead_of_silently_shadowing() {
        let workspace = fixture_workspace("admitted");
        let registries_dir = workspace.root.join("registries");
        fs::create_dir_all(&registries_dir).expect("create registries dir");

        // Planted negative: two active rows declare the same exact crate_pattern `asupersync`.
        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-001\tasupersync\tproduction\tallow_transitive_admitted_runtime\tconcurrency\tasupersync_0.4.9_transitive_direct_parent_asupersync\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-257\tasupersync\tproduction\tallow_direct_first_party\tcrypto\tdirect first-party duplicate\tresolved_none\tledgered\tno_ffi\tactive\tnot_applicable\tnot_applicable\n",
            ),
        )
        .expect("write duplicate active dependency_policy.tsv");

        let mut refused = Report::new();
        check_duplicate_active_dependency_patterns(&workspace.root, &mut refused);
        assert_error(
            &refused,
            "duplicate active crate_pattern `asupersync` on `DEP-257` shadows/collides with `DEP-001`",
        );
        let loader_err = load_active_dependency_policies(&workspace.root)
            .expect_err("duplicate active crate_pattern must fail closed in active policy loader");
        assert!(
            loader_err.contains("duplicate active dependency policy crate_pattern `asupersync`"),
            "unexpected loader error: {loader_err}"
        );

        // Near-identical permitted twin: consolidate into DEP-001 and mark DEP-257 rejected.
        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-001\tasupersync\tproduction\tallow_direct_first_party\tconcurrency\tdirect first-party admission; asupersync_0.4.9_transitive_direct_parent_asupersync\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-257\tasupersync\tproduction\tallow_direct_first_party\tcrypto\tconsolidated into DEP-001\tresolved_none\tledgered\tno_ffi\trejected\tnot_applicable\tnot_applicable\n",
            ),
        )
        .expect("write consolidated dependency_policy.tsv");

        let mut permitted = Report::new();
        check_duplicate_active_dependency_patterns(&workspace.root, &mut permitted);
        assert!(
            permitted.errors.is_empty(),
            "consolidated single active row must pass: {:?}",
            permitted.errors
        );
        assert_eq!(
            load_active_dependency_policies(&workspace.root)
                .expect("consolidated policies must load")
                .len(),
            1
        );
    }

    #[test]
    fn direct_manifest_dependency_governed_only_by_transitive_row_is_refused() {
        let workspace = fixture_workspace("admitted");
        let registries_dir = workspace.root.join("registries");
        fs::create_dir_all(&registries_dir).expect("create registries dir");

        // The admitted fixture workspace declares `asupersync` directly in Cargo.toml
        // and crates/fgit-runtime/Cargo.toml. Allowing it only via `allow_transitive_*`
        // must fail closed in `check_manifests`.
        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-001\tasupersync\tproduction\tallow_transitive_admitted_runtime\tconcurrency\tasupersync_0.4.9_transitive_direct_parent_asupersync\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-013\tfgit-*\tproduction\tallow_first_party\tarchitecture\tfirst-party\tworkspace_pinned\tmust_forbid_first_party_unsafe\tno_ffi\tactive\tabsent\tabsent\n",
            ),
        )
        .expect("write transitive-only dependency_policy.tsv");

        let mut refused = Report::new();
        check_manifests(&workspace.root, &mut refused);
        assert_error(
            &refused,
            "direct Cargo dependency `asupersync` in crates/fgit-runtime/Cargo.toml is governed only by transitive row `DEP-001` (`allow_transitive_admitted_runtime`)",
        );

        // Near-identical permitted twin: promote DEP-001 to `allow_direct_first_party`.
        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-001\tasupersync\tproduction\tallow_direct_first_party\tconcurrency\tdirect first-party admission; asupersync_0.4.9_transitive_direct_parent_asupersync\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-013\tfgit-*\tproduction\tallow_first_party\tarchitecture\tfirst-party\tworkspace_pinned\tmust_forbid_first_party_unsafe\tno_ffi\tactive\tabsent\tabsent\n",
            ),
        )
        .expect("write direct-admitted dependency_policy.tsv");

        let mut permitted = Report::new();
        check_manifests(&workspace.root, &mut permitted);
        assert!(
            permitted.errors.is_empty(),
            "direct-admitted dependency must pass check_manifests: {:?}",
            permitted.errors
        );
    }

    #[test]
    fn live_dependency_policy_has_no_shadowing_direct_transitive_edges_or_phantom_rows() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repository root");
        let mut report = Report::new();
        check_duplicate_active_dependency_patterns(root, &mut report);
        check_manifests(root, &mut report);
        check_dependency_policy_rationale_versions(root, &mut report);
        assert!(
            report.errors.is_empty(),
            "live repository dependency policy must pass with zero shadowing, transitive-only direct deps, or phantom rows: {:?}",
            report.errors
        );
        let policies =
            load_active_dependency_policies(root).expect("live active dependency policies load");
        assert!(
            !policies.is_empty(),
            "live active dependency policies must be non-empty"
        );
        let plane_rules = load_plane_only_runtime_rules(root, &mut report, true);
        assert!(
            report.errors.is_empty(),
            "live plane_only dependency policy rows must validate cleanly: {:?}",
            report.errors
        );
        assert!(
            plane_rules
                .iter()
                .any(|rule| rule.id == "DEP-266" && rule.crate_pattern == "cloudflare-workers"),
            "live registry must register DEP-266 cloudflare-workers as plane_only: {plane_rules:?}"
        );
        assert!(
            plane_rules
                .iter()
                .any(|rule| rule.id == "DEP-267" && rule.crate_pattern == "bun"),
            "live registry must register DEP-267 bun as plane_only: {plane_rules:?}"
        );
    }

    #[test]
    fn active_production_allow_by_audit_matching_zero_lock_packages_is_refused() {
        let workspace = fixture_workspace("admitted");
        let registries_dir = workspace.root.join("registries");
        fs::create_dir_all(&registries_dir).expect("create registries dir");

        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-004\tpure-rust-crypto\tproduction\tallow_by_audit\tcrypto\tphantom placeholder\texact\tledgered\tno_ffi\tactive\tnot_applicable\tnot_applicable\n",
            ),
        )
        .expect("write phantom allow_by_audit dependency_policy.tsv");

        let mut refused = Report::new();
        check_dependency_policy_rationale_versions(&workspace.root, &mut refused);
        assert_error(
            &refused,
            "active production allow row `DEP-004` (`pure-rust-crypto`) matches zero packages in Cargo.lock",
        );

        // Near-identical permitted twin: mark the phantom placeholder `specified`.
        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-004\tpure-rust-crypto\tproduction\tallow_by_audit\tcrypto\tphantom placeholder\texact\tledgered\tno_ffi\tspecified\tnot_applicable\tnot_applicable\n",
            ),
        )
        .expect("write specified dependency_policy.tsv");

        let mut permitted = Report::new();
        check_dependency_policy_rationale_versions(&workspace.root, &mut permitted);
        assert!(
            permitted.errors.is_empty(),
            "specified zero-match row must pass: {:?}",
            permitted.errors
        );
    }

    #[test]
    fn workflow_policy_refuses_rch_bypass_hosted_service_actions_and_hardcoded_rustup() {
        let workspace = empty_fixture_workspace("workflow-policy");
        let workflows = workspace.root.join(".github/workflows");
        fs::create_dir_all(&workflows).expect("create workflows dir");

        // Planted negative: violates all three new workflow rules simultaneously.
        fs::write(
            workflows.join("bad.yml"),
            concat!(
                "name: Bad local adapter\n",
                "on:\n",
                "  workflow_dispatch:\n",
                "jobs:\n",
                "  bad:\n",
                "    runs-on: ubuntu-latest\n",
                "    env:\n",
                "      RCH_CARGO_WRAPPER_BYPASS: '1'\n",
                "    steps:\n",
                "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n",
                "      - uses: actions/cache/restore@5a3ec84eff668545956fd18022155c47e93e2684\n",
                "      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02\n",
                "      - run: rustup toolchain install nightly-2026-08-31 --profile minimal\n",
                "      - run: ./scripts/verify.sh docs\n",
            ),
        )
        .expect("write bad workflow");

        let mut refused = Report::new();
        check_workflows(&workspace.root, &mut refused);
        assert_error(&refused, "prohibited RCH_CARGO_WRAPPER_BYPASS");
        assert_error(
            &refused,
            "prohibited hosted GitHub Actions service `actions/cache/restore@",
        );
        assert_error(
            &refused,
            "prohibited hosted GitHub Actions service `actions/upload-artifact@",
        );
        assert_error(&refused, "hardcodes `rustup toolchain install`");

        // Near-identical permitted twin: removes all three prohibited directives.
        fs::write(
            workflows.join("bad.yml"),
            concat!(
                "name: Clean local adapter\n",
                "on:\n",
                "  workflow_dispatch:\n",
                "jobs:\n",
                "  good:\n",
                "    runs-on: ubuntu-latest\n",
                "    steps:\n",
                "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n",
                "      - run: rustc -Vv\n",
                "      - run: ./scripts/verify.sh docs\n",
            ),
        )
        .expect("write clean workflow");

        let mut permitted = Report::new();
        check_workflows(&workspace.root, &mut permitted);
        assert!(
            permitted.errors.is_empty(),
            "clean local DSR/act adapter workflow must pass: {:?}",
            permitted.errors
        );
    }

    #[test]
    fn live_repository_workflows_satisfy_dsr_and_rch_policy() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repository root");
        let mut report = Report::new();
        check_workflows(root, &mut report);
        assert!(
            report.errors.is_empty(),
            "live repository .github/workflows and ops/dsr must pass check_workflows: {:?}",
            report.errors
        );
    }

    #[test]
    fn verification_lanes_coverage_enforces_bidirectional_verify_sh_parity() {
        let workspace = empty_fixture_workspace("verification-lanes-coverage");
        let scripts_dir = workspace.root.join("scripts");
        let registries_dir = workspace.root.join("registries");
        fs::create_dir_all(&scripts_dir).expect("create scripts dir");
        fs::create_dir_all(&registries_dir).expect("create registries dir");

        fs::write(
            scripts_dir.join("verify.sh"),
            concat!(
                "#!/usr/bin/env bash\n",
                "print_usage() {\n",
                "  printf 'usage: %s [--no-artifact] {docs|constitution|fast|e2e|operator|proof|full|release}\\n' \"$0\"\n",
                "}\n",
                "run_lane() {\n",
                "  case \"$1\" in\n",
                "    docs) run_docs ;;\n",
                "    constitution) run_constitution ;;\n",
                "    fast) run_fast ;;\n",
                "    e2e) run_e2e ;;\n",
                "    operator) run_operator ;;\n",
                "    proof) run_proof ;;\n",
                "    full) run_full ;;\n",
                "    release) run_release ;;\n",
                "    tier-a) exec tier_a ;;\n",
                "    lab-admission) exec lab_admission ;;\n",
                "    *) return 2 ;;\n",
                "  esac\n",
                "}\n",
            ),
        )
        .expect("write fixture verify.sh");

        // Planted negative: omits `e2e`, `proof`, and `lab-admission`, and adds an orphaned `ghost`.
        fs::write(
            registries_dir.join("verification_lanes.tsv"),
            concat!(
                "# franken-registry-v1\n",
                "id\tcommand\texecution\tartifacts\trelease_blocking\tstatus\n",
                "LANE-001\t./scripts/verify.sh docs\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-002\t./scripts/verify.sh constitution\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-003\t./scripts/verify.sh fast\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-004\t./scripts/verify.sh full\tlocal_dsr_native_matrix\treport\tyes\tspecified\n",
                "LANE-005\t./scripts/verify.sh release\tlocal_dsr_native_matrix\treport\tyes\tspecified\n",
                "LANE-006\t./scripts/verify.sh tier-a\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-007\t./scripts/verify.sh operator\tlocal_or_dsr_act\treport\tno\tactive\n",
                "LANE-008\t./scripts/verify.sh ghost\tlocal_or_dsr_act\treport\tno\tactive\n",
            ),
        )
        .expect("write incomplete verification_lanes.tsv");

        let mut refused = Report::new();
        check_verification_lanes_coverage(&workspace.root, &mut refused);
        assert_error(
            &refused,
            "registries/verification_lanes.tsv missing row for scripts/verify.sh lane `e2e`",
        );
        assert_error(
            &refused,
            "registries/verification_lanes.tsv missing row for scripts/verify.sh lane `proof`",
        );
        assert_error(
            &refused,
            "registries/verification_lanes.tsv missing row for scripts/verify.sh lane `lab-admission`",
        );
        assert_error(
            &refused,
            "registries/verification_lanes.tsv references unknown scripts/verify.sh lane `ghost`",
        );

        // Near-identical permitted twin: registers all required lanes and removes `ghost`.
        fs::write(
            registries_dir.join("verification_lanes.tsv"),
            concat!(
                "# franken-registry-v1\n",
                "id\tcommand\texecution\tartifacts\trelease_blocking\tstatus\n",
                "LANE-001\t./scripts/verify.sh docs\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-002\t./scripts/verify.sh constitution\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-003\t./scripts/verify.sh fast\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-004\t./scripts/verify.sh full\tlocal_dsr_native_matrix\treport\tyes\tspecified\n",
                "LANE-005\t./scripts/verify.sh release\tlocal_dsr_native_matrix\treport\tyes\tspecified\n",
                "LANE-006\t./scripts/verify.sh tier-a\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-007\t./scripts/verify.sh operator\tlocal_or_dsr_act\treport\tno\tactive\n",
                "LANE-008\t./scripts/verify.sh e2e\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-009\t./scripts/verify.sh proof\tlocal_or_dsr_act\treport\tyes\tactive\n",
                "LANE-010\t./scripts/verify.sh lab-admission\tlocal_or_dsr_act\treport\tno\tactive\n",
            ),
        )
        .expect("write complete verification_lanes.tsv");

        let mut permitted = Report::new();
        check_verification_lanes_coverage(&workspace.root, &mut permitted);
        assert!(
            permitted.errors.is_empty(),
            "complete verification_lanes.tsv must pass: {:?}",
            permitted.errors
        );
    }

    #[test]
    fn plane_only_runtime_references_in_manifest_and_build_script_are_refused_with_row_id_and_path()
    {
        let workspace = fixture_workspace("admitted");
        let registries_dir = workspace.root.join("registries");
        fs::create_dir_all(&registries_dir).expect("create registries dir");
        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-001\tasupersync\tproduction\tallow_direct_first_party\tconcurrency\tasupersync_0.4.9_transitive_direct_parent_asupersync\tresolved_none\tledgered\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-013\tfgit-*\tproduction\tallow_first_party\tarchitecture\tfirst-party\tworkspace_pinned\tmust_forbid_first_party_unsafe\tno_ffi\tactive\tabsent\tabsent\n",
                "DEP-266\tcloudflare-workers\tplane_only\texternal_tool\tproduct-plane\towner ruling frankengit-epic-zy8q.1\tnot_linked_outside_fg\tnot_in_binary_outside_rust_universe\texternal_plane_runtime_no_rust_ffi_or_linkage\tactive\tnot_applicable\tnot_applicable\n",
                "DEP-267\tbun\tplane_only\texternal_tool\tproduct-plane\towner ruling frankengit-epic-zy8q.1\tnot_linked_outside_fg\tnot_in_binary_outside_rust_universe\texternal_plane_runtime_no_rust_ffi_or_linkage\tactive\tnot_applicable\tnot_applicable\n",
            ),
        )
        .expect("write plane_only dependency_policy.tsv");

        let manifest_path = workspace.root.join("crates/fgit-runtime/Cargo.toml");
        let original_manifest = fs::read_to_string(&manifest_path).expect("read fixture manifest");

        // Planted negative 1: first-party manifest depends on plane-only runtimes.
        fs::write(
            &manifest_path,
            format!("{original_manifest}\ncloudflare-workers = \"0.1\"\nbun = \"0.1\"\n"),
        )
        .expect("write plane-dependent manifest");
        let mut refused_deps = Report::new();
        check_manifests(&workspace.root, &mut refused_deps);
        assert_error(
            &refused_deps,
            "first-party manifest crates/fgit-runtime/Cargo.toml depends on plane-only runtime `cloudflare-workers` governed by `DEP-266` (`cloudflare-workers`)",
        );
        assert_error(
            &refused_deps,
            "first-party manifest crates/fgit-runtime/Cargo.toml depends on plane-only runtime `bun` governed by `DEP-267` (`bun`)",
        );

        // Planted negative 1b: Cloudflare's official crates.io SDK crates
        // (`worker`, `worker-build`) are also refused under `DEP-266`, while a
        // multiline TOML string containing `# wrangler` is NOT treated as a
        // comment.
        fs::write(
            &manifest_path,
            format!("{original_manifest}\nworker = \"0.4\"\nworker-build = \"0.1\"\n"),
        )
        .expect("write cloudflare worker sdk manifest");
        let mut refused_worker_sdk = Report::new();
        check_manifests(&workspace.root, &mut refused_worker_sdk);
        assert_error(
            &refused_worker_sdk,
            "first-party manifest crates/fgit-runtime/Cargo.toml depends on plane-only runtime `worker` governed by `DEP-266` (`cloudflare-workers`)",
        );
        assert_error(
            &refused_worker_sdk,
            "first-party manifest crates/fgit-runtime/Cargo.toml depends on plane-only runtime `worker-build` governed by `DEP-266` (`cloudflare-workers`)",
        );

        // Planted negative 2: non-dependency manifest metadata names a plane tool (`wrangler`)
        // including inside a multiline TOML string after `#`.
        fs::write(
            &manifest_path,
            format!(
                "{original_manifest}\n[package.metadata.plane]\ncli = \"\"\"\n# wrangler\n\"\"\"\n"
            ),
        )
        .expect("write wrangler metadata manifest");
        let mut refused_meta = Report::new();
        check_manifests(&workspace.root, &mut refused_meta);
        assert_error(
            &refused_meta,
            "first-party manifest crates/fgit-runtime/Cargo.toml references plane-only runtime `wrangler` governed by `DEP-266` (`cloudflare-workers`)",
        );

        // Near-identical permitted twin: removes plane references while keeping
        // benign words (`bundle`, `worker` in metadata description) and a
        // comment explaining the boundary.
        fs::write(
            &manifest_path,
            format!("{original_manifest}\n# bun and cloudflare-workers remain outside fg\n[package.metadata.bundle]\nkind = \"pack worker\"\n"),
        )
        .expect("write permitted manifest");
        let mut permitted_manifest = Report::new();
        check_manifests(&workspace.root, &mut permitted_manifest);
        assert!(
            permitted_manifest.errors.is_empty(),
            "permitted twin manifest must pass check_manifests: {:?}",
            permitted_manifest.errors
        );

        // Planted negative 3: first-party build.rs invokes plane-only runtimes.
        let build_script_path = workspace.root.join("crates/fgit-runtime/build.rs");
        fs::write(
            &build_script_path,
            "fn main() {\n    let _ = std::process::Command::new(\"bun\");\n    let _ = std::process::Command::new(\"workerd\");\n}\n",
        )
        .expect("write plane-invoking build.rs");
        let mut refused_build = Report::new();
        check_rust_sources(&workspace.root, &mut refused_build);
        assert_error(
            &refused_build,
            "first-party build script crates/fgit-runtime/build.rs references plane-only runtime `workerd` governed by `DEP-266` (`cloudflare-workers`)",
        );
        assert_error(
            &refused_build,
            "first-party build script crates/fgit-runtime/build.rs references plane-only runtime `bun` governed by `DEP-267` (`bun`)",
        );

        // Near-identical permitted twin for build-script scanning: benign identifier
        // (`bundle`) and comments produce zero plane-only runtime errors, and
        // removing build.rs passes check_rust_sources cleanly.
        let plane_rules = load_plane_only_runtime_rules(&workspace.root, &mut Report::new(), true);
        let mut permitted_build_scan = Report::new();
        check_plane_only_build_script(
            "crates/fgit-runtime/build.rs",
            "// bun and cloudflare-workers stay in the product plane\nfn main() { let _bundle = \"pack\"; }\n",
            &plane_rules,
            &mut permitted_build_scan,
        );
        assert!(
            permitted_build_scan.errors.is_empty(),
            "permitted build-script twin must emit zero plane-only errors: {:?}",
            permitted_build_scan.errors
        );
        fs::remove_file(&build_script_path).expect("remove fixture build.rs");
        let mut permitted_sources = Report::new();
        check_rust_sources(&workspace.root, &mut permitted_sources);
        assert!(
            permitted_sources.errors.is_empty(),
            "permitted workspace without build.rs must pass check_rust_sources: {:?}",
            permitted_sources.errors
        );

        // Planted negative 4: promoting a plane_only row to `allow` must fail closed.
        fs::write(
            registries_dir.join("dependency_policy.tsv"),
            concat!(
                "# franken-registry-v2\n",
                "id\tcrate_pattern\tscope\tdecision\towner\trationale\tfeature_policy\tunsafe_policy\tffi_policy\tstatus\tbuild_script\tproc_macro\n",
                "DEP-267\tbun\tplane_only\tallow\tproduct-plane\tinvalid allow\tnot_linked_outside_fg\tnot_in_binary_outside_rust_universe\texternal_plane_runtime_no_rust_ffi_or_linkage\tactive\tnot_applicable\tnot_applicable\n",
            ),
        )
        .expect("write invalid plane_only allow row");
        let mut refused_policy = Report::new();
        let _ = load_plane_only_runtime_rules(&workspace.root, &mut refused_policy, true);
        assert_error(
            &refused_policy,
            "plane_only row `DEP-267` (`bun`) must use decision `external_tool`, observed `allow`",
        );
    }

    #[test]
    fn live_repository_verification_lanes_cover_verify_sh() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repository root");
        let mut report = Report::new();
        check_verification_lanes_coverage(root, &mut report);
        assert!(
            report.errors.is_empty(),
            "live repository scripts/verify.sh and registries/verification_lanes.tsv must stay aligned: {:?}",
            report.errors
        );
    }

    #[test]
    fn release_profiles_validation_checks_dispositions_non_claims_and_manifest_parity() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repository root");
        let mut live_report = Report::new();
        check_release_profiles(root, &mut live_report);
        assert!(
            live_report.errors.is_empty(),
            "live repository release_profiles.tsv must match docs and single-node manifest: {:?}",
            live_report.errors
        );

        let workspace = empty_fixture_workspace("release-profiles");
        fs::create_dir_all(workspace.root.join("registries")).expect("create registries");
        fs::create_dir_all(workspace.root.join("docs")).expect("create docs");
        fs::create_dir_all(workspace.root.join("scripts/e2e/manifests")).expect("create manifests");
        fs::write(
            workspace.root.join("docs/SINGLE_NODE_RELEASE_PROFILE.md"),
            "Excluded: frankengit-excl — Excluded feature non-claim.\n",
        )
        .expect("write doc");
        fs::write(
            workspace
                .root
                .join("scripts/e2e/manifests/single-node.tsv"),
            "suites-a-one\tfrankengit-kept\tg0\tscripts/e2e/suites/a/one.sh\tany\trequired\tmechanism\tpass\n",
        )
        .expect("write manifest");

        // Clean twin passes.
        fs::write(
            workspace.root.join("registries/release_profiles.tsv"),
            concat!(
                "# franken-registry-v1\n",
                "profile\towner_bead\tdisposition\tnon_claim\n",
                "single-node\tfrankengit-excl\texcluded\tExcluded feature non-claim.\n",
                "single-node\tfrankengit-kept\tkept\t-\n",
            ),
        )
        .expect("write clean release_profiles");
        let mut clean = Report::new();
        check_release_profiles(&workspace.root, &mut clean);
        assert!(
            clean.errors.is_empty(),
            "clean twin errors: {:?}",
            clean.errors
        );

        // Planted negatives: bad disposition + excluded missing non-claim + doc omission + manifest mismatch.
        fs::write(
            workspace.root.join("registries/release_profiles.tsv"),
            concat!(
                "# franken-registry-v1\n",
                "profile\towner_bead\tdisposition\tnon_claim\n",
                "single-node\tfrankengit-bad\twaived\t-\n",
                "single-node\tfrankengit-excl\texcluded\t-\n",
                "single-node\tfrankengit-missing-doc\texcluded\tUndocumented non-claim.\n",
                "single-node\tfrankengit-kept-extra\tkept\t-\n",
            ),
        )
        .expect("write defective release_profiles");
        let mut defective = Report::new();
        check_release_profiles(&workspace.root, &mut defective);
        assert_error(&defective, "invalid release profile disposition `waived`");
        assert_error(
            &defective,
            "excluded owner `frankengit-excl` must state an explicit non_claim",
        );
        assert_error(
            &defective,
            "omits excluded single-node owner `frankengit-missing-doc`",
        );
        assert_error(
            &defective,
            "missing required suite row for kept owner `frankengit-kept-extra`",
        );
        assert_error(
            &defective,
            "declares required owner `frankengit-kept` not listed as `kept`",
        );
    }

    #[test]
    fn performance_targets_validation_checks_claim_class_oracle_suite_and_writer_binding() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repository root");
        let mut live_report = Report::new();
        check_performance_targets(root, &mut live_report);
        assert!(
            live_report.errors.is_empty(),
            "live repository registries/performance_targets.tsv must validate cleanly: {:?}",
            live_report.errors
        );

        let workspace = empty_fixture_workspace("perf-targets");
        fs::create_dir_all(workspace.root.join("registries")).expect("create registries");
        fs::create_dir_all(workspace.root.join("scripts/e2e/suites/benchmark"))
            .expect("create benchmark dir");
        fs::write(
            workspace
                .root
                .join("scripts/e2e/suites/benchmark/perf_targets.sh"),
            "#!/usr/bin/env bash\nfge_kind benchmark\n",
        )
        .expect("write benchmark suite");
        fs::write(
            workspace
                .root
                .join("scripts/e2e/suites/benchmark/not_benchmark.sh"),
            "#!/usr/bin/env bash\nfge_kind e2e-binary\n",
        )
        .expect("write non-benchmark suite");

        // Clean permitted twin passes.
        fs::write(
            workspace.root.join("registries/performance_targets.tsv"),
            concat!(
                "# franken-registry-v1\n",
                "id\tmetric\tworkload\tcorpus\tobject_format\thardware_class\thot_cold_state\tpercentile\tthreshold\tclaim_class\tequivalence_oracle\towner_bead\towning_suite\tstatus\n",
                "PERF-001\tconcurrent_writer_throughput\t4_writers\tcorpus_sha1\tsha1\tlinux_x86_64\twarm\tp99\t>= 12 pushes/min\tCLAIM-006\tfg fsck parity\tfrankengit-root-doctrine-x2mv.4.9\tscripts/e2e/suites/benchmark/perf_targets.sh\tspecified\n",
                "PERF-002\tpush_latency_sha256\t1_writer\tcorpus_sha256\tsha256\tlinux_x86_64\tcold\tp99\t<= 2500 ms\tCLAIM-006\tfg fsck parity\tfrankengit-root-doctrine-x2mv.4.63\tscripts/e2e/suites/benchmark/perf_targets.sh\tspecified\n",
            ),
        )
        .expect("write clean performance_targets");
        let mut clean = Report::new();
        check_performance_targets(&workspace.root, &mut clean);
        assert!(
            clean.errors.is_empty(),
            "clean twin errors: {:?}",
            clean.errors
        );

        // Planted negatives: inflated CLAIM-001, missing oracle, non-benchmark suite, missing x2mv.4.9 binding & sha256.
        fs::write(
            workspace.root.join("registries/performance_targets.tsv"),
            concat!(
                "# franken-registry-v1\n",
                "id\tmetric\tworkload\tcorpus\tobject_format\thardware_class\thot_cold_state\tpercentile\tthreshold\tclaim_class\tequivalence_oracle\towner_bead\towning_suite\tstatus\n",
                "BAD-1\tclone_latency\tclone\tcorpus_sha1\tsha1\tlinux_x86_64\tambient\tp90\tfast\tCLAIM-001\tnone\tfrankengit-root-doctrine-x2mv.4.63\tscripts/e2e/suites/benchmark/not_benchmark.sh\tspecified\n",
            ),
        )
        .expect("write defective performance_targets");
        let mut defective = Report::new();
        check_performance_targets(&workspace.root, &mut defective);
        assert_error(&defective, "must use `PERF-NNN` identifier");
        assert_error(&defective, "has invalid hot_cold_state `ambient`");
        assert_error(&defective, "has invalid percentile `p90`");
        assert_error(&defective, "must state an explicit bound");
        assert_error(&defective, "uses forbidden claim_class `CLAIM-001`");
        assert_error(&defective, "must declare a concrete equivalence_oracle");
        assert_error(&defective, "must declare `fge_kind benchmark`");
        assert_error(&defective, "must cover both sha1 and sha256");
        assert_error(
            &defective,
            "must bind a writer_throughput row to owner_bead `frankengit-root-doctrine-x2mv.4.9`",
        );
    }

    #[test]
    fn rch_worker_tmpdir_filter_skips_only_active_tmpdir_and_audits_committed_trees() {
        let workspace = fixture_workspace("admitted");
        let root_rch_tmp = workspace.root.join(".rch-tmp");
        let nested_rch_tmp = workspace.root.join("crates").join(".rch-tmp");
        fs::create_dir_all(&root_rch_tmp).expect("create root .rch-tmp");
        fs::create_dir_all(&nested_rch_tmp).expect("create nested .rch-tmp");

        assert!(is_matching_rch_tmpdir(&root_rch_tmp, &root_rch_tmp));
        assert!(!is_matching_rch_tmpdir(&nested_rch_tmp, &root_rch_tmp));
        assert!(!is_matching_rch_tmpdir(
            &root_rch_tmp,
            Path::new("/tmp/not-rch-tmp")
        ));

        // A planted `.rch-tmp/Cargo.toml` that is NOT the active worker TMPDIR
        // must still be collected and audited (no blind `.rch-tmp` carve-out).
        let planted_manifest = root_rch_tmp.join("Cargo.toml");
        fs::write(&planted_manifest, "[package]\nname = \"sneaky\"\n")
            .expect("write planted manifest");
        let mut collected = Vec::new();
        collect_files(&workspace.root, &mut collected);
        assert!(
            collected.contains(&planted_manifest),
            "non-active .rch-tmp manifest must remain visible to collect_files"
        );
    }

    #[test]
    fn degradation_modes_completeness_and_over_permissive_negative_controls() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repository root");
        let mut live_report = Report::new();
        check_degradation_modes(root, &mut live_report);
        assert!(
            live_report.errors.is_empty(),
            "live registries/degradation_modes.tsv must validate cleanly: {:?}",
            live_report.errors
        );

        let workspace = empty_fixture_workspace("degradation-modes");
        fs::create_dir_all(workspace.root.join("registries")).expect("create registries");
        fs::create_dir_all(workspace.root.join("scripts/e2e/suites/policy"))
            .expect("create suites/policy");
        fs::write(
            workspace.root.join("ARCHITECTURE.md"),
            fs::read_to_string(root.join("ARCHITECTURE.md")).expect("read ARCHITECTURE.md"),
        )
        .expect("write ARCHITECTURE.md");
        fs::write(
            workspace
                .root
                .join("scripts/e2e/suites/policy/degradation_matrix.sh"),
            "#!/usr/bin/env bash\nfge_kind e2e-binary\n",
        )
        .expect("write fixture suite");

        let clean_rows = NORMATIVE_DEGRADATION_ROWS
            .iter()
            .enumerate()
            .map(|(idx, (class, arch, allowed, forbidden))| {
                format!(
                    "DEG-{:03}\t{class}\t{arch}\t{allowed}\t{forbidden}\tembedded,hosted\tsubsystem\tfrankengit-fg088\tscripts/e2e/suites/policy/degradation_matrix.sh\tactive",
                    idx + 1
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let clean_tsv = format!(
            "# franken-registry-v1\nid\tfailure_class\tarchitecture_failure\tallowed_service_mode\tforbidden_behavior\tprofiles\towning_subsystem\towning_bead\towning_suite\tstatus\n{clean_rows}\n"
        );
        fs::write(
            workspace.root.join("registries/degradation_modes.tsv"),
            &clean_tsv,
        )
        .expect("write clean degradation_modes.tsv");
        let mut clean_report = Report::new();
        check_degradation_modes(&workspace.root, &mut clean_report);
        assert!(
            clean_report.errors.is_empty(),
            "clean 12-row degradation matrix must pass: {:?}",
            clean_report.errors
        );

        // Planted negative 1: seeded over-permissive rule (canonical_mutation allowed under authority_unavailable).
        let over_permissive = clean_tsv.replace(
            "verified_snapshot_or_bounded_stale_reads",
            "canonical_mutation",
        );
        fs::write(
            workspace.root.join("registries/degradation_modes.tsv"),
            &over_permissive,
        )
        .expect("write over-permissive matrix");
        let mut over_report = Report::new();
        check_degradation_modes(&workspace.root, &mut over_report);
        assert_error(
            &over_report,
            "over-permissive or invalid allowed_service_mode `canonical_mutation`",
        );

        // Planted negative 2: hosted-only row omitting embedded + missing suite + missing row DEG-012.
        let defective = clean_tsv
            .lines()
            .filter(|line| !line.starts_with("DEG-012\t"))
            .map(|line| {
                if line.starts_with("DEG-001\t") {
                    line.replace("\tembedded,hosted\t", "\thosted\t").replace(
                        "scripts/e2e/suites/policy/degradation_matrix.sh",
                        "scripts/e2e/suites/policy/does_not_exist.sh",
                    )
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(
            workspace.root.join("registries/degradation_modes.tsv"),
            format!("{defective}\n"),
        )
        .expect("write defective matrix");
        let mut def_report = Report::new();
        check_degradation_modes(&workspace.root, &mut def_report);
        assert_error(&def_report, "omits required deployment profile `embedded`");
        assert_error(
            &def_report,
            "references non-existent owning suite `scripts/e2e/suites/policy/does_not_exist.sh`",
        );
        assert_error(
            &def_report,
            "ARCHITECTURE.md §20 failure `Higher acknowledged root unresolved` has no mapped row",
        );

        // Planted negative 3: Rust owning_suite pointing to a 0-test production .rs file fails closed.
        fs::create_dir_all(workspace.root.join("crates/fgit-sample/src"))
            .expect("create sample src");
        fs::write(
            workspace.root.join("crates/fgit-sample/src/no_tests.rs"),
            "// #[test] inside comment does not count\npub fn helper() -> u64 { 1 }\n",
        )
        .expect("write 0-test rs");
        fs::write(
            workspace.root.join("crates/fgit-sample/src/has_test.rs"),
            "#[test]\nfn real_degradation_test() {}\n",
        )
        .expect("write test-bearing rs");
        let zero_test_tsv = clean_tsv.replace(
            "scripts/e2e/suites/policy/degradation_matrix.sh",
            "crates/fgit-sample/src/no_tests.rs",
        );
        fs::write(
            workspace.root.join("registries/degradation_modes.tsv"),
            &zero_test_tsv,
        )
        .expect("write zero-test degradation_modes.tsv");
        let mut zero_report = Report::new();
        check_degradation_modes(&workspace.root, &mut zero_report);
        assert_error(&zero_report, "DEGRADATION_RS_ZERO_TESTS");

        let real_test_tsv = clean_tsv.replace(
            "scripts/e2e/suites/policy/degradation_matrix.sh",
            "crates/fgit-sample/src/has_test.rs",
        );
        fs::write(
            workspace.root.join("registries/degradation_modes.tsv"),
            &real_test_tsv,
        )
        .expect("write test-bearing degradation_modes.tsv");
        let mut real_report = Report::new();
        check_degradation_modes(&workspace.root, &mut real_report);
        assert!(
            real_report.errors.is_empty(),
            "test-bearing .rs degradation suite must pass: {:?}",
            real_report.errors
        );
    }

    #[test]
    fn compatibility_ledger_parity_and_planted_negative_controls() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repository root");
        let mut live_report = Report::new();
        check_compatibility_ledger(root, &mut live_report);
        assert!(
            live_report.errors.is_empty(),
            "live registries/compatibility_ledger.tsv must match docs/GIT_COMPATIBILITY_MATRIX.md: {:?}",
            live_report.errors
        );

        let workspace = empty_fixture_workspace("compatibility-ledger");
        fs::create_dir_all(workspace.root.join("docs")).expect("create docs");
        fs::create_dir_all(workspace.root.join("registries")).expect("create registries");
        fs::create_dir_all(workspace.root.join("scripts/e2e/suites/transport"))
            .expect("create suites");
        fs::write(
            workspace
                .root
                .join("scripts/e2e/suites/transport/smart_http_smoke.sh"),
            "#!/usr/bin/env bash\nfge_kind e2e-binary\n",
        )
        .expect("write fixture suite");
        #[cfg(unix)]
        let producer = workspace
            .root
            .join("scripts/e2e/suites/transport/smart_http_smoke.sh");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&producer, fs::Permissions::from_mode(0o755))
                .expect("make fixture producer executable");
        }
        fs::write(
            workspace.root.join("docs/GIT_COMPATIBILITY_MATRIX.md"),
            "## Git transport, object, and repository semantics\n\n\
             | Surface | V1 target | Required semantics / oracle |\n\
             |---|---:|---|\n\
             | Smart HTTP `git-upload-pack` | required-v1 | upload |\n\
             | Signed push certificates | planned | certs |\n\n\
             ## Native ATP-Git transport\n\n\
             | Surface | Status | Boundary |\n\
             |---|---:|---|\n\
             | Ordinary Git fallback | required-v1 subset | fallback |\n\n\
             ## Forge and ecosystem surfaces\n\n\
             | Surface | V1 target | Required semantics / oracle |\n\
             |---|---:|---|\n\
             | Pages / arbitrary site hosting | explicitly-out-of-scope-v1 | out |\n",
        )
        .expect("write fixture matrix");
        let clean_tsv = "# franken-registry-v1\n\
            id\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus\n\
            GCM-001\tgit_semantics\tSmart HTTP `git-upload-pack`\trequired-v1\tupload\tsingle-node,v1-full\tscripts/e2e/suites/transport/smart_http_smoke.sh\te2e_ndjson\tnone\tfg090\tactive\n\
            GCM-002\tgit_semantics\tSigned push certificates\tplanned\tplanned_other\tnone\tnone\tnone\tnone\tfg098\tactive\n\
            GCM-003\tatp_git\tOrdinary Git fallback\trequired-v1 subset\tatp\tv1-full\tscripts/e2e/suites/transport/smart_http_smoke.sh\te2e_ndjson\tnone\tfg088\tactive\n\
            GCM-004\tforge_ecosystem\tPages / arbitrary site hosting\texplicitly-out-of-scope-v1\tout_of_scope\tnone\tnone\tnone\tnone\tfg090\tactive\n";
        fs::write(
            workspace.root.join("registries/compatibility_ledger.tsv"),
            clean_tsv,
        )
        .expect("write clean compatibility_ledger.tsv");
        let mut clean_report = Report::new();
        check_compatibility_ledger(&workspace.root, &mut clean_report);
        assert!(
            clean_report.errors.is_empty(),
            "clean fixture compatibility ledger must pass: {:?}",
            clean_report.errors
        );

        let registry = workspace.root.join("registries/compatibility_ledger.tsv");
        let suite = "scripts/e2e/suites/transport/smart_http_smoke.sh";
        // Removing both fields used to evade the binding-only check. A qualified
        // target with just one release profile still needs an executable producer.
        let unbound = clean_tsv.replace(&format!("\t{suite}\te2e_ndjson\t"), "\tnone\tnone\t");
        fs::write(&registry, &unbound).unwrap();
        let mut report = Report::new();
        check_compatibility_ledger(&workspace.root, &mut report);
        for id in ["GCM-001", "GCM-003"] {
            assert!(
                report.errors.iter().any(|error| {
                    error.contains(id) && error.contains("requires a producer suite")
                }),
                "missing producer diagnostic for {id}: {:?}",
                report.errors
            );
        }
        let outside_profiles = unbound
            .replace("\tsingle-node,v1-full\t", "\tnone\t")
            .replace("\tv1-full\t", "\tnone\t");
        fs::write(&registry, outside_profiles).unwrap();
        let mut report = Report::new();
        check_compatibility_ledger(&workspace.root, &mut report);
        assert!(report.errors.is_empty(), "{:?}", report.errors);

        for (bad, expected) in [
            ("none", "declares executable evidence without a producer"),
            (
                "scripts/e2e/suites/transport/missing.sh",
                "non-existent producer suite",
            ),
            (
                "scripts/e2e/suites/../transport/smart_http_smoke.sh",
                "invalid producer suite",
            ),
            (
                "scripts/e2e/suites/transport/smart_http_smoke.sh;",
                "invalid producer suite",
            ),
        ] {
            fs::write(&registry, clean_tsv.replacen(suite, bad, 1)).unwrap();
            let mut report = Report::new();
            check_compatibility_ledger(&workspace.root, &mut report);
            assert_error(&report, expected);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(&registry, clean_tsv).unwrap();
            fs::set_permissions(&producer, fs::Permissions::from_mode(0o644)).unwrap();
            let mut report = Report::new();
            check_compatibility_ledger(&workspace.root, &mut report);
            assert_error(&report, "non-executable producer suite");
            fs::set_permissions(&producer, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Planted negative: drop GCM-004, add orphan GCM-099, promote planned GCM-002 to single-node, reference missing suite.
        let defective = clean_tsv
            .lines()
            .filter(|line| !line.starts_with("GCM-004\t"))
            .map(|line| {
                if line.starts_with("GCM-002\t") {
                    line.replacen("\tnone\tnone\t", "\tsingle-node\tscripts/e2e/suites/transport/missing.sh\t", 1)
                } else {
                    line.to_owned()
                }
            })
            .chain(std::iter::once(
                "GCM-099\tforge_ecosystem\tGhost Surface\tplanned\tforge\tnone\tnone\tnone\tnone\tfg090\tactive".to_owned(),
            ))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(
            workspace.root.join("registries/compatibility_ledger.tsv"),
            format!("{defective}\n"),
        )
        .expect("write defective compatibility_ledger.tsv");
        let mut def_report = Report::new();
        check_compatibility_ledger(&workspace.root, &mut def_report);
        assert_error(&def_report, "orphan compatibility ledger row `GCM-099`");
        assert_error(
            &def_report,
            "has non-v1 target `planned` but claims release_profiles `single-node`",
        );
        assert_error(
            &def_report,
            "references non-existent producer suite `scripts/e2e/suites/transport/missing.sh`",
        );
        assert_error(
            &def_report,
            "docs/GIT_COMPATIBILITY_MATRIX.md row `forge_ecosystem` / `Pages / arbitrary site hosting` has no entry",
        );
    }

    #[test]
    fn adr0010_standing_policy_check_passes_reconciled_and_refuses_branch_mandate() {
        let workspace = empty_fixture_workspace("adr0010-standing-policy");
        let docs_dir = workspace.root.join("docs");
        fs::create_dir_all(&docs_dir).expect("create docs dir");
        let adr_path = docs_dir.join("ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md");

        fs::write(
            &adr_path,
            "# ADR-0010\nZero-branch isolated qualification via RUSTUP_TOOLCHAIN obeys AGENTS.md Standing Policy and preserves canonical-byte determinism.\n",
        )
        .expect("write clean ADR-0010");
        let mut clean = Report::new();
        check_adr0010_standing_policy(&workspace.root, &mut clean);
        assert!(
            clean.errors.is_empty(),
            "clean ADR-0010 failed: {:?}",
            clean.errors
        );

        fs::write(
            &adr_path,
            "# ADR-0010\nThe candidate is evaluated in a branch, never on the default branch.\n",
        )
        .expect("write contradicted ADR-0010");
        let mut bad = Report::new();
        check_adr0010_standing_policy(&workspace.root, &mut bad);
        assert_error(
            &bad,
            "forbidden branch/worktree phrase `evaluated in a branch`",
        );
        assert_error(&bad, "lacks required reconciliation marker `zero-branch`");
    }

    #[test]
    fn production_hardcoded_nightly_pin_check_passes_clean_and_refuses_planted_literal() {
        let workspace = empty_fixture_workspace("prod-nightly-pin");
        let src_dir = workspace.root.join("crates/fgit-sample/src");
        fs::create_dir_all(&src_dir).expect("create sample crate src");

        // Clean production code + dated nightly only inside #[cfg(test)] passes.
        fs::write(
            src_dir.join("lib.rs"),
            "pub const PIN: &str = \"unpinned\";\n#[cfg(test)]\nmod tests {\n    const SAMPLE: &str = \"nightly-2026-08-31\";\n}\n",
        )
        .expect("write clean lib.rs");
        let mut clean = Report::new();
        check_no_hardcoded_production_nightly_pins(&workspace.root, &mut clean);
        assert!(
            clean.errors.is_empty(),
            "clean crate failed: {:?}",
            clean.errors
        );

        // Planted dated nightly in production code fails closed.
        fs::write(
            src_dir.join("bad.rs"),
            "pub const HARDCODED: &str = \"nightly-2026-08-31\";\n",
        )
        .expect("write bad.rs");
        let mut bad = Report::new();
        check_no_hardcoded_production_nightly_pins(&workspace.root, &mut bad);
        assert_error(
            &bad,
            "crates/fgit-sample/src/bad.rs:1 hardcodes a dated nightly toolchain literal in production code",
        );
    }

    #[test]
    fn zero_unsafe_policy_refuses_planted_unsafe_tokens_and_permits_zero_twin() {
        let bad_row = UnsafeLedgerRow {
            name: "fgit-sample".to_owned(),
            version: "0.0.1".to_owned(),
            source: "workspace".to_owned(),
            checksum: "not_applicable".to_owned(),
            rust_files: 1,
            unsafe_tokens: 1,
            build_script: false,
            proc_macro: false,
            expected_policy: "must_forbid_first_party_unsafe".to_owned(),
            registry_policy: "must_forbid_first_party_unsafe".to_owned(),
        };
        let mut bad_report = Report::new();
        report_unsafe_ledger_policy_mismatches(&[bad_row.clone()], &mut bad_report);
        assert_error(&bad_report, "UNSAFE_TOKEN_EMERGENCE");

        let mut forbid_alias = bad_row.clone();
        forbid_alias.expected_policy = "forbid_or_zero_unsafe".to_owned();
        forbid_alias.registry_policy = "forbid_or_zero_unsafe".to_owned();
        let mut alias_report = Report::new();
        report_unsafe_ledger_policy_mismatches(&[forbid_alias], &mut alias_report);
        assert_error(&alias_report, "UNSAFE_TOKEN_EMERGENCE");

        let mut clean_row = bad_row;
        clean_row.unsafe_tokens = 0;
        let mut clean_report = Report::new();
        report_unsafe_ledger_policy_mismatches(&[clean_row], &mut clean_report);
        assert!(clean_report.errors.is_empty(), "{:?}", clean_report.errors);
    }

    #[test]
    fn constellation_recomputes_transitive_unsafe_digest_and_catches_drift() {
        let workspace = empty_fixture_workspace("constellation-unsafe-digest");
        let crate_dir = workspace.root.join("vendor/asupersync-0.5.0");
        fs::create_dir_all(crate_dir.join("src")).expect("create vendor src");
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"asupersync\"\nversion = \"0.5.0\"\n",
        )
        .expect("write vendor manifest");
        fs::write(
            crate_dir.join("src/lib.rs"),
            "pub fn pure_fn() -> u64 { 1 }\n",
        )
        .expect("write clean vendor src");

        let package = LockPackage {
            name: "asupersync".to_owned(),
            version: "0.5.0".to_owned(),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
            checksum: Some("a".repeat(64)),
            dependencies: Vec::new(),
        };
        let mut metadata = MetadataSnapshot::default();
        metadata.feature_closures.insert(
            ("asupersync".to_owned(), "0.5.0".to_owned()),
            BTreeSet::new(),
        );
        metadata.package_sources.insert(
            ("asupersync".to_owned(), "0.5.0".to_owned()),
            PackageSource {
                manifest_path: crate_dir.join("Cargo.toml"),
                license: "MIT".to_owned(),
                license_file: None,
            },
        );
        let good_digest =
            transitive_unsafe_digest(&package, std::slice::from_ref(&package), &metadata)
                .expect("compute baseline digest");
        let entry = ConstellationEntry {
            package: "asupersync".to_owned(),
            source: "registry+https://github.com/rust-lang/crates.io-index".to_owned(),
            version: "0.5.0".to_owned(),
            revision: "not_applicable".to_owned(),
            checksum: "a".repeat(64),
            features: BTreeSet::new(),
            default_features: "disabled".to_owned(),
            public_contract_fingerprint: "b".repeat(64),
            target_support: "all-cargo-lock-targets".to_owned(),
            license: "MIT".to_owned(),
            build_scripts: "disabled".to_owned(),
            proc_macros: "disabled".to_owned(),
            transitive_unsafe_digest: good_digest,
            evidence_class: "admitted".to_owned(),
            removal_update_path: "docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md".to_owned(),
        };

        let mut clean = Report::new();
        check_constellation_entry(
            &entry,
            &package,
            std::slice::from_ref(&package),
            &[],
            &metadata,
            &mut clean,
        );
        assert!(clean.errors.is_empty(), "{:?}", clean.errors);

        // Plant an undeclared unsafe block in the transitive crate source.
        fs::write(
            crate_dir.join("src/lib.rs"),
            format!(
                "pub fn emergent() -> u64 {{ {} {{ 1 }} }}\n",
                concat!("uns", "afe")
            ),
        )
        .expect("write drifted vendor src");
        let mut drifted = Report::new();
        check_constellation_entry(
            &entry,
            &package,
            std::slice::from_ref(&package),
            &[],
            &metadata,
            &mut drifted,
        );
        assert_error(&drifted, "UNSAFE_DIGEST_DRIFT");
    }

    #[test]
    fn widened_ffi_and_vcs_subprocess_scans_catch_evasion_and_permit_clean_twins() {
        let ffi_samples = [
            format!("{} \"C-unwind\" fn f();", "extern"),
            format!("{} \"system\" fn f();", "extern"),
            format!("{} \"cdecl\" fn f();", "extern"),
            format!("{}name = \"z\")]\nfn f();", concat!("#[", "link(")),
        ];
        for sample in ffi_samples {
            assert!(
                find_forbidden_ffi_construct(&sample).is_some(),
                "expected FFI refusal for `{sample}`"
            );
        }
        // Comments and string literals mentioning FFI do not false-positive.
        let clean_ffi = format!(
            "// {} \"C-unwind\" and {}name = \"z\")] are forbidden\npub const MSG: &str = \"{}\";",
            "extern",
            concat!("#[", "link("),
            concat!("#[", "link(name = \"z\")]")
        );
        assert_eq!(find_forbidden_ffi_construct(&clean_ffi), None);

        let vcs_samples = [
            "let _ = Command::new ( \"git.exe\" );",
            "let _ = std::process::Command::new(\"/usr/bin/git\");",
            "let _ = Command::new(\"hg\");",
            "let _ = Command::new(\"jj\");",
            "let _ = Command::new(\"svn\");",
            "let _ = std::process::Command::new(GIT_BIN);",
            "let _ = Command::new(crate::GIT_EXECUTABLE);",
        ];
        for sample in vcs_samples {
            assert!(
                find_forbidden_vcs_subprocess(sample).is_some(),
                "expected VCS subprocess refusal for `{sample}`"
            );
        }
        // Legitimate runtime/benchmark struct field & cargo calls pass cleanly.
        assert_eq!(
            find_forbidden_vcs_subprocess("let _ = Command::new(&self.git_binary);"),
            None
        );
        assert_eq!(
            find_forbidden_vcs_subprocess("let _ = Command::new(\"cargo\");"),
            None
        );
        // Multi-byte UTF-8 and quote char literals must not crash or flip string parity.
        let after_quote_ffi = format!(
            "let q = '\"'; let bq = b'\"'; let utf8 = \"café\"; {} \"C-unwind\" fn f();",
            "extern"
        );
        assert!(find_forbidden_ffi_construct(&after_quote_ffi).is_some());
        let after_quote_vcs =
            "let q = '\"'; let bq = b'\"'; let utf8 = \"café\"; let _ = Command::new(\"git\");";
        assert!(find_forbidden_vcs_subprocess(after_quote_vcs).is_some());
    }

    #[test]
    fn l3_crate_declaring_l3_in_allowed_dependency_layers_is_refused() {
        let workspace = empty_fixture_workspace("l3-self-layer");
        fs::create_dir_all(workspace.root.join("registries")).expect("create registries");
        fs::write(
            workspace.root.join("registries/crate_layers.tsv"),
            "# franken-registry-v1\ncrate\tlayer\tallowed_dependency_layers\towner\tstatus\nfgit-demo\tL3\tL0,L1,L2,L3\tdemo\tactive\n",
        )
        .expect("write bad crate_layers");
        let mut bad = Report::new();
        let _ = load_crate_layer_registry(&workspace.root, &mut bad);
        assert_error(&bad, "L3_SELF_LAYER_FORBIDDEN");

        fs::write(
            workspace.root.join("registries/crate_layers.tsv"),
            "# franken-registry-v1\ncrate\tlayer\tallowed_dependency_layers\towner\tstatus\nfgit-demo\tL3\tL0,L1,L2\tdemo\tactive\n",
        )
        .expect("write clean crate_layers");
        let mut clean = Report::new();
        let _ = load_crate_layer_registry(&workspace.root, &mut clean);
        assert!(clean.errors.is_empty(), "{:?}", clean.errors);
    }

    #[test]
    fn strict_dated_nightly_pin_refuses_malformed_channels_and_permits_valid_dates() {
        for bad_channel in [
            "\"nightly-latest\"",
            "\"nightly\"",
            "\"nightly-2026-13-01\"",
            "\"nightly-2026-02-30\"",
            "\"nightly-2026-8-31\"",
            "\"nightly-2026-08-31-extra\"",
        ] {
            assert!(
                !is_dated_nightly_channel_literal(bad_channel),
                "must refuse malformed channel `{bad_channel}`"
            );
        }
        assert!(is_dated_nightly_channel_literal("\"nightly-2026-08-31\""));
        assert!(is_dated_nightly_channel_literal("\"nightly-2024-02-29\""));

        let workspace = empty_fixture_workspace("toolchain-pin");
        fs::write(
            workspace.root.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"nightly-latest\"\ncomponents = [\"rustfmt\", \"clippy\"]\n",
        )
        .expect("write bad toolchain");
        let mut bad = Report::new();
        check_toolchain(&workspace.root, &mut bad);
        assert_error(&bad, "INVALID_TOOLCHAIN_PIN");

        fs::write(
            workspace.root.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"nightly-2026-08-31\"\ncomponents = [\"rustfmt\", \"clippy\"]\n",
        )
        .expect("write clean toolchain");
        let mut clean = Report::new();
        check_toolchain(&workspace.root, &mut clean);
        assert!(clean.errors.is_empty(), "{:?}", clean.errors);
    }

    #[test]
    fn invocation_parser_supports_observed_linkage_and_sheaf_overlap_flags() {
        let inv = parse_invocation(vec![
            "constitution".to_owned(),
            "--require-observed-linkage".to_owned(),
            "--check-sheaf-overlap".to_owned(),
            "--json".to_owned(),
        ])
        .expect("parse flags");
        assert_eq!(inv.check_set, CheckSet::Constitution);
        assert!(inv.require_observed_linkage);
        assert!(inv.check_sheaf_overlap);
        assert!(inv.json);

        let sheaf = parse_invocation(vec!["sheaf-overlap".to_owned(), "--json".to_owned()])
            .expect("parse sheaf-overlap");
        assert_eq!(sheaf.check_set, CheckSet::SheafOverlap);
        assert!(sheaf.json);
    }

    #[test]
    fn attack_matrix_semantic_symbol_binding_catches_misroute_and_missing_symbol_with_clean_twin() {
        // 1. Live repository attack_matrix.tsv passes all semantic symbol and zero-test checks.
        let mut live = Report::new();
        check_attack_matrix(&workspace_root(), &mut live);
        assert!(
            live.errors.is_empty(),
            "live attack_matrix.tsv must pass semantic binding checks: {:?}",
            live.errors
        );

        // Build a synthetic threat-model fixture with all 15 section 7 controls.
        let workspace = empty_fixture_workspace("attack-matrix-semantic");
        let controls = [
            "7.1", "7.2", "7.3", "7.4", "7.5", "7.5a", "7.6", "7.7", "7.8", "7.9", "7.10", "7.11",
            "7.12", "7.13", "7.14",
        ];
        let mut tm = String::from("# Threat Model\n## 7. Threats\n");
        for c in controls {
            tm.push_str(&format!("### {c} Control {c}\n"));
        }
        fs::write(workspace.root.join("SECURITY_THREAT_MODEL.md"), &tm)
            .expect("write threat model");
        fs::create_dir_all(workspace.root.join("registries")).expect("mkdir registries");
        fs::create_dir_all(workspace.root.join("crates/demo/tests")).expect("mkdir tests");
        fs::create_dir_all(workspace.root.join("scripts/e2e")).expect("mkdir scripts");
        fs::write(
            workspace.root.join("crates/demo/tests/real_test.rs"),
            "#[test]\nfn ssrf_blocks_metadata() {}\n",
        )
        .expect("write real test");
        fs::write(
            workspace.root.join("crates/demo/tests/zero_test.rs"),
            "pub fn helper_only() {}\n",
        )
        .expect("write zero test");
        fs::write(
            workspace.root.join("scripts/e2e/wrong_suite.sh"),
            "#!/usr/bin/env bash\nfge_assert_eq SUBMOD-001 0 0 'submodule only'\n",
        )
        .expect("write wrong shell suite");

        let make_matrix = |row1: &str| -> String {
            let mut out = String::from(
                "# franken-registry-v1\nid\tthreat_model_ref\tattack_description\towning_suite\tstatus\trequired_test_symbols\n",
            );
            out.push_str(row1);
            out.push('\n');
            for (idx, c) in controls.iter().enumerate().skip(1) {
                out.push_str(&format!(
                    "ATK-{:03}\t{c}\tdesc\tcrates/demo/tests/real_test.rs\tactive\tssrf_blocks_metadata\n",
                    idx + 1
                ));
            }
            out
        };

        // 2. Planted misrouted suite (shell suite lacks required webhook SSRF symbol) -> ATTACK_SYMBOL_MISSING.
        fs::write(
            workspace.root.join("registries/attack_matrix.tsv"),
            make_matrix("ATK-001\t7.1\tWebhook SSRF\tscripts/e2e/wrong_suite.sh\tactive\tssrf_blocks_metadata"),
        )
        .expect("write misrouted matrix");
        let mut misroute = Report::new();
        check_attack_matrix(&workspace.root, &mut misroute);
        assert_error(&misroute, "ATTACK_SYMBOL_MISSING");

        // 3. Planted empty required_test_symbols (`-`) -> ATTACK_SYMBOLS_EMPTY.
        fs::write(
            workspace.root.join("registries/attack_matrix.tsv"),
            make_matrix("ATK-001\t7.1\tWebhook SSRF\tcrates/demo/tests/real_test.rs\tactive\t-"),
        )
        .expect("write empty symbols matrix");
        let mut empty_syms = Report::new();
        check_attack_matrix(&workspace.root, &mut empty_syms);
        assert_error(&empty_syms, "ATTACK_SYMBOLS_EMPTY");

        // 4. Planted 0-test Rust file -> ATTACK_RS_ZERO_TESTS.
        fs::write(
            workspace.root.join("registries/attack_matrix.tsv"),
            make_matrix(
                "ATK-001\t7.1\tWebhook SSRF\tcrates/demo/tests/zero_test.rs\tactive\thelper_only",
            ),
        )
        .expect("write zero test matrix");
        let mut zero_rs = Report::new();
        check_attack_matrix(&workspace.root, &mut zero_rs);
        assert_error(&zero_rs, "ATTACK_RS_ZERO_TESTS");

        // 5. Clean twin passes with 0 errors.
        fs::write(
            workspace.root.join("registries/attack_matrix.tsv"),
            make_matrix("ATK-001\t7.1\tWebhook SSRF\tcrates/demo/tests/real_test.rs\tactive\tssrf_blocks_metadata"),
        )
        .expect("write clean matrix");
        let mut clean = Report::new();
        check_attack_matrix(&workspace.root, &mut clean);
        assert!(clean.errors.is_empty(), "{:?}", clean.errors);
    }

    #[test]
    fn shell_fg_doc_guard_refuses_bare_fg_and_accepts_env_fg_frankengit_prose_and_history() {
        // 1. Planted bare `fg ` in a bash block fails and names exact file:line.
        let bad = "# Guide\n\nRun `fg doctor` in prose.\n\n```bash\n# fg comment ok\nfg setup init /a /b\n```\n";
        let mut bad_report = Report::new();
        check_shell_fg_invocations("docs/GUIDE.md", bad, &mut bad_report);
        assert_error(&bad_report, "docs/GUIDE.md:7");

        // 2. Permitted twins (`env fg`, `frankengit`, `./fg`, `/usr/local/bin/fg`, output sample `fg:`) pass.
        let good = concat!(
            "# Guide\n\n",
            "Run `fg doctor` in prose.\n\n",
            "```bash\n",
            "env fg setup init /a /b\n",
            "frankengit setup init /a /b\n",
            "./fg setup init /a /b\n",
            "/usr/local/bin/fg setup init /a /b\n",
            "```\n\n",
            "```text\n",
            "fg setup init /a /b\n",
            "```\n\n",
            "```\n",
            "fg: unknown command\n",
            "```\n",
        );
        let mut good_report = Report::new();
        check_shell_fg_invocations("docs/GUIDE.md", good, &mut good_report);
        assert!(good_report.errors.is_empty(), "{:?}", good_report.errors);

        // 3. Historical log in allowlist is exempted.
        let mut hist_report = Report::new();
        check_shell_fg_invocations("docs/changes/2026-09-01-example.md", bad, &mut hist_report);
        assert!(hist_report.errors.is_empty(), "{:?}", hist_report.errors);
    }
}
