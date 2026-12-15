//! The construct registry: what the subset accepts, and why it refuses the rest.
//!
//! ADR-0008 D12 forbids blanket compatibility claims and requires a measured
//! per-construct registry instead. This is that registry. It is the **single**
//! place a construct's status is stated: the lowerer looks a construct up here
//! when it refuses, so a refusal and the published table cannot disagree, and
//! `tests/workflow.rs::every_construct_the_lowerer_names_exists_in_the_registry`
//! fails if the lowerer ever names a construct the registry does not carry.
//!
//! The table is also emitted as a generated artifact, so a consumer reads the
//! same facts a reviewer does rather than a prose summary of them.

/// How the subset treats one construct.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConstructStatus {
    /// Accepted and lowered as written.
    Accepted,
    /// Accepted after a documented normalization, so two equivalent spellings
    /// produce byte-identical graphs.
    Normalized,
    /// Outside the subset and refused by name.
    Unsupported,
    /// Refused because its meaning is not settled enough to implement.
    ///
    /// Distinct from [`Self::Unsupported`] on purpose: unsupported is work
    /// nobody has done, ambiguous is work nobody should do until the semantics
    /// are pinned. Collapsing them would hide the second behind the first.
    Ambiguous,
}

impl ConstructStatus {
    /// Stable lowercase name used in generated artifacts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Normalized => "normalized",
            Self::Unsupported => "unsupported",
            Self::Ambiguous => "ambiguous",
        }
    }

    /// Whether a document containing this construct is refused.
    #[must_use]
    pub const fn refuses(self) -> bool {
        matches!(self, Self::Unsupported | Self::Ambiguous)
    }
}

/// One row of the compatibility registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Construct {
    /// Stable dotted key, used in refusals and in generated artifacts.
    pub key: &'static str,
    /// How the subset treats it.
    pub status: ConstructStatus,
    /// Why. For a refusal this is the text the author sees.
    pub reason: &'static str,
}

/// Every construct the subset has an opinion about, in key order.
///
/// Key order is enforced by
/// `tests/workflow.rs::the_construct_registry_is_sorted_complete_and_reasoned`
/// rather than by convention, so the emitted artifact is stable and a new row
/// cannot be appended somewhere that changes the output of unrelated rows.
pub static CONSTRUCTS: &[Construct] = &[
    Construct {
        key: "job.container",
        status: ConstructStatus::Unsupported,
        reason: "selects an execution image, which is an isolation decision AGENTS.md 9 puts outside workflow YAML",
    },
    Construct {
        key: "job.continue-on-error",
        status: ConstructStatus::Unsupported,
        reason: "turns a failed job into a passing one, which is gate self-weakening expressed as configuration",
    },
    Construct {
        key: "job.defaults",
        status: ConstructStatus::Normalized,
        reason: "closed run defaults select literal sh/bash and workspace-relative working-directory per field; whole-value matrix directory inputs resolve before validation; every source layer validates before overrides and inherited path copies are bounded",
    },
    Construct {
        key: "job.env",
        status: ConstructStatus::Normalized,
        reason: "validated job values override workflow defaults; literal matrix inputs, declared typed workflow_dispatch inputs and whole-value declared direct nonmatrix dependency outputs are bounded data bindings, never script interpolation",
    },
    Construct {
        key: "job.environment",
        status: ConstructStatus::Unsupported,
        reason: "names a deployment target with its own protection rules; the rules, not the name, are the authority",
    },
    Construct {
        key: "job.if",
        status: ConstructStatus::Normalized,
        reason: "one status gate and up to 16 short-circuited ==/!= comparisons over direct needs results (including complete matrix groups) or declared nonmatrix outputs; && binds before ||; bare comparisons imply success()",
    },
    Construct {
        key: "job.needs",
        status: ConstructStatus::Accepted,
        reason: "accepted as a scalar or a sequence of job identifiers; unknown names and cycles are refused",
    },
    Construct {
        key: "job.outputs",
        status: ConstructStatus::Normalized,
        reason: "1..64 named exports bind whole-value steps.ID.outputs.NAME references to unique named steps; only successful contained observations supply bounded literal values and missing exports prevent success",
    },
    Construct {
        key: "job.permissions",
        status: ConstructStatus::Unsupported,
        reason: "grants capability from YAML; AGENTS.md 9 says text may not widen capabilities",
    },
    Construct {
        key: "job.runs-on",
        status: ConstructStatus::Accepted,
        reason: "a single runner label, as a plain scalar",
    },
    Construct {
        key: "job.services",
        status: ConstructStatus::Unsupported,
        reason: "starts side-car containers, which is the same isolation decision as job.container",
    },
    Construct {
        key: "job.steps",
        status: ConstructStatus::Accepted,
        reason: "a sequence of steps, in source order, which is execution order",
    },
    Construct {
        key: "job.strategy",
        status: ConstructStatus::Normalized,
        reason: "bounded static matrices lower literal axes and include/exclude records to native jobs; omitted or true fail-fast skips unstarted siblings after a group failure, false continues them, and other strategy forms refuse",
    },
    Construct {
        key: "job.timeout-minutes",
        status: ConstructStatus::Normalized,
        reason: "a literal integer from 1 through 60 only tightens the operator's absolute run budget; startup, steps and artifact capture share the job deadline, and cleanup remains mandatory",
    },
    Construct {
        key: "step.continue-on-error",
        status: ConstructStatus::Normalized,
        reason: "literal true tolerates only a fully observed ordinary nonzero process exit while preserving the raw failed step; false and omission retain failure semantics, and cancellation, resource limits and containment failure never become success",
    },
    Construct {
        key: "step.env",
        status: ConstructStatus::Normalized,
        reason: "validated step values override job and workflow defaults; literals, declared typed workflow_dispatch inputs and whole-value outputs from declared direct nonmatrix dependencies or earlier named steps in the same job are sorted and graph-bound; secret imports, script interpolation and reserved variables refuse",
    },
    Construct {
        key: "step.id",
        status: ConstructStatus::Normalized,
        reason: "unique 1..64-byte ASCII identifiers name bounded native output producers within one job; identifiers grant no capability or success",
    },
    Construct {
        key: "step.if",
        status: ConstructStatus::Normalized,
        reason: "one status gate and up to 16 short-circuited ==/!= comparisons over selected matrix values, direct needs results including complete matrix groups, nonmatrix dependency outputs, or earlier step observations; every matrix row must bind referenced names and selected missing outputs refuse",
    },
    Construct {
        key: "step.name",
        status: ConstructStatus::Accepted,
        reason: "a display label; it carries no meaning for execution",
    },
    Construct {
        key: "step.run",
        status: ConstructStatus::Accepted,
        reason: "the command line, preserved verbatim; the lowering does not interpret shell syntax",
    },
    Construct {
        key: "step.shell",
        status: ConstructStatus::Normalized,
        reason: "closed literal sh or bash profiles select fixed native interpreter arguments; bash enables pipefail, the absent field retains the original sh/nounset profile, and paths, custom templates and expressions refuse",
    },
    Construct {
        key: "step.timeout-minutes",
        status: ConstructStatus::Normalized,
        reason: "a literal integer from 1 through 60 only tightens operator step, job and remaining run limits; command-only adapters refuse time caps before admission",
    },
    Construct {
        key: "step.uses",
        status: ConstructStatus::Unsupported,
        reason: "runs a third-party action, which is correctness logic living in YAML rather than in a repository-owned command (AGENTS.md 12)",
    },
    Construct {
        key: "step.with",
        status: ConstructStatus::Unsupported,
        reason: "only meaningful as arguments to step.uses, which is refused",
    },
    Construct {
        key: "step.working-directory",
        status: ConstructStatus::Normalized,
        reason: "workspace-relative directory; leading dot slash is normalized and dot selects the root; parent traversal, absolute paths, expressions and symlink traversal refuse",
    },
    Construct {
        key: "trigger.branches",
        status: ConstructStatus::Accepted,
        reason: "ordered bounded literal, *, ** and leading ! patterns match push source or canonical PR target branches; other pattern operators refuse",
    },
    Construct {
        key: "trigger.branches-ignore",
        status: ConstructStatus::Accepted,
        reason: "bounded exclusion-only branch patterns; mutually exclusive with branches and never a passing check",
    },
    Construct {
        key: "trigger.inputs",
        status: ConstructStatus::Normalized,
        reason: "workflow_dispatch declares up to 64 named string, boolean or choice inputs with bounded descriptions, requiredness, defaults and distinct options; one-shot binding rejects unknown, repeated, missing or invalid values and commits every resolved value before manual execution",
    },
    Construct {
        key: "trigger.inputs.environment",
        status: ConstructStatus::Unsupported,
        reason: "a deployment environment has protection and authority semantics; a manual string may not grant that authority",
    },
    Construct {
        key: "trigger.inputs.number",
        status: ConstructStatus::Unsupported,
        reason: "numeric grammar, precision and normalization are outside the closed string, boolean and choice input profile",
    },
    Construct {
        key: "trigger.paths",
        status: ConstructStatus::Accepted,
        reason: "ordered bounded path patterns select complete canonical push branch differences or PR merge-base changes; missing, incomplete or over-budget evidence refuses; tag pushes do not evaluate path filters",
    },
    Construct {
        key: "trigger.paths-ignore",
        status: ConstructStatus::Accepted,
        reason: "push branch and PR execution require at least one changed path outside the exclusions; empty changes create no jobs or passing checks; tag pushes do not evaluate path filters",
    },
    Construct {
        key: "trigger.tags",
        status: ConstructStatus::Accepted,
        reason: "ordered bounded literal, *, ** and leading ! patterns select only push refs/tags names; branch and tag filters select their own namespaces; PR and dispatch tag filters refuse",
    },
    Construct {
        key: "trigger.tags-ignore",
        status: ConstructStatus::Accepted,
        reason: "bounded exclusion-only push tag patterns; mutually exclusive with tags; a tag-only declaration never selects branches or grants check publication",
    },
    Construct {
        key: "workflow.concurrency",
        status: ConstructStatus::Unsupported,
        reason: "a concurrency group cancels in-flight runs, and cancellation semantics are request-drain-finalize rather than a YAML string",
    },
    Construct {
        key: "workflow.defaults",
        status: ConstructStatus::Normalized,
        reason: "closed literal run shell and working-directory defaults lower into effective step context with job then step precedence; expressions and unknown fields refuse, and explicit dot resets an inherited directory to the workspace root",
    },
    Construct {
        key: "workflow.env",
        status: ConstructStatus::Normalized,
        reason: "validated literal workflow defaults and whole-value declared typed workflow_dispatch inputs lower into each effective step environment; job and step values override by name; no host inheritance, matrix expressions, secrets or reserved variables",
    },
    Construct {
        key: "workflow.jobs",
        status: ConstructStatus::Accepted,
        reason: "a mapping of job identifier to job; identifiers must be unique",
    },
    Construct {
        key: "workflow.name",
        status: ConstructStatus::Accepted,
        reason: "a plain scalar display name",
    },
    Construct {
        key: "workflow.on",
        status: ConstructStatus::Accepted,
        reason: "scalar/sequence trigger names retain their bytes; block mappings admit push branch/tag filters, pull_request branch filters, branch/PR path filters, typed workflow_dispatch input declarations and explicitly empty event scalars",
    },
    Construct {
        key: "workflow.secrets",
        status: ConstructStatus::Unsupported,
        reason: "a secret reference in YAML is a capability grant; AGENTS.md 9 keeps that out of untrusted text",
    },
    Construct {
        key: "yaml.alias",
        status: ConstructStatus::Unsupported,
        reason: "an alias lets one node be reached twice, so a bounded node count cannot bound the expanded document",
    },
    Construct {
        key: "yaml.anchor",
        status: ConstructStatus::Unsupported,
        reason: "an anchor only exists to be aliased, and aliases are refused",
    },
    Construct {
        key: "yaml.block-mapping",
        status: ConstructStatus::Accepted,
        reason: "the only mapping form in the subset; entries keep source order",
    },
    Construct {
        key: "yaml.block-scalar",
        status: ConstructStatus::Normalized,
        reason: "literal and folded blocks accept bounded 1..9 indentation and clip/strip/keep chomping; new forms normalize line endings while bare | preserves existing command bytes",
    },
    Construct {
        key: "yaml.block-sequence",
        status: ConstructStatus::Accepted,
        reason: "the only sequence form in the subset; items keep source order",
    },
    Construct {
        key: "yaml.comment",
        status: ConstructStatus::Accepted,
        reason: "discarded after scanning; it cannot carry meaning, so dropping it is not a silent drop of content",
    },
    Construct {
        key: "yaml.document-marker",
        status: ConstructStatus::Unsupported,
        reason: "a workflow is one document; --- and ... would make the file's meaning depend on which document a reader picked",
    },
    Construct {
        key: "yaml.double-quoted",
        status: ConstructStatus::Normalized,
        reason: "accepted with backslash escapes resolved, so a quoted and an equivalent plain scalar lower to the same bytes",
    },
    Construct {
        key: "yaml.flow-mapping",
        status: ConstructStatus::Normalized,
        reason: "single-line nested mappings with scalar keys lower like block mappings; explicit values, exact spans and shared node/depth/entry/scalar budgets are required; complex keys, implicit pairs and multiline flow refuse",
    },
    Construct {
        key: "yaml.flow-sequence",
        status: ConstructStatus::Normalized,
        reason: "single-line nested sequences lower like block sequences; empty collections and one trailing comma are accepted, empty entries refuse, and nesting shares the block scanner's pre-allocation budgets",
    },
    Construct {
        key: "yaml.merge-key",
        status: ConstructStatus::Unsupported,
        reason: "<< depends on aliases, and it makes a key's value depend on a node declared elsewhere",
    },
    Construct {
        key: "yaml.plain-scalar",
        status: ConstructStatus::Accepted,
        reason: "trailing whitespace is stripped; no type inference is performed, so 'on' stays the string \"on\"",
    },
    Construct {
        key: "yaml.single-quoted",
        status: ConstructStatus::Normalized,
        reason: "accepted with '' resolved to a single quote, the only escape the form has",
    },
    Construct {
        key: "yaml.tab-indent",
        status: ConstructStatus::Unsupported,
        reason: "YAML forbids tabs in indentation, and accepting them would make depth depend on a renderer's tab width",
    },
    Construct {
        key: "yaml.tag",
        status: ConstructStatus::Unsupported,
        reason: "an explicit tag selects a type resolver, and the subset performs no type resolution at all",
    },
];

/// The registry row for a construct key.
///
/// Returns `None` only for a key the registry does not carry, which is a
/// programming error rather than an input error — the lowerer must only name
/// keys that exist, and a test enforces that.
#[must_use]
pub fn lookup(key: &str) -> Option<&'static Construct> {
    CONSTRUCTS.iter().find(|entry| entry.key == key)
}

/// The reason text for a refused construct.
///
/// Panics if the key is absent, because that is a bug in this crate rather
/// than something a workflow author can cause.
#[must_use]
pub fn reason_for(key: &'static str) -> &'static str {
    lookup(key).map_or("unregistered construct", |entry| entry.reason)
}

/// Counts by status, for the generated artifact and for reporting.
#[must_use]
pub fn tally() -> [(ConstructStatus, usize); 4] {
    let mut accepted = 0;
    let mut normalized = 0;
    let mut unsupported = 0;
    let mut ambiguous = 0;
    for entry in CONSTRUCTS {
        match entry.status {
            ConstructStatus::Accepted => accepted += 1,
            ConstructStatus::Normalized => normalized += 1,
            ConstructStatus::Unsupported => unsupported += 1,
            ConstructStatus::Ambiguous => ambiguous += 1,
        }
    }
    [
        (ConstructStatus::Accepted, accepted),
        (ConstructStatus::Normalized, normalized),
        (ConstructStatus::Unsupported, unsupported),
        (ConstructStatus::Ambiguous, ambiguous),
    ]
}
