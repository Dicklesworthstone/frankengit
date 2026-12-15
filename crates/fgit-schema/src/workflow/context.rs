//! Literal process inputs, with explicit workflow/job/step inheritance.
//! No host environment, secret lookup or executable interpolation participates.
use super::{
    DispatchInputReference, DispatchInputValue, NeedsOutputReference, Node, Span,
    StepOutputReference, WorkflowRefusal, defaults::RunDefaults,
};
use std::collections::BTreeMap;

pub const MAX_ENVIRONMENT_ENTRIES: usize = 64;
pub const MAX_ENVIRONMENT_BYTES: usize = 64 * 1024;
pub const MAX_ENVIRONMENT_VALUE_BYTES: usize = 8192;
pub const MAX_WORKING_DIRECTORY_BYTES: usize = 1024;

pub(super) type Environment = BTreeMap<String, String>;

#[derive(Clone, Copy)]
pub(super) enum EnvironmentScope {
    Workflow,
    Job,
    Step,
}
impl EnvironmentScope {
    const fn path(self) -> &'static str {
        match self {
            Self::Workflow => "env",
            Self::Job => "jobs.<id>.env",
            Self::Step => "jobs.<id>.steps[].env",
        }
    }
    const fn value_path(self) -> &'static str {
        match self {
            Self::Workflow => "env.<name>",
            Self::Job => "jobs.<id>.env.<name>",
            Self::Step => "jobs.<id>.steps[].env.<name>",
        }
    }
    const fn entries_limit(self) -> &'static str {
        match self {
            Self::Step => "step environment entries",
            Self::Workflow | Self::Job => "environment entries",
        }
    }
    const fn bytes_limit(self) -> &'static str {
        match self {
            Self::Step => "step environment bytes",
            Self::Workflow | Self::Job => "environment bytes",
        }
    }
}

/// A closed explicit shell profile, never an executable path or argv template.
/// An absent selection retains the native runner's original sh/nounset profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StepShell {
    /// POSIX shell with early exit on command failure.
    Sh,
    /// Bash without startup files, with early exit and failed-pipeline checking.
    Bash,
}

impl StepShell {
    pub fn parse(value: &str) -> Result<Self, ContextRefusal> {
        match value {
            "sh" => Ok(Self::Sh),
            "bash" => Ok(Self::Bash),
            _ => Err(ContextRefusal::Shell),
        }
    }

    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Sh => "sh",
            Self::Bash => "bash",
        }
    }
}

/// Validated literal environment, workspace-relative directory and shell. A context
/// cannot be mutated after validation or accidentally evaluated as shell text.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StepContext {
    environment: BTreeMap<String, String>,
    needs_environment: BTreeMap<String, NeedsOutputReference>,
    step_environment: BTreeMap<String, StepOutputReference>,
    dispatch_environment: BTreeMap<String, DispatchInputReference>,
    working_directory: Option<String>,
    shell: Option<StepShell>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextRefusal {
    Entries,
    Name,
    DuplicateName,
    ReservedName,
    Value,
    Bytes,
    WorkingDirectory,
    Shell,
    OutputReference,
    MissingOutput,
    StepOutputReference,
    MissingStepOutput,
    MissingDispatchInput,
}
impl ContextRefusal {
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Entries => "at most 64 explicit step environment entries",
            Self::Name => "a 1..64-byte ASCII environment identifier",
            Self::DuplicateName => "unique explicit environment names",
            Self::ReservedName => {
                "a nonreserved environment name; loader, shell startup and runner identity variables are refused"
            }
            Self::Value => {
                "a literal environment value of at most 8192 bytes without NUL or workflow expressions"
            }
            Self::Bytes => "at most 65536 aggregate step environment bytes",
            Self::WorkingDirectory => {
                "a workspace-relative directory without parent traversal, controls, backslashes or expressions"
            }
            Self::Shell => {
                "one literal shell name, sh or bash, without a path, options or expressions"
            }
            Self::OutputReference => {
                "one whole-value needs.JOB.outputs.NAME reference from a declared direct dependency"
            }
            Self::MissingOutput => "an available output from a successful direct dependency",
            Self::StepOutputReference => {
                "one whole-value steps.ID.outputs.NAME reference from an earlier named step in this job"
            }
            Self::MissingStepOutput => {
                "an available output from a successful earlier step in this job"
            }
            Self::MissingDispatchInput => {
                "a resolved input declared by this workflow_dispatch schema"
            }
        }
    }
}
impl std::fmt::Display for ContextRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.description())
    }
}
impl std::error::Error for ContextRefusal {}

impl StepContext {
    pub fn new(
        environment: Vec<(String, String)>,
        working_directory: Option<String>,
    ) -> Result<Self, ContextRefusal> {
        if environment.len() > MAX_ENVIRONMENT_ENTRIES {
            return Err(ContextRefusal::Entries);
        }
        let mut bytes = 0usize;
        let mut selected = BTreeMap::new();
        for (key, value) in environment {
            validate_entry(&key, &value)?;
            bytes = bytes
                .checked_add(key.len())
                .and_then(|n| n.checked_add(value.len()))
                .filter(|n| *n <= MAX_ENVIRONMENT_BYTES)
                .ok_or(ContextRefusal::Bytes)?;
            if selected.insert(key, value).is_some() {
                return Err(ContextRefusal::DuplicateName);
            }
        }
        let working_directory = working_directory
            .map(|value| normalize_directory(&value))
            .transpose()?
            .flatten();
        Ok(Self {
            environment: selected,
            needs_environment: BTreeMap::new(),
            step_environment: BTreeMap::new(),
            dispatch_environment: BTreeMap::new(),
            working_directory,
            shell: None,
        })
    }
    /// Select one fixed native interpreter profile; this grants no capabilities.
    #[must_use]
    pub const fn with_shell(mut self, shell: StepShell) -> Self {
        self.shell = Some(shell);
        self
    }
    /// Explicit selection, distinct from the original native default profile.
    #[must_use]
    pub const fn shell(&self) -> Option<StepShell> {
        self.shell
    }
    #[must_use]
    pub const fn environment(&self) -> &BTreeMap<String, String> {
        &self.environment
    }
    /// Bindings remain typed until the scheduler supplies successful predecessor outputs.
    #[must_use]
    pub const fn needs_environment(&self) -> &BTreeMap<String, NeedsOutputReference> {
        &self.needs_environment
    }

    /// Bindings to earlier steps in this same job instance. They remain typed
    /// until the scheduler selects successful, settled output observations.
    #[must_use]
    pub const fn step_environment(&self) -> &BTreeMap<String, StepOutputReference> {
        &self.step_environment
    }

    /// Unbound manual input references. Definition compilation preserves them;
    /// binding resolves them once into owned, literal environment values.
    #[must_use]
    pub const fn dispatch_environment(&self) -> &BTreeMap<String, DispatchInputReference> {
        &self.dispatch_environment
    }

    pub(super) fn resolve_dispatch_inputs(
        &self,
        values: &BTreeMap<String, DispatchInputValue>,
    ) -> Result<Self, ContextRefusal> {
        let environment = self.resolve_environment(
            &self.dispatch_environment,
            |reference| values.get(reference.name()).map(DispatchInputValue::as_str),
            ContextRefusal::MissingDispatchInput,
        )?;
        let mut result = self.clone();
        result.environment = environment;
        result.dispatch_environment.clear();
        Ok(result)
    }

    /// Count the complete resolved context before allocating any expansion.
    /// Output references remain typed and will have their own runtime limits.
    pub(super) fn dispatch_allocation_bytes(
        &self,
        values: &BTreeMap<String, DispatchInputValue>,
    ) -> Result<usize, ContextRefusal> {
        let entries = self
            .environment
            .len()
            .saturating_add(self.needs_environment.len())
            .saturating_add(self.step_environment.len())
            .saturating_add(self.dispatch_environment.len());
        if entries > MAX_ENVIRONMENT_ENTRIES {
            return Err(ContextRefusal::Entries);
        }
        let mut literal_bytes = self
            .environment
            .iter()
            .map(|(name, value)| name.len().saturating_add(value.len()))
            .fold(0, usize::saturating_add);
        for (name, reference) in &self.dispatch_environment {
            let value = values
                .get(reference.name())
                .ok_or(ContextRefusal::MissingDispatchInput)?;
            literal_bytes = literal_bytes
                .saturating_add(name.len())
                .saturating_add(value.as_str().len());
        }
        if literal_bytes > MAX_ENVIRONMENT_BYTES {
            return Err(ContextRefusal::Bytes);
        }
        let mut bytes = literal_bytes
            .saturating_add(entries.saturating_mul(256))
            .saturating_add(self.working_directory.as_ref().map_or(0, String::len));
        for (name, reference) in &self.needs_environment {
            bytes = bytes
                .saturating_add(name.len())
                .saturating_add(reference.job_id().len())
                .saturating_add(reference.output_name().len());
        }
        for (name, reference) in &self.step_environment {
            bytes = bytes
                .saturating_add(name.len())
                .saturating_add(reference.step_id().len())
                .saturating_add(reference.output_name().len());
        }
        Ok(bytes)
    }

    /// Materialize only the declared data bindings. Returned text is never parsed
    /// as another expression or inserted into the executable script. The caller
    /// must select only outputs from successful, settled direct dependencies.
    pub fn resolve_outputs<'a>(
        &self,
        lookup: impl FnMut(&NeedsOutputReference) -> Option<&'a str>,
    ) -> Result<Self, ContextRefusal> {
        let mut result = self.clone();
        result.environment = self.resolve_environment(
            &self.needs_environment,
            lookup,
            ContextRefusal::MissingOutput,
        )?;
        result.needs_environment.clear();
        Ok(result)
    }

    /// Materialize same-job bindings without evaluating captured text. The
    /// caller must provide only successful, complete and settled observations
    /// from earlier steps of this exact job instance, including within matrices.
    /// Unresolved dependency bindings remain typed for [`Self::resolve_outputs`].
    pub fn resolve_step_outputs<'a>(
        &self,
        lookup: impl FnMut(&StepOutputReference) -> Option<&'a str>,
    ) -> Result<Self, ContextRefusal> {
        let mut result = self.clone();
        result.environment = self.resolve_environment(
            &self.step_environment,
            lookup,
            ContextRefusal::MissingStepOutput,
        )?;
        result.step_environment.clear();
        Ok(result)
    }

    fn resolve_environment<'a, Reference>(
        &self,
        bindings: &BTreeMap<String, Reference>,
        mut lookup: impl FnMut(&Reference) -> Option<&'a str>,
        missing: ContextRefusal,
    ) -> Result<BTreeMap<String, String>, ContextRefusal> {
        let mut bytes = self
            .environment
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum::<usize>();
        if self
            .environment
            .len()
            .saturating_add(self.needs_environment.len())
            .saturating_add(self.step_environment.len())
            .saturating_add(self.dispatch_environment.len())
            > MAX_ENVIRONMENT_ENTRIES
        {
            return Err(ContextRefusal::Entries);
        }
        let mut environment = self.environment.clone();
        for (name, reference) in bindings {
            let value = lookup(reference).ok_or(missing)?;
            super::outputs::validate_output_value(value).map_err(|_| ContextRefusal::Value)?;
            bytes = bytes
                .checked_add(name.len())
                .and_then(|n| n.checked_add(value.len()))
                .filter(|n| *n <= MAX_ENVIRONMENT_BYTES)
                .ok_or(ContextRefusal::Bytes)?;
            if environment.insert(name.clone(), value.to_owned()).is_some() {
                return Err(ContextRefusal::DuplicateName);
            }
        }
        Ok(environment)
    }
    #[must_use]
    pub fn working_directory(&self) -> Option<&str> {
        self.working_directory.as_deref()
    }
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.environment.is_empty()
            && self.needs_environment.is_empty()
            && self.step_environment.is_empty()
            && self.dispatch_environment.is_empty()
            && self.working_directory.is_none()
            && self.shell.is_none()
    }
}
fn validate_entry(key: &str, value: &str) -> Result<(), ContextRefusal> {
    validate_name(key)?;
    if value.len() > MAX_ENVIRONMENT_VALUE_BYTES || value.contains('\0') || value.contains("${{") {
        return Err(ContextRefusal::Value);
    }
    Ok(())
}
fn validate_name(key: &str) -> Result<(), ContextRefusal> {
    let mut chars = key.bytes();
    if key.len() > 64
        || !chars
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        || !chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(ContextRefusal::Name);
    }
    if key.starts_with("LD_")
        || key.starts_with("DYLD_")
        || key.starts_with("FGIT_")
        || key.starts_with("GITHUB_")
        || key.starts_with("RUNNER_")
        || matches!(
            key,
            "BASH_ENV" | "ENV" | "SHELLOPTS" | "BASHOPTS" | "IFS" | "CDPATH"
        )
    {
        return Err(ContextRefusal::ReservedName);
    }
    Ok(())
}
fn normalize_directory(value: &str) -> Result<Option<String>, ContextRefusal> {
    normalize_directory_ref(value).map(|directory| directory.map(str::to_owned))
}

pub(super) fn normalize_directory_ref(value: &str) -> Result<Option<&str>, ContextRefusal> {
    if value.is_empty()
        || value.len() > MAX_WORKING_DIRECTORY_BYTES
        || value.starts_with('/')
        || value.contains(['\\', ':'])
        || value.chars().any(char::is_control)
        || value.contains("${{")
    {
        return Err(ContextRefusal::WorkingDirectory);
    }
    let path = value.strip_prefix("./").unwrap_or(value);
    if path.is_empty() || path == "." {
        return Ok(None);
    }
    if path
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(ContextRefusal::WorkingDirectory);
    }
    Ok(Some(path))
}

/// Validate one source map before any child can override it. In particular,
/// merging first must not hide reserved names, expressions or oversized values.
pub(super) fn lower_environment(
    node: &Node,
    scope: EnvironmentScope,
) -> Result<Environment, WorkflowRefusal> {
    let mut environment = Environment::new();
    if let Some(env) = node.get("env") {
        let Node::Mapping { entries, .. } = env else {
            return Err(WorkflowRefusal::FieldShape {
                path: scope.path(),
                expected: "a mapping of literal values",
                observed: env.shape(),
                span: env.span(),
            });
        };
        if entries.len() > MAX_ENVIRONMENT_ENTRIES {
            return Err(WorkflowRefusal::LimitExceeded {
                limit: scope.entries_limit(),
                allowed: MAX_ENVIRONMENT_ENTRIES,
                observed: entries.len(),
                span: env.span(),
            });
        }
        let mut bytes = 0usize;
        for (name, value, span) in entries {
            let Node::Scalar { value: text, .. } = value else {
                return Err(WorkflowRefusal::FieldShape {
                    path: scope.value_path(),
                    expected: "a literal scalar",
                    observed: value.shape(),
                    span: value.span(),
                });
            };
            if DispatchInputReference::parse(text).is_ok() {
                validate_name(name).map_err(|error| invalid(error, *span))?;
            } else if text.contains("${{") && !matches!(scope, EnvironmentScope::Workflow) {
                validate_name(name).map_err(|error| invalid(error, *span))?;
                if NeedsOutputReference::parse(text).is_err() {
                    if matches!(scope, EnvironmentScope::Step) {
                        StepOutputReference::parse(text).map_err(|_| {
                            invalid(ContextRefusal::StepOutputReference, value.span())
                        })?;
                    } else {
                        return Err(invalid(ContextRefusal::OutputReference, value.span()));
                    }
                }
            } else {
                validate_entry(name, text).map_err(|error| invalid(error, *span))?;
            }
            bytes = bytes.saturating_add(name.len()).saturating_add(text.len());
            if bytes > MAX_ENVIRONMENT_BYTES {
                return Err(WorkflowRefusal::LimitExceeded {
                    limit: scope.bytes_limit(),
                    allowed: MAX_ENVIRONMENT_BYTES,
                    observed: bytes,
                    span: *span,
                });
            }
            if environment.insert(name.clone(), text.clone()).is_some() {
                return Err(invalid(ContextRefusal::DuplicateName, *span));
            }
        }
    }
    Ok(environment)
}

/// The same conservative entry allowance as the source-node expansion budget.
/// This charges newly copied inherited strings and map entries before copying.
pub(super) fn allocation_bytes(environment: &Environment) -> usize {
    environment
        .iter()
        .map(|(name, value)| name.len().saturating_add(value.len()).saturating_add(128))
        .fold(0, usize::saturating_add)
}

pub(super) fn inherit_environment(
    inherited: &Environment,
    mut explicit: Environment,
    expanded_bytes: &mut usize,
    span: Span,
) -> Result<Environment, WorkflowRefusal> {
    let mut entries = explicit.len();
    let mut bytes = explicit
        .iter()
        .map(|(name, value)| name.len().saturating_add(value.len()))
        .fold(0, usize::saturating_add);
    let mut copied_bytes = 0usize;
    for (name, value) in inherited {
        if explicit.contains_key(name) {
            continue;
        }
        entries = entries.saturating_add(1);
        bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
        copied_bytes = copied_bytes
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(128);
    }
    for (limit, allowed, observed) in [
        (
            "effective environment entries",
            MAX_ENVIRONMENT_ENTRIES,
            entries,
        ),
        ("effective environment bytes", MAX_ENVIRONMENT_BYTES, bytes),
    ] {
        if observed > allowed {
            return Err(WorkflowRefusal::LimitExceeded {
                limit,
                allowed,
                observed,
                span,
            });
        }
    }
    super::matrix::charge_allocation(expanded_bytes, copied_bytes, span)?;
    for (name, value) in inherited {
        if !explicit.contains_key(name) {
            explicit.insert(name.clone(), value.clone());
        }
    }
    Ok(explicit)
}

pub(super) fn lower(
    node: &Node,
    inherited: &Environment,
    needs: &[String],
    defaults: RunDefaults<'_>,
    expanded_bytes: &mut usize,
) -> Result<StepContext, WorkflowRefusal> {
    let explicit = lower_environment(node, EnvironmentScope::Step)?;
    validate_dependency_environment(&explicit, needs, node.span())?;
    let environment = inherit_environment(inherited, explicit, expanded_bytes, node.span())?;
    let working_directory = if let Some(cwd) = node.get("working-directory") {
        let Node::Scalar { value, .. } = cwd else {
            return Err(WorkflowRefusal::FieldShape {
                path: "jobs.<id>.steps[].working-directory",
                expected: "a relative path scalar",
                observed: cwd.shape(),
                span: cwd.span(),
            });
        };
        normalize_directory(value).map_err(|error| invalid(error, cwd.span()))?
    } else {
        defaults.copy_directory(expanded_bytes, node.span())?
    };
    let shell = if let Some(selected) = node.get("shell") {
        let Node::Scalar { value, .. } = selected else {
            return Err(WorkflowRefusal::FieldShape {
                path: "jobs.<id>.steps[].shell",
                expected: "one literal shell name, sh or bash",
                observed: selected.shape(),
                span: selected.span(),
            });
        };
        Some(StepShell::parse(value).map_err(|error| invalid(error, selected.span()))?)
    } else {
        defaults.shell()
    };
    let mut literals = BTreeMap::new();
    let mut needs_environment = BTreeMap::new();
    let mut step_environment = BTreeMap::new();
    let mut dispatch_environment = BTreeMap::new();
    for (name, value) in environment {
        if value.contains("${{") {
            if let Ok(reference) = DispatchInputReference::parse(&value) {
                dispatch_environment.insert(name, reference);
            } else if let Ok(reference) = NeedsOutputReference::parse(&value) {
                needs_environment.insert(name, reference);
            } else {
                let reference = StepOutputReference::parse(&value)
                    .map_err(|_| invalid(ContextRefusal::StepOutputReference, node.span()))?;
                step_environment.insert(name, reference);
            }
        } else {
            literals.insert(name, value);
        }
    }
    Ok(StepContext {
        environment: literals,
        needs_environment,
        step_environment,
        dispatch_environment,
        working_directory,
        shell,
    })
}

pub(super) fn validate_dependency_environment(
    environment: &Environment,
    needs: &[String],
    span: Span,
) -> Result<(), WorkflowRefusal> {
    for value in environment.values().filter(|value| value.contains("${{")) {
        // Step-scope parsing admits this separate binding class. Its temporal
        // and job-local identity is validated by outputs::validate_job before
        // the compiler returns any executable graph.
        if StepOutputReference::parse(value).is_ok() || DispatchInputReference::parse(value).is_ok()
        {
            continue;
        }
        let reference = NeedsOutputReference::parse(value)
            .map_err(|_| invalid(ContextRefusal::OutputReference, span))?;
        if !needs.iter().any(|name| name == reference.job_id()) {
            return Err(invalid(ContextRefusal::OutputReference, span));
        }
    }
    Ok(())
}
const fn invalid(error: ContextRefusal, span: Span) -> WorkflowRefusal {
    WorkflowRefusal::Malformed {
        expected: error.description(),
        span,
    }
}
