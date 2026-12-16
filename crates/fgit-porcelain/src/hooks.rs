//! Explicit opt-in client hook execution boundary.
//!
//! Per FrankenGit's hostile-execution policy (`AGENTS.md` §9), untrusted
//! repository hooks NEVER execute implicitly: [`HookPolicy::Disabled`] is the
//! default. Callers may either inject a pure-Rust [`HookHandler`] in-process or
//! explicitly allowlist specific hook kinds from `.git/hooks/`.

use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use crate::PorcelainError;

/// Client-side Git lifecycle hook points.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HookKind {
    PreCommit,
    CommitMsg,
    PrePush,
    PostCheckout,
    PostMerge,
}

impl HookKind {
    /// Standard `.git/hooks/<name>` filename for this hook.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreCommit => "pre-commit",
            Self::CommitMsg => "commit-msg",
            Self::PrePush => "pre-push",
            Self::PostCheckout => "post-checkout",
            Self::PostMerge => "post-merge",
        }
    }
}

/// Structured context delivered to a client hook invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HookContext {
    pub kind: HookKind,
    pub git_dir: PathBuf,
    pub worktree: Option<PathBuf>,
    pub args: Vec<String>,
    pub stdin_lines: Vec<String>,
}

/// Outcome returned by a [`HookHandler`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HookDecision {
    Allow,
    Reject { reason: String },
}

/// Pure-Rust in-process hook handler injected by embedders such as FrankenOS.
pub trait HookHandler: Send + Sync {
    fn run(&self, ctx: &HookContext) -> Result<HookDecision, PorcelainError>;
}

/// Policy governing whether and how client hooks execute.
#[derive(Clone, Default)]
pub enum HookPolicy {
    /// Default: never execute repository hooks.
    #[default]
    Disabled,
    /// Execute an embedder-supplied pure-Rust handler in-process.
    InProcess(Arc<dyn HookHandler>),
    /// Explicitly allow specific hook files under `.git/hooks/<name>`.
    AllowlistFiles(BTreeSet<HookKind>),
}

impl fmt::Debug for HookPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("HookPolicy::Disabled"),
            Self::InProcess(_) => f.write_str("HookPolicy::InProcess(..)"),
            Self::AllowlistFiles(set) => f
                .debug_tuple("HookPolicy::AllowlistFiles")
                .field(set)
                .finish(),
        }
    }
}

/// Executes hooks strictly according to the configured [`HookPolicy`].
#[derive(Clone, Debug, Default)]
pub struct HookRunner {
    policy: HookPolicy,
}

impl HookRunner {
    /// Creates a runner with the supplied explicit hook policy.
    #[must_use]
    pub const fn new(policy: HookPolicy) -> Self {
        Self { policy }
    }

    /// Runs `ctx.kind` if permitted by policy; returns `Err(HookRejected)` on denial.
    pub fn execute(&self, ctx: &HookContext) -> Result<(), PorcelainError> {
        match &self.policy {
            HookPolicy::Disabled => Ok(()),
            HookPolicy::InProcess(handler) => match handler.run(ctx)? {
                HookDecision::Allow => Ok(()),
                HookDecision::Reject { reason } => Err(PorcelainError::HookRejected {
                    hook: ctx.kind,
                    reason,
                }),
            },
            HookPolicy::AllowlistFiles(allowed) => {
                if !allowed.contains(&ctx.kind) {
                    return Ok(());
                }
                run_allowlisted_hook_file(ctx)
            }
        }
    }
}

fn run_allowlisted_hook_file(ctx: &HookContext) -> Result<(), PorcelainError> {
    let hooks_dir = ctx.git_dir.join("hooks");
    match std::fs::symlink_metadata(&hooks_dir) {
        Ok(dir_meta) => {
            if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
                return Err(PorcelainError::HookRejected {
                    hook: ctx.kind,
                    reason: "refusing symlinked or non-directory hooks directory".to_owned(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(PorcelainError::io("stat hooks dir", &err)),
    }
    let hook_path = hooks_dir.join(ctx.kind.as_str());
    let meta = match std::fs::symlink_metadata(&hook_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(PorcelainError::io("stat hook file", &err)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PorcelainError::HookRejected {
            hook: ctx.kind,
            reason: "refusing non-regular or symlinked hook file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Ok(());
        }
    }

    let cwd: &Path = ctx.worktree.as_deref().unwrap_or(&ctx.git_dir);
    let mut child = Command::new(&hook_path)
        .args(&ctx.args)
        .current_dir(cwd)
        .env("GIT_DIR", &ctx.git_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| PorcelainError::io("spawn hook", &err))?;

    if let Some(mut stdin) = child.stdin.take() {
        for line in &ctx.stdin_lines {
            match stdin
                .write_all(line.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
            {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => break,
                Err(err) => return Err(PorcelainError::io("write hook stdin", &err)),
            }
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|err| PorcelainError::io("wait hook", &err))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(PorcelainError::HookRejected {
            hook: ctx.kind,
            reason: if stderr.is_empty() {
                format!("exited with status {}", output.status)
            } else {
                stderr
            },
        })
    }
}
