//! `git` CLI argument compatibility parser and pure-Rust dispatcher.
//!
//! Parses standard `git` global options (`-C`, `--git-dir`, `--work-tree`, `-c`)
//! and porcelain subcommands (`init`, `clone`, `status`, `add`, `rm`, `commit`,
//! `fetch`, `push`, `config`, `rev-parse`, `ls-files`, `branch`, `checkout`),
//! returning [`PorcelainError::UnsupportedCommand`] on unimplemented operations
//! instead of shelling out to an external Git binary.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fgit_types::{GitHashAlgorithm, GitOid};

use crate::PorcelainError;
use crate::hooks::HookPolicy;
use crate::path::RepoPath;
use crate::refs::{ExpectedOldOid, HeadTarget, parse_ref_name};
use crate::repo::{Repository, Signature};
use crate::transport::{
    CloneOptions, LocalTransport, PushRefUpdate, clone_repository, fetch_remote, push_remote,
};

/// Global options parsed before a `git` subcommand.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GitGlobalOptions {
    pub cwd: Option<PathBuf>,
    pub git_dir: Option<PathBuf>,
    pub work_tree: Option<PathBuf>,
    pub config_overrides: Vec<(String, String)>,
}

/// Supported `git` porcelain subcommands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GitCommand {
    Init {
        bare: bool,
        initial_branch: String,
        object_format: GitHashAlgorithm,
        directory: Option<PathBuf>,
    },
    Clone {
        url: String,
        directory: Option<PathBuf>,
        remote_name: String,
        branch: Option<String>,
    },
    Status {
        porcelain_v1: bool,
    },
    Add {
        paths: Vec<String>,
    },
    Rm {
        cached: bool,
        paths: Vec<String>,
    },
    Commit {
        message: String,
        author: Option<String>,
        allow_empty: bool,
    },
    Fetch {
        remote: String,
    },
    Push {
        remote: String,
        refspecs: Vec<String>,
        force: bool,
        force_with_lease: Option<(String, String)>,
    },
    Config {
        list: bool,
        unset: bool,
        key: Option<String>,
        value: Option<String>,
    },
    RevParse {
        rev: String,
    },
    LsFiles {
        stage: bool,
    },
    Branch {
        create_name: Option<String>,
    },
    Checkout {
        target: String,
    },
}

/// Parsed `git` invocation ready for execution or inspection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedGitInvocation {
    pub global: GitGlobalOptions,
    pub command: GitCommand,
}

/// Captured stdout/stderr output from executing a `git`-compatible command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitCommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Parses `git`-style argv (excluding the leading `"git"` program name).
pub fn parse_git_args(args: &[&str]) -> Result<ParsedGitInvocation, PorcelainError> {
    let mut global = GitGlobalOptions::default();
    let mut i = 0;

    while i < args.len() {
        let tok = args[i];
        if tok == "-C" {
            let dir = next_arg(args, &mut i, "-C")?;
            let path = PathBuf::from(dir);
            if path.is_absolute() {
                global.cwd = Some(path);
            } else if let Some(existing) = &mut global.cwd {
                existing.push(path);
            } else {
                global.cwd = Some(path);
            }
        } else if let Some(val) = tok.strip_prefix("--git-dir=") {
            global.git_dir = Some(PathBuf::from(val));
        } else if tok == "--git-dir" {
            let dir = next_arg(args, &mut i, "--git-dir")?;
            global.git_dir = Some(PathBuf::from(dir));
        } else if let Some(val) = tok.strip_prefix("--work-tree=") {
            global.work_tree = Some(PathBuf::from(val));
        } else if tok == "--work-tree" {
            let dir = next_arg(args, &mut i, "--work-tree")?;
            global.work_tree = Some(PathBuf::from(dir));
        } else if tok == "-c" {
            let kv = next_arg(args, &mut i, "-c")?;
            let Some((k, v)) = kv.split_once('=') else {
                return Err(PorcelainError::InvalidArguments {
                    detail: format!("-c expects key=value, got '{kv}'"),
                });
            };
            global.config_overrides.push((k.to_owned(), v.to_owned()));
        } else if tok.starts_with('-') {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("unsupported global option '{tok}'"),
            });
        } else {
            break;
        }
        i += 1;
    }

    let Some(&subcmd) = args.get(i) else {
        return Err(PorcelainError::InvalidArguments {
            detail: "missing git subcommand".to_owned(),
        });
    };
    let rest = &args[i + 1..];
    let command = match subcmd {
        "init" => parse_init(rest)?,
        "clone" => parse_clone(rest)?,
        "status" => parse_status(rest)?,
        "add" => parse_add(rest)?,
        "rm" => parse_rm(rest)?,
        "commit" => parse_commit(rest)?,
        "fetch" => parse_fetch(rest)?,
        "push" => parse_push(rest)?,
        "config" => parse_config(rest)?,
        "rev-parse" => parse_rev_parse(rest)?,
        "ls-files" => parse_ls_files(rest)?,
        "branch" => parse_branch(rest)?,
        "checkout" => parse_checkout(rest)?,
        other => {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("unsupported git subcommand '{other}'"),
            });
        }
    };

    Ok(ParsedGitInvocation { global, command })
}

/// Parses and executes a `git`-compatible command purely in-process through
/// `fgit-porcelain` (zero external `git` subprocesses).
pub fn run_git_command(
    args: &[&str],
    hook_policy: HookPolicy,
) -> Result<GitCommandOutput, PorcelainError> {
    let parsed = parse_git_args(args)?;
    let base_dir = parsed
        .global
        .cwd
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));

    match parsed.command {
        GitCommand::Init {
            bare,
            initial_branch,
            object_format,
            directory,
        } => {
            let target = match directory {
                Some(dir) if dir.is_absolute() => dir,
                Some(dir) => base_dir.join(dir),
                None => base_dir,
            };
            let repo = if bare {
                Repository::init_bare(&target, object_format, &initial_branch)?
            } else {
                Repository::init(&target, object_format, &initial_branch)?
            };
            apply_config_overrides(&repo, &parsed.global.config_overrides)?;
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout: format!(
                    "Initialized empty Git repository in {}\n",
                    repo.git_dir().display()
                ),
                stderr: String::new(),
            })
        }
        GitCommand::Clone {
            url,
            directory,
            remote_name,
            branch,
        } => {
            let dest = match directory {
                Some(dir) if dir.is_absolute() => dir,
                Some(dir) => base_dir.join(dir),
                None => base_dir.join(derive_clone_dir(&url)?),
            };
            let transport = if url.contains("://") || Path::new(&url).is_absolute() {
                LocalTransport::from_url(&url)?
            } else {
                LocalTransport::open(&base_dir.join(&url))?
            };
            let opts = CloneOptions {
                remote_name,
                branch,
                hook_policy,
            };
            let repo = clone_repository(&transport, &dest, &opts)?;
            apply_config_overrides(&repo, &parsed.global.config_overrides)?;
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout: format!("Cloned into {}\n", dest.display()),
                stderr: String::new(),
            })
        }
        other => {
            let repo = open_repo(&parsed.global, &base_dir)?.with_hook_policy(hook_policy);
            execute_repo_command(&repo, &parsed.global.config_overrides, other)
        }
    }
}

fn execute_repo_command(
    repo: &Repository,
    overrides: &[(String, String)],
    command: GitCommand,
) -> Result<GitCommandOutput, PorcelainError> {
    match command {
        GitCommand::Status { .. } => {
            let stdout = repo.status_porcelain_v1()?;
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            })
        }
        GitCommand::Add { paths } => {
            let mut rels = Vec::with_capacity(paths.len());
            for p in &paths {
                rels.push(RepoPath::try_new(p)?);
            }
            let _ = repo.add_paths(&rels)?;
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
        GitCommand::Rm { cached, paths } => {
            let index = repo.load_index()?;
            let mut rels = Vec::with_capacity(paths.len());
            for p in &paths {
                let rel = RepoPath::try_new(p)?;
                if !index.entries().iter().any(|e| e.path == rel) {
                    return Err(PorcelainError::InvalidPath {
                        path: p.clone(),
                        reason: "pathspec did not match any tracked files",
                    });
                }
                rels.push(rel);
            }
            let _ = repo.remove_paths(&rels, cached)?;
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
        GitCommand::Commit {
            message,
            author,
            allow_empty,
        } => {
            let cfg = repo.load_config()?;
            let author_sig = resolve_signature(author.as_deref(), &cfg, overrides, true)?;
            let committer_sig = resolve_signature(None, &cfg, overrides, false)?;
            let oid = repo.commit(&message, &author_sig, &committer_sig, allow_empty)?;
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout: format!("{oid}\n"),
                stderr: String::new(),
            })
        }
        GitCommand::Fetch { remote } => {
            let cfg = repo.load_config()?;
            let url = cfg
                .get_string(&format!("remote.{remote}.url"))?
                .ok_or_else(|| PorcelainError::InvalidConfig {
                    detail: format!("remote '{remote}' has no configured url"),
                })?;
            let transport = open_local_remote(repo, url)?;
            let report = fetch_remote(repo, &transport, &remote)?;
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout: format!(
                    "fetched {} refs ({} objects, {} pack bytes)\n",
                    report.updated_refs.len(),
                    report.objects_received,
                    report.pack_bytes
                ),
                stderr: String::new(),
            })
        }
        GitCommand::Push {
            remote,
            refspecs,
            force,
            force_with_lease,
        } => {
            let cfg = repo.load_config()?;
            let url = cfg
                .get_string(&format!("remote.{remote}.url"))?
                .ok_or_else(|| PorcelainError::InvalidConfig {
                    detail: format!("remote '{remote}' has no configured url"),
                })?;
            let transport = open_local_remote(repo, url)?;
            let updates = build_push_updates(repo, &remote, &refspecs, force, force_with_lease)?;
            let report = push_remote(repo, &transport, &remote, &updates)?;
            let mut stdout = String::new();
            for (r, oid) in &report.accepted_refs {
                use std::fmt::Write as _;
                let _ = writeln!(stdout, "{oid} {r}");
            }
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            })
        }
        GitCommand::Config {
            list,
            unset,
            key,
            value,
        } => {
            let mut cfg = repo.load_config()?;
            if list {
                let mut stdout = String::new();
                for entry in cfg.entries() {
                    use std::fmt::Write as _;
                    let _ = writeln!(stdout, "{}={}", entry.canonical_key(), entry.value);
                }
                return Ok(GitCommandOutput {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                });
            }
            let key = key.ok_or_else(|| PorcelainError::InvalidArguments {
                detail: "config requires a key".to_owned(),
            })?;
            if unset {
                let _ = cfg.unset(&key)?;
                repo.save_config(&cfg)?;
                return Ok(GitCommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            if let Some(val) = value {
                cfg.set(&key, &val)?;
                repo.save_config(&cfg)?;
                Ok(GitCommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            } else {
                let found = cfg
                    .get_string(&key)?
                    .ok_or_else(|| PorcelainError::InvalidConfig {
                        detail: format!("config key '{key}' not set"),
                    })?;
                Ok(GitCommandOutput {
                    exit_code: 0,
                    stdout: format!("{found}\n"),
                    stderr: String::new(),
                })
            }
        }
        GitCommand::RevParse { rev } => {
            let oid = repo.rev_parse(&rev)?;
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout: format!("{oid}\n"),
                stderr: String::new(),
            })
        }
        GitCommand::LsFiles { stage } => {
            let index = repo.load_index()?;
            let stdout = if stage {
                index.format_ls_files_stage()
            } else {
                let mut s = String::new();
                for e in index.entries() {
                    s.push_str(e.path.as_str());
                    s.push('\n');
                }
                s
            };
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            })
        }
        GitCommand::Branch { create_name } => {
            if let Some(name) = create_name {
                let oid = repo.create_branch(&name)?;
                Ok(GitCommandOutput {
                    exit_code: 0,
                    stdout: format!("{oid}\n"),
                    stderr: String::new(),
                })
            } else {
                let head = repo.refs().read_head()?;
                let mut stdout = String::new();
                for name in repo.refs().list_refs()?.keys() {
                    let s = name.to_string();
                    if let Some(branch) = s.strip_prefix("refs/heads/") {
                        let marker = match &head {
                            HeadTarget::Symbolic(h) if h == name => "* ",
                            _ => "  ",
                        };
                        use std::fmt::Write as _;
                        let _ = writeln!(stdout, "{marker}{branch}");
                    }
                }
                Ok(GitCommandOutput {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                })
            }
        }
        GitCommand::Checkout { target } => {
            let oid = repo.checkout(&target)?;
            Ok(GitCommandOutput {
                exit_code: 0,
                stdout: format!("HEAD is now at {oid}\n"),
                stderr: String::new(),
            })
        }
        GitCommand::Init { .. } | GitCommand::Clone { .. } => unreachable!(),
    }
}

fn open_local_remote(repo: &Repository, url: &str) -> Result<LocalTransport, PorcelainError> {
    if url.contains("://") || Path::new(url).is_absolute() {
        LocalTransport::from_url(url)
    } else {
        let base = repo.worktree().unwrap_or_else(|| repo.git_dir());
        LocalTransport::open(&base.join(url))
    }
}

fn open_repo(global: &GitGlobalOptions, base_dir: &Path) -> Result<Repository, PorcelainError> {
    if let Some(git_dir) = &global.git_dir {
        let resolved_git = if git_dir.is_absolute() {
            git_dir.clone()
        } else {
            base_dir.join(git_dir)
        };
        let resolved_wt = global.work_tree.as_ref().map(|wt| {
            if wt.is_absolute() {
                wt.clone()
            } else {
                base_dir.join(wt)
            }
        });
        Repository::open_explicit(&resolved_git, resolved_wt.as_deref())
    } else {
        Repository::open(base_dir)
    }
}

fn build_push_updates(
    repo: &Repository,
    remote: &str,
    refspecs: &[String],
    force: bool,
    lease: Option<(String, String)>,
) -> Result<Vec<PushRefUpdate>, PorcelainError> {
    let specs: Vec<String> = if refspecs.is_empty() {
        match repo.refs().read_head()? {
            HeadTarget::Symbolic(ref_name) => vec![ref_name.to_string()],
            HeadTarget::Detached(_) => {
                return Err(PorcelainError::InvalidArguments {
                    detail: "push from detached HEAD requires an explicit refspec".to_owned(),
                });
            }
        }
    } else {
        refspecs.to_vec()
    };

    let mut updates = Vec::with_capacity(specs.len());
    for raw_spec in specs {
        let (forced_spec, spec) = raw_spec
            .strip_prefix('+')
            .map_or((false, raw_spec.as_str()), |s| (true, s));
        let (src, dst) = spec.split_once(':').unwrap_or((spec, spec));
        if src.is_empty() {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("ref deletion refspec '{raw_spec}' is not yet supported via CLI"),
            });
        }
        let local_oid = repo.rev_parse(src)?;
        let remote_ref_str = if dst == "HEAD" {
            match repo.refs().read_head()? {
                HeadTarget::Symbolic(ref_name) => ref_name.to_string(),
                HeadTarget::Detached(_) => {
                    return Err(PorcelainError::InvalidArguments {
                        detail: "cannot push to destination 'HEAD' from detached HEAD".to_owned(),
                    });
                }
            }
        } else if dst.starts_with("refs/") {
            dst.to_owned()
        } else {
            format!("refs/heads/{dst}")
        };
        let remote_ref = parse_ref_name(&remote_ref_str)?;

        let (expected_old, allow_nff) = if let Some((lease_ref, lease_oid_str)) = &lease {
            let norm_lease = if lease_ref.starts_with("refs/") {
                lease_ref.clone()
            } else {
                format!("refs/heads/{lease_ref}")
            };
            if norm_lease == remote_ref_str {
                let exp = if lease_oid_str.is_empty() {
                    ExpectedOldOid::MustNotExist
                } else {
                    let oid = GitOid::from_hex(repo.format(), lease_oid_str).map_err(|err| {
                        PorcelainError::InvalidOid {
                            detail: format!("invalid --force-with-lease OID: {err}"),
                        }
                    })?;
                    ExpectedOldOid::Exact(oid)
                };
                (exp, true)
            } else {
                (ExpectedOldOid::Any, force || forced_spec)
            }
        } else if force || forced_spec {
            (ExpectedOldOid::Any, true)
        } else {
            let tracking = remote_ref_str
                .strip_prefix("refs/heads/")
                .and_then(|b| parse_ref_name(&format!("refs/remotes/{remote}/{b}")).ok())
                .and_then(|r| repo.refs().resolve_ref(&r).ok().flatten());
            let exp = tracking.map_or(ExpectedOldOid::Any, ExpectedOldOid::Exact);
            (exp, false)
        };

        updates.push(PushRefUpdate {
            local_oid,
            remote_ref,
            expected_old,
            allow_non_fast_forward: allow_nff,
        });
    }
    Ok(updates)
}

fn resolve_signature(
    explicit_author: Option<&str>,
    cfg: &crate::config::GitConfig,
    overrides: &[(String, String)],
    is_author: bool,
) -> Result<Signature, PorcelainError> {
    let find_override = |key: &str| -> Option<&str> {
        overrides
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    };
    let (timestamp_secs, tz_offset) =
        resolve_commit_timestamp_with(is_author, |var| std::env::var(var).ok())?;
    if let Some(raw) = explicit_author {
        let Some((name, rest)) = raw.split_once('<') else {
            return Err(PorcelainError::InvalidArguments {
                detail: format!("invalid --author '{raw}' (expected 'Name <email>')"),
            });
        };
        let Some(email) = rest.strip_suffix('>') else {
            return Err(PorcelainError::InvalidArguments {
                detail: format!("invalid --author '{raw}' (expected 'Name <email>')"),
            });
        };
        return Ok(Signature::new(
            name.trim(),
            email.trim(),
            timestamp_secs,
            tz_offset,
        ));
    }
    let name = find_override("user.name")
        .or(cfg.get_string("user.name")?)
        .unwrap_or("FrankenGit User");
    let email = find_override("user.email")
        .or(cfg.get_string("user.email")?)
        .unwrap_or("user@frankengit.invalid");
    Ok(Signature::new(name, email, timestamp_secs, tz_offset))
}

fn resolve_commit_timestamp_with<F>(
    is_author: bool,
    lookup: F,
) -> Result<(i64, String), PorcelainError>
where
    F: Fn(&str) -> Option<String>,
{
    let vars = if is_author {
        ["GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE"]
    } else {
        ["GIT_COMMITTER_DATE", "GIT_AUTHOR_DATE"]
    };
    for var in vars {
        if let Some(raw) = lookup(var) {
            let trimmed = raw.trim();
            let normalized = trimmed.strip_prefix('@').unwrap_or(trimmed);
            let mut parts = normalized.split_whitespace();
            let Some(secs_str) = parts.next() else {
                return Err(PorcelainError::InvalidArguments {
                    detail: format!("invalid {var} timestamp '{trimmed}'"),
                });
            };
            let secs = secs_str
                .parse::<i64>()
                .map_err(|_| PorcelainError::InvalidArguments {
                    detail: format!("invalid {var} timestamp '{trimmed}'"),
                })?;
            let tz = match (parts.next(), parts.next()) {
                (None, None) => "+0000".to_owned(),
                (Some(tz_str), None) => tz_str.to_owned(),
                (Some(_) | None, Some(_)) => {
                    return Err(PorcelainError::InvalidArguments {
                        detail: format!("invalid {var} timestamp '{trimmed}'"),
                    });
                }
            };
            return Ok((secs, tz));
        }
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
        PorcelainError::InvalidArguments {
            detail: "system clock predates UNIX_EPOCH".to_owned(),
        }
    })?;
    let secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    Ok((secs, "+0000".to_owned()))
}

fn apply_config_overrides(
    repo: &Repository,
    overrides: &[(String, String)],
) -> Result<(), PorcelainError> {
    if overrides.is_empty() {
        return Ok(());
    }
    let mut cfg = repo.load_config()?;
    for (k, v) in overrides {
        cfg.set(k, v)?;
    }
    repo.save_config(&cfg)
}

fn derive_clone_dir(url: &str) -> Result<String, PorcelainError> {
    let trimmed = url.trim_end_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or("");
    let derived = base.strip_suffix(".git").unwrap_or(base);
    if derived.is_empty()
        || derived == "."
        || derived == ".."
        || derived.eq_ignore_ascii_case(".git")
        || derived.contains('/')
        || derived.contains('\\')
        || derived.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(PorcelainError::InvalidArguments {
            detail: format!(
                "cannot derive safe clone target directory from '{}'",
                crate::redact_url_credentials(url)
            ),
        });
    }
    Ok(derived.to_owned())
}

fn next_arg<'a>(args: &[&'a str], idx: &mut usize, flag: &str) -> Result<&'a str, PorcelainError> {
    *idx += 1;
    args.get(*idx)
        .copied()
        .ok_or_else(|| PorcelainError::InvalidArguments {
            detail: format!("missing value for {flag}"),
        })
}

fn parse_init(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut bare = false;
    let mut initial_branch = "main".to_owned();
    let mut object_format = GitHashAlgorithm::Sha1;
    let mut directory = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--bare" => bare = true,
            "-b" | "--initial-branch" => {
                next_arg(args, &mut i, "--initial-branch")?.clone_into(&mut initial_branch);
            }
            tok if tok.starts_with("--initial-branch=") => {
                tok["--initial-branch=".len()..].clone_into(&mut initial_branch);
            }
            "--object-format=sha1" => object_format = GitHashAlgorithm::Sha1,
            "--object-format=sha256" => object_format = GitHashAlgorithm::Sha256,
            tok if tok.starts_with("--object-format=") => {
                return Err(PorcelainError::InvalidArguments {
                    detail: format!("unsupported object format option '{tok}'"),
                });
            }
            tok if tok.starts_with('-') => {
                return Err(PorcelainError::UnsupportedCommand {
                    detail: format!("unsupported init option '{tok}'"),
                });
            }
            pos => {
                if directory.is_some() {
                    return Err(PorcelainError::InvalidArguments {
                        detail: format!("init accepts at most one directory, got extra '{pos}'"),
                    });
                }
                directory = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }
    Ok(GitCommand::Init {
        bare,
        initial_branch,
        object_format,
        directory,
    })
}

fn parse_clone(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut remote_name = "origin".to_owned();
    let mut branch = None;
    let mut positionals = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "-o" | "--origin" => next_arg(args, &mut i, "--origin")?.clone_into(&mut remote_name),
            "-b" | "--branch" => branch = Some(next_arg(args, &mut i, "--branch")?.to_owned()),
            tok if tok.starts_with('-') => {
                return Err(PorcelainError::UnsupportedCommand {
                    detail: format!("unsupported clone option '{tok}'"),
                });
            }
            pos => positionals.push(pos),
        }
        i += 1;
    }
    let Some(&url) = positionals.first() else {
        return Err(PorcelainError::InvalidArguments {
            detail: "clone requires a source repository url".to_owned(),
        });
    };
    if positionals.len() > 2 {
        return Err(PorcelainError::InvalidArguments {
            detail: format!(
                "clone accepts at most <url> [<directory>], got {} arguments",
                positionals.len()
            ),
        });
    }
    let directory = positionals.get(1).map(PathBuf::from);
    Ok(GitCommand::Clone {
        url: url.to_owned(),
        directory,
        remote_name,
        branch,
    })
}

fn parse_status(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut porcelain_v1 = false;
    for &tok in args {
        match tok {
            "--porcelain" | "--porcelain=v1" | "--porcelain=1" | "-s" | "--short" => {
                porcelain_v1 = true;
            }
            "-uall" | "--untracked-files=all" | "--untracked-files=normal" => {}
            other => {
                return Err(PorcelainError::UnsupportedCommand {
                    detail: format!("unsupported status option '{other}'"),
                });
            }
        }
    }
    Ok(GitCommand::Status { porcelain_v1 })
}

fn parse_add(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut paths = Vec::new();
    let mut after_double_dash = false;
    for &tok in args {
        if !after_double_dash && tok == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && tok.starts_with('-') {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("unsupported add option '{tok}'"),
            });
        }
        paths.push(tok.to_owned());
    }
    if paths.is_empty() {
        return Err(PorcelainError::InvalidArguments {
            detail: "add requires at least one path".to_owned(),
        });
    }
    Ok(GitCommand::Add { paths })
}

fn parse_rm(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut cached = false;
    let mut paths = Vec::new();
    let mut after_double_dash = false;
    for &tok in args {
        if !after_double_dash {
            match tok {
                "--cached" => {
                    cached = true;
                    continue;
                }
                "--" => {
                    after_double_dash = true;
                    continue;
                }
                other if other.starts_with('-') => {
                    return Err(PorcelainError::UnsupportedCommand {
                        detail: format!("unsupported rm option '{other}'"),
                    });
                }
                _ => {}
            }
        }
        paths.push(tok.to_owned());
    }
    if paths.is_empty() {
        return Err(PorcelainError::InvalidArguments {
            detail: "rm requires at least one path".to_owned(),
        });
    }
    Ok(GitCommand::Rm { cached, paths })
}

fn parse_commit(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut message = None;
    let mut author = None;
    let mut allow_empty = false;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "-m" | "--message" => message = Some(next_arg(args, &mut i, "-m")?.to_owned()),
            "--author" => author = Some(next_arg(args, &mut i, "--author")?.to_owned()),
            "--allow-empty" => allow_empty = true,
            other => {
                return Err(PorcelainError::UnsupportedCommand {
                    detail: format!("unsupported commit option '{other}'"),
                });
            }
        }
        i += 1;
    }
    let message = message.ok_or_else(|| PorcelainError::InvalidArguments {
        detail: "commit requires -m <message>".to_owned(),
    })?;
    Ok(GitCommand::Commit {
        message,
        author,
        allow_empty,
    })
}

fn parse_fetch(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut remote: Option<String> = None;
    for &tok in args {
        if tok.starts_with('-') {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("unsupported fetch option '{tok}'"),
            });
        }
        if remote.is_some() {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("explicit fetch refspec '{tok}' is not supported"),
            });
        }
        remote = Some(tok.to_owned());
    }
    Ok(GitCommand::Fetch {
        remote: remote.unwrap_or_else(|| "origin".to_owned()),
    })
}

fn parse_push(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut force = false;
    let mut force_with_lease = None;
    let mut positionals = Vec::new();
    for &tok in args {
        if tok == "--force" || tok == "-f" {
            force = true;
        } else if let Some(spec) = tok.strip_prefix("--force-with-lease=") {
            if force_with_lease.is_some() {
                return Err(PorcelainError::InvalidArguments {
                    detail: "duplicate --force-with-lease option".to_owned(),
                });
            }
            let Some((r, oid)) = spec.split_once(':') else {
                return Err(PorcelainError::InvalidArguments {
                    detail: format!("--force-with-lease expects <ref>:<oid>, got '{spec}'"),
                });
            };
            force_with_lease = Some((r.to_owned(), oid.to_owned()));
        } else if tok.starts_with('-') {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("unsupported push option '{tok}'"),
            });
        } else {
            positionals.push(tok);
        }
    }
    let remote = positionals.first().copied().unwrap_or("origin").to_owned();
    let refspecs: Vec<String> = positionals
        .iter()
        .skip(1)
        .map(|s| (*s).to_owned())
        .collect();
    for raw_spec in &refspecs {
        let spec = raw_spec.strip_prefix('+').unwrap_or(raw_spec);
        if spec.starts_with(':') {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("ref deletion refspec '{raw_spec}' is not yet supported via CLI"),
            });
        }
    }
    Ok(GitCommand::Push {
        remote,
        refspecs,
        force,
        force_with_lease,
    })
}

fn parse_config(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut list = false;
    let mut unset = false;
    let mut get = false;
    let mut positionals = Vec::new();
    for &tok in args {
        match tok {
            "--list" | "-l" => list = true,
            "--unset" => unset = true,
            "--get" => get = true,
            other if other.starts_with('-') => {
                return Err(PorcelainError::UnsupportedCommand {
                    detail: format!("unsupported config option '{other}'"),
                });
            }
            pos => positionals.push(pos),
        }
    }
    if usize::from(list) + usize::from(unset) + usize::from(get) > 1 {
        return Err(PorcelainError::InvalidArguments {
            detail: format!("mutually exclusive config flags: {args:?}"),
        });
    }
    if (list && !positionals.is_empty())
        || ((unset || get) && positionals.len() != 1)
        || positionals.len() > 2
    {
        return Err(PorcelainError::InvalidArguments {
            detail: format!("invalid config arguments: {args:?}"),
        });
    }
    Ok(GitCommand::Config {
        list,
        unset,
        key: positionals.first().map(|s| (*s).to_owned()),
        value: positionals.get(1).map(|s| (*s).to_owned()),
    })
}

fn parse_rev_parse(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut rev: Option<String> = None;
    for &tok in args {
        if tok == "--verify" {
            continue;
        }
        if tok.starts_with('-') {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("unsupported rev-parse option '{tok}'"),
            });
        }
        if rev.is_some() {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!("multiple rev-parse arguments are unsupported: '{tok}'"),
            });
        }
        rev = Some(tok.to_owned());
    }
    let rev = rev.ok_or_else(|| PorcelainError::InvalidArguments {
        detail: "rev-parse requires a revision".to_owned(),
    })?;
    Ok(GitCommand::RevParse { rev })
}

fn parse_ls_files(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    let mut stage = false;
    for &tok in args {
        match tok {
            "--stage" | "-s" => stage = true,
            other => {
                return Err(PorcelainError::UnsupportedCommand {
                    detail: format!("unsupported ls-files option '{other}'"),
                });
            }
        }
    }
    Ok(GitCommand::LsFiles { stage })
}

fn parse_branch(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    match args {
        [] => Ok(GitCommand::Branch { create_name: None }),
        [name] if !name.starts_with('-') => Ok(GitCommand::Branch {
            create_name: Some((*name).to_owned()),
        }),
        _ => Err(PorcelainError::UnsupportedCommand {
            detail: format!("unsupported branch arguments: {args:?}"),
        }),
    }
}

fn parse_checkout(args: &[&str]) -> Result<GitCommand, PorcelainError> {
    match args {
        [target] if !target.starts_with('-') => Ok(GitCommand::Checkout {
            target: (*target).to_owned(),
        }),
        _ => Err(PorcelainError::UnsupportedCommand {
            detail: format!("unsupported checkout arguments: {args:?}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_timestamp_prefers_author_date_for_author_and_committer_date_for_committer() {
        let lookup_both = |var: &str| match var {
            "GIT_AUTHOR_DATE" => Some("@1700000111 -0500".to_owned()),
            "GIT_COMMITTER_DATE" => Some("1700000222 +0200".to_owned()),
            _ => None,
        };
        assert_eq!(
            resolve_commit_timestamp_with(true, lookup_both).expect("author timestamp"),
            (1_700_000_111, "-0500".to_owned())
        );
        assert_eq!(
            resolve_commit_timestamp_with(false, lookup_both).expect("committer timestamp"),
            (1_700_000_222, "+0200".to_owned())
        );

        let lookup_only_author = |var: &str| match var {
            "GIT_AUTHOR_DATE" => Some("1700000333".to_owned()),
            _ => None,
        };
        assert_eq!(
            resolve_commit_timestamp_with(false, lookup_only_author)
                .expect("committer falls back to author date"),
            (1_700_000_333, "+0000".to_owned())
        );

        let lookup_bad = |var: &str| match var {
            "GIT_AUTHOR_DATE" => Some("not-a-timestamp".to_owned()),
            _ => None,
        };
        assert!(matches!(
            resolve_commit_timestamp_with(true, lookup_bad),
            Err(PorcelainError::InvalidArguments { .. })
        ));
    }
}
