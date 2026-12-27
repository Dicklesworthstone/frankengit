#![forbid(unsafe_code)]

//! Host-target DSR release-attempt execution backed by `fgit-runner`
//! obligations and `fgit-release` durable root-last manifests
//! (`frankengit-0zjt`, `frankengit-fg035-dsr-release-crz`).
//!
//! # Architectural boundary
//!
//! - `fgit-release` (L2) owns the immutable attempt identity, commit-derived
//!   source tree verification ([`GitObjectTreeAssembler`]), owner-only signing
//!   key loading ([`FileReleaseKeyProvider`]), hash-chained [`AttemptJournal`],
//!   real-file [`fgit_release::FilesystemAssetInventory`], and root-last
//!   [`SignedReleaseManifest`].
//! - `fgit-runner` (L3) owns the immutable [`fgit_runner::BuildInputCapsule`]
//!   commitment and the shell-free, owned-process-group, bounded-timeout
//!   process executor (`fgit_runner::workflow::run_trusted_command`).
//! - `fgit-cli` (L4) connects L2 and L3 without violating `crate_layers.tsv`.
//!
//! # Non-claims
//!
//! Executing the host target through `fgit-runner`'s trusted-command boundary
//! proves bounded process-group execution, exact commit-tree binding, real
//! staged binary digest verification, hash-chained journal durability, and
//! Ed25519 signature verification of the root-last local manifest. It does NOT
//! claim cross-compilation for non-host targets (which fail closed with exit 3
//! and withhold the manifest), hostile-code isolation, or external distribution
//! publication.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_identity::entitlement::json_quote;
use fgit_release::{
    AttemptInputs, AttemptJournal, AttemptRunnerRefusal, CommitDerivedSnapshot,
    FileReleaseKeyProvider, GitObjectTreeAssembler, HostFingerprint, MatrixOutcome,
    ReleaseKeyProvider, TargetAsset, TargetMatrix, TargetSpec, TargetStep, TargetStepResult,
    ToolchainIdentity, attempt_identity,
};
use fgit_types::GitOid;

use crate::release_rc_commands::{
    hex_lower, load_verifying_key_file, parse_commit_oid, sha256_file, write_atomic,
};

const RUNNER_RECEIPT_DOMAIN: &[u8] = b"frankengit/release-runner-receipt/v1\0";
const DEFAULT_TIMEOUT_SECS: u64 = 1800;
const MAX_TIMEOUT_SECS: u64 = 3600;
const EXIT_OK: u8 = 0;
const EXIT_BUILD_FAILED: u8 = 1;
const EXIT_REFUSED: u8 = 2;
const EXIT_TARGET_UNAVAILABLE: u8 = 3;

const USAGE: &str = "\
usage:
  fg release-attempt run --repo-root <clean-git-checkout> --attempt-root <dir>
    --source-commit <40|64hex> --key-file <FGIT_RELEASE_KEY_V1>
    --cargo-target-dir <private-target-dir> --target <triple> [--target <triple> ...]
    [--package <crate>] [--bin <binary>] [--profile debug|release]
    [--toolchain <channel>] [--cargo-bin <abs-cargo-path>] [--jobs <1..256>]
    [--timeout-secs <1..3600>] [--pubkey-output <pubkey.hex>]
  fg release-attempt verify --repo-root <clean-git-checkout> --attempt-root <dir>
    --source-commit <40|64hex> --pubkey-file <pubkey.hex>
    --target <triple> [--target <triple> ...]
    [--package <crate>] [--bin <binary>] [--profile debug|release]
    [--toolchain <channel>]

Executes a bounded DSR release target matrix through fgit-runner obligations
and emits the root-last Ed25519-signed ReleaseManifest only after every
requested target passes. Unsupported targets refuse with exit 3 and withhold
the manifest.";

/// Cargo build profile selected for a release attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildProfile {
    Debug,
    Release,
}

impl BuildProfile {
    /// Parses `debug` or `release`.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "debug" => Ok(Self::Debug),
            "release" => Ok(Self::Release),
            other => Err(format!(
                "invalid --profile {other:?}: expected `debug` or `release`"
            )),
        }
    }

    /// Directory name under `<cargo-target-dir>/<target>/`.
    #[must_use]
    pub const fn target_subdir(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
        }
    }

    /// Canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.target_subdir()
    }
}

/// Canonical Rust target triple for this compiled host binary.
#[must_use]
pub fn host_target_triple() -> String {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("x86_64", "linux") => "x86_64-unknown-linux-gnu".to_owned(),
        ("aarch64", "linux") => "aarch64-unknown-linux-gnu".to_owned(),
        ("x86_64", "macos") => "x86_64-apple-darwin".to_owned(),
        ("aarch64", "macos") => "aarch64-apple-darwin".to_owned(),
        ("x86_64", "windows") => "x86_64-pc-windows-msvc".to_owned(),
        (arch, os) => format!("{arch}-unknown-{os}"),
    }
}

/// Structured execution receipt produced by [`RunnerTargetStep`] for one target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunnerTargetExecutionReceipt {
    pub target: String,
    pub capsule_id: String,
    pub runner_receipt: [u8; 32],
    pub binary_asset_path: String,
    pub binary_sha256: String,
    pub checksum_asset_path: String,
    pub stdout_log_path: PathBuf,
    pub stderr_log_path: PathBuf,
    pub receipt_file_path: PathBuf,
    pub elapsed_ms: u64,
    pub exit_code: i32,
}

/// Configuration for [`RunnerTargetStep`].
#[derive(Clone, Debug)]
pub struct RunnerTargetStepConfig {
    pub repo_root: PathBuf,
    pub source_commit: GitOid,
    pub tree_digest: [u8; 32],
    pub tree_file_count: u64,
    pub dependency_lock_digest: [u8; 32],
    pub toolchain_channel: String,
    pub cargo_program: PathBuf,
    pub cargo_target_dir: PathBuf,
    pub profile: BuildProfile,
    pub package: Option<String>,
    pub bin_name: String,
    pub host_target: String,
    pub timeout: Duration,
    pub jobs: Option<u16>,
    pub logs_dir: PathBuf,
}

/// Production [`TargetStep`] implementation that lowers each supported host
/// target into a bounded `fgit-runner` capsule + trusted-command execution and
/// refuses unsupported targets with [`TargetStepResult::Unavailable`].
#[derive(Debug)]
pub struct RunnerTargetStep {
    config: RunnerTargetStepConfig,
    receipts: BTreeMap<String, RunnerTargetExecutionReceipt>,
}

impl RunnerTargetStep {
    /// Creates a new `fgit-runner`-backed target step executor.
    #[must_use]
    pub fn new(config: RunnerTargetStepConfig) -> Self {
        Self {
            config,
            receipts: BTreeMap::new(),
        }
    }

    /// Receipts captured for every target executed in this attempt.
    #[must_use]
    pub const fn receipts(&self) -> &BTreeMap<String, RunnerTargetExecutionReceipt> {
        &self.receipts
    }

    fn build_cargo_args(&self, target_name: &str) -> Vec<String> {
        let mut args = vec![
            "build".to_owned(),
            "--locked".to_owned(),
            "--target".to_owned(),
            target_name.to_owned(),
        ];
        if let Some(package) = &self.config.package {
            args.push("-p".to_owned());
            args.push(package.clone());
        }
        args.push("--bin".to_owned());
        args.push(self.config.bin_name.clone());
        if self.config.profile == BuildProfile::Release {
            args.push("--release".to_owned());
        }
        if let Some(jobs) = self.config.jobs {
            args.push("--jobs".to_owned());
            args.push(jobs.to_string());
        }
        args
    }

    #[cfg(target_os = "linux")]
    fn compute_capsule_id(&self, cargo_args: &[String]) -> Result<String, String> {
        use fgit_runner::{
            BuildCommand, BuildInputCapsule, Commitment, EnvironmentBinding, RunnerText,
            SourceObject,
        };

        let authority_head = Commitment::of_bytes(self.config.source_commit.to_string().as_bytes());
        let tree_commitment = Commitment::of_bytes(&self.config.tree_digest);
        let source_objects = vec![SourceObject::new(
            tree_commitment,
            self.config.tree_file_count.max(1),
        )];
        let dependency_lock = Commitment::of_bytes(&self.config.dependency_lock_digest);
        let toolchain = runner_text_bounded("toolchain", &self.config.toolchain_channel)?;
        let program_text = runner_text_bounded(
            "command_program",
            &self.config.cargo_program.display().to_string(),
        )?;
        let mut argv = Vec::with_capacity(cargo_args.len());
        for arg in cargo_args {
            argv.push(runner_text_bounded("command_arg", arg)?);
        }
        let command =
            BuildCommand::new(program_text, argv).map_err(|error| format!("{error:?}"))?;
        let target_dir_value = runner_text_bounded(
            "cargo_target_dir",
            &self.config.cargo_target_dir.display().to_string(),
        )?;
        let env_name = RunnerText::parse("environment_name", "CARGO_TARGET_DIR")
            .map_err(|error| format!("{error:?}"))?;
        let env = vec![
            EnvironmentBinding::new(env_name, target_dir_value)
                .map_err(|error| format!("{error:?}"))?,
        ];
        let capsule = BuildInputCapsule::new(
            authority_head,
            source_objects,
            dependency_lock,
            toolchain,
            command,
            env,
        )
        .map_err(|error| format!("{error:?}"))?;
        Ok(capsule.id().to_string())
    }

    #[cfg(not(target_os = "linux"))]
    fn execute_host_build(&mut self, target: &TargetSpec) -> TargetStepResult {
        TargetStepResult::Unavailable {
            reason: format!(
                "target {} cannot be built on {}: fgit-runner host obligation requires Linux",
                target.name(),
                std::env::consts::OS
            ),
        }
    }

    /// Where the build's error output for `target` goes.
    fn stderr_log(&self, target: &str) -> PathBuf {
        let name = format!("{}.stderr.log", sanitize_filename(target));
        self.config.logs_dir.join(name)
    }

    #[cfg(target_os = "linux")]
    fn execute_host_build(&mut self, target: &TargetSpec) -> TargetStepResult {
        use fgit_runner::workflow::{TrustedCommandOutcome, run_trusted_command};

        if !self.config.cargo_program.is_absolute() {
            return TargetStepResult::Failed {
                detail: format!(
                    "cargo executable {} must be an absolute path",
                    self.config.cargo_program.display()
                ),
            };
        }
        if let Err(error) = fs::create_dir_all(&self.config.logs_dir) {
            return TargetStepResult::Failed {
                detail: format!("cannot create runner logs directory: {error}"),
            };
        }
        if let Err(error) = fs::create_dir_all(&self.config.cargo_target_dir) {
            return TargetStepResult::Failed {
                detail: format!("cannot create cargo target directory: {error}"),
            };
        }

        let cargo_args = self.build_cargo_args(target.name());
        let capsule_id = match self.compute_capsule_id(&cargo_args) {
            Ok(id) => id,
            Err(detail) => {
                return TargetStepResult::Failed {
                    detail: format!("failed to build fgit-runner input capsule: {detail}"),
                };
            }
        };

        let safe_name = sanitize_filename(target.name());
        let stdout_path = self.config.logs_dir.join(format!("{safe_name}.stdout.log"));
        let stderr_path = self.stderr_log(target.name());
        let stdout_file = match File::create(&stdout_path) {
            Ok(file) => file,
            Err(error) => {
                return TargetStepResult::Failed {
                    detail: format!("cannot open runner stdout capture: {error}"),
                };
            }
        };
        let stderr_file = match File::create(&stderr_path) {
            Ok(file) => file,
            Err(error) => {
                return TargetStepResult::Failed {
                    detail: format!("cannot open runner stderr capture: {error}"),
                };
            }
        };

        let mut command = Command::new(&self.config.cargo_program);
        command
            .args(&cargo_args)
            .current_dir(&self.config.repo_root)
            .env("CARGO_TARGET_DIR", &self.config.cargo_target_dir)
            // The output goes to log files, and the first error of it into the report.
            .env("CARGO_TERM_COLOR", "never")
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));

        let started = Instant::now();
        let live = || true;
        let observation = match run_trusted_command(&mut command, self.config.timeout, &live) {
            Ok(obs) => obs,
            Err(error) => {
                return TargetStepResult::Failed {
                    detail: format!("fgit-runner trusted command error: {error}"),
                };
            }
        };
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        match observation.outcome {
            TrustedCommandOutcome::Cancelled => return TargetStepResult::Cancelled,
            TrustedCommandOutcome::TimedOut => {
                return TargetStepResult::Failed {
                    detail: format!(
                        "fgit-runner host build timed out after {}s",
                        self.config.timeout.as_secs()
                    ),
                };
            }
            TrustedCommandOutcome::ContainmentFailure => {
                return TargetStepResult::Failed {
                    detail: "fgit-runner process-group containment failure".to_owned(),
                };
            }
            TrustedCommandOutcome::Exited => {}
        }

        let exit_code = observation
            .status
            .and_then(|status| status.code())
            .unwrap_or(-1);
        if exit_code != 0 {
            let excerpt = read_error_excerpt(&stderr_path, 160);
            return TargetStepResult::Failed {
                detail: format!("cargo build exited {exit_code}: {excerpt}"),
            };
        }

        let built_binary = self
            .config
            .cargo_target_dir
            .join(target.name())
            .join(self.config.profile.target_subdir())
            .join(&self.config.bin_name);
        let binary_digest = match sha256_file(&built_binary) {
            Ok(digest) => digest,
            Err(detail) => {
                return TargetStepResult::Failed {
                    detail: format!(
                        "expected built binary {} unavailable: {detail}",
                        built_binary.display()
                    ),
                };
            }
        };
        let binary_sha256 = hex_lower(&binary_digest);

        let binary_asset_rel = binary_asset_path(target.name(), &self.config.bin_name);
        let checksum_asset_rel = checksum_asset_path(target.name(), &self.config.bin_name);
        if let Err(detail) = stage_target_outputs(
            target.staging_directory(),
            &built_binary,
            &binary_asset_rel,
            &checksum_asset_rel,
            &binary_sha256,
        ) {
            return TargetStepResult::Failed { detail };
        }

        let stdout_digest = sha256_file(&stdout_path).unwrap_or([0_u8; 32]);
        let stderr_digest = sha256_file(&stderr_path).unwrap_or([0_u8; 32]);
        let runner_receipt = compute_runner_receipt_digest(
            &capsule_id,
            target.name(),
            exit_code,
            &stdout_digest,
            &stderr_digest,
            &binary_digest,
        );

        let receipt_file_path = self
            .config
            .logs_dir
            .join(format!("{safe_name}.runner-receipt.json"));
        let receipt_json = format!(
            "{{\"type\":\"fgit_runner_release_receipt\",\"schema_version\":1,\"target\":{},\"capsule_id\":{},\"runner_receipt\":{},\"binary_asset\":{},\"binary_sha256\":{},\"checksum_asset\":{},\"stdout_sha256\":{},\"stderr_sha256\":{},\"exit_code\":{},\"elapsed_ms\":{},\"retain_workspace\":{}}}\n",
            json_quote(target.name()),
            json_quote(&capsule_id),
            json_quote(&hex_lower(&runner_receipt)),
            json_quote(&binary_asset_rel),
            json_quote(&binary_sha256),
            json_quote(&checksum_asset_rel),
            json_quote(&hex_lower(&stdout_digest)),
            json_quote(&hex_lower(&stderr_digest)),
            exit_code,
            elapsed_ms,
            observation.retain_workspace,
        );
        if let Err(detail) = write_atomic(&receipt_file_path, receipt_json.as_bytes(), 0o644) {
            return TargetStepResult::Failed {
                detail: format!("cannot persist runner receipt: {detail}"),
            };
        }

        self.receipts.insert(
            target.name().to_owned(),
            RunnerTargetExecutionReceipt {
                target: target.name().to_owned(),
                capsule_id,
                runner_receipt,
                binary_asset_path: binary_asset_rel,
                binary_sha256,
                checksum_asset_path: checksum_asset_rel,
                stdout_log_path: stdout_path,
                stderr_log_path: stderr_path,
                receipt_file_path,
                elapsed_ms,
                exit_code,
            },
        );

        TargetStepResult::Passed { runner_receipt }
    }
}

impl TargetStep for RunnerTargetStep {
    fn execute(&mut self, target: &TargetSpec) -> TargetStepResult {
        if target.name() != self.config.host_target {
            return TargetStepResult::Unavailable {
                reason: format!(
                    "requested target {} is unavailable on host {} (no cross-target fgit-runner builder)",
                    target.name(),
                    self.config.host_target
                ),
            };
        }
        self.execute_host_build(target)
    }
}

#[cfg(target_os = "linux")]
fn runner_text_bounded(
    field: &'static str,
    value: &str,
) -> Result<fgit_runner::RunnerText, String> {
    if value.len() <= fgit_runner::MAX_RUNNER_TEXT_BYTES
        && !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        fgit_runner::RunnerText::parse(field, value).map_err(|error| format!("{error:?}"))
    } else {
        let digest = hex_lower(&fgit_crypto::sha256_digest(value.as_bytes()));
        let hashed = format!("sha256:{digest}");
        fgit_runner::RunnerText::parse(field, &hashed).map_err(|error| format!("{error:?}"))
    }
}

fn sanitize_filename(target: &str) -> String {
    target
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.' {
                char::from(byte)
            } else {
                '_'
            }
        })
        .collect()
}

/// The first error cargo printed, or its last words if no line starts with `error`. Cargo ends a
/// failed build with a count of errors or a general hint, neither of which says what went wrong.
fn read_error_excerpt(path: &Path, max_chars: usize) -> String {
    let Ok(bytes) = fs::read(path) else {
        return "stderr unavailable".to_owned();
    };
    let text = String::from_utf8_lossy(&bytes);
    text.lines()
        .find(|line| line.starts_with("error"))
        .or_else(|| text.lines().rev().find(|line| !line.trim().is_empty()))
        .unwrap_or("no diagnostic output")
        .trim()
        .chars()
        .take(max_chars)
        .collect()
}

fn compute_runner_receipt_digest(
    capsule_id: &str,
    target: &str,
    exit_code: i32,
    stdout_digest: &[u8; 32],
    stderr_digest: &[u8; 32],
    binary_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(RUNNER_RECEIPT_DOMAIN);
    hasher.update(capsule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(target.as_bytes());
    hasher.update(b"\0");
    hasher.update(&exit_code.to_be_bytes());
    hasher.update(stdout_digest);
    hasher.update(stderr_digest);
    hasher.update(binary_digest);
    hasher.finish()
}

fn stage_target_outputs(
    staging_dir: &Path,
    built_binary: &Path,
    binary_rel: &str,
    checksum_rel: &str,
    binary_sha256: &str,
) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(staging_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "target staging directory {} is not a regular directory",
                staging_dir.display()
            ));
        }
    } else {
        fs::create_dir_all(staging_dir).map_err(|error| {
            format!(
                "cannot create target staging directory {}: {error}",
                staging_dir.display()
            )
        })?;
    }

    let binary_dest = staging_dir.join(binary_rel);
    if let Some(parent) = binary_dest.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            format!("cannot create staging subdir {}: {error}", parent.display())
        })?;
    }
    copy_file_synced(built_binary, &binary_dest, 0o755)?;

    let checksum_dest = staging_dir.join(checksum_rel);
    let checksum_body = format!("{binary_sha256}  {binary_rel}\n");
    write_atomic(&checksum_dest, checksum_body.as_bytes(), 0o644)?;
    Ok(())
}

fn copy_file_synced(source: &Path, destination: &Path, mode: u32) -> Result<(), String> {
    let tmp = destination.with_extension("staging.tmp");
    if tmp.exists() {
        let _ignored = fs::remove_file(&tmp);
    }
    let mut reader = File::open(source)
        .map_err(|error| format!("cannot open built binary {}: {error}", source.display()))?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut writer = options.open(&tmp).map_err(|error| {
        format!(
            "cannot create staged binary temp {}: {error}",
            tmp.display()
        )
    })?;
    std::io::copy(&mut reader, &mut writer)
        .and_then(|_| writer.sync_all())
        .map_err(|error| {
            let _ignored = fs::remove_file(&tmp);
            format!("cannot copy staged binary {}: {error}", tmp.display())
        })?;
    drop(writer);
    fs::rename(&tmp, destination).map_err(|error| {
        let _ignored = fs::remove_file(&tmp);
        format!(
            "cannot place staged binary {}: {error}",
            destination.display()
        )
    })?;
    Ok(())
}

/// Deterministic relative asset path for a target's compiled binary.
#[must_use]
pub fn binary_asset_path(target: &str, bin_name: &str) -> String {
    format!("{target}/bin/{bin_name}")
}

/// Deterministic relative asset path for a target binary's SHA-256 sidecar.
#[must_use]
pub fn checksum_asset_path(target: &str, bin_name: &str) -> String {
    format!("{target}/bin/{bin_name}.sha256")
}

fn resolve_absolute_cargo(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if !path.is_absolute() {
            return Err(format!(
                "--cargo-bin {} must be an absolute executable path",
                path.display()
            ));
        }
        let meta = fs::metadata(&path)
            .map_err(|error| format!("cannot inspect --cargo-bin {}: {error}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("--cargo-bin {} is not a file", path.display()));
        }
        return Ok(path);
    }
    if let Ok(env_cargo) = std::env::var("CARGO") {
        let candidate = PathBuf::from(&env_cargo);
        if candidate.is_absolute() && candidate.is_file() {
            return Ok(candidate);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("cargo");
            if candidate.is_absolute() && candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err("cannot locate an absolute `cargo` executable; supply --cargo-bin <abs-path>".to_owned())
}

fn build_attempt_matrix(
    snapshot: CommitDerivedSnapshot,
    attempt_root: &Path,
    targets: &[String],
    package: Option<&str>,
    bin_name: &str,
    profile: BuildProfile,
    toolchain: &str,
) -> Result<TargetMatrix, String> {
    let host_triple = host_target_triple();
    let mut command = vec![
        "fg".to_owned(),
        "release-attempt".to_owned(),
        "run".to_owned(),
        "--profile".to_owned(),
        profile.as_str().to_owned(),
        "--bin".to_owned(),
        bin_name.to_owned(),
    ];
    if let Some(pkg) = package {
        command.push("--package".to_owned());
        command.push(pkg.to_owned());
    }
    for target in targets {
        command.push("--target".to_owned());
        command.push(target.clone());
    }

    let attempt = attempt_identity(&AttemptInputs::from_commit_snapshot(
        snapshot,
        ToolchainIdentity {
            rustc: toolchain.to_owned(),
            cargo: toolchain.to_owned(),
            pinned_channel: toolchain.to_owned(),
        },
        HostFingerprint {
            target: host_triple,
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
        },
        command,
        BTreeMap::from([(
            "FGIT_RELEASE_PROFILE".to_owned(),
            profile.as_str().to_owned(),
        )]),
    ))
    .map_err(|error| format!("cannot mint release attempt identity: {error}"))?;

    let staging_base = attempt_root.join("staging").join(attempt.to_hex());
    let mut specs = Vec::with_capacity(targets.len());
    for target in targets {
        let target_stage = staging_base.join(sanitize_filename(target));
        let assets = vec![
            TargetAsset::new(binary_asset_path(target, bin_name)),
            TargetAsset::new(checksum_asset_path(target, bin_name)),
        ];
        let spec = TargetSpec::new(target.clone(), target_stage, assets)
            .map_err(|error| format!("invalid target specification {target:?}: {error}"))?;
        specs.push(spec);
    }

    TargetMatrix::new(attempt, specs).map_err(|error| format!("invalid target matrix: {error}"))
}

fn dependency_lock_digest(repo_root: &Path) -> Result<[u8; 32], String> {
    let lock_path = repo_root.join("Cargo.lock");
    sha256_file(&lock_path)
}

/// Entrypoint for `fg release-attempt ...` and `fg release attempt ...`.
///
/// # Errors
///
/// Returns an actionable usage or refusal error (mapped to exit 2 by `main`).
pub fn run_release_attempt(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{USAGE}");
        return Ok(EXIT_OK);
    }
    match args[0].as_str() {
        "run" => run_attempt_execute(&args[1..]),
        "verify" => run_attempt_verify(&args[1..]),
        other => Err(format!(
            "unknown release-attempt subcommand {other:?}\n{USAGE}"
        )),
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("duplicate {flag}"));
    }
    Ok(())
}

fn run_attempt_execute(args: &[String]) -> Result<u8, String> {
    let mut repo_root: Option<PathBuf> = None;
    let mut attempt_root: Option<PathBuf> = None;
    let mut source_commit: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut cargo_target_dir: Option<PathBuf> = None;
    let mut cargo_bin: Option<PathBuf> = None;
    let mut package: Option<String> = None;
    let mut bin_name: Option<String> = None;
    let mut profile: Option<BuildProfile> = None;
    let mut toolchain: Option<String> = None;
    let mut jobs: Option<u16> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut pubkey_output: Option<PathBuf> = None;
    let mut targets: Vec<String> = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{USAGE}"))?;
        idx += 2;
        match flag {
            "--repo-root" => set_once(&mut repo_root, PathBuf::from(value), flag)?,
            "--attempt-root" => set_once(&mut attempt_root, PathBuf::from(value), flag)?,
            "--source-commit" => set_once(&mut source_commit, value.clone(), flag)?,
            "--key-file" => set_once(&mut key_file, PathBuf::from(value), flag)?,
            "--cargo-target-dir" => set_once(&mut cargo_target_dir, PathBuf::from(value), flag)?,
            "--cargo-bin" => set_once(&mut cargo_bin, PathBuf::from(value), flag)?,
            "--package" => set_once(&mut package, value.clone(), flag)?,
            "--bin" => set_once(&mut bin_name, value.clone(), flag)?,
            "--profile" => set_once(&mut profile, BuildProfile::parse(value)?, flag)?,
            "--toolchain" => set_once(&mut toolchain, value.clone(), flag)?,
            "--jobs" => {
                let parsed: u16 = value
                    .parse()
                    .map_err(|_| format!("invalid --jobs {value:?}: expected 1..=256"))?;
                if parsed == 0 || parsed > 256 {
                    return Err(format!("invalid --jobs {value:?}: expected 1..=256"));
                }
                set_once(&mut jobs, parsed, flag)?;
            }
            "--timeout-secs" => {
                let parsed: u64 = value.parse().map_err(|_| {
                    format!("invalid --timeout-secs {value:?}: expected 1..={MAX_TIMEOUT_SECS}")
                })?;
                if parsed == 0 || parsed > MAX_TIMEOUT_SECS {
                    return Err(format!(
                        "invalid --timeout-secs {value:?}: expected 1..={MAX_TIMEOUT_SECS}"
                    ));
                }
                set_once(&mut timeout_secs, parsed, flag)?;
            }
            "--pubkey-output" => set_once(&mut pubkey_output, PathBuf::from(value), flag)?,
            "--target" => {
                for item in value.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        targets.push(trimmed.to_owned());
                    }
                }
            }
            _ => return Err(format!("unknown option {flag:?}\n{USAGE}")),
        }
    }

    let repo_root = repo_root.ok_or_else(|| format!("--repo-root is required\n{USAGE}"))?;
    let attempt_root =
        attempt_root.ok_or_else(|| format!("--attempt-root is required\n{USAGE}"))?;
    let source_commit_hex =
        source_commit.ok_or_else(|| format!("--source-commit is required\n{USAGE}"))?;
    let key_file = key_file.ok_or_else(|| format!("--key-file is required\n{USAGE}"))?;
    let cargo_target_dir =
        cargo_target_dir.ok_or_else(|| format!("--cargo-target-dir is required\n{USAGE}"))?;
    if targets.is_empty() {
        return Err(format!("at least one --target is required\n{USAGE}"));
    }

    let repo_root = fs::canonicalize(&repo_root).map_err(|error| {
        format!(
            "cannot resolve --repo-root {}: {error}",
            repo_root.display()
        )
    })?;
    fs::create_dir_all(&attempt_root).map_err(|error| {
        format!(
            "cannot create --attempt-root {}: {error}",
            attempt_root.display()
        )
    })?;
    let attempt_root = fs::canonicalize(&attempt_root).map_err(|error| {
        format!(
            "cannot resolve --attempt-root {}: {error}",
            attempt_root.display()
        )
    })?;
    let cargo_program = resolve_absolute_cargo(cargo_bin)?;

    let commit_oid = parse_commit_oid(&source_commit_hex)?;
    let snapshot = GitObjectTreeAssembler::new(&repo_root)
        .assemble_clean(commit_oid)
        .map_err(|error| format!("source snapshot refused: {error}"))?;
    let tree_digest = snapshot.tree().tree_digest();
    let tree_file_count = u64::try_from(snapshot.tree().len()).unwrap_or(u64::MAX);
    let lock_digest = dependency_lock_digest(&repo_root)?;

    let release_key = FileReleaseKeyProvider::new(&key_file)
        .load_release_key()
        .map_err(|error| format!("release key refused: {error}"))?;
    let verifying_key = release_key.verifying_key();
    let verifying_key_hex = hex_lower(verifying_key.as_bytes());

    let profile = profile.unwrap_or(BuildProfile::Debug);
    let bin_name = bin_name.unwrap_or_else(|| "fg".to_owned());
    let toolchain =
        toolchain.unwrap_or_else(|| crate::pinned_toolchain::pinned_toolchain_channel().to_owned());

    let matrix = build_attempt_matrix(
        snapshot,
        &attempt_root,
        &targets,
        package.as_deref(),
        &bin_name,
        profile,
        &toolchain,
    )?;
    let attempt_hex = matrix.attempt().to_hex();

    let mut journal = match AttemptJournal::create(&attempt_root, matrix.clone()) {
        Ok(journal) => journal,
        Err(AttemptRunnerRefusal::AttemptAlreadyExists { .. }) => {
            AttemptJournal::open(&attempt_root, matrix)
                .map_err(|error| format!("cannot reopen existing release attempt: {error}"))?
        }
        Err(error) => return Err(format!("cannot create release attempt journal: {error}")),
    };

    let logs_dir = attempt_root.join("runner-receipts").join(&attempt_hex);
    let mut executor = RunnerTargetStep::new(RunnerTargetStepConfig {
        repo_root,
        source_commit: commit_oid,
        tree_digest,
        tree_file_count,
        dependency_lock_digest: lock_digest,
        toolchain_channel: toolchain,
        cargo_program,
        cargo_target_dir,
        profile,
        package,
        bin_name,
        host_target: host_target_triple(),
        timeout: Duration::from_secs(timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS)),
        jobs,
        logs_dir,
    });

    match journal.run_matrix(&mut executor, &release_key) {
        Ok(MatrixOutcome::Completed { manifest }) => {
            let verified = journal
                .verify_signed_manifest_and_assets(&verifying_key)
                .map_err(|error| format!("post-publish manifest verification failed: {error}"))?;
            if let Some(pubkey_path) = &pubkey_output {
                write_atomic(
                    pubkey_path,
                    format!(
                        "# FrankenGit DSR release-attempt verifying key (Ed25519)\n{verifying_key_hex}\n"
                    )
                    .as_bytes(),
                    0o644,
                )?;
            }
            let manifest_sha256 =
                hex_lower(&fgit_crypto::sha256_digest(&manifest.canonical_bytes()));
            let receipts_json: Vec<String> = executor
                .receipts()
                .values()
                .map(|r| {
                    format!(
                        "{{\"target\":{},\"capsule_id\":{},\"runner_receipt\":{},\"binary_asset\":{},\"binary_sha256\":{},\"elapsed_ms\":{},\"receipt_file\":{}}}",
                        json_quote(&r.target),
                        json_quote(&r.capsule_id),
                        json_quote(&hex_lower(&r.runner_receipt)),
                        json_quote(&r.binary_asset_path),
                        json_quote(&r.binary_sha256),
                        r.elapsed_ms,
                        json_quote(&r.receipt_file_path.display().to_string()),
                    )
                })
                .collect();
            let assets_json: Vec<String> = verified
                .manifest()
                .assets()
                .iter()
                .map(|asset| {
                    format!(
                        "{{\"path\":{},\"sha256\":{}}}",
                        json_quote(asset.path()),
                        json_quote(&hex_lower(&asset.digest()))
                    )
                })
                .collect();
            println!(
                "{{\"type\":\"release_attempt_completed\",\"schema_version\":1,\"attempt_id\":{},\"source_commit\":{},\"journal_path\":{},\"manifest_path\":{},\"manifest_sha256\":{},\"verifying_key\":{},\"manifest_emitted\":true,\"targets_executed\":{},\"runner_receipts\":[{}],\"assets\":[{}]}}",
                json_quote(&attempt_hex),
                json_quote(&commit_oid.to_string()),
                json_quote(&journal.journal_path().display().to_string()),
                json_quote(&journal.manifest_path().display().to_string()),
                json_quote(&manifest_sha256),
                json_quote(&verifying_key_hex),
                targets.len(),
                receipts_json.join(","),
                assets_json.join(","),
            );
            Ok(EXIT_OK)
        }
        Ok(MatrixOutcome::Failed { target, detail }) => {
            // A failure before the build starts leaves no log to point at.
            let log = Some(executor.stderr_log(&target))
                .filter(|path| path.is_file())
                .map_or_else(
                    || "null".to_owned(),
                    |path| json_quote(&path.display().to_string()),
                );
            eprintln!(
                "{{\"type\":\"release_attempt_failed\",\"schema_version\":1,\"attempt_id\":{},\"failed_target\":{},\"reason\":{},\"build_log_path\":{log},\"journal_path\":{},\"manifest_emitted\":false}}",
                json_quote(&attempt_hex),
                json_quote(&target),
                json_quote(&detail),
                json_quote(&journal.journal_path().display().to_string()),
            );
            Ok(EXIT_BUILD_FAILED)
        }
        Ok(MatrixOutcome::Cancelled { target }) => {
            eprintln!(
                "{{\"type\":\"release_attempt_cancelled\",\"schema_version\":1,\"attempt_id\":{},\"cancelled_target\":{},\"journal_path\":{},\"manifest_emitted\":false}}",
                json_quote(&attempt_hex),
                json_quote(&target),
                json_quote(&journal.journal_path().display().to_string()),
            );
            Ok(EXIT_REFUSED)
        }
        Err(AttemptRunnerRefusal::TargetRunnerUnavailable { target, reason }) => {
            eprintln!(
                "{{\"type\":\"release_attempt_unavailable\",\"schema_version\":1,\"attempt_id\":{},\"missing_target\":{},\"reason\":{},\"journal_path\":{},\"manifest_emitted\":false}}",
                json_quote(&attempt_hex),
                json_quote(&target),
                json_quote(&reason),
                json_quote(&journal.journal_path().display().to_string()),
            );
            Ok(EXIT_TARGET_UNAVAILABLE)
        }
        Err(other) => Err(format!("release attempt refused: {other}")),
    }
}

fn run_attempt_verify(args: &[String]) -> Result<u8, String> {
    let mut repo_root: Option<PathBuf> = None;
    let mut attempt_root: Option<PathBuf> = None;
    let mut source_commit: Option<String> = None;
    let mut pubkey_file: Option<PathBuf> = None;
    let mut package: Option<String> = None;
    let mut bin_name: Option<String> = None;
    let mut profile: Option<BuildProfile> = None;
    let mut toolchain: Option<String> = None;
    let mut targets: Vec<String> = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{USAGE}"))?;
        idx += 2;
        match flag {
            "--repo-root" => set_once(&mut repo_root, PathBuf::from(value), flag)?,
            "--attempt-root" => set_once(&mut attempt_root, PathBuf::from(value), flag)?,
            "--source-commit" => set_once(&mut source_commit, value.clone(), flag)?,
            "--pubkey-file" => set_once(&mut pubkey_file, PathBuf::from(value), flag)?,
            "--package" => set_once(&mut package, value.clone(), flag)?,
            "--bin" => set_once(&mut bin_name, value.clone(), flag)?,
            "--profile" => set_once(&mut profile, BuildProfile::parse(value)?, flag)?,
            "--toolchain" => set_once(&mut toolchain, value.clone(), flag)?,
            "--target" => {
                for item in value.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        targets.push(trimmed.to_owned());
                    }
                }
            }
            _ => return Err(format!("unknown option {flag:?}\n{USAGE}")),
        }
    }

    let repo_root = repo_root.ok_or_else(|| format!("--repo-root is required\n{USAGE}"))?;
    let attempt_root =
        attempt_root.ok_or_else(|| format!("--attempt-root is required\n{USAGE}"))?;
    let source_commit_hex =
        source_commit.ok_or_else(|| format!("--source-commit is required\n{USAGE}"))?;
    let pubkey_file = pubkey_file.ok_or_else(|| format!("--pubkey-file is required\n{USAGE}"))?;
    if targets.is_empty() {
        return Err(format!("at least one --target is required\n{USAGE}"));
    }

    let repo_root = fs::canonicalize(&repo_root).map_err(|error| {
        format!(
            "cannot resolve --repo-root {}: {error}",
            repo_root.display()
        )
    })?;
    let attempt_root = fs::canonicalize(&attempt_root).map_err(|error| {
        format!(
            "cannot resolve --attempt-root {}: {error}",
            attempt_root.display()
        )
    })?;

    let commit_oid = parse_commit_oid(&source_commit_hex)?;
    let snapshot = GitObjectTreeAssembler::new(&repo_root)
        .assemble(commit_oid)
        .map_err(|error| format!("source snapshot refused: {error}"))?;
    let (trusted_key, verifying_key_hex) = load_verifying_key_file(&pubkey_file)?;
    let profile = profile.unwrap_or(BuildProfile::Debug);
    let bin_name = bin_name.unwrap_or_else(|| "fg".to_owned());
    let toolchain =
        toolchain.unwrap_or_else(|| crate::pinned_toolchain::pinned_toolchain_channel().to_owned());

    let matrix = build_attempt_matrix(
        snapshot,
        &attempt_root,
        &targets,
        package.as_deref(),
        &bin_name,
        profile,
        &toolchain,
    )?;
    let attempt_hex = matrix.attempt().to_hex();

    let journal = AttemptJournal::open(&attempt_root, matrix)
        .map_err(|error| format!("attempt journal verification failed: {error}"))?;
    let verified = journal
        .verify_signed_manifest_and_assets(&trusted_key)
        .map_err(|error| format!("signed manifest verification failed: {error}"))?;
    let manifest_sha256 = hex_lower(&fgit_crypto::sha256_digest(&verified.canonical_bytes()));

    println!(
        "{{\"type\":\"release_attempt_verified\",\"schema_version\":1,\"attempt_id\":{},\"source_commit\":{},\"manifest_path\":{},\"manifest_sha256\":{},\"verifying_key\":{},\"asset_count\":{}}}",
        json_quote(&attempt_hex),
        json_quote(&commit_oid.to_string()),
        json_quote(&journal.manifest_path().display().to_string()),
        json_quote(&manifest_sha256),
        json_quote(&verifying_key_hex),
        verified.manifest().assets().len(),
    );
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_target_triple_is_non_empty_and_bounded() {
        let host = host_target_triple();
        assert!(!host.is_empty());
        assert!(host.contains('-'));
        assert!(host.len() <= 128);
    }

    #[test]
    fn unsupported_target_returns_unavailable_without_spawning_cargo() {
        let mut step = RunnerTargetStep::new(RunnerTargetStepConfig {
            repo_root: PathBuf::from("/nonexistent"),
            source_commit: parse_commit_oid(&"1".repeat(40)).expect("valid sha1"),
            tree_digest: [0x11; 32],
            tree_file_count: 1,
            dependency_lock_digest: [0x22; 32],
            toolchain_channel: "nightly-2026-08-31".to_owned(),
            cargo_program: PathBuf::from("/nonexistent/cargo"),
            cargo_target_dir: PathBuf::from("/nonexistent/target"),
            profile: BuildProfile::Debug,
            package: Some("fgit-cli".to_owned()),
            bin_name: "fg".to_owned(),
            host_target: "x86_64-unknown-linux-gnu".to_owned(),
            timeout: Duration::from_secs(60),
            jobs: Some(1),
            logs_dir: PathBuf::from("/nonexistent/logs"),
        });
        let spec = TargetSpec::new(
            "aarch64-apple-darwin",
            PathBuf::from("/nonexistent/stage"),
            vec![TargetAsset::new("aarch64-apple-darwin/bin/fg")],
        )
        .expect("valid target spec");
        match step.execute(&spec) {
            TargetStepResult::Unavailable { reason } => {
                assert!(reason.contains("aarch64-apple-darwin"), "{reason}");
            }
            other => panic!("expected Unavailable for cross-target, got {other:?}"),
        }
    }
}
