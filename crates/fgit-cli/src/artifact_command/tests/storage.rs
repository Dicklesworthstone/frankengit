use super::*;
use fgit_crypto::{DigestHasher, Sha256Hasher};
use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let path = base.join(format!(
            "fg-artifact-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn options(&self, bytes: &[u8]) -> options::Options {
        let mut values = put();
        values[1] = self.0.to_str().unwrap().into();
        let source = self.0.join("input");
        fs::write(&source, bytes).unwrap();
        let mut hasher = Sha256Hasher::new();
        DigestHasher::update(&mut hasher, bytes);
        for (flag, value) in [
            ("--source", source.to_str().unwrap().to_owned()),
            (
                "--payload-sha256",
                output::hex(&DigestHasher::finish(hasher)),
            ),
            ("--payload-bytes", bytes.len().to_string()),
        ] {
            let index = values.iter().position(|s| s == flag).unwrap() + 1;
            values[index] = value;
        }
        options::parse(&values).unwrap()
    }
    fn payload(&self) -> PathBuf {
        let scope = fs::read_dir(&self.0)
            .unwrap()
            .map(Result::unwrap)
            .find(|e| e.file_name().to_string_lossy().starts_with("scope-"))
            .unwrap()
            .path();
        let paths: Vec<_> = fs::read_dir(scope).unwrap().map(Result::unwrap).collect();
        assert_eq!(paths.len(), 1);
        paths[0].path()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn identity(options: &options::Options) -> fgit_object_fabric::ArtifactIdentity {
    let options::Selection::Put { identity, .. } = &options.selection else {
        panic!()
    };
    identity.clone()
}
fn run(options: &options::Options, live: &dyn Fn() -> bool) -> (u8, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = execute::run(options, Duration::from_secs(30), live, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}
#[test]
fn artifact_cli_real_bytes_retry_reopen_and_no_overwrite() {
    let temp = Temp::new();
    let bytes: Vec<_> = (0..150000).map(|i| (i % 251) as u8).collect();
    let mut options = temp.options(&bytes);
    let id = *identity(&options).artifact_id();
    let first = run(&options, &|| true);
    assert_eq!(first.0, 0, "{}", first.2);
    assert!(first.1.contains("\"disposition\":\"created\""));
    let stored = temp.payload();
    let original = fs::read(&stored).unwrap();
    let repeat = run(&options, &|| true);
    assert_eq!(repeat.0, 0);
    assert!(repeat.1.contains("already_present"));
    assert_eq!(fs::read(stored).unwrap(), original);
    fs::remove_file(temp.0.join("input")).unwrap();
    options.selection = options::Selection::Inspect { id };
    let read = run(&options, &|| true);
    assert_eq!(read.0, 0);
    assert!(read.1.contains(&output::hash(&id)));
    assert!(read.1.contains("\"payload_verified\":true"));
    let target = temp.0.join("export");
    options.selection = options::Selection::Export {
        id,
        output: target.clone(),
    };
    assert_eq!(run(&options, &|| true).0, 0);
    assert_eq!(fs::read(&target).unwrap(), bytes);
    assert_eq!(run(&options, &|| true).0, 2);
    assert_eq!(fs::read(target).unwrap(), bytes);
}
#[test]
fn artifact_cli_corruption_and_foreign_scope_never_disclose_output() {
    let temp = Temp::new();
    let mut options = temp.options(b"retained bytes");
    let id = *identity(&options).artifact_id();
    assert_eq!(run(&options, &|| true).0, 0);
    let stored = temp.payload();
    let saved = fs::read(&stored).unwrap();
    let target = temp.0.join("no-output");
    options.selection = options::Selection::Export {
        id,
        output: target.clone(),
    };
    options.trust = "other".into();
    assert_eq!(run(&options, &|| true).0, 2);
    assert!(!target.exists());
    options.trust = "build".into();
    let mut corrupt = saved;
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&stored, &corrupt).unwrap();
    assert_eq!(run(&options, &|| true).0, 2);
    assert!(!target.exists());
    assert_eq!(fs::read(stored).unwrap(), corrupt);
}
#[test]
fn artifact_cli_refuses_symlinks_directories_and_digest_mismatch() {
    let temp = Temp::new();
    let mut options = temp.options(b"verified");
    let options::Selection::Put { source, .. } = &mut options.selection else {
        panic!()
    };
    let alias = temp.0.join("alias");
    symlink(&source, &alias).unwrap();
    *source = alias;
    assert_eq!(run(&options, &|| true).0, 2);
    let options::Selection::Put { source, .. } = &mut options.selection else {
        panic!()
    };
    *source = temp.0.clone();
    assert_eq!(run(&options, &|| true).0, 2);
    let options::Selection::Put { source, .. } = &mut options.selection else {
        panic!()
    };
    *source = temp.0.join("input");
    fs::write(source, b"mismatch").unwrap();
    assert_eq!(run(&options, &|| true).0, 2);
    fs::write(temp.0.join("input"), b"verified").unwrap();
    assert_eq!(run(&options, &|| true).0, 0);
    let id = *identity(&options).artifact_id();
    options.selection = options::Selection::Export {
        id,
        output: temp.0.join("alias"),
    };
    assert_eq!(run(&options, &|| true).0, 2);
    assert!(
        fs::symlink_metadata(temp.0.join("alias"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}
#[test]
fn artifact_cli_stop_and_deadline_refuse_before_opening_storage() {
    let temp = Temp::new();
    let mut options = temp.options(b"cancelled");
    options.root = Path::new("/missing/never-created").into();
    assert_eq!(run(&options, &|| false).0, 2);
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        execute::run(&options, Duration::ZERO, &|| true, &mut out, &mut err),
        2
    );
    assert!(out.is_empty());
    options.root = temp.0.clone();
    let ticks = Cell::new(0);
    let result = run(&options, &|| {
        ticks.set(ticks.get() + 1);
        ticks.get() < 6
    });
    assert_eq!(result.0, 2);
    assert!(result.1.is_empty());
    // Mid-operation cancellation may retain an empty scope directory, but
    // neither a final payload nor an owned stage is allowed to remain.
    for entry in temp.0.read_dir().unwrap().map(Result::unwrap) {
        if entry.file_name().to_string_lossy().starts_with("scope-") {
            assert_eq!(entry.path().read_dir().unwrap().count(), 0);
        }
    }
    assert_eq!(run(&options, &|| true).0, 0);
}
#[test]
fn artifact_cli_output_failure_does_not_undo_persisted_payload() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let temp = Temp::new();
    let mut options = temp.options(b"keep after EPIPE");
    let id = *identity(&options).artifact_id();
    let mut err = Vec::new();
    assert_eq!(
        execute::run(
            &options,
            Duration::from_secs(30),
            &|| true,
            &mut Broken,
            &mut err
        ),
        4
    );
    assert!(String::from_utf8(err).unwrap().contains("retained_result"));
    options.selection = options::Selection::Inspect { id };
    assert_eq!(run(&options, &|| true).0, 0);
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(run(&options, &|| true).0, 2);
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn artifact_cli_inspect_prints_check_receipt_fields_and_fails_closed_on_tamper() {
    use fgit_resource::kinds::ContainmentClass;
    use fgit_runner::{
        BuildCommand, BuildInputCapsule, Commitment, DeterminismDeclaration, EnvironmentBinding,
        ExecutionRunId, ExitClass, FileOutputStore, JobRequest, LogRedactionReceipt,
        LoweredWorkflowStep, OutputStoreLimits, ResourceCeilings, ResourceMeasurement,
        ResourceUsage, ReuseClass, ReusePolicy, RunnerControlPlane, RunnerPolicy, RunnerReaped,
        RunnerText, SecretBroker, SourceObject, SpotCheckSchedule, SubstrateObservation,
        TrustDomain, WorkflowStepDeclaration,
    };

    struct StaticSubstrate(SubstrateObservation);
    impl fgit_runner::RunnerSubstrate for StaticSubstrate {
        fn launch(
            &mut self,
            _request: &fgit_runner::RunnerRequest,
            _secrets: &[fgit_runner::ScopedSecretLease],
            _observer: &mut dyn fgit_runner::ExecutionObserver,
        ) -> Result<SubstrateObservation, fgit_runner::SubstrateRefusal> {
            Ok(self.0.clone())
        }
    }

    let temp = Temp::new();
    let payload = b"honest-trusted-host-artifact";
    let base_opts = temp.options(payload);
    let trust = TrustDomain::new(RunnerText::parse("trust_domain", &base_opts.trust).unwrap());
    let ceilings = ResourceCeilings::new(100_000, 100_000, 100_000, 100_000, 8, 10_000).unwrap();
    let capsule = BuildInputCapsule::new(
        Commitment::of_bytes(b"head-inspect-test"),
        vec![SourceObject::new(Commitment::of_bytes(b"src"), 8)],
        Commitment::of_bytes(b"lock"),
        RunnerText::parse("toolchain", "test-v1").unwrap(),
        BuildCommand::new(
            RunnerText::parse("program", "trusted-workflow-job").unwrap(),
            vec![RunnerText::parse("arg", "check").unwrap()],
        )
        .unwrap(),
        vec![
            EnvironmentBinding::new(
                RunnerText::parse("k", "FGIT_TRUST").unwrap(),
                RunnerText::parse("v", "build").unwrap(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let mut control = RunnerControlPlane::new(ceilings, 1).unwrap();
    let mut broker = SecretBroker::default();
    let admitted = control
        .admit(
            capsule.clone(),
            RunnerPolicy::trusted_host_unsandboxed(trust.clone(), ceilings).unwrap(),
            JobRequest::new(false, Vec::new(), Vec::new(), 1).unwrap(),
            &mut broker,
            1,
        )
        .unwrap();
    let obs = SubstrateObservation {
        exit: ExitClass::Succeeded,
        usage: ResourceUsage {
            cpu_micros: ResourceMeasurement::Measured(45_000),
            memory_bytes: ResourceMeasurement::Measured(1_048_576),
            disk_bytes: ResourceMeasurement::NotMeasured,
            network_bytes: ResourceMeasurement::NotMeasured,
            processes: ResourceMeasurement::NotMeasured,
            wall_clock_millis: ResourceMeasurement::Measured(88),
        },
        reaped: RunnerReaped {
            processes_reaped: 2,
            containment: ContainmentClass::Cooperative,
        },
        log_redaction: LogRedactionReceipt::new(Commitment::of_bytes(b"log-root"), 16, 0),
        artifacts: vec![Commitment::of_bytes(payload)],
    };
    let check_receipt = control
        .execute(admitted, &mut StaticSubstrate(obs), &mut broker)
        .unwrap();

    // Persist the CheckReceipt into the exact output-store partition inspected by `fg artifact inspect`.
    let scope = fgit_node::output_store_scope(
        base_opts.tenant,
        base_opts.repository,
        base_opts.incarnation,
        &base_opts.trust,
    );
    let store_dir = fgit_node::output_store_directory(&temp.0, scope);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&store_dir)
        .unwrap();
    let journal_path = store_dir.join("custody.fgos");
    let mut output_store = FileOutputStore::open(
        &journal_path,
        scope,
        OutputStoreLimits::default(),
        None,
        &|| true,
    )
    .unwrap();
    let step = LoweredWorkflowStep::new(
        RunnerText::parse("step_id", "job-build").unwrap(),
        WorkflowStepDeclaration::new(
            DeterminismDeclaration::ImpureExternal,
            ReuseClass::NonReusable,
            None,
        )
        .unwrap(),
    );
    let schedule = SpotCheckSchedule::new(0, 1, Commitment::of_bytes(b"spot-seed")).unwrap();
    let reuse_policy = ReusePolicy::release_verification(schedule);
    let run_id = ExecutionRunId::new(RunnerText::parse("run_id", "run-1").unwrap());
    output_store
        .record_execution(
            &trust,
            step,
            reuse_policy,
            capsule.clone(),
            run_id,
            check_receipt.clone(),
            &|| true,
        )
        .unwrap();

    // Store an artifact bound to this capsule + check receipt digest.
    let receipt_id = check_receipt.evidence().id().as_internal_object_id();
    let receipt_hex = output::hex(receipt_id.digest().as_bytes());
    let capsule_hex = output::hex(capsule.id().commitment().digest().bytes().as_bytes());
    let mut put_vals = put();
    put_vals[1] = temp.0.to_str().unwrap().into();
    let source = temp.0.join("input-receipt");
    fs::write(&source, payload).unwrap();
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, payload);
    for (flag, value) in [
        ("--source", source.to_str().unwrap().to_owned()),
        (
            "--payload-sha256",
            output::hex(&DigestHasher::finish(hasher)),
        ),
        ("--payload-bytes", payload.len().to_string()),
    ] {
        let index = put_vals.iter().position(|s| s == flag).unwrap() + 1;
        put_vals[index] = value;
    }
    put_vals.extend([
        "--build-capsule".into(),
        capsule_hex,
        "--check-receipt".into(),
        receipt_hex,
    ]);
    let mut opts = options::parse(&put_vals).unwrap();
    let id = *identity(&opts).artifact_id();
    assert_eq!(run(&opts, &|| true).0, 0);

    opts.selection = options::Selection::Inspect { id };
    let inspected = run(&opts, &|| true);
    assert_eq!(inspected.0, 0, "{}", inspected.2);
    assert!(
        inspected.1.contains("\"receipt_format\":\"v2_explicit\""),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"legacy_v1_weaker_statement\":false"),
        "{}",
        inspected.1
    );
    assert!(
        inspected
            .1
            .contains("\"sandbox_profile\":\"unsandboxed-trusted-host\""),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"network_policy\":\"unrestricted\""),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"is_isolated\":false"),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"satisfies_isolated_policy\":false"),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"cpu_micros\":45000"),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"memory_bytes\":1048576"),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"disk_bytes\":\"not_measured\""),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"network_bytes\":\"not_measured\""),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"processes\":\"not_measured\""),
        "{}",
        inspected.1
    );
    assert!(
        inspected.1.contains("\"wall_clock_millis\":88"),
        "{}",
        inspected.1
    );

    // Corrupting custody.fgos must fail closed on `fg artifact inspect` (never omit silently).
    let mut corrupted = fs::read(&journal_path).unwrap();
    *corrupted.last_mut().unwrap() ^= 0xFF;
    fs::write(&journal_path, &corrupted).unwrap();
    let tampered = run(&opts, &|| true);
    assert_eq!(
        tampered.0, 2,
        "corrupt check receipt journal must refuse fail-closed"
    );
}
