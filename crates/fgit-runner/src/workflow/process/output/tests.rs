use super::super::super::{
    StepContext, StepExecution, StepLimits, run_trusted_step_with_output_values,
};
use super::*;
use std::fs::{self, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    stdout: File,
    stderr: File,
    values: File,
    values_path: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = loop {
            let root = std::env::temp_dir().join(format!(
                "fg-step-values-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => break root,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("private fixture: {error}"),
            }
        };
        let open = |name| {
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(root.join(name))
                .unwrap()
        };
        let stdout = open("stdout");
        let stderr = open("stderr");
        let values = open("values");
        let values_path = root.join("values");
        Self {
            root,
            stdout,
            stderr,
            values,
            values_path,
        }
    }
    fn capture(&self, max_bytes: usize) -> TrustedStepOutputFile<'_> {
        TrustedStepOutputFile {
            path: &self.values_path,
            file: &self.values,
            max_bytes,
        }
    }
    fn run(
        &self,
        script: &str,
        max_bytes: usize,
        live: &dyn Fn() -> bool,
    ) -> Result<StepExecution, WorkerFailure> {
        run_trusted_step_with_output_values(
            &self.root,
            script,
            &StepContext::default(),
            StepLimits {
                timeout: Duration::from_secs(2),
                stream_bytes: 8192,
            },
            &self.stdout,
            &self.stderr,
            Some(self.capture(max_bytes)),
            live,
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn closed_records_preserve_empty_literal_equals_unicode_crlf_and_unterminated_values() {
    let bytes = "one=literal=with=equals\nempty=\r\nraw=雪\r\nlooks-like=${{ needs.evil.outputs.value }}\nlast=unterminated".as_bytes();
    let values = parse(bytes).unwrap();
    assert_eq!(values.len(), 5);
    assert_eq!(values.get("one"), Some("literal=with=equals"));
    assert_eq!(values.get("empty"), Some(""));
    assert_eq!(values.get("raw"), Some("雪"));
    assert_eq!(
        values.get("looks-like"),
        Some("${{ needs.evil.outputs.value }}")
    );
    assert_eq!(values.get("last"), Some("unterminated"));
    assert!(parse(b"").unwrap().is_empty());
    for bytes in [
        b"\n".as_slice(),
        b"#comment\n",
        b"x<<EOF\nvalue\nEOF\n",
        b"=empty-name\n",
        b"1bad=value\n",
        b"x=a\nx=a\n",
        b"x=\0\n",
        b"x=\xff\n",
        b"x=a\n\n",
    ] {
        assert!(parse(bytes).is_err(), "{bytes:?}");
    }
}

#[test]
fn raw_entry_name_and_value_limits_refuse_without_partial_maps() {
    let exact = (0..8)
        .map(|index| {
            format!(
                "v{index}={}\n",
                "x".repeat(if index == 7 { 8160 } else { 8192 })
            )
        })
        .collect::<String>();
    assert_eq!(exact.len(), MAX_OUTPUT_BYTES);
    assert_eq!(parse(exact.as_bytes()).unwrap().len(), 8);
    assert!(parse((exact + "\n").as_bytes()).is_err());
    let entries = (0..64)
        .map(|index| format!("k{index}=\n"))
        .collect::<String>();
    assert_eq!(parse(entries.as_bytes()).unwrap().len(), 64);
    assert!(parse((entries + "extra=\n").as_bytes()).is_err());
    assert!(parse(format!("{}=\n", "a".repeat(65)).as_bytes()).is_err());
    assert!(parse(format!("a={}\n", "x".repeat(8193)).as_bytes()).is_err());
}

#[test]
fn real_named_child_captures_literal_values_and_unnamed_child_has_no_channel() {
    let f = Fixture::new();
    let result = f.run("printf '%s\\n' 'answer=$(touch injected)=literal' 'empty=' > \"$FGIT_OUTPUT\"; printf stdout", MAX_OUTPUT_BYTES, &|| true).unwrap();
    assert_eq!(result.observation.outcome, StepOutcome::Succeeded);
    assert_eq!(result.observation.stdout, b"stdout");
    assert!(!result.observation.retain_workspace);
    let outputs = result.outputs.unwrap();
    assert_eq!(
        outputs.values.get("answer"),
        Some("$(touch injected)=literal")
    );
    assert_eq!(outputs.values.get("empty"), Some(""));
    assert_eq!(
        outputs.captured_bytes,
        b"answer=$(touch injected)=literal\nempty=\n".len()
    );
    assert!(!f.root.join("injected").exists());

    let f = Fixture::new();
    let result = run_trusted_step_with_output_values(
        &f.root,
        "test -z \"${FGIT_OUTPUT+x}\"",
        &StepContext::default(),
        StepLimits {
            timeout: Duration::from_secs(2),
            stream_bytes: 8192,
        },
        &f.stdout,
        &f.stderr,
        None,
        &|| true,
    )
    .unwrap();
    assert_eq!(result.observation.outcome, StepOutcome::Succeeded);
    assert!(result.outputs.is_none());
}

#[test]
fn unresolved_dependency_context_refuses_both_process_entrypoints_before_spawn() {
    let graph = fgit_schema::workflow::compile(
        "name: direct-process-boundary\non: workflow_dispatch\njobs:\n  a:\n    runs-on: fgit-trusted-local\n    outputs:\n      value: ${{ steps.emit.outputs.value }}\n    steps:\n      - id: emit\n        run: ':'\n  b:\n    runs-on: fgit-trusted-local\n    needs: a\n    env:\n      TOKEN: ${{ needs.a.outputs.value }}\n    steps:\n      - run: ':'\n",
        &Default::default(),
    ).unwrap();
    let context = &graph.jobs.iter().find(|job| job.id == "b").unwrap().steps[0].context;
    assert!(!context.needs_environment().is_empty());
    let f = Fixture::new();
    let limits = StepLimits {
        timeout: Duration::from_secs(2),
        stream_bytes: 8192,
    };
    assert!(
        run_trusted_step_with_output_values(
            &f.root,
            "touch never-spawned",
            context,
            limits,
            &f.stdout,
            &f.stderr,
            Some(f.capture(MAX_OUTPUT_BYTES)),
            &|| true
        )
        .is_err()
    );
    assert!(
        super::super::super::run_trusted_step_with_context(
            &f.root,
            "touch never-spawned",
            context,
            limits,
            &f.stdout,
            &f.stderr,
            &|| true
        )
        .is_err()
    );
    assert!(!f.root.join("never-spawned").exists());
    let resolved = context
        .resolve_outputs(|reference| {
            (reference.job_id() == "a" && reference.output_name() == "value").then_some("observed")
        })
        .unwrap();
    let observed = super::super::super::run_trusted_step_with_context(
        &f.root,
        "printf '%s' \"$TOKEN\"",
        &resolved,
        limits,
        &f.stdout,
        &f.stderr,
        &|| true,
    )
    .unwrap();
    assert_eq!(observed.outcome, StepOutcome::Succeeded);
    assert_eq!(observed.stdout, b"observed");
}

#[test]
fn earlier_step_capture_is_literal_immutable_input_and_unresolved_context_never_spawns() {
    let graph = fgit_schema::workflow::compile(
        "name: local-process-boundary\non: workflow_dispatch\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        run: produce\n      - run: consume\n        env:\n          VALUE: '${{ steps.emit.outputs.version }}'\n          EMPTY: '${{ steps.emit.outputs.empty }}'\n",
        &Default::default(),
    ).unwrap();
    let context = &graph.jobs[0].steps[1].context;
    assert!(!context.step_environment().is_empty());
    let f = Fixture::new();
    let limits = StepLimits {
        timeout: Duration::from_secs(2),
        stream_bytes: 8192,
    };
    assert!(
        run_trusted_step_with_output_values(
            &f.root,
            "touch never-spawned",
            context,
            limits,
            &f.stdout,
            &f.stderr,
            Some(f.capture(MAX_OUTPUT_BYTES)),
            &|| true,
        )
        .is_err()
    );
    assert!(
        super::super::super::run_trusted_step_with_context(
            &f.root,
            "touch never-spawned",
            context,
            limits,
            &f.stdout,
            &f.stderr,
            &|| true,
        )
        .is_err()
    );
    assert!(!f.root.join("never-spawned").exists());
    let producer = f.run(
        "printf '%s\\n' 'version=$(touch injected) ${{ steps.unknown.outputs.value }}' 'empty=' > \"$FGIT_OUTPUT\"",
        MAX_OUTPUT_BYTES,
        &|| true,
    ).unwrap();
    assert_eq!(producer.observation.outcome, StepOutcome::Succeeded);
    let values = producer.outputs.unwrap().values;
    fs::write(&f.values_path, b"version=mutated\nempty=not-empty\n").unwrap();
    let resolved = context
        .resolve_step_outputs(|reference| {
            assert_eq!(reference.step_id(), "emit");
            values.get(reference.output_name())
        })
        .unwrap();
    let consumer = super::super::super::run_trusted_step_with_context(
        &f.root,
        "test -z \"$EMPTY\" && test -z \"${FGIT_OUTPUT+x}\" && printf '%s' \"$VALUE\"",
        &resolved,
        limits,
        &f.stdout,
        &f.stderr,
        &|| true,
    )
    .unwrap();
    assert_eq!(consumer.outcome, StepOutcome::Succeeded);
    assert_eq!(
        consumer.stdout,
        b"$(touch injected) ${{ steps.unknown.outputs.value }}"
    );
    assert!(!f.root.join("injected").exists());
    assert!(!consumer.retain_workspace);
}

#[test]
fn failed_steps_charge_raw_bytes_but_never_supply_values_and_invalid_records_refuse() {
    let f = Fixture::new();
    let result = f
        .run(
            "printf 'answer=failed\\n' > \"$FGIT_OUTPUT\"; exit 7",
            MAX_OUTPUT_BYTES,
            &|| true,
        )
        .unwrap();
    assert_eq!(result.observation.outcome, StepOutcome::Failed);
    assert_eq!(result.observation.exit_code, Some(7));
    let outputs = result.outputs.unwrap();
    assert!(outputs.values.is_empty());
    assert_eq!(outputs.captured_bytes, b"answer=failed\n".len());
    for script in [
        "printf 'x=a\\nx=a\\n' > \"$FGIT_OUTPUT\"",
        "printf 'x=\\377\\n' > \"$FGIT_OUTPUT\"; exit 7",
    ] {
        let f = Fixture::new();
        let refused = f.run(script, MAX_OUTPUT_BYTES, &|| true).unwrap_err();
        assert!(!refused.retain_workspace);
    }
}

#[test]
fn zero_and_exact_raw_allowances_have_permitted_twins_and_overrun_never_yields_values() {
    for (script, limit, expected) in [
        (":", 0, StepOutcome::Succeeded),
        (
            "printf 'x=\\n' > \"$FGIT_OUTPUT\"",
            0,
            StepOutcome::OutputLimit,
        ),
        (
            "printf 'x=123\\n' > \"$FGIT_OUTPUT\"",
            6,
            StepOutcome::Succeeded,
        ),
        (
            "printf 'x=123\\n' > \"$FGIT_OUTPUT\"",
            5,
            StepOutcome::OutputLimit,
        ),
    ] {
        let f = Fixture::new();
        let result = f.run(script, limit, &|| true).unwrap();
        assert_eq!(result.observation.outcome, expected);
        let outputs = result.outputs.unwrap();
        assert!(outputs.captured_bytes <= limit);
        if expected == StepOutcome::OutputLimit {
            assert!(!result.observation.output_complete);
            assert!(outputs.values.is_empty());
        }
    }
}

#[test]
fn cancelled_live_writer_is_reaped_and_unsettled_invalid_bytes_are_not_parsed() {
    let f = Fixture::new();
    let result = f
        .run(
            "printf 'x=\\377\\n' > \"$FGIT_OUTPUT\"; while :; do :; done",
            MAX_OUTPUT_BYTES,
            &|| f.values.metadata().unwrap().len() == 0,
        )
        .unwrap();
    assert_eq!(result.observation.outcome, StepOutcome::Cancelled);
    assert!(result.observation.retain_workspace);
    let outputs = result.outputs.unwrap();
    assert!(outputs.values.is_empty());
    assert!(outputs.captured_bytes > 0);
}

#[test]
fn path_replacement_symlink_and_hardlink_refuse_without_adopting_another_file() {
    for script in [
        "rm \"$FGIT_OUTPUT\"; printf 'x=replaced\\n' > \"$FGIT_OUTPUT\"",
        "rm \"$FGIT_OUTPUT\"; ln -s stdout \"$FGIT_OUTPUT\"",
        "ln \"$FGIT_OUTPUT\" alias; printf 'x=linked\\n' > \"$FGIT_OUTPUT\"",
    ] {
        let f = Fixture::new();
        assert!(
            f.run(script, MAX_OUTPUT_BYTES, &|| true)
                .unwrap_err()
                .retain_workspace
        );
    }
    let f = Fixture::new();
    fs::set_permissions(&f.values_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        !f.run("touch never-spawned", MAX_OUTPUT_BYTES, &|| true)
            .unwrap_err()
            .retain_workspace
    );
    assert!(!f.root.join("never-spawned").exists());
    let f = Fixture::new();
    let alias = TrustedStepOutputFile {
        path: &f.root.join("stdout"),
        file: &f.stdout,
        max_bytes: MAX_OUTPUT_BYTES,
    };
    assert!(
        Capture::new(
            alias,
            &f.stdout.metadata().unwrap(),
            &f.stderr.metadata().unwrap()
        )
        .is_err()
    );
}
