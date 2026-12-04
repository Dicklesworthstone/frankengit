use super::*;
use crate::agent_tasks::Clock;
use fgit_agent::LogicalTime;
use fgit_schema::json::{number, object, text};
use std::time::Instant;

fn specification() -> Value {
    object([
        ("schema", text("native-task-check-v1")),
        ("workflow_path", text("ci/check.yml")),
        ("read_prefixes", Value::Array(vec![text("src"), text("ci")])),
        ("expires_at_unix_nanos", number(1_000_000_012_000_000_000)),
        ("run_timeout_secs", number(10)),
        ("step_timeout_secs", number(5)),
        ("stream_bytes", number(1024)),
        ("total_output_bytes", number(2048)),
    ])
}

fn parse(value: Value) -> Result<Spec, String> {
    let bytes = value.encode(MAX_SPEC_BYTES).unwrap().into_bytes();
    Spec::parse(&bytes, &sha256_digest(&bytes))
}

#[test]
fn pins_exact_private_file_bytes_and_refuses_duplicate_or_unknown_fields() {
    let bytes = specification().encode(MAX_SPEC_BYTES).unwrap().into_bytes();
    let pin = sha256_digest(&bytes);
    let parsed = Spec::parse(&bytes, &pin).unwrap();
    assert_eq!(parsed.prefixes, vec![b"ci".to_vec(), b"src".to_vec()]);
    let mut reformatted = bytes.clone();
    reformatted.push(b'\n');
    assert!(Spec::parse(&reformatted, &pin).is_err());
    let mut unknown = specification();
    if let Value::Object(fields) = &mut unknown {
        fields.insert(
            "script".into(),
            text("untrusted task text is not a command grant"),
        );
    }
    assert!(parse(unknown).is_err());
    let duplicate = String::from_utf8(bytes)
        .unwrap()
        .replacen("{", "{\"schema\":\"native-task-check-v1\",", 1)
        .into_bytes();
    assert!(Spec::parse(&duplicate, &sha256_digest(&duplicate)).is_err());
}

#[test]
fn validates_host_limits_and_exact_read_selection_before_execution() {
    for (name, bad) in [
        ("run_timeout_secs", number(0)),
        ("run_timeout_secs", number(3601)),
        ("step_timeout_secs", number(11)),
        ("stream_bytes", number(2 * 1024 * 1024 + 1)),
        ("total_output_bytes", number(1)),
        ("total_output_bytes", number(16 * 1024 * 1024 + 1)),
        ("expires_at_unix_nanos", number(0)),
        ("workflow_path", text("../ci/check.yml")),
        ("workflow_path", text("ci\\check.yml")),
        ("read_prefixes", Value::Array(vec![text("src")])),
        ("read_prefixes", Value::Array(vec![text("ci"), text("ci")])),
        ("read_prefixes", Value::Array(vec![text("ci/check.yml")])),
    ] {
        let mut value = specification();
        if let Value::Object(fields) = &mut value {
            fields.insert(name.into(), bad);
        }
        assert!(parse(value).is_err(), "{name}");
    }
}

#[test]
fn intake_time_spends_original_command_and_approval_lifetimes() {
    let now = Instant::now();
    let origin = 1_000_000_000_000_000_000u64;
    let clock = Clock {
        origin: now.checked_sub(Duration::from_secs(90)).unwrap(),
        logical_origin: origin,
        deadline: now + Duration::from_secs(210),
        expiry: LogicalTime::new(origin + 300_000_000_000),
    };
    let mut value = specification();
    if let Value::Object(fields) = &mut value {
        fields.insert("run_timeout_secs".into(), number(120));
        fields.insert("step_timeout_secs".into(), number(60));
        fields.insert(
            "expires_at_unix_nanos".into(),
            number(origin + 200_000_000_000),
        );
    }
    let spec = parse(value).unwrap();
    let limits = spec.remaining_limits(&clock).unwrap();
    assert!(limits.run_timeout <= Duration::from_secs(30));
    assert!(limits.run_timeout > Duration::from_secs(10));
    assert_eq!(limits.step_timeout, limits.run_timeout);
    let mut earlier = spec;
    earlier.expires_at = origin + 100_000_000_000;
    assert!(earlier.remaining_limits(&clock).unwrap().run_timeout <= Duration::from_secs(10));
    earlier.expires_at = origin + 80_000_000_000;
    assert!(earlier.remaining_limits(&clock).is_err());
    earlier.expires_at = u64::MAX;
    let expired_command = Clock {
        expiry: LogicalTime::new(origin + 80_000_000_000),
        ..clock
    };
    assert!(earlier.remaining_limits(&expired_command).is_err());
}
