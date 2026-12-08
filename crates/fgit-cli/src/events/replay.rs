//! Replay and verify schema-versioned issue event streams (`COMPREHENSIVE_PLAN` §24.5, `FG-045`).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use fgit_codec::{DecodeLimits, decode_body, encode_body};
use fgit_forge::event::evolution::{
    EventRequirement, EventSchemaName, IssueActionV1, IssueEventV1, ProjectionCompleteness,
    ProjectionMode, SchemaEvolutionRefusal, VersionedForgeEventEnvelope,
    project_versioned_issue_stream,
};
use fgit_forge::event::issue::{CrossReferenceEdge, IssueSnapshot, IssueState};
use fgit_forge::{AggregateVersion, ForgeEvent, IssueNumber};
use fgit_schema::json::{self, Object, Value, number, object, text};
use fgit_types::PrincipalId;

const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_INPUT_RECORDS: usize = 4096;
const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

pub(super) const USAGE: &str = "\
usage: fg events replay-issues <records.ndjson> [--mode authoritative|non-authoritative]

Replays a positioned NDJSON stream of immutable versioned issue event envelopes
through the deterministic v1->v2 upcaster and current issue projector.

Each non-empty line is a JSON object carrying optional \"position\" (1-based) plus one of:
  - \"envelope_hex\": canonical fgit-codec VersionedForgeEventEnvelope hex bytes
  - \"kind\": \"v1\", \"number\", \"version\", \"actor\", \"action\" (open|edit|close|reopen|comment)
  - \"kind\": \"v2\", \"event_frame_hex\": canonical ForgeEvent hex frame (as emitted by fg events)
  - \"kind\": \"extension\", \"number\", \"version\", \"schema\" (family@major.minor),
      \"requirement\" (required|optional_extension), \"payload_hex\"

Exit 0: verified projection; 3: typed schema-evolution refusal; 2: input/I/O error.";

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    run_to(args, &mut std::io::stdout().lock())
}

fn run_to(args: &[String], out: &mut impl Write) -> Result<u8, String> {
    if args == ["--help"] {
        write_line(out, USAGE)?;
        return Ok(0);
    }
    let (input_path, mode) = parse_args(args)?;
    let contents = read_regular_file(Path::new(&input_path))?;
    let records = parse_records(&contents)?;
    let envelopes_hex: Vec<Value> = records
        .iter()
        .map(|(_, envelope)| {
            let encoded = encode_body(envelope)
                .map_err(|error| format!("cannot encode versioned envelope: {error}"))?;
            Ok(text(hex(&encoded)))
        })
        .collect::<Result<Vec<_>, String>>()?;

    match project_versioned_issue_stream(&records, mode) {
        Ok(snapshot) => {
            let (completeness, skipped_count, skipped_schemas, first_skipped_position) =
                match &snapshot.completeness {
                    ProjectionCompleteness::Complete => ("complete", 0u64, Vec::new(), Value::Null),
                    ProjectionCompleteness::IncompleteOptionalExtensions {
                        skipped_count,
                        skipped_schemas,
                        first_skipped_position,
                    } => (
                        "incomplete_optional_extensions",
                        *skipped_count as u64,
                        skipped_schemas
                            .iter()
                            .map(|schema| text(schema.to_string()))
                            .collect(),
                        number(*first_skipped_position),
                    ),
                };
            let issues = snapshot
                .issues
                .values()
                .map(issue_snapshot_json)
                .collect::<Vec<_>>();
            let response = object([
                ("type", text("versioned_issue_projection")),
                ("schema_version", number(1)),
                ("event_schema", text(snapshot.event_schema.to_string())),
                (
                    "projector_version",
                    text(snapshot.projector_version.to_string()),
                ),
                ("mode", text(mode_name(snapshot.mode))),
                ("last_position", number(snapshot.last_position)),
                ("events_replayed", number(snapshot.events_replayed as u64)),
                ("upcasted_events", number(snapshot.upcasted_events as u64)),
                ("completeness", text(completeness)),
                ("skipped_optional_count", number(skipped_count)),
                ("skipped_optional_schemas", Value::Array(skipped_schemas)),
                ("first_skipped_position", first_skipped_position),
                ("issues", Value::Array(issues)),
                ("envelopes_hex", Value::Array(envelopes_hex)),
            ]);
            let encoded = response
                .encode(MAX_OUTPUT_BYTES)
                .map_err(|error| format!("projection output exceeded limit: {error}"))?;
            write_line(out, &encoded)?;
            Ok(0)
        }
        Err(refusal) => {
            let response = object([
                ("type", text("versioned_issue_projection_refusal")),
                ("schema_version", number(1)),
                ("mode", text(mode_name(mode))),
                ("refusal", text(refusal_name(&refusal))),
                ("detail", text(refusal.to_string())),
            ]);
            let encoded = response
                .encode(MAX_OUTPUT_BYTES)
                .map_err(|error| format!("projection refusal output exceeded limit: {error}"))?;
            write_line(out, &encoded)?;
            Ok(3)
        }
    }
}

fn parse_args(args: &[String]) -> Result<(String, ProjectionMode), String> {
    if args.is_empty() || args.len() > 3 {
        return Err(USAGE.to_owned());
    }
    let path = args[0].clone();
    if path.is_empty() || path.len() > 4096 {
        return Err("input path must be 1..4096 bytes".to_owned());
    }
    let mode = match &args[1..] {
        [] => ProjectionMode::Authoritative,
        [flag, value] if flag == "--mode" => match value.as_str() {
            "authoritative" => ProjectionMode::Authoritative,
            "non-authoritative" | "non_authoritative" => ProjectionMode::NonAuthoritative,
            _ => return Err("--mode must be authoritative or non-authoritative".to_owned()),
        },
        _ => return Err(USAGE.to_owned()),
    };
    Ok((path, mode))
}

fn open_regular_readonly(path: &Path) -> Result<File, String> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|error| format!("input open: {error}"))
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|error| format!("input open: {error}"))
    }
}

fn read_regular_file(path: &Path) -> Result<String, String> {
    let before = fs::symlink_metadata(path).map_err(|error| format!("input metadata: {error}"))?;
    if !before.is_file() || before.len() > MAX_INPUT_BYTES as u64 {
        return Err(
            "input file must be a regular file of at most 4 MiB, not a symlink or device"
                .to_owned(),
        );
    }
    let file = open_regular_readonly(path)?;
    let opened = file
        .metadata()
        .map_err(|error| format!("input metadata: {error}"))?;
    if !opened.is_file() || opened.len() > MAX_INPUT_BYTES as u64 {
        return Err("input file changed to a non-regular or oversized file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err("input file identity changed while opening".to_owned());
        }
    }
    let mut bytes = Vec::new();
    let reserve_len = usize::try_from(opened.len())
        .unwrap_or(MAX_INPUT_BYTES)
        .min(MAX_INPUT_BYTES)
        + 1;
    bytes
        .try_reserve(reserve_len)
        .map_err(|_| "input file allocation refused".to_owned())?;
    file.take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("input read: {error}"))?;
    if bytes.len() > MAX_INPUT_BYTES || bytes.contains(&0) {
        return Err("input file exceeds 4 MiB limit or contains NUL".to_owned());
    }
    String::from_utf8(bytes).map_err(|_| "input file must be valid UTF-8".to_owned())
}

fn parse_records(contents: &str) -> Result<Vec<(u64, VersionedForgeEventEnvelope)>, String> {
    let mut records = Vec::new();
    for (line_index, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if records.len() >= MAX_INPUT_RECORDS {
            return Err("input exceeds maximum record count (4096)".to_owned());
        }
        let parsed = json::parse(line.as_bytes())
            .map_err(|error| format!("line {}: invalid JSON: {error}", line_index + 1))?;
        let obj = parsed
            .object()
            .ok_or_else(|| format!("line {}: expected JSON object", line_index + 1))?;
        let default_position = (records.len() as u64) + 1;
        let position = match obj.get("position") {
            Some(value) => parse_u64(value)
                .map_err(|error| format!("line {}: invalid position: {error}", line_index + 1))?,
            None => default_position,
        };
        let envelope =
            parse_envelope(obj).map_err(|error| format!("line {}: {error}", line_index + 1))?;
        records.push((position, envelope));
    }
    Ok(records)
}

fn parse_envelope(obj: &Object) -> Result<VersionedForgeEventEnvelope, String> {
    if let Some(hex_value) = obj.get("envelope_hex") {
        if obj.get("kind").is_some() {
            return Err("ambiguous record: cannot specify both envelope_hex and kind".to_owned());
        }
        let hex_text = hex_value
            .text()
            .ok_or("envelope_hex must be a JSON string")?;
        let bytes = unhex_unbounded(hex_text)?;
        return decode_body(&bytes, DecodeLimits::default())
            .map_err(|error| format!("invalid VersionedForgeEventEnvelope bytes: {error}"));
    }
    let kind = required_text(obj, "kind")?;
    match kind {
        "v1" => {
            let number = IssueNumber::try_new(required_u64(obj, "number")?)
                .ok_or("v1 number must be positive")?;
            let version = AggregateVersion::try_new(required_u64(obj, "version")?)
                .ok_or("v1 version must be positive")?;
            let actor = PrincipalId::from_hex(required_text(obj, "actor")?)
                .map_err(|_| "invalid v1 actor principal ID")?;
            let action = match required_text(obj, "action")? {
                "open" => IssueActionV1::Open {
                    title: required_text(obj, "title")?.to_owned(),
                    body: optional_text(obj, "body")?.unwrap_or_default().to_owned(),
                },
                "edit" => IssueActionV1::Edit {
                    title: optional_text(obj, "title")?.map(str::to_owned),
                    body: optional_text(obj, "body")?.map(str::to_owned),
                },
                "close" => IssueActionV1::Close,
                "reopen" => IssueActionV1::Reopen,
                "comment" => IssueActionV1::Comment {
                    body: required_text(obj, "body")?.to_owned(),
                },
                other => return Err(format!("unknown v1 action {other:?}")),
            };
            VersionedForgeEventEnvelope::from_issue_v1(
                number,
                version,
                &IssueEventV1 { actor, action },
            )
            .map_err(|error| format!("invalid v1 issue event: {error}"))
        }
        "v2" => {
            let bytes = unhex_unbounded(required_text(obj, "event_frame_hex")?)?;
            let event: ForgeEvent = decode_body(&bytes, DecodeLimits::default())
                .map_err(|error| format!("invalid v2 event_frame_hex: {error}"))?;
            VersionedForgeEventEnvelope::from_issue_v2(&event)
                .map_err(|error| format!("invalid v2 issue event: {error}"))
        }
        "extension" => {
            let number = IssueNumber::try_new(required_u64(obj, "number")?)
                .ok_or("extension number must be positive")?;
            let version = AggregateVersion::try_new(required_u64(obj, "version")?)
                .ok_or("extension version must be positive")?;
            let schema = parse_schema_name(required_text(obj, "schema")?)?;
            let requirement = match required_text(obj, "requirement")? {
                "required" => EventRequirement::Required,
                "optional_extension" => EventRequirement::OptionalExtension,
                other => {
                    return Err(format!(
                        "extension requirement must be required or optional_extension, got {other:?}"
                    ));
                }
            };
            let payload_bytes = match optional_text(obj, "payload_hex")? {
                Some(value) if !value.is_empty() => unhex_unbounded(value)?,
                _ => Vec::new(),
            };
            VersionedForgeEventEnvelope::from_extension(
                number,
                version,
                schema,
                requirement,
                payload_bytes,
            )
            .map_err(|error| format!("invalid extension envelope: {error}"))
        }
        other => Err(format!(
            "unknown record kind {other:?}; expected v1, v2, extension, or envelope_hex"
        )),
    }
}

fn parse_schema_name(value: &str) -> Result<EventSchemaName, String> {
    let (family, version) = value
        .split_once('@')
        .ok_or("schema must be formatted as <family>@<major>.<minor>")?;
    let (major, minor) = version
        .split_once('.')
        .ok_or("schema version must be formatted as <major>.<minor>")?;
    let major = u16::try_from(super::decimal(major)?).map_err(|_| "schema major overflow")?;
    let minor = u16::try_from(super::decimal(minor)?).map_err(|_| "schema minor overflow")?;
    let schema = EventSchemaName {
        family: family.to_owned(),
        major,
        minor,
    };
    schema
        .validate()
        .map_err(|_| "invalid schema family name".to_owned())?;
    Ok(schema)
}

fn required_text<'a>(obj: &'a Object, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::text)
        .ok_or_else(|| format!("missing or non-string field {key:?}"))
}

fn optional_text<'a>(obj: &'a Object, key: &str) -> Result<Option<&'a str>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .text()
            .map(Some)
            .ok_or_else(|| format!("field {key:?} must be a string")),
    }
}

fn required_u64(obj: &Object, key: &str) -> Result<u64, String> {
    let value = obj
        .get(key)
        .ok_or_else(|| format!("missing field {key:?}"))?;
    parse_u64(value).map_err(|error| format!("field {key:?}: {error}"))
}

fn parse_u64(value: &Value) -> Result<u64, String> {
    if let Some(text_value) = value.text() {
        return super::decimal(text_value);
    }
    if let Value::Number(digits) = value {
        return super::decimal(digits);
    }
    Err("expected unsigned decimal integer".to_owned())
}

fn unhex_unbounded(value: &str) -> Result<Vec<u8>, String> {
    if value.len() > 2 * 260 * 1024
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("expected bounded lowercase hexadecimal bytes".to_owned());
    }
    let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    Ok(value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (digit(pair[0]) << 4) | digit(pair[1]))
        .collect())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 15)]));
    }
    out
}

const fn mode_name(mode: ProjectionMode) -> &'static str {
    match mode {
        ProjectionMode::Authoritative => "authoritative",
        ProjectionMode::NonAuthoritative => "non_authoritative",
    }
}

const fn refusal_name(refusal: &SchemaEvolutionRefusal) -> &'static str {
    match refusal {
        SchemaEvolutionRefusal::TamperedHistoricalBytes { .. } => "tampered_historical_bytes",
        SchemaEvolutionRefusal::PositionOutOfOrder { .. } => "position_out_of_order",
        SchemaEvolutionRefusal::MalformedPayload { .. } => "malformed_payload",
        SchemaEvolutionRefusal::UnknownRequiredEvent { .. } => "unknown_required_event",
        SchemaEvolutionRefusal::UnknownOptionalExtension { .. } => "unknown_optional_extension",
        SchemaEvolutionRefusal::IssueTransitionRefused { .. } => "issue_transition_refused",
    }
}

fn cross_reference_json(edge: &CrossReferenceEdge) -> Value {
    object([
        ("target_kind", text(edge.target.kind_name())),
        ("target_id", text(edge.target.target_id_string())),
        ("added_by", text(edge.added_by.to_string())),
        ("added_at_version", number(edge.added_at_version.get())),
        ("note", text(edge.note.clone())),
    ])
}

fn issue_snapshot_json(issue: &IssueSnapshot) -> Value {
    object([
        ("number", number(issue.number.get())),
        ("version", number(issue.version.get())),
        ("title", text(issue.title.clone())),
        ("body", text(issue.body.clone())),
        (
            "labels",
            Value::Array(issue.labels.iter().cloned().map(text).collect()),
        ),
        (
            "assignees",
            Value::Array(
                issue
                    .assignees
                    .iter()
                    .map(|id| text(id.to_string()))
                    .collect(),
            ),
        ),
        (
            "state",
            text(match issue.state {
                IssueState::Open => "open",
                IssueState::Closed => "closed",
            }),
        ),
        ("opened_by", text(issue.opened_by.to_string())),
        ("last_actor", text(issue.last_actor.to_string())),
        ("comments", number(issue.comments)),
        ("locked", Value::Bool(issue.locked)),
        (
            "milestone",
            issue
                .milestone
                .map_or(Value::Null, |milestone| number(milestone.get())),
        ),
        (
            "cross_references",
            Value::Array(
                issue
                    .cross_references
                    .iter()
                    .map(cross_reference_json)
                    .collect(),
            ),
        ),
    ])
}

fn write_line(output: &mut impl Write, line: &str) -> Result<(), String> {
    writeln!(output, "{line}")
        .and_then(|()| output.flush())
        .map_err(|error| format!("replay output failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn write_temp_ndjson(name: &str, contents: &str) -> std::path::PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fgit-events-replay-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(name);
        fs::write(&file, contents).unwrap();
        file
    }

    #[test]
    fn replays_v1_stream_detects_tamper_and_enforces_authoritative_vs_non_authoritative() {
        let actor = "11".repeat(16);
        let ndjson = format!(
            concat!(
                "{{\"kind\":\"v1\",\"number\":1,\"version\":1,\"actor\":\"{actor}\",\"action\":\"open\",\"title\":\"V1 Bug\",\"body\":\"first body\"}}\n",
                "{{\"kind\":\"v1\",\"number\":1,\"version\":2,\"actor\":\"{actor}\",\"action\":\"comment\",\"body\":\"follow up\"}}\n"
            ),
            actor = actor
        );
        let path = write_temp_ndjson("v1.ndjson", &ndjson);
        let mut out = Vec::new();
        let code = run_to(&[path.to_string_lossy().into_owned()], &mut out).unwrap();
        assert_eq!(code, 0);
        let parsed = json::parse(&out).unwrap();
        let obj = parsed.object().unwrap();
        assert_eq!(obj["event_schema"].text(), Some("forge-issue-event@2.0"));
        assert_eq!(
            obj["projector_version"].text(),
            Some("forge-issue-projector@2.0")
        );
        assert_eq!(obj["completeness"].text(), Some("complete"));
        assert_eq!(obj["upcasted_events"], number(2));

        // Feed the first raw envelope back with a flipped byte in the trailing digest
        // -> must fail closed with tampered_historical_bytes (exit 3).
        let envelopes = match &obj["envelopes_hex"] {
            Value::Array(items) => items,
            _ => panic!("expected envelopes_hex array"),
        };
        let mut tampered_hex = envelopes[0].text().unwrap().to_owned();
        let replacement = if tampered_hex.ends_with('0') {
            '1'
        } else {
            '0'
        };
        tampered_hex.pop();
        tampered_hex.push(replacement);
        let tampered_path = write_temp_ndjson(
            "tampered.ndjson",
            &format!("{{\"envelope_hex\":\"{tampered_hex}\"}}\n"),
        );
        let mut tamper_out = Vec::new();
        let tamper_code = run_to(
            &[tampered_path.to_string_lossy().into_owned()],
            &mut tamper_out,
        )
        .unwrap();
        assert_eq!(tamper_code, 3);
        let tamper_parsed = json::parse(&tamper_out).unwrap();
        assert_eq!(
            tamper_parsed.object().unwrap()["refusal"].text(),
            Some("tampered_historical_bytes")
        );

        // Optional extension blocks authoritative (exit 3) and degrades non-authoritative (exit 0).
        let with_ext = format!(
            concat!(
                "{{\"kind\":\"v1\",\"number\":1,\"version\":1,\"actor\":\"{actor}\",\"action\":\"open\",\"title\":\"V1 Bug\",\"body\":\"first body\"}}\n",
                "{{\"kind\":\"extension\",\"number\":1,\"version\":2,\"schema\":\"forge-issue-reactions@1.0\",\"requirement\":\"optional_extension\",\"payload_hex\":\"deadbeef\"}}\n"
            ),
            actor = actor
        );
        let ext_path = write_temp_ndjson("ext.ndjson", &with_ext);
        let mut auth_out = Vec::new();
        let auth_code = run_to(
            &[
                ext_path.to_string_lossy().into_owned(),
                "--mode".into(),
                "authoritative".into(),
            ],
            &mut auth_out,
        )
        .unwrap();
        assert_eq!(auth_code, 3);
        assert_eq!(
            json::parse(&auth_out).unwrap().object().unwrap()["refusal"].text(),
            Some("unknown_optional_extension")
        );

        let mut non_auth_out = Vec::new();
        let non_auth_code = run_to(
            &[
                ext_path.to_string_lossy().into_owned(),
                "--mode".into(),
                "non-authoritative".into(),
            ],
            &mut non_auth_out,
        )
        .unwrap();
        assert_eq!(non_auth_code, 0);
        let non_auth_parsed = json::parse(&non_auth_out).unwrap();
        let non_auth_obj = non_auth_parsed.object().unwrap();
        assert_eq!(
            non_auth_obj["completeness"].text(),
            Some("incomplete_optional_extensions")
        );
        assert_eq!(non_auth_obj["skipped_optional_count"], number(1));

        // Ambiguous record containing both envelope_hex and kind fails closed.
        let ambiguous_path = write_temp_ndjson(
            "ambiguous.ndjson",
            &format!(
                "{{\"envelope_hex\":\"{}\",\"kind\":\"v1\"}}\n",
                envelopes[0].text().unwrap()
            ),
        );
        let err = run_to(
            &[ambiguous_path.to_string_lossy().into_owned()],
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(
            err.contains("ambiguous record"),
            "expected ambiguous record refusal, got: {err}"
        );

        // Input containing NUL bytes fails closed during bounded file read.
        let nul_path = write_temp_ndjson("nul.ndjson", "{\"kind\":\"v1\"}\0\n");
        let nul_err =
            run_to(&[nul_path.to_string_lossy().into_owned()], &mut Vec::new()).unwrap_err();
        assert!(
            nul_err.contains("NUL"),
            "expected NUL refusal, got: {nul_err}"
        );

        #[cfg(unix)]
        {
            let link = path.with_file_name("v1.link.ndjson");
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink(&path, &link).unwrap();
            let link_err =
                run_to(&[link.to_string_lossy().into_owned()], &mut Vec::new()).unwrap_err();
            assert!(
                link_err.contains("symlink"),
                "expected symlink refusal, got: {link_err}"
            );
        }
    }
}
