//! Explicit conflict-only resolutions reuse the preparation parser, create-only
//! output publisher and real node adapter. They never call merge admission.

use super::{
    NodeConfig, OneNode, Options, PreparationLimits, hex, parse, publish_new_bundle, quote,
    render_conflict, render_entry, require_absent, set_once,
};
use crate::publication_support::parse_oid;
use fgit_forge::preparation::MergeCommitStyle;
use fgit_forge::preparation::resolution::{
    ConflictResolution, ResolutionChoice, ResolutionInputs, ResolvedMerge, validate_resolutions,
};
use fgit_node::NativeMergeMethod;
use fgit_types::{GitHashAlgorithm, RepositoryAuthorityHeadId};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(super) const USAGE: &str = "\
usage: fg merge resolve <storage-root> <tenant-id> <repository-id> <target-ref> <output-bundle>
  --trusted-local [--profile builtin-attributes-compact-v2|builtin-attributes-v1|path-v1] --source-ref <branch>
  [--method merge-commit|squash]
  --expected-target <oid> --expected-source <oid> --merge-base <oid>
  --author <name-and-email> [--committer <name-and-email>] --timestamp <unix-seconds> --message <message>
  [--ours <path> | --theirs <path> | --base <path> | --delete <path>]...
  [--file <path> <100644|100755> <local-file>]...

Each choice also has a -hex spelling for raw repository paths, e.g. --file-hex.
All and only actual conflicts must have one choice. Missing sides never imply deletion.
Empty and binary file bytes are preserved. Files must be stable regular local inputs.
Both native hash formats are inferred from the exact tips; --object-format must agree.
The two visible branch tips must still match, and the merge base must be uniquely best.
Merge-commit keeps target/source parents; squash keeps only the exact target parent.
Clean paths cannot be overridden, no user code runs, and no repository state is changed.
Output is a new bundle plus JSON. Inspect it, then apply with the receipt's same --method.
Exit 0: complete candidate created after node close; exit 2: failure, not publication.";

struct Input {
    options: Options,
    inputs: ResolutionInputs,
    resolutions: Vec<ConflictResolution>,
    files: Vec<(usize, PathBuf)>,
}

pub(super) fn run(arguments: &[String]) -> Result<(), String> {
    if arguments == ["resolve", "--help"] {
        return emit(&mut std::io::stdout().lock(), USAGE, None);
    }
    let mut input = parse_input(arguments)?;
    require_absent(&input.options.output)?;
    load_files(&mut input)?;
    let options = &input.options;
    let style = commit_style(options.method)?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(input.inputs.target.algorithm())
            .with_persistent_graph_ancestry(true),
    )
    .map_err(|error| error.to_string())?;
    let operation = (|| {
        node.bring_into_service_at_current_head()
            .map(|_| ())
            .map_err(|error| error.to_string())?;
        let request = fgit_cli::command_request_context(&node);
        node.runtime()
            .block_on(node.prepare_resolved_merge_bundle_with_options_in(
                &request,
                &options.target,
                &options.incoming,
                &Default::default(),
                None,
                input.inputs,
                &input.resolutions,
                &options.metadata,
                PreparationLimits::default(),
                options.profile,
                style,
            ))
            .map_err(|error| error.to_string())
    })();
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    let artifact = match (operation, cleanup) {
        (Ok(artifact), None) => artifact,
        (Err(error), None) => return Err(error),
        (Ok(_), Some(error)) => {
            return Err(format!(
                "node shutdown failed: {error}; no resolved bundle was published"
            ));
        }
        (Err(error), Some(cleanup)) => {
            return Err(format!(
                "{error}; node shutdown also failed: {cleanup}; no resolved bundle was published"
            ));
        }
    };
    // Render and check bindings before making a complete artifact visible.
    let report = render(
        &input,
        artifact.source_head,
        &artifact.resolved,
        &artifact.bundle_sha256,
        artifact.bundle.len(),
    )?;
    publish_new_bundle(&options.output, &artifact.bundle)?;
    emit(
        &mut std::io::stdout().lock(),
        &report,
        Some((&options.output, artifact.resolved.plan.commit)),
    )
}

fn emit(
    output: &mut impl Write,
    report: &str,
    artifact: Option<(&Path, fgit_types::GitOid)>,
) -> Result<(), String> {
    writeln!(output, "{report}").and_then(|()| output.flush()).map_err(|error| {
        artifact.map_or_else(|| format!("merge resolution output failed: {error}"), |(path, commit)|
            format!("complete resolved candidate {commit} exists at {}; receipt output failed: {error}; repository state was not changed", path.display()))
    })
}

/// Split only resolution-specific arguments, then use the existing preparation
/// parser for profile, trust, branch, identity, time and message semantics.
fn parse_input(arguments: &[String]) -> Result<Input, String> {
    if arguments.len() < 6 || arguments[0] != "resolve" {
        return Err(USAGE.into());
    }
    if arguments.len() > 600
        || arguments.iter().any(|arg| arg.len() > 64 * 1024)
        || arguments.iter().map(String::len).sum::<usize>() > 512 * 1024
    {
        return Err("resolution arguments exceed their bounded profile".into());
    }
    let mut normal = arguments[..6].to_vec();
    normal[0] = "prepare".into();
    let (mut base, mut target, mut source, mut declared_format) = (None, None, None, None);
    let mut resolutions = Vec::new();
    let mut files = Vec::new();
    let mut cursor = 6;
    while cursor < arguments.len() {
        let flag = arguments[cursor].as_str();
        cursor += 1;
        if flag == "--trusted-local" {
            normal.push(flag.into());
            continue;
        }
        let value = arguments
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag {
            "--expected-target" => set_once(&mut target, parse_oid(value)?, flag)?,
            "--expected-source" => set_once(&mut source, parse_oid(value)?, flag)?,
            "--merge-base" => set_once(&mut base, parse_oid(value)?, flag)?,
            "--object-format" => set_once(
                &mut declared_format,
                match value.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    _ => return Err("object format must be sha1 or sha256".into()),
                },
                flag,
            )?,
            "--source-ref" | "--profile" | "--author" | "--committer" | "--timestamp"
            | "--message" | "--method" => {
                normal.extend([flag.into(), value.clone()]);
            }
            "--ours" | "--ours-hex" | "--theirs" | "--theirs-hex" | "--base" | "--base-hex"
            | "--delete" | "--delete-hex" | "--file" | "--file-hex" => {
                if resolutions.len() >= PreparationLimits::default().max_conflicts {
                    return Err("too many explicit resolutions".into());
                }
                let path = if flag.ends_with("-hex") {
                    unhex_path(value)?
                } else {
                    value.as_bytes().to_vec()
                };
                let choice = match flag.trim_end_matches("-hex") {
                    "--ours" => ResolutionChoice::Ours,
                    "--theirs" => ResolutionChoice::Theirs,
                    "--base" => ResolutionChoice::Base,
                    "--delete" => ResolutionChoice::Delete,
                    "--file" => {
                        let mode = match arguments.get(cursor).map(String::as_str) {
                            Some("100644") => 0o100644,
                            Some("100755") => 0o100755,
                            _ => {
                                return Err(
                                    "--file requires an explicit 100644 or 100755 mode".into()
                                );
                            }
                        };
                        let file = arguments
                            .get(cursor + 1)
                            .filter(|path| !path.is_empty() && path.len() <= 4096)
                            .ok_or("--file requires a bounded local file path")?;
                        cursor += 2;
                        files.push((resolutions.len(), PathBuf::from(file)));
                        ResolutionChoice::File {
                            mode,
                            bytes: Vec::new(),
                        }
                    }
                    _ => return Err("invalid resolution choice".into()),
                };
                resolutions.push(ConflictResolution { path, choice });
            }
            _ => {
                return Err(format!(
                    "unknown merge resolve option {flag}; blanket defaults and arbitrary edits are unsupported"
                ));
            }
        }
    }
    let inputs = ResolutionInputs {
        base: base.ok_or("--merge-base is required")?,
        target: target.ok_or("--expected-target is required")?,
        source: source.ok_or("--expected-source is required")?,
    };
    inputs
        .validate(inputs.target.algorithm())
        .map_err(|error| error.to_string())?;
    if declared_format.is_some_and(|format| format != inputs.target.algorithm()) {
        return Err("declared object format disagrees with the expected tips".into());
    }
    if resolutions.is_empty() {
        return Err("at least one explicit conflict resolution is required".into());
    }
    validate_resolutions(&resolutions, PreparationLimits::default())
        .map_err(|error| error.to_string())?;
    let options = parse(&normal)?;
    if !options.profile.supports_resolution() {
        return Err(
            "unsupported resolution profile, select builtin-attributes-compact-v2, builtin-attributes-v1 or path-v1".into(),
        );
    }
    Ok(Input {
        options,
        inputs,
        resolutions,
        files,
    })
}

fn commit_style(method: NativeMergeMethod) -> Result<MergeCommitStyle, String> {
    match method {
        NativeMergeMethod::MergeCommit => Ok(MergeCommitStyle::TwoParent),
        NativeMergeMethod::Squash => Ok(MergeCommitStyle::Squash),
        NativeMergeMethod::FastForwardOnly => {
            Err("fast-forward cannot resolve conflicts into a new candidate".into())
        }
        NativeMergeMethod::Rebase => {
            Err("use fg pr prepare-rebase for a linear PR candidate".into())
        }
    }
}

fn unhex_path(value: &str) -> Result<Vec<u8>, String> {
    if value.is_empty()
        || value.len() > 8192
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected bounded lowercase path hex".into());
    }
    let digit = |b| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    Ok(value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (digit(pair[0]) << 4) | digit(pair[1]))
        .collect())
}

fn load_files(input: &mut Input) -> Result<(), String> {
    let limits = PreparationLimits::default();
    let mut bytes = input
        .resolutions
        .iter()
        .map(|r| r.path.len())
        .sum::<usize>();
    for (index, path) in &input.files {
        let remaining = limits
            .max_output_bytes
            .checked_sub(bytes)
            .ok_or("resolution input budget exhausted")?;
        let content = read_resolution_file(path, limits.max_text_bytes.min(remaining))?;
        bytes = bytes
            .checked_add(content.len())
            .ok_or("resolution input length overflow")?;
        let ResolutionChoice::File { bytes, .. } = &mut input.resolutions[*index].choice else {
            return Err("resolution file binding mismatch".into());
        };
        *bytes = content;
    }
    validate_resolutions(&input.resolutions, limits).map_err(|error| error.to_string())
}

/// Unlike bundle intake, empty bytes are a valid manual file resolution.
/// This is a stable trusted-local input, not hostile-filesystem isolation.
fn read_resolution_file(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(
            "resolution input must be a bounded regular file, not a symlink or device".into(),
        );
    }
    let file = fgit_cli::bounded_file::open_readonly(path).map_err(|error| error.to_string())?;
    let opened = file.metadata().map_err(|error| error.to_string())?;
    if !opened.is_file()
        || opened.len() > limit as u64
        || !fgit_cli::bounded_file::same_identity(&metadata, &opened)
    {
        return Err("resolution input changed to a non-regular or oversized file".into());
    }
    let mut content = Vec::new();
    content
        .try_reserve(usize::try_from(opened.len()).map_err(|_| "resolution length overflow")?)
        .map_err(|_| "resolution allocation refused")?;
    file.take(limit as u64 + 1)
        .read_to_end(&mut content)
        .map_err(|error| error.to_string())?;
    if content.len() > limit || content.len() as u64 != opened.len() {
        return Err("resolution input changed length or exceeded its byte limit".into());
    }
    Ok(content)
}

fn render(
    input: &Input,
    head: RepositoryAuthorityHeadId,
    resolved: &ResolvedMerge,
    bundle_sha256: &[u8; 32],
    bundle_bytes: usize,
) -> Result<String, String> {
    let plan = &resolved.plan;
    if plan.base != input.inputs.base
        || plan.target != input.inputs.target
        || plan.source != input.inputs.source
        || plan.style != commit_style(input.options.method)?
        || plan.commit.is_zero()
        || plan.commit.algorithm() != input.inputs.target.algorithm()
        || resolved.resolutions.len() != input.resolutions.len()
        || !resolved
            .resolutions
            .windows(2)
            .all(|pair| pair[0].conflict.path < pair[1].conflict.path)
    {
        return Err("resolved candidate response binding mismatch".into());
    }
    let mut rows = Vec::new();
    for result in &resolved.resolutions {
        if !input
            .resolutions
            .iter()
            .any(|r| r.path == result.conflict.path && r.choice.kind() == result.choice)
        {
            return Err("resolution response does not match submitted choices".into());
        }
        rows.push(format!(
            "{{\"conflict\":{},\"choice\":{},\"result\":{}}}",
            render_conflict(&result.conflict),
            quote(&format!("{:?}", result.choice)),
            render_entry(result.result.as_ref())
        ));
    }
    let out = format!(
        concat!(
            "{{\"type\":\"merge_resolution\",\"schema_version\":1,\"profile\":\"path-resolved-v1\",\"merge_profile\":{},\"method\":{},",
            "\"outcome\":\"prepared\",\"published_to_repository\":false,\"node_closed\":true,\"bundle_created\":true,",
            "\"repository_id\":{},\"source_head\":{},\"object_format\":{},\"target_reference_hex\":{},\"source_reference_hex\":{},",
            "\"expected_target\":{},\"expected_source\":{},\"merge_base\":{},\"candidate_commit\":{},\"root_tree\":{},",
            "\"object_count\":{},\"bundle_bytes\":{},\"bundle_sha256\":{},\"bundle_path\":{},",
            "\"resolution_count\":{},\"resolutions\":[{}]}}"
        ),
        quote(super::profile_name(input.options.profile)),
        quote(super::super::method_name(input.options.method)),
        quote(&input.options.repository.to_string()),
        quote(&head.to_string()),
        quote(plan.commit.algorithm().as_str()),
        quote(&hex(input.options.target.as_bytes())),
        quote(&hex(input.options.incoming.as_bytes())),
        quote(&plan.target.to_string()),
        quote(&plan.source.to_string()),
        quote(&plan.base.to_string()),
        quote(&plan.commit.to_string()),
        quote(&plan.tree.to_string()),
        plan.objects.len(),
        bundle_bytes,
        quote(&hex(bundle_sha256)),
        quote(&input.options.output.to_string_lossy()),
        rows.len(),
        rows.join(",")
    );
    if out.len() > 4 * 1024 * 1024 {
        return Err("resolution receipt exceeds its byte limit".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    fn args() -> Vec<String> {
        [
            "resolve",
            "node",
            &"11".repeat(16),
            &"22".repeat(16),
            "refs/heads/main",
            "out.bundle",
            "--trusted-local",
            "--profile",
            "path-v1",
            "--source-ref",
            "refs/heads/topic",
            "--author",
            "T <t@x>",
            "--timestamp",
            "1",
            "--message",
            "resolved\n",
            "--expected-target",
            &"11".repeat(20),
            "--expected-source",
            &"22".repeat(20),
            "--merge-base",
            &"33".repeat(20),
            "--ours",
            "file",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
    #[test]
    fn pins_profile_trust_and_choices_are_required_without_repository_access() {
        let valid = args();
        assert!(parse_input(&valid).is_ok());
        for flag in [
            "--expected-target",
            "--expected-source",
            "--merge-base",
            "--ours",
            "--author",
        ] {
            let mut invalid = valid.clone();
            let at = invalid.iter().position(|arg| arg == flag).unwrap();
            invalid.drain(at..at + 2);
            assert!(parse_input(&invalid).is_err(), "{flag}");
        }
        let mut invalid = valid.clone();
        invalid.retain(|arg| arg != "--trusted-local");
        assert!(parse_input(&invalid).is_err());
        let mut defaults = valid.clone();
        let at = defaults.iter().position(|arg| arg == "--profile").unwrap();
        defaults.drain(at..at + 2);
        assert_eq!(
            parse_input(&defaults).unwrap().options.profile,
            fgit_forge::preparation::MergeProfile::BuiltinAttributesV1
        );
        defaults.extend(["--profile".into(), "builtin-attributes-compact-v2".into()]);
        assert!(parse_input(&defaults).is_ok());
        for profile in [
            "exact-renames-v1",
            "recursive-path-merge-v1",
            "compact-path-merge-v1",
        ] {
            let mut invalid = valid.clone();
            let at = invalid.iter().position(|arg| arg == "--profile").unwrap();
            invalid[at + 1] = profile.into();
            assert!(
                parse_input(&invalid)
                    .err()
                    .unwrap()
                    .contains("unsupported resolution profile"),
                "resolution must not silently use another profile's conflict set"
            );
        }
        for extra in [
            vec!["--ours", "file"],
            vec!["--theirs", "../escape"],
            vec!["--file", "other", "120000", "link"],
            vec!["--object-format", "sha256"],
            vec!["--expected-target", &"44".repeat(20)],
            vec!["--all-ours", "true"],
        ] {
            let mut invalid = valid.clone();
            invalid.extend(extra.into_iter().map(str::to_owned));
            assert!(parse_input(&invalid).is_err());
        }
        let mut sha256 = args();
        for flag in ["--expected-target", "--expected-source", "--merge-base"] {
            let at = sha256.iter().position(|arg| arg == flag).unwrap();
            let first = sha256[at + 1][..2].to_owned();
            sha256[at + 1] = first.repeat(32);
        }
        assert_eq!(
            parse_input(&sha256).unwrap().inputs.target.algorithm(),
            GitHashAlgorithm::Sha256
        );
    }
    #[test]
    fn explicit_resolution_methods_preserve_exact_inputs_in_both_hash_formats() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let mut original = args();
            for flag in ["--expected-target", "--expected-source", "--merge-base"] {
                let at = original.iter().position(|arg| arg == flag).unwrap();
                let prefix = original[at + 1][..2].to_owned();
                original[at + 1] = prefix.repeat(format.digest_len());
            }
            let legacy = parse_input(&original).unwrap();
            assert_eq!(legacy.options.method, NativeMergeMethod::MergeCommit);
            for (method, expected, style) in [
                (
                    "merge-commit",
                    NativeMergeMethod::MergeCommit,
                    MergeCommitStyle::TwoParent,
                ),
                (
                    "squash",
                    NativeMergeMethod::Squash,
                    MergeCommitStyle::Squash,
                ),
            ] {
                let mut selected = original.clone();
                selected.extend(["--method".into(), method.into()]);
                let parsed = parse_input(&selected).unwrap();
                assert_eq!(parsed.options.method, expected);
                assert_eq!(commit_style(parsed.options.method).unwrap(), style);
                assert_eq!(parsed.inputs, legacy.inputs);
                assert_eq!(parsed.resolutions, legacy.resolutions);
                assert_eq!(parsed.options.target, legacy.options.target);
                assert_eq!(parsed.options.incoming, legacy.options.incoming);
                assert_eq!(parsed.options.metadata, legacy.options.metadata);
                selected.extend(["--object-format".into(), format.as_str().into()]);
                assert_eq!(parse_input(&selected).unwrap().inputs, legacy.inputs);
            }
        }
    }

    #[test]
    fn resolution_refuses_inapplicable_or_duplicate_methods_before_file_intake() {
        let mut original = args();
        original.truncate(original.len() - 2);
        original.extend([
            "--file".into(),
            "file".into(),
            "100644".into(),
            "not-opened.bytes".into(),
        ]);
        for method in ["", "Squash", "rebase", "fast-forward-only", "auto"] {
            let mut bad = original.clone();
            bad.extend(["--method".into(), method.into()]);
            assert!(parse_input(&bad).is_err(), "{method}");
        }
        for duplicate in ["squash", "merge-commit"] {
            let mut bad = original.clone();
            bad.extend([
                "--method".into(),
                "squash".into(),
                "--method".into(),
                duplicate.into(),
            ]);
            assert!(parse_input(&bad).is_err());
        }
        let mut missing = original;
        missing.push("--method".into());
        assert!(parse_input(&missing).is_err());
        assert!(commit_style(NativeMergeMethod::FastForwardOnly).is_err());
    }

    #[test]
    fn receipt_refuses_a_different_parent_style_before_exposing_the_candidate() {
        use fgit_forge::preparation::resolution::{ResolutionKind, ResolvedPath};
        use fgit_forge::preparation::{ConflictKind, MergeConflict, MergeEntry, PreparedMerge};
        use fgit_types::hash::{DigestAlgorithmId, DigestBytes};

        // This head is a renderer fixture, never an authority or admission token.
        let head = RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(2).unwrap(),
            fgit_types::CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0_u8; 32]).unwrap(),
        );
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            for (method, style, other) in [
                (
                    "merge-commit",
                    MergeCommitStyle::TwoParent,
                    MergeCommitStyle::Squash,
                ),
                (
                    "squash",
                    MergeCommitStyle::Squash,
                    MergeCommitStyle::TwoParent,
                ),
            ] {
                let mut arguments = args();
                for flag in ["--expected-target", "--expected-source", "--merge-base"] {
                    let at = arguments.iter().position(|arg| arg == flag).unwrap();
                    arguments[at + 1] = arguments[at + 1][..2].repeat(format.digest_len());
                }
                arguments.extend(["--method".into(), method.into()]);
                let input = parse_input(&arguments).unwrap();
                let oid = |byte: &str| parse_oid(&byte.repeat(format.digest_len())).unwrap();
                let ours = MergeEntry {
                    name: b"file".to_vec(),
                    mode: 0o100644,
                    oid: oid("66"),
                };
                let mut resolved = ResolvedMerge {
                    plan: PreparedMerge {
                        style,
                        base: input.inputs.base,
                        recursive_base: None,
                        target: input.inputs.target,
                        source: input.inputs.source,
                        tree: oid("44"),
                        commit: oid("55"),
                        objects: vec![],
                    },
                    resolutions: vec![ResolvedPath {
                        conflict: MergeConflict {
                            attribute_message: None,
                            path: b"file".to_vec(),
                            kind: ConflictKind::Content,
                            base: Some(MergeEntry {
                                oid: oid("77"),
                                ..ours.clone()
                            }),
                            ours: Some(ours.clone()),
                            theirs: Some(MergeEntry {
                                oid: oid("88"),
                                ..ours.clone()
                            }),
                        },
                        choice: ResolutionKind::Ours,
                        result: Some(ours),
                    }],
                };
                let receipt = render(&input, head, &resolved, &[9; 32], 123).unwrap();
                assert!(receipt.contains(&format!(r#""method":{}"#, quote(method))));
                assert!(receipt.contains(&format!(
                    r#""candidate_commit":{}"#,
                    quote(&resolved.plan.commit.to_string())
                )));
                assert!(receipt.contains(r#""published_to_repository":false"#));
                assert!(receipt.contains(r#""choice":"Ours""#));
                resolved.plan.style = other;
                assert!(render(&input, head, &resolved, &[9; 32], 123).is_err());
            }
        }
    }

    #[test]
    fn raw_paths_and_file_modes_are_not_lossy_or_implicit() {
        let mut input = args();
        input.truncate(input.len() - 2);
        input.extend([
            "--file-hex".into(),
            "ff".into(),
            "100755".into(),
            "local.bytes".into(),
        ]);
        let parsed = parse_input(&input).unwrap();
        assert_eq!(parsed.resolutions[0].path, vec![255]);
        assert!(matches!(
            parsed.resolutions[0].choice,
            ResolutionChoice::File { mode: 0o100755, .. }
        ));
        assert_eq!(parsed.files, vec![(0, PathBuf::from("local.bytes"))]);
        input.extend(["--ours-hex".into(), "FF".into()]);
        assert!(parse_input(&input).is_err());
    }
    #[test]
    fn manual_file_intake_accepts_empty_and_binary_but_refuses_symlinks_and_bounds() {
        let root = std::env::temp_dir().join(format!(
            "fg-resolution-input-{}-{}",
            std::process::id(),
            super::super::NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let file = root.join("bytes");
        std::fs::write(&file, b"").unwrap();
        assert_eq!(read_resolution_file(&file, 0).unwrap(), b"");
        std::fs::write(&file, b"\xff\0\r\n").unwrap();
        assert_eq!(read_resolution_file(&file, 4).unwrap(), b"\xff\0\r\n");
        assert!(read_resolution_file(&file, 3).is_err());
        assert!(read_resolution_file(&root, 10).is_err());
        #[cfg(unix)]
        {
            let link = root.join("link");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(read_resolution_file(&link, 4).is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn receipt_write_and_flush_failures_preserve_known_artifact_state() {
        struct Broken(bool);
        impl Write for Broken {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0 {
                    Err(std::io::Error::other("write"))
                } else {
                    Ok(bytes.len())
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("flush"))
            }
        }
        let commit = parse_oid(&"11".repeat(20)).unwrap();
        for broken in [true, false] {
            let error = emit(
                &mut Broken(broken),
                "{}",
                Some((Path::new("out.bundle"), commit)),
            )
            .unwrap_err();
            assert!(error.contains(&commit.to_string()));
            assert!(error.contains("exists at"));
        }
    }
}
