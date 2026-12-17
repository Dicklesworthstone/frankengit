//! Read-only source discovery and exact file bytes through the node boundary.
mod archive;
mod options;
use super::merge_apply::preparation::{publish_new_bundle, require_absent};
use super::publication_support::quote;
use fgit_forge::source_browse::{
    SourceBrowseAction, SourceBrowseContent, SourceBrowseQuery, SourceBrowseReport,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::RepositoryAuthorityHeadId;
use options::Options;
use std::io::Write;
use std::path::PathBuf;

#[cfg(test)]
const MAX_EXPORT_BYTES: u64 = fgit_forge::source_archive::MAX_FILE_BYTES;
#[cfg(test)]
const MAX_EXPORT_PAGES: usize = fgit_forge::source_archive::MAX_FILE_READS;

const USAGE: &str = "usage: fg tree <storage-root> <tenant-id> <repository-id> --trusted-local
  (--ref <full-ref> | --ref-hex <bytes>) [--path <path> | --path-hex <bytes>]
  [--limit <1..1000>] [--after-hex <child-name> --expected-head <snapshot-token>]
  [--expected-commit <native-oid>] [--object-format sha1|sha256]
  [--output <new-archive> [--archive-format tar|zip]]
usage: fg show <storage-root> <tenant-id> <repository-id> --trusted-local
  (--ref <full-ref> | --ref-hex <bytes>) (--path <path> | --path-hex <bytes>)
  [--max-bytes <1..1048576>] [--offset <byte-offset> --expected-head <snapshot-token>]
  [--expected-commit <native-oid>] [--object-format sha1|sha256]
  [--output <new-file>]

Tree pages contain immediate children sorted by raw name bytes. An omitted tree
path means the root. All path/name bytes and file payloads have exact hex fields;
text_utf8 is an optional convenience, never a replacement for bytes_hex. Symlink
payloads are data and never followed. Gitlinks list as opaque IDs, not local files.
Use snapshot_token from the first page for every continuation. If authority moved,
restart instead of combining pages. --expected-commit pins independently reviewed
source identity; it does not select historical state or reveal hidden references.

tree --output exports the COMPLETE selected directory as a deterministic archive
under source/, following all pages and file ranges under one source pin. The
default format is tar (ustar); explicit --archive-format zip uses stored ZIP.
The filename extension never selects the format. --archive-format requires a
tree output and is not a show option.
It preserves regular/executable bytes and contained symlinks, never follows links,
and represents gitlinks as empty directories without fetching submodules. Tar
preserves raw byte names within ustar name/prefix limits and relative link targets
of at most 100 bytes. ZIP requires exact UTF-8 names, at most 255 bytes per
component and 4096 bytes per path, and allows relative link data up to 4096 bytes.
Absolute links and parent traversal refuse in both formats. --after-hex is not
allowed for a full archive. Both are bounded to 128 MiB, 64 levels and 200000
reads; tar admits 100000 entries, ZIP 65535 including source/. Metadata is fixed
(tar time zero; ZIP 1980-01-01). No compression, ZIP64 or Git substitutions run.
See docs/SOURCE_TREE_ARCHIVES.md for the precise profile and refusal boundaries.

show --output exports the COMPLETE verified file as a new regular file, preserving
binary bytes rather than writing a JSON page. It requires offset zero and follows
all ranges with the first page's head, commit, object and length pinned. --max-bytes
controls each read, not truncation. At most 128 MiB and 4096 reads are allowed;
use --max-bytes 1048576 for large files. Empty files and symlink payload bytes are
supported; symlinks are not created or followed and executable permissions are not
applied. No output is published until all reads and node shutdown succeed. Existing
files are never replaced. A JSON completion receipt is written to stdout afterward.
Read-only: no publication credentials, host checkout, implicit latest-tip mutation,
symlink traversal or external Git. Limits bound decoded objects and whole reads,
not just output ranges. Exit 0: complete page/export; 2: input/read/cleanup/output error.";

pub fn run(args: &[String], file: bool) -> Result<u8, String> {
    if args == ["--help"] {
        emit(&mut std::io::stdout().lock(), USAGE)?;
        return Ok(0);
    }
    let (args, destination, format) = export_arguments(args, file)?;
    let options = options::parse(&args, file)?;
    if let Some(destination) = destination {
        return if file {
            export_file(&options, &destination)
        } else {
            archive::export_tree(&options, &destination, format)
        };
    }
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|error| format!("cannot open source node: {error}"))?;
    let result = (|| {
        node.bring_into_service_at_current_head()
            .map(|_| ())
            .map_err(|error| error.to_string())?;
        let request = fgit_cli::command_request_context(&node);
        node.runtime()
            .block_on(node.browse_source_local_in(&request, &options.reference, &options.query))
            .map_err(|error| error.to_string())
    })();
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    finish(&mut std::io::stdout().lock(), &options, result, cleanup)
}

/// Consume option values as values: a file literally named --output must not
/// accidentally become an output option. The existing parser owns all other grammar.
fn export_arguments(
    args: &[String],
    file: bool,
) -> Result<(Vec<String>, Option<PathBuf>, archive::Format), String> {
    if args.len() < 3
        || args.len() > 28
        || args.iter().any(|arg| arg.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 32768
    {
        return Err(USAGE.into());
    }
    let mut remaining = args[..3].to_vec();
    let mut destination = None;
    let mut format = None;
    let mut cursor = 3;
    while cursor < args.len() {
        let flag = &args[cursor];
        cursor += 1;
        if flag == "--output" {
            if destination.is_some() {
                let command = if file { "show" } else { "tree" };
                return Err(format!("--output is accepted exactly once by {command}"));
            }
            let value = args.get(cursor).ok_or("missing --output path")?;
            cursor += 1;
            let path = PathBuf::from(value);
            if value.is_empty() || path.file_name().is_none() {
                return Err("--output must name a new regular file".into());
            }
            destination = Some(path);
        } else if flag == "--archive-format" {
            if file || format.is_some() {
                return Err("--archive-format is accepted exactly once by tree --output".into());
            }
            let value = args.get(cursor).ok_or("missing --archive-format value")?;
            cursor += 1;
            format = Some(match value.as_str() {
                "tar" => archive::Format::Tar,
                "zip" => archive::Format::Zip,
                _ => return Err("archive format must be tar or zip".into()),
            });
        } else {
            remaining.push(flag.clone());
            if flag != "--trusted-local" {
                let value = args
                    .get(cursor)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                remaining.push(value.clone());
                cursor += 1;
            }
        }
    }
    if format.is_some() && destination.is_none() {
        return Err("--archive-format requires --output".into());
    }
    Ok((remaining, destination, format.unwrap_or_default()))
}

use fgit_forge::source_archive::SourceFileExport as FileExport;

fn collect_file(
    options: &Options,
    read: impl FnMut(&SourceBrowseQuery) -> Result<SourceBrowseReport, String>,
) -> Result<FileExport, String> {
    fgit_forge::source_archive::collect_file(
        options.repository,
        options.format,
        &options.query,
        read,
    )
    .map_err(|error| error.to_string())
}

fn export_file(options: &Options, destination: &std::path::Path) -> Result<u8, String> {
    if !matches!(
        options.query.action,
        SourceBrowseAction::Read { offset: 0, .. }
    ) {
        return Err("--output requires --offset 0 (a complete file, not a range)".into());
    }
    require_absent(destination)?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|error| format!("cannot open source node: {error}"))?;
    let result = (|| {
        node.bring_into_service_at_current_head()
            .map(|_| ())
            .map_err(|error| error.to_string())?;
        let request = fgit_cli::command_request_context(&node);
        collect_file(options, |query| {
            node.runtime()
                .block_on(node.browse_source_local_in(&request, &options.reference, query))
                .map_err(|error| error.to_string())
        })
    })();
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    let export = completed_export(result, cleanup)?;
    publish_new_bundle(destination, &export.bytes)?;
    let report = &export.first;
    let receipt = format!(
        concat!(
            "{{\"type\":\"source_file_export\",\"schema_version\":1,",
            "\"tenant_id\":{},\"repository_id\":{},\"reference_hex\":{},\"object_format\":{},",
            "\"source_head\":{},\"snapshot_token\":{},\"source_commit\":{},\"object_id\":{},",
            "\"path_hex\":{},\"bytes_written\":{},\"pages_read\":{},\"output_created\":true,",
            "\"node_closed\":true,\"repository_changed\":false,\"symlink_followed\":false}}"
        ),
        quote(&options.tenant.to_string()),
        quote(&options.repository.to_string()),
        quote(&hex(options.reference.as_bytes())),
        quote(options.format.as_str()),
        quote(&report.source_head.to_string()),
        quote(&head_token(report.source_head)),
        quote(&report.source_commit.to_string()),
        quote(&report.object_id.to_string()),
        optional_hex(report.path.as_deref()),
        export.bytes.len(),
        export.pages
    );
    emit(&mut std::io::stdout().lock(), &receipt).map_err(|error| {
        format!("complete source file was created, but receipt failed: {error}")
    })?;
    Ok(0)
}

/// Keep the publication barrier testable: neither read failure nor failed node
/// shutdown may yield bytes for the atomic output publisher.
fn completed_export(
    result: Result<FileExport, String>,
    cleanup: Option<String>,
) -> Result<FileExport, String> {
    match (result, cleanup) {
        (Ok(export), None) => Ok(export),
        (result, cleanup) => {
            let read = result
                .err()
                .map_or_else(String::new, |error| format!("; read: {error}"));
            let close = cleanup.map_or_else(String::new, |error| format!("; shutdown: {error}"));
            Err(format!("no source file published{read}{close}"))
        }
    }
}

fn finish(
    output: &mut impl Write,
    options: &Options,
    result: Result<SourceBrowseReport, String>,
    cleanup: Option<String>,
) -> Result<u8, String> {
    match (result, cleanup) {
        (Ok(report), None) => {
            emit(output, &receipt(options, &report))?;
            Ok(0)
        }
        (result, cleanup) => {
            let read = result
                .err()
                .map_or_else(String::new, |error| format!("; read: {error}"));
            let close = cleanup.map_or_else(String::new, |error| format!("; shutdown: {error}"));
            Err(format!("no complete source page returned{read}{close}"))
        }
    }
}
fn emit(output: &mut impl Write, page: &str) -> Result<(), String> {
    writeln!(output, "{page}")
        .and_then(|()| output.flush())
        .map_err(|error| format!("source page output incomplete: {error}"))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}
fn optional_hex(bytes: Option<&[u8]>) -> String {
    bytes.map_or_else(|| "null".into(), |bytes| quote(&hex(bytes)))
}
fn receipt(options: &Options, report: &SourceBrowseReport) -> String {
    let common = format!(
        concat!(
            "\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},",
            "\"reference_hex\":{},\"object_format\":{},\"source_head\":{},\"snapshot_token\":{},",
            "\"source_rcr\":{},\"source_commit\":{},\"root_tree\":{},\"object_id\":{},\"path_hex\":{},",
            "\"node_closed\":true,\"repository_changed\":false"
        ),
        quote(&options.tenant.to_string()),
        quote(&report.repository_id.to_string()),
        quote(&hex(options.reference.as_bytes())),
        quote(options.format.as_str()),
        quote(&report.source_head.to_string()),
        quote(&head_token(report.source_head)),
        quote(&report.source_rcr.to_string()),
        quote(&report.source_commit.to_string()),
        quote(&report.root_tree.to_string()),
        quote(&report.object_id.to_string()),
        optional_hex(report.path.as_deref())
    );
    match &report.content {
        SourceBrowseContent::Directory {
            entries,
            next_after,
        } => {
            let entries = entries
                .iter()
                .map(|entry| {
                    format!(
                        "{{\"name_hex\":{},\"kind\":{},\"object_id\":{}}}",
                        quote(&hex(&entry.name)),
                        quote(entry.kind.as_str()),
                        quote(&entry.oid.to_string())
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"type\":\"source_tree\",{common},\"entries\":[{entries}],\"next_after_hex\":{},\"has_more\":{}}}",
                optional_hex(next_after.as_deref()),
                next_after.is_some()
            )
        }
        SourceBrowseContent::Blob {
            kind,
            bytes,
            total_bytes,
            offset,
            next_offset,
        } => {
            let text = std::str::from_utf8(bytes)
                .ok()
                .map_or_else(|| "null".into(), quote);
            let next = next_offset.map_or_else(|| "null".into(), |value| value.to_string());
            format!(
                concat!(
                    "{{\"type\":\"source_file\",{},\"kind\":{},\"bytes_hex\":{},\"text_utf8\":{},",
                    "\"total_bytes\":{},\"offset\":{},\"returned_bytes\":{},\"next_offset\":{},\"has_more\":{}}}"
                ),
                common,
                quote(kind.as_str()),
                quote(&hex(bytes)),
                text,
                total_bytes,
                offset,
                bytes.len(),
                next,
                next_offset.is_some()
            )
        }
    }
}
#[cfg(test)]
mod tests;

#[cfg(test)]
mod export_tests {
    use super::*;
    use fgit_forge::source_browse::SourceEntryKind;
    use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
    use fgit_types::{CANONICAL_CODEC_VERSION, GitHashAlgorithm, GitOid, RepositoryCommitId};

    fn args() -> Vec<String> {
        vec![
            "not-opened".into(),
            "01".repeat(16),
            "02".repeat(16),
            "--trusted-local".into(),
            "--ref".into(),
            "refs/heads/main".into(),
            "--path".into(),
            "file".into(),
            "--max-bytes".into(),
            "2".into(),
        ]
    }
    fn options() -> Options {
        options::parse(&args(), true).unwrap()
    }
    fn oid(byte: &str) -> GitOid {
        GitOid::from_hex(GitHashAlgorithm::Sha1, &byte.repeat(20)).unwrap()
    }
    fn page(bytes: &[u8], total: u64, offset: u64, next: Option<u64>) -> SourceBrowseReport {
        let digest = |byte| DigestBytes::try_new(&[byte; 32]).unwrap();
        let algorithm = DigestAlgorithmId::try_new(2).unwrap();
        SourceBrowseReport {
            repository_id: options().repository,
            source_head: RepositoryAuthorityHeadId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest(9),
            ),
            source_rcr: RepositoryCommitId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest(8),
            ),
            source_commit: oid("12"),
            root_tree: oid("34"),
            object_id: oid("56"),
            path: Some(b"file".to_vec()),
            content: SourceBrowseContent::Blob {
                kind: SourceEntryKind::File,
                bytes: bytes.to_vec(),
                total_bytes: total,
                offset,
                next_offset: next,
            },
        }
    }
    #[test]
    fn export_option_is_not_confused_with_an_option_value() {
        let mut input = args();
        input[7] = "--output".into();
        let (ordinary, target, _) = export_arguments(&input, true).unwrap();
        assert_eq!(ordinary, input);
        assert!(target.is_none());
        input.extend(["--output".into(), "new.bin".into()]);
        let (ordinary, target, _) = export_arguments(&input, true).unwrap();
        assert_eq!(ordinary[7], "--output");
        assert_eq!(target, Some(PathBuf::from("new.bin")));
        let (tree_args, tree_target, _) = export_arguments(&input, false).unwrap();
        assert_eq!(tree_target, Some(PathBuf::from("new.bin")));
        assert!(
            options::parse(&tree_args, false).is_err(),
            "tree still rejects --max-bytes"
        );
        input.extend(["--output".into(), "other.bin".into()]);
        assert!(export_arguments(&input, true).is_err());
    }
    #[test]
    fn archive_format_is_explicit_and_requires_one_tree_output() {
        let base = vec!["store".into(), "tenant".into(), "repository".into()];
        let mut input = base.clone();
        input.extend(["--output".into(), "source.zip".into()]);
        assert_eq!(
            export_arguments(&input, false).unwrap().2,
            archive::Format::Tar
        );
        input.extend(["--archive-format".into(), "zip".into()]);
        let (remaining, output, format) = export_arguments(&input, false).unwrap();
        assert_eq!(remaining, base);
        assert_eq!(output, Some(PathBuf::from("source.zip")));
        assert_eq!(format, archive::Format::Zip);
        assert!(export_arguments(&input, true).is_err());
        for suffix in [
            vec!["--archive-format", "zip"],
            vec!["--output", "new", "--archive-format"],
            vec!["--output", "new", "--archive-format", "gzip"],
            vec![
                "--output",
                "new",
                "--archive-format",
                "zip",
                "--archive-format",
                "tar",
            ],
        ] {
            let mut refused = base.clone();
            refused.extend(suffix.into_iter().map(str::to_owned));
            assert!(export_arguments(&refused, false).is_err());
        }
        let mut named_like_flag = base;
        named_like_flag.extend([
            "--path".into(),
            "--archive-format".into(),
            "--output".into(),
            "new.tar".into(),
        ]);
        let (ordinary, _, format) = export_arguments(&named_like_flag, false).unwrap();
        assert_eq!(ordinary.last().unwrap(), "--archive-format");
        assert_eq!(format, archive::Format::Tar);
    }

    #[test]
    fn complete_binary_export_pins_every_continuation() {
        let initial = page(&[0, 255], 4, 0, Some(2));
        let mut calls = 0;
        let export = collect_file(&options(), |query| {
            calls += 1;
            if calls == 1 {
                assert!(query.expected_head.is_none());
                Ok(initial.clone())
            } else {
                assert_eq!(query.expected_head, Some(initial.source_head));
                assert_eq!(query.expected_commit, Some(initial.source_commit));
                assert_eq!(
                    query.action,
                    SourceBrowseAction::Read {
                        offset: 2,
                        limit: 2
                    }
                );
                Ok(page(&[13, 10], 4, 2, None))
            }
        })
        .unwrap();
        assert_eq!(export.bytes, [0, 255, 13, 10]);
        assert_eq!(export.pages, 2);
        assert_eq!(calls, 2);
    }
    #[test]
    fn empty_files_and_symlink_payloads_are_exact_bytes() {
        let export = collect_file(&options(), |_| Ok(page(b"", 0, 0, None))).unwrap();
        assert!(export.bytes.is_empty());
        assert_eq!(export.pages, 1);
        let mut link = page(b"..", 2, 0, None);
        if let SourceBrowseContent::Blob { kind, .. } = &mut link.content {
            *kind = SourceEntryKind::Symlink;
        }
        assert_eq!(
            collect_file(&options(), |_| Ok(link.clone()))
                .unwrap()
                .bytes,
            b".."
        );
    }
    #[test]
    fn changed_snapshot_object_path_or_file_metadata_refuses() {
        for mutation in 0..9 {
            let mut calls = 0;
            assert!(
                collect_file(&options(), |_| {
                    calls += 1;
                    if calls == 1 {
                        return Ok(page(b"ab", 4, 0, Some(2)));
                    }
                    let mut changed = page(b"cd", 4, 2, None);
                    match mutation {
                        0 => {
                            changed.source_head = RepositoryAuthorityHeadId::from_digest(
                                DigestAlgorithmId::try_new(2).unwrap(),
                                CANONICAL_CODEC_VERSION,
                                DigestBytes::try_new(&[7; 32]).unwrap(),
                            );
                        }
                        1 => changed.source_commit = oid("13"),
                        2 => changed.object_id = oid("57"),
                        3 => changed.root_tree = oid("35"),
                        4 => changed.path = Some(b"other".to_vec()),
                        5 => {
                            if let SourceBrowseContent::Blob { total_bytes, .. } =
                                &mut changed.content
                            {
                                *total_bytes = 5;
                            }
                        }
                        6 => {
                            if let SourceBrowseContent::Blob { kind, .. } = &mut changed.content {
                                *kind = SourceEntryKind::Executable;
                            }
                        }
                        7 => {
                            changed.source_rcr = RepositoryCommitId::from_digest(
                                DigestAlgorithmId::try_new(2).unwrap(),
                                CANONICAL_CODEC_VERSION,
                                DigestBytes::try_new(&[7; 32]).unwrap(),
                            );
                        }
                        _ => {
                            changed.repository_id =;
                                fgit_types::RepositoryId::from_hex(&"03".repeat(16)).unwrap()
                        }
                    }
                    Ok(changed)
                })
                .is_err(),
                "mutation {mutation}"
            );
        }
    }
    #[test]
    fn truncated_nonprogressing_and_oversized_ranges_never_export() {
        for malformed in [
            page(b"a", 2, 0, None),
            page(b"", 2, 0, Some(0)),
            page(b"ab", 3, 0, Some(1)),
            page(b"ab", 2, 0, Some(2)),
            page(b"ab", 2, 1, None),
            page(b"abc", 3, 0, None),
            page(b"a", MAX_EXPORT_BYTES + 1, 0, Some(1)),
        ] {
            assert!(collect_file(&options(), |_| Ok(malformed.clone())).is_err());
        }
    }
    #[test]
    fn partial_requests_and_read_budgets_fail_closed() {
        let mut partial = options();
        partial.query.action = SourceBrowseAction::Read {
            offset: 1,
            limit: 2,
        };
        assert!(collect_file(&partial, |_| panic!("partial export must not read")).is_err());
        let mut calls = 0;
        let mut small = options();
        small.query.action = SourceBrowseAction::Read {
            offset: 0,
            limit: 1,
        };
        assert!(
            collect_file(&small, |_| {
                let offset = calls as u64;
                calls += 1;
                Ok(page(
                    b"x",
                    MAX_EXPORT_PAGES as u64 + 1,
                    offset,
                    Some(offset + 1),
                ))
            })
            .is_err()
        );
        assert_eq!(calls, MAX_EXPORT_PAGES);
    }
    #[test]
    fn cleanup_barrier_withholds_successful_bytes() {
        let export = collect_file(&options(), |_| Ok(page(b"ab", 2, 0, None))).unwrap();
        assert!(completed_export(Ok(export), Some("not closed".into())).is_err());
        let error = completed_export(Err("read failed".into()), Some("close failed".into()))
            .err()
            .unwrap();
        assert!(error.contains("read failed") && error.contains("close failed"));
    }
}
