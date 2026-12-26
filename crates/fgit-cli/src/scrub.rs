#![forbid(unsafe_code)]
//! Trusted-local, bounded native object inventories. No sidecar authority.

#[cfg(unix)]
mod lfs;
mod sweep;

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use fgit_node::source_retrieval::integrity::scrub::{
    ScrubCursor, ScrubFindingCause, ScrubQuery, ScrubRefusal, ScrubStop, SelectedObjectScrub,
};
use fgit_node::source_retrieval::integrity::{
    MAX_AUDIT_BYTES, MAX_HISTORY_COMMAND_TIME, ObjectOverLimit, SizeOption, sufficient_options,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{GitHashAlgorithm, GitOid, HeadGeneration, RepositoryId, TenantId};

use super::fsck::{AuditEvidenceInput, audit_evidence_receipt, head_token, parse_head};
use super::publication_support::quote;

const MIB: u64 = 1024 * 1024;
const MAX_BYTES: u64 = MAX_AUDIT_BYTES;
const USAGE: &str = "usage: fg scrub <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--expected-generation <non-zero>]
  [--expected-head <snapshot-token>] [--resume-after <native-oid>]
  [--max-selected-objects <1..1000000>] [--max-page-objects <1..100000>]
  [--max-findings <1..1000>] [--max-bytes <1..1099511627776>]
  [--max-object-bytes <1..1099511627776>] [--timeout-secs <1..86400>]
  [--all [--max-pages <1..1000000>] [--max-sweep-bytes <1..1099511627776>]]

--all walks all pages with one request budget and one exact authority head.
It streams provisional page records, then a complete sweep receipt only after
all pages, final head revalidation and node shutdown succeed. Earlier findings
remain findings even when the last page is clean. --all cannot resume a cursor.
Defaults: at most 10000 pages and 16 GiB cumulative accounted payload.
--timeout-secs is the WHOLE sweep deadline, not a fresh allowance per page.
A limit, sink or authority failure emits no terminal certificate; exit status is 2.

Inventory missing, damaged or otherwise unverifiable native objects in one
bounded page of the authenticated selected closure, including hidden/history
objects. Individual object-read failures are findings, not early termination.
Authority failure, cancellation, timeout or failed shutdown emits no page receipt.
A finding is NOT necessarily corruption: it may be a permission refusal.
An object above --max-object-bytes is not a finding. It is listed under
not_checked with its size, and not_checked_detail names the options that would
include it. Findings and not_checked entries share --max-findings.

Resume using BOTH next_cursor.snapshot_token as --expected-head and
next_cursor.after as --resume-after. Head movement refuses; restart from the
beginning after a write. A cursor proves nothing about earlier pages. Even the
last resumed page does not claim entire-repository byte integrity. Inspect every
page's findings. A fresh complete page alone can verify all selected object bytes.
This does not verify graph connectivity, repair objects, grant retention, inspect
physical orphans, or change authority. Use fg fsck for the separate graph audit.

Defaults: 1000 objects/page, 100 findings/page, 64 MiB accounted payload/page,
32 MiB per object, 1000000 selected objects, 300 seconds. Native payloads are
verified through bounded streaming reads; the object ceiling is not a buffer size.
A larger object needs explicit --max-object-bytes AND --max-bytes allowances;
--all also retains its independent --max-sweep-bytes allowance. Raising one limit
never raises another. The payload budget counts verified bytes included in a page,
not total physical I/O. An extra bounded envelope read may detect a page boundary,
but that object's payload is not read until it fits. The per-object ceiling still
applies. Cancellation is checked between chunks; a blocking OS read cannot be
interrupted until it returns.
Exit 0: all selected object bytes verified in a complete page or --all sweep;
3: this page has findings; 5: no findings, but objects above the size limit were
not checked; 4: a clean page without a whole-selection certificate;
2: invalid input, systemic failure, incomplete shutdown, or output failure.

Use fg scrub lfs --help for a bounded, multi-finding audit of referenced LFS
payloads and the native objects needed to discover their pointers.";

#[derive(Debug)]
struct Options {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    object_bytes: u64,
    query: ScrubQuery,
    sweep: Option<sweep::Limits>,
}

fn positive(value: &str, maximum: u64, field: &str) -> Result<u64, String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{field} requires a positive decimal integer"));
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0 && *value <= maximum)
        .ok_or_else(|| format!("{field} must be in 1..={maximum}"))
}

fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 4
        || args.len() > 29
        || args[0].is_empty()
        || args.iter().any(|arg| arg.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 32768
    {
        return Err(USAGE.into());
    }
    let mut query = ScrubQuery::default();
    let mut format = GitHashAlgorithm::Sha1;
    let mut object_bytes = 32 * MIB;
    let mut after = None;
    let mut sweep_limits = sweep::Limits::default();
    let mut seen = BTreeSet::new();
    let mut at = 3;
    while let Some(flag) = args.get(at) {
        if !seen.insert(flag.as_str()) {
            return Err(format!("duplicate option: {flag}"));
        }
        at += 1;
        if flag == "--trusted-local" || flag == "--all" {
            continue;
        }
        let value = args
            .get(at)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        at += 1;
        match flag.as_str() {
            "--object-format" => {
                format = match value.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    _ => return Err("object format must be sha1 or sha256".into()),
                }
            }
            "--expected-head" => query.expected_head = Some(parse_head(value)?),
            "--expected-generation" => {
                query.expected_generation = Some(
                    HeadGeneration::try_new(positive(value, u64::MAX, flag)?)
                        .map_err(|error| error.to_string())?,
                );
            }
            "--resume-after" => after = Some(value),
            "--max-selected-objects" => {
                query.max_selected_objects = positive(value, 1_000_000, flag)? as usize;
            }
            "--max-page-objects" => {
                query.max_page_objects = positive(value, 100_000, flag)? as usize;
            }
            "--max-findings" => query.max_findings = positive(value, 1_000, flag)? as usize,
            "--max-bytes" => query.max_payload_bytes = positive(value, MAX_BYTES, flag)?,
            "--max-object-bytes" => object_bytes = positive(value, MAX_BYTES, flag)?,
            "--timeout-secs" => {
                query.timeout =
                    Duration::from_secs(positive(value, MAX_HISTORY_COMMAND_TIME.as_secs(), flag)?)
            }
            "--max-pages" => sweep_limits.pages = positive(value, 1_000_000, flag)? as usize,
            "--max-sweep-bytes" => {
                sweep_limits.payload_bytes = positive(value, MAX_BYTES, flag)?;
            }
            _ => return Err(format!("unsupported scrub option: {flag}")),
        }
    }
    if !seen.contains("--trusted-local") {
        return Err(
            "scrub requires --trusted-local and authorization to inspect the entire repository"
                .into(),
        );
    }
    if !seen.contains("--all")
        && (seen.contains("--max-pages") || seen.contains("--max-sweep-bytes"))
    {
        return Err("--max-pages and --max-sweep-bytes require --all".into());
    }
    if seen.contains("--all") && after.is_some() {
        return Err("--all must start at the beginning; --resume-after is not permitted".into());
    }
    // Defaults shrink with a narrower explicitly requested page/selection.
    // Explicit contradictory bounds refuse instead of being silently clamped.
    if !seen.contains("--max-page-objects") {
        query.max_page_objects = query.max_page_objects.min(query.max_selected_objects);
    }
    if !seen.contains("--max-findings") {
        query.max_findings = query.max_findings.min(query.max_page_objects);
    }
    if query.max_page_objects > query.max_selected_objects
        || query.max_findings > query.max_page_objects
    {
        return Err("require max-findings <= max-page-objects <= max-selected-objects".into());
    }
    if let Some(value) = after {
        let head = query
            .expected_head
            .ok_or("--resume-after requires --expected-head")?;
        let oid = GitOid::from_hex(format, value).map_err(|error| error.to_string())?;
        if oid.is_zero() || oid.to_string() != *value {
            return Err("--resume-after requires a nonzero canonical lowercase native OID".into());
        }
        query.cursor = Some(ScrubCursor::new(head, oid));
    }
    Ok(Options {
        storage: PathBuf::from(&args[0]),
        tenant: TenantId::from_hex(&args[1]).map_err(|error| error.to_string())?,
        repository: RepositoryId::from_hex(&args[2]).map_err(|error| error.to_string())?,
        format,
        object_bytes,
        query,
        sweep: seen.contains("--all").then_some(sweep_limits),
    })
}

/// Bound diagnostic output without first allocating an unbounded Display string.
struct Diagnostic {
    text: String,
    truncated: bool,
}
impl fmt::Write for Diagnostic {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if self.truncated {
            return Ok(());
        }
        let mut end = value.len().min(1024 - self.text.len());
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(&value[..end]);
        self.truncated |= end < value.len();
        Ok(())
    }
}
fn diagnostic(cause: &ScrubFindingCause) -> Diagnostic {
    let mut out = Diagnostic {
        text: String::new(),
        truncated: false,
    };
    if write!(&mut out, "{cause}").is_err() {
        out.truncated = true;
    }
    out
}

/// The objects that a page or a sweep left unchecked because of their size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Unchecked {
    count: usize,
    bytes: u64,
    largest: u64,
    first: Option<ObjectOverLimit>,
}
impl Unchecked {
    fn of(objects: &[ObjectOverLimit]) -> Self {
        let mut all = Self::default();
        all.add(objects);
        all
    }
    fn add(&mut self, objects: &[ObjectOverLimit]) {
        for object in objects {
            self.count += 1;
            self.bytes = self.bytes.saturating_add(object.payload_bytes);
            self.largest = self.largest.max(object.payload_bytes);
            self.first.get_or_insert(*object);
        }
    }
    /// None when everything was checked.
    fn text(&self, options: &[SizeOption]) -> Option<String> {
        let first = self.first?;
        let head = if self.count == 1 {
            "1 object is above the size limit and was not checked".to_owned()
        } else {
            format!(
                "{} objects are above the size limit and were not checked; the first",
                self.count
            )
        };
        Some(format!("{head}: {first}; {}", sufficient_options(options)))
    }
}

impl Options {
    const fn object_option(&self, needed: u64) -> SizeOption {
        SizeOption {
            flag: "--max-object-bytes",
            set: self.object_bytes,
            most: MAX_BYTES,
            needed,
        }
    }
    const fn page_option(&self, needed: u64) -> SizeOption {
        SizeOption {
            flag: "--max-bytes",
            set: self.query.max_payload_bytes,
            most: MAX_BYTES,
            needed,
        }
    }
    /// What this page would need to include the objects it left unchecked. More
    /// than the largest page is never needed: the rest follows on a next page.
    fn page_text(&self, page: &SelectedObjectScrub) -> Option<String> {
        let unchecked = Unchecked::of(page.not_checked());
        let page_bytes = page
            .payload_bytes()
            .saturating_add(unchecked.bytes)
            .min(MAX_BYTES)
            .max(unchecked.largest);
        unchecked.text(&[
            self.object_option(unchecked.largest),
            self.page_option(page_bytes),
        ])
    }
    /// The refusal in words. An object that does not fit an empty page needs a
    /// larger page, or more of a sweep's allowance when that was the tighter one.
    fn refusal(&self, error: &ScrubRefusal) -> String {
        let ScrubRefusal::ObjectExceedsPage {
            payload_bytes,
            maximum,
            ..
        } = error
        else {
            return error.to_string();
        };
        let mut needed = vec![self.page_option(*payload_bytes)];
        if let Some(sweep) = self.sweep
            && *maximum < self.query.max_payload_bytes
        {
            let before = sweep.payload_bytes.saturating_sub(*maximum);
            needed.push(sweep.option(before.saturating_add(*payload_bytes)));
        }
        format!("{error}; {}", sufficient_options(&needed))
    }
    fn node_config(&self) -> NodeConfig {
        NodeConfig::new(self.storage.clone(), self.tenant, self.repository)
            .with_object_format(self.format)
            .with_max_object_bytes(self.object_bytes)
            // The object ceiling above is compared with payloads. A stored file is
            // a little larger, so the same limit on files would refuse a payload
            // of exactly the allowed size, and could not name its size.
            .with_selected_pack_blob_limit(usize::try_from(MAX_BYTES).unwrap_or(usize::MAX))
    }
}

fn not_checked_json(objects: &[ObjectOverLimit]) -> String {
    objects
        .iter()
        .map(|object| {
            format!(
                "{{\"oid\":{},\"payload_bytes\":{},\"limit_bytes\":{}}}",
                quote(&object.oid.to_string()),
                object.payload_bytes,
                object.maximum
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}
fn nullable_text(text: Option<&str>) -> String {
    text.map_or_else(|| "null".into(), quote)
}
fn nullable_oid(oid: Option<GitOid>) -> String {
    oid.map_or_else(|| "null".into(), |oid| quote(&oid.to_string()))
}
fn receipt(options: &Options, report: &SelectedObjectScrub) -> String {
    render_page(options, report, true)
}
fn render_page(options: &Options, report: &SelectedObjectScrub, closed: bool) -> String {
    let findings = report
        .findings()
        .iter()
        .map(|finding| {
            let code = match &finding.cause {
                ScrubFindingCause::ObjectRead(_) => "object_unverifiable",
                ScrubFindingCause::NonGitObject => "non_git_object",
            };
            let detail = diagnostic(&finding.cause);
            format!(
                "{{\"oid\":{},\"code\":{},\"detail\":{},\"detail_truncated\":{}}}",
                quote(&finding.oid.to_string()),
                quote(code),
                quote(&detail.text),
                detail.truncated
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let next = report.next_cursor().map_or_else(
        || "null".into(),
        |cursor| {
            format!(
                "{{\"snapshot_token\":{},\"after\":{}}}",
                quote(&head_token(cursor.head())),
                quote(&cursor.after().to_string())
            )
        },
    );
    let stop = match report.stop() {
        ScrubStop::SelectionExhausted => "selection_exhausted",
        ScrubStop::ObjectLimit => "object_limit",
        ScrubStop::FindingLimit => "finding_limit",
        ScrubStop::PayloadLimit => "payload_limit",
    };
    let closure_text = report.closure_root().to_string();
    let exact_window = format!(
        "generation:{}:selected:{}:verified:{}:bytes:{}",
        report.generation().get(),
        report.selected_objects(),
        report.verified_objects(),
        report.payload_bytes()
    );
    let (claim_rank, evidence_record_id) = if closed && report.entire_selection_verified() {
        audit_evidence_receipt(&AuditEvidenceInput {
            claim_id: "CLM-SCRUB-NATIVE-BYTES-V1",
            claim_scope: "authority_selected_native_object_bytes",
            tenant: options.tenant,
            repository: report.repository_id(),
            format: options.format,
            head: report.head(),
            closure_root: &closure_text,
            selection_strata: "scope:authority_selected_native_object_bytes:page",
            exact_window: &exact_window,
        })
        .map_or_else(
            |_| ("null".into(), "null".into()),
            |(rank, id)| (quote(rank.token()), quote(&id.to_string())),
        )
    } else {
        ("null".into(), "null".into())
    };
    format!(
        concat!(
            "{{\"type\":{},\"schema_version\":1,",
            "\"tenant_id\":{},\"repository_id\":{},\"repository_incarnation_id\":{},",
            "\"object_format\":{},\"authority_generation\":{},\"snapshot_token\":{},",
            "\"selected_closure_root\":{},\"selected_objects\":{},\"start_after\":{},",
            "\"objects_checked\":{},\"objects_verified\":{},\"object_read_attempts\":{},",
            "\"payload_bytes_accounted\":{},\"findings\":[{}],",
            "\"objects_not_checked\":{},\"not_checked\":[{}],\"not_checked_detail\":{},",
            "\"next_cursor\":{},\"stop\":{},",
            "\"page_complete\":{},\"complete\":{},\"all_selected_object_bytes_verified\":{},",
            "\"scope\":\"authority_selected_native_object_bytes\",",
            "\"claim_rank\":{},\"evidence_record_id\":{},\"head_revalidated\":true,",
            "\"object_graph_verified\":false,\"physical_orphans_scanned\":false,",
            "\"objects_repaired\":false,\"repository_changed\":false,\"node_closed\":{}}}"
        ),
        quote(if closed {
            "repository_scrub_page"
        } else {
            "repository_scrub_sweep_page"
        }),
        quote(&options.tenant.to_string()),
        quote(&report.repository_id().to_string()),
        quote(&report.repository_incarnation_id().to_string()),
        quote(options.format.as_str()),
        report.generation().get(),
        quote(&head_token(report.head())),
        quote(&closure_text),
        report.selected_objects(),
        nullable_oid(report.start_after()),
        report.checked_objects(),
        report.verified_objects(),
        report.read_attempts(),
        report.payload_bytes(),
        findings,
        report.not_checked().len(),
        not_checked_json(report.not_checked()),
        // A sweep says once, in its last record, what all its pages need.
        nullable_text(
            closed
                .then(|| options.page_text(report))
                .flatten()
                .as_deref(),
        ),
        next,
        quote(stop),
        closed,
        closed && report.entire_selection_checked(),
        closed && report.entire_selection_verified(),
        claim_rank,
        evidence_record_id,
        closed,
    )
}
fn finish(
    output: &mut impl Write,
    options: &Options,
    result: Result<SelectedObjectScrub, String>,
    cleanup: Option<String>,
) -> Result<u8, String> {
    let report = match (result, cleanup) {
        (Ok(report), None) => report,
        (result, cleanup) => {
            return Err(format!(
                "no scrub page returned; audit: {}; shutdown: {}",
                result.err().unwrap_or_else(|| "completed".into()),
                cleanup.unwrap_or_else(|| "completed".into())
            ));
        }
    };
    let code = if !report.findings().is_empty() {
        3
    } else if !report.not_checked().is_empty() {
        5
    } else if report.entire_selection_verified() {
        0
    } else {
        4
    };
    writeln!(output, "{}", receipt(options, &report))
        .and_then(|()| output.flush())
        .map_err(|error| format!("scrub receipt output incomplete: {error}"))?;
    Ok(code)
}

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.first().is_some_and(|argument| argument == "lfs") {
        #[cfg(unix)]
        return lfs::run(&args[1..]);
        #[cfg(not(unix))]
        return Err("LFS scrub requires the supported Unix artifact-store profile".into());
    }
    if args == ["--help"] {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{USAGE}")
            .and_then(|()| out.flush())
            .map_err(|error| error.to_string())?;
        return Ok(0);
    }
    let options = parse(args)?;
    if options.sweep.is_some() {
        return sweep::run(options);
    }
    let mut node = OneNode::open_existing(options.node_config())
        .map_err(|error| format!("cannot open scrub node: {error}"))?;
    let result = node
        .bring_into_service_at_current_head()
        .map(|_| ())
        .map_err(|error| error.to_string())
        .and_then(|()| {
            let request = fgit_cli::command_request_context(&node);
            node.runtime()
                .block_on(node.scrub_selected_objects_local_in(&request, options.query))
                .map_err(|error| options.refusal(&error))
        });
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    let note = result
        .as_ref()
        .ok()
        .and_then(|page| options.page_text(page));
    let code = finish(&mut std::io::stdout().lock(), &options, result, cleanup)?;
    remark(note);
    Ok(code)
}

/// The same words as in the receipt, for a person at the terminal.
fn remark(note: Option<String>) {
    if let Some(note) = note {
        eprintln!("fg scrub: {note}");
    }
}

#[cfg(test)]
mod tests;
