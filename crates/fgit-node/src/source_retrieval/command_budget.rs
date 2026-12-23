//! Index operator storage budgets and one absolute deadline across preparation,
//! native work and idle waits.
//! Cleanup keeps its independent budget; expiry never proves publication rollback.
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::time::{Duration, Instant};

use fgit_forge::source_search::{SearchError, SearchLimits};
use fgit_forge::source_symbols::index as symbols;
use fgit_graph::GenerationAuthorityError;
use fgit_graph::lexical::LexicalTokenProfile;
use fgit_runtime::{BudgetClass, boot::NodeRuntime};
use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};
use fsqlite_types::cx::Cx;

use crate::{
    GitDaemonSessionTimeout, NodeConfig, NodeRequestContext, NodeWorkspaceRefusal, OneNode,
};

/// Fixed-size summary for whole-index build and refresh. Preserve the original
/// complete response and keep the per-path inventory on the bounded query path.
#[must_use]
pub fn index_coverage_fields(coverage: super::IndexCoverage) -> String {
    if coverage.omitted_files == 0 {
        return String::new();
    }
    format!(",\"schema_version\":2{}", omission_fields(coverage))
}

fn omission_fields(coverage: super::IndexCoverage) -> String {
    format!(
        ",\"coverage_complete\":false,\"omitted_files\":{},\"omitted_source_bytes\":{}",
        coverage.omitted_files, coverage.omitted_source_bytes
    )
}

/// Keep scoped and whole-index operator reads and writes on the same
/// version for a given lexical generation. Legacy complete whole-index
/// output omits the explicit v1 field.
#[must_use]
pub const fn lexical_schema_version(profile: LexicalTokenProfile, complete: bool) -> u8 {
    match (profile, complete) {
        (LexicalTokenProfile::AsciiWordV1, true) => 1,
        (LexicalTokenProfile::AsciiWordV1, false) => 2,
        (LexicalTokenProfile::UnicodeWordV1, true) => 3,
        (LexicalTokenProfile::UnicodeWordV1, false) => 4,
    }
}

#[must_use]
pub fn lexical_coverage_fields(
    coverage: super::IndexCoverage,
    profile: LexicalTokenProfile,
) -> String {
    if profile == LexicalTokenProfile::AsciiWordV1 {
        return index_coverage_fields(coverage);
    }
    let complete = coverage.omitted_files == 0;
    let mut fields = format!(
        ",\"schema_version\":{},\"token_profile\":\"{}\"",
        lexical_schema_version(profile, complete),
        profile.as_str()
    );
    if !complete {
        fields.push_str(&omission_fields(coverage));
    }
    fields
}

// Whole-tree writers share the default search limits. An explicit scope has
// its own head and possibly stricter limits, so this advice is only for the
// whole-tree build, refresh and maintenance entrypoints.
fn snapshot_limit(cause: impl std::fmt::Display, limit: usize, unit: &str) -> String {
    format!(
        "{cause}. Whole-snapshot limit of {limit} {unit} exceeded. A larger blob allowance will not help. \
         For selected paths use fg index scope build (lexical only, separate index)."
    )
}

/// Explain aggregate lexical limits without converting a per-file failure
/// or an uncertain publication into a suggestion to retry.
#[must_use]
pub fn lexical_writer_diagnostic(error: &NodeWorkspaceRefusal) -> String {
    let NodeWorkspaceRefusal::SourceSearch(cause) = error else {
        return error.to_string();
    };
    match cause.as_ref() {
        SearchError::Budget("index files") => {
            snapshot_limit(error, SearchLimits::default().max_files, "regular files")
        }
        SearchError::Budget("index source bytes") => snapshot_limit(
            error,
            SearchLimits::default().max_total_bytes,
            "source bytes",
        ),
        _ => error.to_string(),
    }
}

/// The symbol scanner charges all regular files, including non-Rust files.
#[must_use]
pub fn symbol_writer_diagnostic(
    error: &symbols::AccessError<NodeWorkspaceRefusal, GenerationAuthorityError>,
) -> String {
    match error {
        symbols::AccessError::Index(symbols::Error::Source(SearchError::Budget("files"))) => {
            snapshot_limit(error, SearchLimits::default().max_files, "regular files")
        }
        symbols::AccessError::Index(symbols::Error::Limit("source bytes")) => snapshot_limit(
            error,
            SearchLimits::default().max_total_bytes,
            "source bytes",
        ),
        _ => error.to_string(),
    }
}

/// Parse a canonical MiB allowance. No blob larger than the entire v1
/// source corpus can be admitted, even for a verified omission.
pub fn index_blob_limit(value: &OsStr) -> Result<usize, &'static str> {
    const INVALID: &str = "Expected --pack-max-blob-mib in 1..256 (canonical decimal).";
    let digits = value.to_str().ok_or(INVALID)?;
    if digits.len() > 3 || !matches!(digits.as_bytes().first(), Some(b'1'..=b'9')) {
        return Err(INVALID);
    }
    let bytes = digits.parse::<usize>().map_err(|_| INVALID)? << 20;
    if bytes > fgit_forge::source_search::MAX_TOTAL_BYTES {
        return Err(INVALID);
    }
    Ok(bytes)
}

/// Positional writer commands accept one final pair. Leave earlier arguments
/// intact so the command's own closed grammar rejects duplicate selectors.
pub fn split_index_blob_limit(
    args: &[OsString],
) -> Result<(&[OsString], Option<usize>), &'static str> {
    match args {
        [head @ .., flag, value] if flag == "--pack-max-blob-mib" => {
            Ok((head, Some(index_blob_limit(value)?)))
        }
        _ => Ok((args, None)),
    }
}

/// Match a serving node's framed storage allowance before opening the
/// existing fabric. Neither the buffered object nor indexing limits change.
#[must_use]
pub fn index_node_config(
    root: &Path,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    pack_blob_limit: Option<usize>,
) -> NodeConfig {
    let config = NodeConfig::new(root.to_path_buf(), tenant, repository)
        .with_object_format(format)
        .with_worker_threads(2);
    match pack_blob_limit {
        Some(bytes) => config.with_selected_pack_blob_limit(bytes),
        None => config,
    }
}

/// An optional wall-clock ceiling, created once at the host command boundary.
/// Absence preserves each operation's existing finite class policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct OperatorDeadline {
    expires: Option<Instant>,
}
impl OperatorDeadline {
    pub fn new(timeout: Option<Duration>) -> Result<Self, String> {
        let expires = timeout
            .map(|duration| {
                GitDaemonSessionTimeout::try_new(duration).map_err(|e| e.to_string())?;
                Instant::now().checked_add(duration).ok_or_else(|| {
                    "operator command deadline is outside the clock range".to_owned()
                })
            })
            .transpose()?;
        Ok(Self { expires })
    }
    pub fn remaining(&self) -> Result<Option<Duration>, String> {
        self.expires
            .map(|end| {
                end.checked_duration_since(Instant::now())
                    .filter(|duration| !duration.is_zero())
                    .ok_or_else(|| {
                        "ResourceBudgetExceeded: operator command deadline expired".to_owned()
                    })
            })
            .transpose()
    }
    pub fn checkpoint(&self) -> Result<(), String> {
        self.remaining().map(|_| ())
    }
    /// The wall-clock time that work of this class may take from now on: what
    /// is left of the operator's own deadline, or else the limit of the class.
    pub fn allowance(
        &self,
        runtime: &NodeRuntime,
        class: BudgetClass,
    ) -> Result<Option<Duration>, String> {
        let class_limit = runtime.profile().budgets().limits_for(class).timeout;
        Ok(self.remaining()?.or(class_limit))
    }
    /// Mint a runtime-owned context from the remaining command time, preserving
    /// the class's independent poll and cost limits and the runtime root ceiling.
    /// Calling this again never renews the command's absolute wall-clock budget.
    pub fn context(&self, runtime: &NodeRuntime, class: BudgetClass) -> Result<Cx, String> {
        let mut limits = runtime.profile().budgets().limits_for(class);
        limits.timeout = self.allowance(runtime, class)?;
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx_with_budget(limits.at(runtime.now())));
        self.checkpoint()?;
        Ok(cx)
    }
    pub fn request(
        &self,
        node: &OneNode,
        class: BudgetClass,
    ) -> Result<NodeRequestContext, String> {
        Ok(NodeRequestContext {
            authority: self.context(node.runtime(), class)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lexical_publications_preserve_ascii_bytes_and_name_unicode_even_on_refresh() {
        use crate::source_retrieval::IndexCoverage;
        let complete = IndexCoverage {
            omitted_files: 0,
            omitted_source_bytes: 0,
        };
        let partial = IndexCoverage {
            omitted_files: 2,
            omitted_source_bytes: 91,
        };
        let ascii = LexicalTokenProfile::AsciiWordV1;
        let unicode = LexicalTokenProfile::UnicodeWordV1;
        assert_eq!(lexical_coverage_fields(complete, ascii), "");
        assert_eq!(
            lexical_coverage_fields(partial, ascii),
            r#","schema_version":2,"coverage_complete":false,"omitted_files":2,"omitted_source_bytes":91"#
        );
        assert_eq!(
            lexical_coverage_fields(complete, unicode),
            r#","schema_version":3,"token_profile":"unicode-word-postings-v1""#
        );
        assert_eq!(
            lexical_coverage_fields(partial, unicode),
            r#","schema_version":4,"token_profile":"unicode-word-postings-v1","coverage_complete":false,"omitted_files":2,"omitted_source_bytes":91"#
        );
    }

    #[test]
    fn absent_override_keeps_class_defaults_and_invalid_values_refuse() {
        assert_eq!(OperatorDeadline::default().remaining().unwrap(), None);
        assert!(OperatorDeadline::new(Some(Duration::ZERO)).is_err());
        assert!(OperatorDeadline::new(Some(Duration::MAX)).is_err());
    }
    #[test]
    fn copied_deadline_does_not_renew_and_expiry_is_sticky() {
        let original = OperatorDeadline::new(Some(Duration::from_secs(60))).unwrap();
        let copy = original;
        assert_eq!(copy.expires, original.expires);
        assert!(copy.remaining().unwrap().unwrap() <= Duration::from_secs(60));
        let expired = OperatorDeadline {
            expires: Some(Instant::now()),
        };
        for _ in 0..10 {
            assert!(
                expired
                    .checkpoint()
                    .unwrap_err()
                    .contains("ResourceBudgetExceeded")
            );
        }
    }
    #[test]
    fn exhausted_deadline_never_mints_another_native_request() {
        let runtime = fgit_runtime::boot::RuntimeProfile::production(2)
            .build()
            .unwrap();
        let expired = OperatorDeadline {
            expires: Some(Instant::now()),
        };
        assert!(expired.context(&runtime, BudgetClass::Database).is_err());
        assert!(
            expired
                .context(&runtime, BudgetClass::BackgroundController)
                .is_err()
        );
        let cleanup = OperatorDeadline::default()
            .context(&runtime, BudgetClass::Database)
            .unwrap();
        drop(cleanup);
        assert!(runtime.join_root(Duration::from_secs(5)));
    }
}
