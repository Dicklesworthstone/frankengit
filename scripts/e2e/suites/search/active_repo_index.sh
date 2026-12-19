#!/usr/bin/env bash
# e2e: active-repository indexed search, FrankenGit self-indexing with omission
# records and raw p50/p99 latency samples, and retention-root index GC through
# the real `fg` binary (`fg serve-http`, `fg search`, `fg issue`, `fg gc`).
# Bead: frankengit-root-doctrine-x2mv.4.19. Not a cargo-test wrapper.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init search-active-repo-index
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.19
fge_context evidence_class e2e_binary_active_search_and_self_index
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Drives the real fg serve-http, fg search, fg issue, and fg gc binaries over loopback on one host; latency p50/p99 are observed debug/release samples on this machine, not cross-host SLA guarantees.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd SEARCH-ACTIVE-001 'FG_BIN names a prebuilt executable fg binary' test -x "$FG_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
WORK="$(fge_tempdir search-active-repo-index)"
SUMMARY_REL="active_repo_index_summary.json"
SUMMARY="$FGE_ARTIFACT_DIR/$SUMMARY_REL"

fge_phase action
fge_run_timeout 600 active-repo-index python3 "$E2E_ROOT/helpers/active_repo_index.py" \
  --fg "$FG_BIN" --git "$GIT_ORACLE_BIN" \
  --repo-root "$REPO_ROOT" --work "$WORK/run" --summary "$SUMMARY" || true
fge_assert_exit SEARCH-ACTIVE-002 0 "$FGE_LAST_EXIT" 'active-repository search, self-index, and index GC campaign exited 0'
if [ -f "$SUMMARY" ]; then
  fge_artifact "$SUMMARY_REL" active_repo_index_summary
fi

field() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d[sys.argv[2]][sys.argv[3]])' \
    "$SUMMARY" "$1" "$2" 2>/dev/null || echo missing
}

fge_phase assert
fge_context self_index_metrics "lex_docs=$(field ac2_self_index lexical_indexed_documents) lex_omitted=$(field ac2_self_index lexical_omitted_files) sym_decls=$(field ac2_self_index symbol_indexed_declarations) lex_p50_ms=$(field ac2_self_index http_lexical_p50_ms) lex_p99_ms=$(field ac2_self_index http_lexical_p99_ms) sym_p50_ms=$(field ac2_self_index http_symbol_p50_ms) sym_p99_ms=$(field ac2_self_index http_symbol_p99_ms)"
fge_assert_eq SEARCH-ACTIVE-003 True "$(field ac1_and_ac3 forge_comment_no_409)" \
  'AC1: forge-only issue comment between two indexed queries returns 200 without 409'
fge_assert_eq SEARCH-ACTIVE-004 True "$(field ac1_and_ac3 catchup_within_bound)" \
  'AC1: source push triggers in-server maintenance catch-up within the stated 30s bound'
fge_assert_cmd SEARCH-ACTIVE-005 'AC2: FrankenGit HEAD indexes with .beads/issues.jsonl recorded as a typed omission' \
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1]))["ac2_self_index"]; assert d["lexical_indexed_documents"] >= 5000 and ".beads/issues.jsonl" in d["lexical_omitted_paths"] and d["symbol_indexed_declarations"] >= 20000' "$SUMMARY"
fge_assert_cmd SEARCH-ACTIVE-006 'AC2: raw latency samples and p50/p99 are recorded for lexical and symbol queries over FrankenGit' \
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1]))["ac2_self_index"]; assert len(d["http_lexical_raw_samples_ms"]) == 25 and len(d["http_symbol_raw_samples_ms"]) == 25 and d["http_lexical_p50_ms"] > 0 and d["http_lexical_p99_ms"] >= d["http_lexical_p50_ms"] and d["http_symbol_p50_ms"] > 0 and d["http_symbol_p99_ms"] >= d["http_symbol_p50_ms"]' "$SUMMARY"
fge_assert_cmd SEARCH-ACTIVE-007 'AC3: fg gc dry-run reports superseded index bodies and --apply reclaims them while concurrent active HTTP queries succeed' \
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1]))["ac1_and_ac3"]; assert d["gc_dry_superseded_index_bodies"] > 0 and d["gc_apply_deleted_index_bodies"] > 0 and d["gc_apply_freed_index_bytes"] > 0 and d["gc_concurrent_active_reads_ok"] == 20' "$SUMMARY"

fge_phase teardown
