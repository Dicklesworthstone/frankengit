#!/usr/bin/env bash
# =============================================================================
# Many-Ref Admission, Oracle ls-remote Parity, & Over-Bound Twins Campaign
# Owner bead: frankengit-p9b5
# =============================================================================
# Exercises real prebuilt `fg` with the pinned upstream Git 2.54.0 oracle
# across git:// (`fg serve`), SSH (`fg serve-ssh`), and HTTP (`fg serve-http`)
# in both SHA-1 and SHA-256:
#   - `fg import` of 1,000 mixed refs (branches, lightweight & annotated tags)
#   - Stock `git push --atomic --mirror` and `git push --mirror` of 1,000 refs
#   - Stock `git push --tags` of 500 mixed tags
#   - Exact oracle `git daemon` `ls-remote` parity (refs, peeled tags, HEAD)
#   - Atomic over-bound refusal (4,097) paired with permitted twin (4,096)
#   - Non-atomic over-bound refusal (16,385) paired with permitted twin (16,384)
#   - Wall time, CPU seconds, peak RSS (VmHWM KiB), and A/A repeat control
#
# Environment overrides (defaults cover the full p9b5 acceptance matrix):
#   FG_BIN=/abs/path/to/fg
#   FGIT_ORACLE_ROOT=/abs/path/to/git-oracle
#   FGIT_MANY_REF_COUNTS=1000
#   FGIT_MANY_REF_FORMATS=sha1,sha256
#   FGIT_MANY_REF_TRANSPORTS=git,http,ssh
#   FGIT_MANY_REF_OPERATIONS=import,atomic,mirror,tags,atomic-bound,non-atomic-over-bound
#   FGIT_MANY_REF_AA_REPEATS=1
#   FGIT_MANY_REF_TAG_COUNT=500
#   FGIT_MANY_REF_NON_ATOMIC_TWIN optionally selects a smaller diagnostic run
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init transport-many-ref-admission
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-p9b5
fge_context evidence_class e2e_binary_pinned_oracle_many_ref_admission
SOURCE_SHA="$(fge__git_revision "$REPO_ROOT")"
fge_context git_sha "$SOURCE_SHA"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context ssh_version "$(ssh -V 2>&1)"
fge_context non_claim 'Drives one prebuilt fg binary per transport over loopback against pinned Git 2.54.0. Does not claim multi-transaction atomic import past 4,096 refs or production host throughput ceilings.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd P9B5-001 "FG_BIN names an executable prebuilt fg binary" \
  test -f "$FG_BIN" -a -x "$FG_BIN"
[[ -f "$FG_BIN" && -x "$FG_BIN" ]] || exit 1
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_assert_eq P9B5-002 "$FGE_ORACLE_SHA256" "$(fge_digest_file "$GIT_ORACLE_BIN")" \
  "pinned Git 2.54.0 oracle binary digest matches verified manifest"

PINNED=/run/fgit-oracle
COUNTS="${FGIT_MANY_REF_COUNTS:-1000}"
FORMATS="${FGIT_MANY_REF_FORMATS:-sha1,sha256}"
TRANSPORTS="${FGIT_MANY_REF_TRANSPORTS:-git,http,ssh}"
OPERATIONS="${FGIT_MANY_REF_OPERATIONS:-import,atomic,mirror,tags,atomic-bound,non-atomic-over-bound}"
AA_REPEATS="${FGIT_MANY_REF_AA_REPEATS:-1}"
TAG_COUNT="${FGIT_MANY_REF_TAG_COUNT:-500}"
NON_ATOMIC_TWIN="${FGIT_MANY_REF_NON_ATOMIC_TWIN:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --counts) COUNTS="$2"; shift 2 ;;
    --formats) FORMATS="$2"; shift 2 ;;
    --transports) TRANSPORTS="$2"; shift 2 ;;
    --operations) OPERATIONS="$2"; shift 2 ;;
    --aa-repeats) AA_REPEATS="$2"; shift 2 ;;
    --tag-count) TAG_COUNT="$2"; shift 2 ;;
    --non-atomic-twin-count) NON_ATOMIC_TWIN="$2"; shift 2 ;;
    *) fge_die "unknown many_ref_admission.sh option: $1" ;;
  esac
done

fge_context counts "$COUNTS"
fge_context formats "$FORMATS"
fge_context transports "$TRANSPORTS"
fge_context operations "$OPERATIONS"
fge_context aa_repeats "$AA_REPEATS"
pair_args=()
if [[ -n "$NON_ATOMIC_TWIN" ]]; then
  pair_args+=(--non-atomic-twin-count "$NON_ATOMIC_TWIN")
fi

WORK="$(fge_tempdir many-ref-admission)"
SUMMARY="$WORK/summary.json"

fge_phase action
fge_capture unit-tests env PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s "$E2E_ROOT/helpers" -p 'test_many_ref_admission.py' -v || true
fge_assert_exit P9B5-003 0 "$FGE_LAST_EXIT" \
  "many_ref_admission helper unit tests pass"

fge_run_timeout 3600 many-ref-campaign env PYTHONDONTWRITEBYTECODE=1 python3 \
  "$E2E_ROOT/helpers/many_ref_admission.py" \
  --fg "$FG_BIN" \
  --summary "$SUMMARY" \
  --counts "$COUNTS" \
  --formats "$FORMATS" \
  --transports "$TRANSPORTS" \
  --operations "$OPERATIONS" \
  --aa-repeats "$AA_REPEATS" \
  --tag-count "$TAG_COUNT" \
  "${pair_args[@]}" \
  --git-bin "$PINNED/bin" \
  --git-exec-path "$PINNED/libexec/git-core" || true
fge_assert_exit P9B5-004 0 "$FGE_LAST_EXIT" \
  "many-ref admission campaign completed cleanly across all configured cases"

fge_phase assert
if ! rows=$(env PYTHONDONTWRITEBYTECODE=1 python3 - "$SUMMARY" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1], encoding="utf-8"))
cases = summary.get("cases") or []
if not cases:
    raise ValueError("campaign emitted zero cases")
for row in cases:
    cid = str(row["id"])
    ok = "true" if row.get("ok") else "false"
    detail = str(row.get("detail") or f"op={row.get('operation')} refs={row.get('commands')} wall={row.get('seconds', '')}")
    detail = detail.replace("\t", " ").replace("\n", " / ")[:240]
    print(f"{cid}\t{ok}\t{detail}")
PY
); then
  fge_assert_eq P9B5-005 present absent "campaign summary JSON is readable and nonempty"
else
  while IFS=$'\t' read -r cid ok detail; do
    fge_assert_eq "P9B5-case-$cid" true "$ok" "$cid ($detail)"
  done <<< "$rows"
fi

if [ -f "$SUMMARY" ]; then
  fge_artifact "$SUMMARY" json
fi
fge_phase teardown
