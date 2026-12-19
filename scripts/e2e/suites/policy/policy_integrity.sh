#!/usr/bin/env bash
# e2e: Policy integrity (frankengit-root-doctrine-x2mv.4.6) across SHA-1 and SHA-256.
# Exercises the real prebuilt `fg` binary (`fg serve-http`, `fg serve`, `fg merge`,
# `fg protection`, `fg workflow`, `fg mfa-proof`, `fg outcome`) and stock `git`
# against a persisted on-disk node surviving restarts/reopens.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init policy-integrity
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.6
fge_context evidence_class e2e_binary_stock_client
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Installed local Git client against loopback fg serve/serve-http and persisted file-backed OneNode; not a multi-host network or throughput benchmark.'

fge_phase setup
fge_assert_cmd POLICY-INT-PREBUILT 'FG_BIN names the prebuilt native fg' test -x "${FG_BIN:-}"
if [[ -z "${FG_BIN:-}" || ! -x "$FG_BIN" ]]; then
    fge_die 'FG_BIN must name the prebuilt native fg'
fi
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
WORK="$(fge_tempdir policy-integrity)"
fge_preserve "$WORK" 'persisted node storage, server logs, policy frames, and campaign results'

fge_phase action
fge_run_timeout 600 POLICY-INT-CAMPAIGN python3 "$E2E_ROOT/helpers/policy_integrity.py" \
    --fg "$FG_BIN" --git "$GIT_ORACLE_BIN" --work "$WORK" || true
fge_assert_exit POLICY-INT-EXIT 0 "$FGE_LAST_EXIT"

fge_phase assert
fge_assert_file POLICY-INT-RESULTS "$WORK/results.json"
if [[ -f "$WORK/results.json" ]]; then
    fge_artifact "$WORK/results.json" policy_integrity_results
fi

for format in sha1 sha256; do
    for criterion in \
        AC1-MFA-PUSH-TWIN \
        AC1-MFA-MERGE-TWIN \
        AC1-TIME-WINDOW-TWIN \
        AC2-COMPILE-EVAL-REFUSAL-TWIN \
        AC3-QUOTED-REF-LITERAL \
        AC4-REQUIRED-CHECK-EXACT-MATCH \
        AC5-RCR-SNAPSHOT-REPLAY \
        AC6-DAEMON-HTTP-MERGE-PERSISTED; do
        fge_assert_cmd "POLICY-INT-$format-$criterion" "native $format $criterion" \
            python3 -c 'import json,sys; rows=json.load(open(sys.argv[1])); row=next(r for r in rows if r["format"] == sys.argv[2]); assert row["result"] == "passed" and sys.argv[3] in row["checks"], (row, sys.argv[3])' \
            "$WORK/results.json" "$format" "$criterion"
    done
done

fge_phase teardown
