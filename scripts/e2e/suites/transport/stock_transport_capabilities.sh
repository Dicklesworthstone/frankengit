#!/usr/bin/env bash
# e2e: stock git exercises partial clone (every served filter, lazy fetch, the
# sparse refusal twins), refs/notes/*, superproject gitlinks, atomic push and
# absent-ref deletion and push options through fg serve-http, fg serve (git://) and fg serve-ssh, in
# SHA-1 and SHA-256 repositories.
# Beads: frankengit-root-doctrine-x2mv.4.33; push options frankengit-321s
# Conditional absent-ref deletion: frankengit-l6mb
#
# scripts/e2e/helpers/stock_transport_capabilities.py imports one source into
# a fresh node per transport and records one check per capability; this suite
# Both the stock run and the upstream comparison use the verified client.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init stock-transport-capabilities
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.33
fge_context related_beads 'frankengit-l6mb frankengit-aitq'
fge_context evidence_class e2e_binary_stock_client
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context ssh_version "$(ssh -V 2>&1)"
fge_context non_claim 'One node per transport, loopback, stock git and OpenSSH; filters are checked by omission and lazy-fetch content, not by pack bytes; fg serves no sparse filter, and its refusal is the claim.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd TCAP-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
PINNED=/run/fgit-oracle
FOCUS="${FGIT_STOCK_TRANSPORT_FOCUS:-all}"
fge_context focus "$FOCUS"

WORK="$(fge_tempdir stock-transport-capabilities)"
# campaign LABEL SUMMARY [helper args...]: run the helper, then assert every check id it recorded.
campaign() {
  local label=$1 summary=$2
  shift 2
  fge_phase action
  fge_run_timeout 3600 "campaign-$label" python3 "$E2E_ROOT/helpers/stock_transport_capabilities.py" \
    --fg "$FG_BIN" --summary "$summary" --focus "$FOCUS" "$@" || true
  fge_assert_exit "TCAP-$label-campaign" 0 "$FGE_LAST_EXIT" "the $label campaign completed and wrote its summary"
  fge_phase assert
  local rows
  if ! rows=$(python3 -c '
import json, sys
summary = json.load(open(sys.argv[1]))
checks = summary["checks"]
if not checks:
    raise ValueError("the campaign recorded no checks")
required = set()
if sys.argv[2] in ("all", "unreachable-wants", "ref-errors"):
    for fmt in ("sha1", "sha256"):
        for transport in ("git", "ssh", "http"):
            prefix = f"{fmt}-{transport}-unreachable-"
            required.update(prefix + case for case in ("setup-push", "setup-delete"))
            for version in (0, 2):
                for kind in ("deleted-commit", "deleted-blob", "unknown"):
                    base = f"{prefix}{kind}-v{version}"
                    required.update(f"{base}-{check}" for check in
                                    ("refusal", "no-object", "reachable-twin"))
            if sys.argv[3] == "pinned":
                required.add(f"{prefix}deleted-commit-v0-upstream-v0")
print("git\t" + summary.get("git", "unknown"))
for check in sorted(required | checks.keys()):
    row = checks.get(check, {"ok": False, "detail": "missing required transport case"})
    print(check + "\t" + ("true" if row["ok"] else "false") + "\t" + row["detail"].replace("\t", " ").replace("\n", " / ")[:300])
' "$summary" "$FOCUS" "$label"); then
    fge_assert_eq "TCAP-$label-summary" present absent "the $label summary is readable and nonempty"
    return
  fi
  local check ok detail
  while IFS=$'\t' read -r check ok detail; do
    if [ "$check" = git ]; then
      fge_context "git_version_$label" "$ok"
      continue
    fi
    fge_assert_eq "TCAP-$label-$check" true "$ok" "$check ($detail)"
  done <<< "$rows"
}

campaign host "$WORK/host.json"
fge_assert_eq TCAP-pinned-identity "$FGE_ORACLE_SHA256" "$(fge_digest_file "$GIT_ORACLE_BIN")" \
  'the stock client matches the verified oracle'
campaign pinned "$WORK/pinned.json" --git-bin "$PINNED/bin" \
  --git-exec-path "$PINNED/libexec/git-core" --compare-upstream-v0
fge_artifact "$WORK/pinned.json" json
fge_artifact "$WORK/host.json" json

fge_phase teardown
