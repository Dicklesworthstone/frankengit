#!/usr/bin/env bash
# e2e: scripts/e2e/merge_preparation_smoke.py against a prebuilt fg.
# Exercise the built fg prepare/review/apply path; never simulate authority.
# Registered by frankengit-root-doctrine-x2mv.4.18; drives the product binary,
# not a cargo-test wrapper.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
# shellcheck source=campaign.bash
. "$E2E_ROOT/suites/smokes/campaign.bash"
fge_init ""
fge_context bead frankengit-root-doctrine-x2mv.4.18
fge_smoke_campaign merge_preparation_smoke SMOKE-MERGE-PREPARATION 'merge_preparation_smoke completes its campaign against the product binary'
fge_phase action
fge_context attributes_bead frankengit-merge-gitattributes-default-jom8r
steps=$(fge_artifact_path merge-attributes.ndjson)
previous=()
if [[ -n ${FG_OLD_BIN:-} ]]; then
    previous=(--previous-fg "$FG_OLD_BIN")
    fge_context merge_upgrade_control two_binaries
else
    fge_context merge_upgrade_control single_binary_only
fi
fge_run_timeout "${FGE_SMOKE_TIMEOUT:-1500}" attributes python3 "$E2E_ROOT/merge_preparation_smoke.py" \
    --fg "$FG_BIN" "${previous[@]}" --attributes-log "$steps" --revision "$(fge__git_revision "$FGE_REPO_ROOT")" || true
result=$FGE_LAST_EXIT
fge_phase assert
if [[ -f $steps ]]; then fge_artifact "$steps" ndjson; fi
fge_assert_exit SMOKE-MERGE-ATTRIBUTES 0 "$result" 'Default and pinned native attributes, resolution, application and retry'
fge_phase action
http_steps=$(fge_artifact_path merge-attributes-http.ndjson)
chrome=${FGE_CHROME:-$(command -v google-chrome || command -v google-chrome-stable || command -v chromium || true)}
browser=()
if [[ -n $chrome && -n ${FGE_NODE:-$(command -v node || true)} ]]; then
    browser=(--chrome "$chrome")
    fge_context merge_browser "$("$chrome" --version)"
else
    fge_context merge_browser unavailable_http_only
fi
fge_run_timeout "${FGE_SMOKE_TIMEOUT:-1500}" attributes-http python3 -B "$E2E_ROOT/merge_attributes_http.py" \
    --fg "$FG_BIN" "${browser[@]}" --log "$http_steps" --revision "$(fge__git_revision "$FGE_REPO_ROOT")" || true
result=$FGE_LAST_EXIT
fge_phase assert
if [[ -f $http_steps ]]; then fge_artifact "$http_steps" ndjson; fi
fge_assert_exit SMOKE-MERGE-HTTP 0 "$result" 'MCP and HTTP candidate agreement, exact review, protected landing and retry'
if [[ ${#browser[@]} == 0 ]]; then
    fge_skip SMOKE-MERGE-BROWSER 'Chrome and Node are required for the served PR resolution checks'
fi
fge_phase teardown
