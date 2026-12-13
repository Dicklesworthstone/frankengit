#!/usr/bin/env bash
# Native build and refresh must agree even across more gaps than MAX_SEGMENTS.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd -P)
# shellcheck source=../../lib.sh
source "$root/lib.sh"
fge_init search-scattered-omissions
fge_kind e2e-binary
fge_context bead frankengit-aq57
fge_phase setup
: "${FG_BIN:?prebuilt fg required}" "${FG_SOURCE:?binary source SHA required}"
[[ -x $FG_BIN && $FG_SOURCE =~ ^[0-9a-f]{40}$ ]] || fge_die 'expected an executable fg and its full source revision'
fge_context binary_revision "$FG_SOURCE"
fge_context binary_sha256 "$(fge_digest_file "$FG_BIN")"
pin=git-2.54.0
fge_run pin "$root/oracle/oracle.sh" verify "$pin" || fge_die 'Git pin verification failed'
git_bin="${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}/installs/$pin/bin/git"
work=$(fge_tempdir scattered)
fge_phase action
for format in sha1 sha256; do
  for profile in ascii unicode; do
    name="$format-$profile"
    fge_run_timeout 900 "$name" python3 -IB "$root/helpers/scattered_omissions.py" \
      "$FG_BIN" "$git_bin" "$work" "$format" "$profile" || true
    fge_assert_exit "SEARCH-SCATTERED-$name" 0 "$FGE_LAST_EXIT" \
      "all 400 hits and 300 omissions agree with Git and both writers store one identical segment"
    if [[ -s $work/$name.json ]]; then
      fge_artifact "work/scattered/$name.json" segment-comparison
    fi
  done
done
fge_phase teardown
