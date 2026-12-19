#!/usr/bin/env bash
# Repository-owned slot-coupled forge controller (`frankengit-decouple-live-forge-deploy-slot-85na`).
#
# Executes strictly against the active immutable deployment slot at
# `${FORGE_DEPLOY_ROOT:-/data/frankengit-forge}/current/bin/fg` so both
# `frankengit-forge.service` and `frankengit-forge-asupersync.service` remain
# atomically version-coupled with `frankengit-forge-pages.service`.
set -euo pipefail
umask 077

DEPLOY_ROOT="${FORGE_DEPLOY_ROOT:-/data/frankengit-forge}"
CONF="${FORGE_CONF:-${XDG_CONFIG_HOME:-$HOME/.config}/frankengit-forge}"
FORGE="${FORGE_DATA_ROOT:-$DEPLOY_ROOT}"
LISTEN=127.0.0.1:8091
UPSTREAM=https://github.com/Dicklesworthstone/frankengit
SYNCED_REFS=(refs/heads/main refs/heads/master)
SYNC_TAGS=0
ADMIN_SCOPES=""
IMPORT_MAX_MIB=16384
SESSION_TIMEOUT_SECS=900
SERVE_EXTRA=()
# shellcheck source=/dev/null
[ -f "$CONF/site.env" ] && . "$CONF/site.env"

FG="${FG:-$DEPLOY_ROOT/current/bin/fg}"
STORAGE="$FORGE/storage"
SOURCE="$FORGE/source.git"
PUBLIC_ORIGIN="${PUBLIC_ORIGIN:-https://frankengit.com}"

# shellcheck source=/dev/null
. "$CONF/ids.env"

hex() { printf '%s' "$1" | od -An -tx1 -v | tr -d ' \n'; }
token_hash() { tr -d '\n' <"$1" | sha256sum | cut -d' ' -f1; }

case "${1:-}" in
init)
  mkdir -p "$STORAGE"
  "$FG" init "$STORAGE" "$TENANT" "$REPO" sha1 --root-layout authority-object-merkle-v2 --initial-branch main
  ;;
import)
  "$FG" import "$STORAGE" "$TENANT" "$REPO" "$IMPORT_PRINCIPAL" forge-initial-import-1 "${2:-$SOURCE}" \
    --max-expanded-mib "$IMPORT_MAX_MIB" --json
  ;;
credentials)
  header=$("$FG" serve-http "$STORAGE" "$TENANT" "$REPO" 127.0.0.1:0 --trusted-local --print-credentials-header)
  read -r _ tenant repo incarnation <<<"$header"
  [ "$tenant" = "$TENANT" ] && [ "$repo" = "$REPO" ] || { echo "credentials: header names another repository" >&2; exit 3; }
  ceiling=""
  for ref in "${SYNCED_REFS[@]}"; do ceiling="${ceiling:+$ceiling,}exact:$(hex "$ref")"; done
  [ "$SYNC_TAGS" = 1 ] && ceiling="$ceiling,prefix:$(hex refs/tags/)"
  tmp="$CONF/credentials.next"
  {
    printf 'frankengit-http-credentials-v2 %s %s %s\n' "$TENANT" "$REPO" "$incarnation"
    printf '%s %s read,issues-read,pulls-read,reviews-read,protection-read,artifact-read,queues-read,discussions-read none\n' \
      "$(token_hash "$CONF/read.token")" "$READ_PRINCIPAL"
    printf '%s %s read,receive %s\n' "$(token_hash "$CONF/sync.token")" "$SYNC_PRINCIPAL" "$ceiling"
    if [ -n "$ADMIN_SCOPES" ]; then
      printf '%s %s %s all\n' "$(token_hash "$CONF/admin.token")" "$ADMIN_PRINCIPAL" "$ADMIN_SCOPES"
    fi
  } >"$tmp"
  mv -f "$tmp" "$CONF/credentials"
  echo "credentials: wrote table for incarnation $incarnation"
  ;;
serve)
  mkdir -p "$FORGE/run" "$FORGE/index/lexical" "$FORGE/index/symbols" "$FORGE/artifacts"
  chmod 700 "$FORGE/index/lexical" "$FORGE/index/symbols" "$FORGE/artifacts"
  stop="$FORGE/run/stop.$(date +%s%N)"
  printf '%s\n' "$stop" >"$FORGE/run/stop.current"
  state=resume
  [ -n "$(ls -A "$FORGE/index/lexical")" ] || state=init
  exec "$FG" serve-http "$STORAGE" "$TENANT" "$REPO" "$LISTEN" \
    --trusted-local --credentials-file "$CONF/credentials" \
    --allow-receive --allow-issues --allow-discussions --allow-pulls --allow-source \
    --allow-protection --allow-queues --artifact-root "$FORGE/artifacts" \
    --trusted-origin "$PUBLIC_ORIGIN" \
    --max-in-flight 16 --continuous --stop-file "$stop" \
    --pack-max-expanded-mib 16384 --pack-cache-mib 1024 --session-timeout-secs "$SESSION_TIMEOUT_SECS" \
    --index-state-dir "$FORGE/index/lexical" --index-symbol-state-dir "$FORGE/index/symbols" \
    --index-state "$state" --index-profile both --index-format sha1 --index-ref refs/heads/main \
    "${SERVE_EXTRA[@]}"
  ;;
stop)
  [ -f "$FORGE/run/stop.current" ] || exit 0
  stop=$(cat "$FORGE/run/stop.current")
  : >"$stop"
  ;;
*)
  echo "usage: forge.sh {init|import|credentials|serve|stop}" >&2
  exit 2
  ;;
esac
