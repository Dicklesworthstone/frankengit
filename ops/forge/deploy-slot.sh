#!/usr/bin/env bash
# Atomic version-coupled deployment-slot packager, preflight verifier,
# switchover controller, and rollback operator for FrankenGit dogfood services
# (`frankengit-decouple-live-forge-deploy-slot-85na`).
#
# Subcommands:
#   deploy-slot.sh stage --deploy-root DIR --repo-root DIR --git-sha SHA --fg-bin PATH [--slot-id ID] [--object-format sha1|sha256] [--min-free-mib N]
#   deploy-slot.sh verify-manifest --slot DIR
#   deploy-slot.sh probe --slot DIR [--object-format sha1|sha256] [--canary-samples N] [--qualify-script PATH] [--receipt-out PATH] [--update-manifest]
#   deploy-slot.sh activate --deploy-root DIR --slot DIR [--object-format sha1|sha256] [--canary-samples N] [--qualify-script PATH] [--service-hook PATH] [--post-check PATH] [--receipt-out PATH]
#   deploy-slot.sh rollback --deploy-root DIR [--service-hook PATH] [--post-check PATH]
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
CANARY_PY="$SCRIPT_DIR/slot_canary.py"
FORGE_SH="$SCRIPT_DIR/forge.sh"
DEFAULT_MIN_FREE_MIB=2048
MAX_RETAINED_SLOTS=5

die() {
  printf 'deploy-slot: error: %s\n' "$*" >&2
  exit 1
}

avail_mib() {
  local dir=$1
  mkdir -p "$dir"
  df -Pm "$dir" | awk 'NR==2 { print $4 }'
}

atomic_symlink() {
  local target=$1 link_path=$2
  local tmp_link="${link_path}.next.$$"
  ln -sfn "$target" "$tmp_link"
  mv -Tf "$tmp_link" "$link_path"
}

resolve_link_abs() {
  local link_path=$1
  if [ -L "$link_path" ]; then
    (cd "$(dirname "$link_path")" && cd "$(readlink "$link_path")" 2>/dev/null && pwd -P) || true
  fi
}

prune_inactive_slots() {
  local deploy_root=$1 protect_slot=$2
  local releases="$deploy_root/releases"
  [ -d "$releases" ] || return 0
  local cur_abs prev_abs prot_abs
  cur_abs="$(resolve_link_abs "$deploy_root/current")"
  prev_abs="$(resolve_link_abs "$deploy_root/previous")"
  prot_abs="$(cd "$protect_slot" && pwd -P)"

  # List all slot directories newest-first by mtime, keeping up to MAX_RETAINED_SLOTS
  # total while NEVER removing current, previous, or the newly staged/activated slot.
  local -a slots=()
  while IFS= read -r entry; do
    [ -n "$entry" ] && slots+=("$entry")
  done < <(
    python3 -B -c '
import os, sys
rel = sys.argv[1]
items = []
for name in os.listdir(rel):
    p = os.path.join(rel, name)
    if os.path.isdir(p) and not os.path.islink(p):
        items.append((os.path.getmtime(p), name, os.path.realpath(p)))
items.sort(key=lambda t: (-t[0], t[1]))
for _, _, rp in items:
    print(rp)
' "$releases"
  )

  # Reserve quota for protected slots first so older protected slots (current/previous)
  # cannot push the total retained count above MAX_RETAINED_SLOTS.
  local protected_count=0
  local s
  for s in "${slots[@]}"; do
    if [ "$s" = "$cur_abs" ] || [ "$s" = "$prev_abs" ] || [ "$s" = "$prot_abs" ]; then
      protected_count=$((protected_count + 1))
    fi
  done
  local unprotected_budget=$((MAX_RETAINED_SLOTS - protected_count))
  if [ "$unprotected_budget" -lt 0 ]; then
    unprotected_budget=0
  fi

  local unprotected_kept=0
  for s in "${slots[@]}"; do
    if [ "$s" = "$cur_abs" ] || [ "$s" = "$prev_abs" ] || [ "$s" = "$prot_abs" ]; then
      continue
    fi
    if [ "$unprotected_kept" -lt "$unprotected_budget" ]; then
      unprotected_kept=$((unprotected_kept + 1))
      continue
    fi
    rm -rf -- "$s"
  done
}

run_service_hook() {
  local hook=$1 action=$2 deploy_root=$3
  if [ -n "$hook" ]; then
    "$hook" "$action" "$deploy_root"
  else
    # Default production systemd --user workflow (never invoked when --service-hook
    # overrides it for hermetic testing).
    case "$action" in
      hold-and-drain)
        systemctl --user stop frankengit-forge-pages.timer || true
        systemctl --user stop frankengit-forge.service frankengit-forge-asupersync.service
        ;;
      start)
        systemctl --user start frankengit-forge.service frankengit-forge-asupersync.service
        systemctl --user start frankengit-forge-pages.timer
        ;;
      *)
        die "unknown service hook action: $action"
        ;;
    esac
  fi
}

cmd_stage() {
  local deploy_root="" repo_root="" git_sha="" fg_bin="" slot_id="" object_format="sha1" min_free_mib="$DEFAULT_MIN_FREE_MIB"
  while [ $# -gt 0 ]; do
    case "$1" in
      --deploy-root) deploy_root=$2; shift 2 ;;
      --repo-root) repo_root=$2; shift 2 ;;
      --git-sha) git_sha=$2; shift 2 ;;
      --fg-bin) fg_bin=$2; shift 2 ;;
      --slot-id) slot_id=$2; shift 2 ;;
      --object-format) object_format=$2; shift 2 ;;
      --min-free-mib) min_free_mib=$2; shift 2 ;;
      *) die "stage: unknown argument: $1" ;;
    esac
  done
  [ -n "$deploy_root" ] || die "stage requires --deploy-root"
  [ -n "$repo_root" ] || die "stage requires --repo-root"
  [ -n "$git_sha" ] || die "stage requires --git-sha"
  [ -n "$fg_bin" ] || die "stage requires --fg-bin"
  [ -f "$fg_bin" ] && [ -x "$fg_bin" ] && [ ! -L "$fg_bin" ] || die "stage: --fg-bin must be an executable regular file: $fg_bin"
  [[ "$object_format" == "sha1" || "$object_format" == "sha256" ]] || die "stage: --object-format must be sha1 or sha256"

  local resolved_sha
  resolved_sha="$(git -C "$repo_root" rev-parse --verify "${git_sha}^{commit}")" || die "stage: invalid git commit: $git_sha"
  [ -n "$slot_id" ] || slot_id="$resolved_sha"
  [[ "$slot_id" =~ ^[A-Za-z0-9._-]+$ ]] || die "stage: invalid --slot-id: $slot_id"

  mkdir -p "$deploy_root/releases"
  local free_mib
  free_mib="$(avail_mib "$deploy_root/releases")"
  if [ "$free_mib" -lt "$min_free_mib" ]; then
    die "insufficient disk space in $deploy_root/releases: available=${free_mib}MiB required=${min_free_mib}MiB"
  fi

  local final_slot="$deploy_root/releases/$slot_id"
  [ ! -e "$final_slot" ] || die "stage: immutable slot already exists: $final_slot"

  local staging_slot="$deploy_root/releases/.staging-${slot_id}.$$"
  trap 'rm -rf -- "${staging_slot:-}"' ERR INT TERM
  mkdir -p "$staging_slot/bin" "$staging_slot/web"

  # Stage fg binary with strict 0500 executable permissions and shell-safe second name.
  cp -- "$fg_bin" "$staging_slot/bin/fg"
  chmod 0500 "$staging_slot/bin/fg"
  ln -sfn fg "$staging_slot/bin/frankengit"

  # Stage repository-owned slot-coupled forge.sh wrapper (0500).
  cp -- "$FORGE_SH" "$staging_slot/bin/forge.sh"
  chmod 0500 "$staging_slot/bin/forge.sh"

  # Extract immutable web/ snapshot strictly from git archive <sha> web/
  # (completely decoupled from mutable working-tree edits!).
  git -C "$repo_root" archive --format=tar "$resolved_sha" web | tar -xf - -C "$staging_slot"
  [ -f "$staging_slot/web/src/viewer/generate.ts" ] || die "stage: git archive missing web/src/viewer/generate.ts"
  [ -f "$staging_slot/web/src/viewer/recovery_probe.ts" ] || die "stage: git archive missing web/src/viewer/recovery_probe.ts"

  python3 -B "$CANARY_PY" write-manifest \
    --slot "$staging_slot" \
    --slot-id "$slot_id" \
    --git-sha "$resolved_sha" \
    --object-format "$object_format" >/dev/null

  mv "$staging_slot" "$final_slot"
  trap - ERR INT TERM

  prune_inactive_slots "$deploy_root" "$final_slot"
  cat "$final_slot/slot-manifest.json"
}

cmd_verify_manifest() {
  local slot=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --slot) slot=$2; shift 2 ;;
      *) die "verify-manifest: unknown argument: $1" ;;
    esac
  done
  [ -n "$slot" ] || die "verify-manifest requires --slot"
  python3 -B "$CANARY_PY" verify-manifest --slot "$slot"
}

cmd_probe() {
  local slot="" object_format="" canary_samples=3 qualify_script="" receipt_out="" update_manifest=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --slot) slot=$2; shift 2 ;;
      --object-format) object_format=$2; shift 2 ;;
      --canary-samples) canary_samples=$2; shift 2 ;;
      --qualify-script) qualify_script=$2; shift 2 ;;
      --receipt-out) receipt_out=$2; shift 2 ;;
      --update-manifest) update_manifest=1; shift ;;
      *) die "probe: unknown argument: $1" ;;
    esac
  done
  [ -n "$slot" ] || die "probe requires --slot"
  local -a py_args=(
    "$CANARY_PY" probe
    --slot "$slot"
    --canary-samples "$canary_samples"
  )
  [ -n "$object_format" ] && py_args+=(--object-format "$object_format")
  [ -n "$receipt_out" ] && py_args+=(--receipt-out "$receipt_out")
  [ "$update_manifest" -eq 1 ] && py_args+=(--update-manifest)

  python3 -B "${py_args[@]}"

  if [ -n "$qualify_script" ]; then
    [ -x "$qualify_script" ] || die "probe: --qualify-script is not executable: $qualify_script"
    "$qualify_script" "$slot"
  fi
}

cmd_activate() {
  local deploy_root="" slot="" object_format="" canary_samples=3 qualify_script="" service_hook="" post_check="" receipt_out=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --deploy-root) deploy_root=$2; shift 2 ;;
      --slot) slot=$2; shift 2 ;;
      --object-format) object_format=$2; shift 2 ;;
      --canary-samples) canary_samples=$2; shift 2 ;;
      --qualify-script) qualify_script=$2; shift 2 ;;
      --service-hook) service_hook=$2; shift 2 ;;
      --post-check) post_check=$2; shift 2 ;;
      --receipt-out) receipt_out=$2; shift 2 ;;
      *) die "activate: unknown argument: $1" ;;
    esac
  done
  [ -n "$deploy_root" ] || die "activate requires --deploy-root"
  [ -n "$slot" ] || die "activate requires --slot"
  local slot_abs
  slot_abs="$(cd "$slot" && pwd -P)" || die "activate: slot directory not found: $slot"

  # 1. Mandatory pre-switchover compatibility & shadow-canary e-process gate.
  # Refusal here leaves deploy-root/current completely untouched!
  local -a probe_args=(--slot "$slot_abs" --canary-samples "$canary_samples" --update-manifest)
  [ -n "$object_format" ] && probe_args+=(--object-format "$object_format")
  [ -n "$qualify_script" ] && probe_args+=(--qualify-script "$qualify_script")
  [ -n "$receipt_out" ] && probe_args+=(--receipt-out "$receipt_out")
  cmd_probe "${probe_args[@]}" >/dev/null

  # 2. Hold pages timer & drain active daemons cleanly via stop-file before flip.
  local prev_abs prior_prev_abs
  prev_abs="$(resolve_link_abs "$deploy_root/current")"
  prior_prev_abs="$(resolve_link_abs "$deploy_root/previous")"
  run_service_hook "$service_hook" hold-and-drain "$deploy_root"

  # 3. Record previous slot and atomically flip current symlink.
  if [ -n "$prev_abs" ] && [ "$prev_abs" != "$slot_abs" ]; then
    atomic_symlink "$prev_abs" "$deploy_root/previous"
  fi
  atomic_symlink "$slot_abs" "$deploy_root/current"

  # 4. Restart paired daemons and verify post-switchover health; auto-rollback on failure!
  local post_ok=1
  if ! run_service_hook "$service_hook" start "$deploy_root"; then
    post_ok=0
  elif [ -n "$post_check" ] && ! "$post_check" "$deploy_root" "$slot_abs"; then
    post_ok=0
  fi

  if [ "$post_ok" -eq 0 ]; then
    printf 'deploy-slot: post-switchover health failed for %s; rolling back automatically\n' "$slot_abs" >&2
    if [ -n "$prev_abs" ] && [ -d "$prev_abs" ]; then
      run_service_hook "$service_hook" hold-and-drain "$deploy_root" || true
      atomic_symlink "$prev_abs" "$deploy_root/current"
      if [ -n "$prior_prev_abs" ] && [ -d "$prior_prev_abs" ]; then
        atomic_symlink "$prior_prev_abs" "$deploy_root/previous"
      fi
      run_service_hook "$service_hook" start "$deploy_root" || true
    fi
    exit 1
  fi

  prune_inactive_slots "$deploy_root" "$slot_abs"
  printf '{"ok":true,"action":"activated","current":"%s","previous":"%s"}\n' "$slot_abs" "${prev_abs:-}"
}

cmd_rollback() {
  local deploy_root="" service_hook="" post_check=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --deploy-root) deploy_root=$2; shift 2 ;;
      --service-hook) service_hook=$2; shift 2 ;;
      --post-check) post_check=$2; shift 2 ;;
      *) die "rollback: unknown argument: $1" ;;
    esac
  done
  [ -n "$deploy_root" ] || die "rollback requires --deploy-root"
  local cur_abs prev_abs
  cur_abs="$(resolve_link_abs "$deploy_root/current")"
  prev_abs="$(resolve_link_abs "$deploy_root/previous")"
  [ -n "$prev_abs" ] && [ -d "$prev_abs" ] || die "rollback: no valid previous slot at $deploy_root/previous"

  # Verify previous slot integrity before activating it.
  python3 -B "$CANARY_PY" verify-manifest --slot "$prev_abs" >/dev/null

  run_service_hook "$service_hook" hold-and-drain "$deploy_root"
  atomic_symlink "$prev_abs" "$deploy_root/current"
  if [ -n "$cur_abs" ] && [ "$cur_abs" != "$prev_abs" ]; then
    atomic_symlink "$cur_abs" "$deploy_root/previous"
  fi
  run_service_hook "$service_hook" start "$deploy_root"
  if [ -n "$post_check" ]; then
    "$post_check" "$deploy_root" "$prev_abs"
  fi
  printf '{"ok":true,"action":"rolled_back","current":"%s","previous":"%s"}\n' "$prev_abs" "${cur_abs:-}"
}

case "${1:-}" in
  stage) shift; cmd_stage "$@" ;;
  verify-manifest) shift; cmd_verify_manifest "$@" ;;
  probe) shift; cmd_probe "$@" ;;
  activate) shift; cmd_activate "$@" ;;
  rollback) shift; cmd_rollback "$@" ;;
  *)
    echo "usage: deploy-slot.sh {stage|verify-manifest|probe|activate|rollback} ..." >&2
    exit 2
    ;;
esac
