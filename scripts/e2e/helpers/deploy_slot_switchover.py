#!/usr/bin/env python3
"""Hermetic E2E driver for frankengit-decouple-live-forge-deploy-slot-85na (B10).

Drives ops/forge/deploy-slot.sh and ops/forge/slot_canary.py against real
prebuilt `fg` binaries + real `bun` + real `web/src/viewer/generate.ts` +
real `web/src/viewer/recovery_probe.ts` in disposable temporary directories
in BOTH SHA-1 and SHA-256 object formats.

Never touches live /data/frankengit-forge, live systemd units, or Cloudflare KV.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def run_cmd(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        args,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {args!r}\n"
            f"stdout:\n{res.stdout[-4000:]}\nstderr:\n{res.stderr[-4000:]}"
        )
    return res


def audit_systemd_templates(repo_root: Path) -> dict:
    systemd_dir = repo_root / "ops" / "forge" / "systemd"
    required_units = [
        "frankengit-forge.service",
        "frankengit-forge-asupersync.service",
        "frankengit-forge-pages.service",
        "frankengit-forge-pages.timer",
    ]
    checked = {}
    for name in required_units:
        p = systemd_dir / name
        require(p.is_file(), f"missing systemd unit template: {p}")
        text = p.read_text(encoding="utf-8")
        require(
            "/data/projects/frankengit/web" not in text,
            f"systemd unit {name} must not reference mutable dev checkout /data/projects/frankengit/web",
        )
        if name.endswith(".service"):
            require(
                "/data/frankengit-forge/current/" in text,
                f"systemd unit {name} must bind to /data/frankengit-forge/current/",
            )
        checked[name] = True
    return checked


def create_disposable_git_repo(repo_root: Path, temp_repo: Path) -> str:
    """Create a minimal disposable git repo containing a clean copy of repo_root/web
    so we can mutate temp_repo/web after staging Slot A without ever touching repo_root."""
    web_dst = temp_repo / "web"
    shutil.copytree(
        repo_root / "web",
        web_dst,
        symlinks=False,
        ignore=shutil.ignore_patterns("node_modules", ".git", "dist", "out"),
    )
    git_env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Deploy Slot Test",
        "GIT_AUTHOR_EMAIL": "deploy-slot@example.invalid",
        "GIT_COMMITTER_NAME": "Deploy Slot Test",
        "GIT_COMMITTER_EMAIL": "deploy-slot@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-18T00:00:00+0000",
        "GIT_COMMITTER_DATE": "2026-12-18T00:00:00+0000",
    }
    run_cmd(["git", "init", "-q", "-b", "main", str(temp_repo)], env=git_env)
    run_cmd(["git", "-C", str(temp_repo), "add", "web"], env=git_env)
    run_cmd(["git", "-C", str(temp_repo), "commit", "-qm", "seed viewer snapshot"], env=git_env)
    return run_cmd(["git", "-C", str(temp_repo), "rev-parse", "HEAD"], env=git_env).stdout.strip()


def write_hermetic_hooks(work: Path) -> tuple[Path, Path, Path, Path]:
    hook_log = work / "service_hook.log"
    service_hook = work / "service_hook.sh"
    service_hook.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
action=$1
deploy_root=$2
cur=""
if [ -L "$deploy_root/current" ]; then
  cur="$(readlink "$deploy_root/current")"
fi
printf '%s %s\\n' "$action" "$cur" >>"{hook_log}"
""",
        encoding="utf-8",
    )
    service_hook.chmod(0o700)

    post_ok = work / "post_ok.sh"
    post_ok.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
deploy_root=$1
slot=$2
[ -L "$deploy_root/current" ]
[ "$(cd "$deploy_root/current" && pwd -P)" = "$(cd "$slot" && pwd -P)" ]
""",
        encoding="utf-8",
    )
    post_ok.chmod(0o700)

    post_fail = work / "post_fail.sh"
    post_fail.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
exit 42
""",
        encoding="utf-8",
    )
    post_fail.chmod(0o700)
    return service_hook, hook_log, post_ok, post_fail


def run_format_campaign(
    repo_root: Path,
    deploy_script: Path,
    canary_py: Path,
    fg_bin: Path,
    old_fg_bin: Path | None,
    work: Path,
    fmt: str,
) -> dict:
    area = work / f"fmt-{fmt}"
    area.mkdir(parents=True, exist_ok=True)
    deploy_root = area / "deploy-root"
    temp_repo = area / "src-checkout"
    git_sha = create_disposable_git_repo(repo_root, temp_repo)
    service_hook, hook_log, post_ok, post_fail = write_hermetic_hooks(area)

    # 1. Disk-pressure preflight ceiling check (impossible 999999999 MiB MUST fail closed).
    disk_fail = run_cmd(
        [
            str(deploy_script), "stage",
            "--deploy-root", str(deploy_root),
            "--repo-root", str(temp_repo),
            "--git-sha", git_sha,
            "--fg-bin", str(fg_bin),
            "--slot-id", "slot-disk-fail",
            "--object-format", fmt,
            "--min-free-mib", "999999999",
        ],
        check=False,
    )
    require(disk_fail.returncode != 0, f"{fmt}: MIN_FREE_MIB ceiling did not refuse staging")
    require(
        not (deploy_root / "releases" / "slot-disk-fail").exists(),
        f"{fmt}: failed disk check left partial slot directory behind",
    )

    # 2. Stage & activate Slot A (verify 0500 mode, manifest digests, e_fdr promote card, clean drain).
    t0 = time.monotonic()
    stage_a_out = run_cmd(
        [
            str(deploy_script), "stage",
            "--deploy-root", str(deploy_root),
            "--repo-root", str(temp_repo),
            "--git-sha", git_sha,
            "--fg-bin", str(fg_bin),
            "--slot-id", "slot-a",
            "--object-format", fmt,
            "--min-free-mib", "64",
        ]
    ).stdout
    manifest_a = json.loads(stage_a_out)
    slot_a = deploy_root / "releases" / "slot-a"
    fg_mode = stat.S_IMODE((slot_a / "bin" / "fg").lstat().st_mode)
    require(fg_mode == 0o500, f"{fmt}: expected 0500 on staged fg, got {oct(fg_mode)}")

    receipt_a_path = area / "receipt-a.json"
    run_cmd(
        [
            str(deploy_script), "activate",
            "--deploy-root", str(deploy_root),
            "--slot", str(slot_a),
            "--object-format", fmt,
            "--canary-samples", "3",
            "--service-hook", str(service_hook),
            "--post-check", str(post_ok),
            "--receipt-out", str(receipt_a_path),
        ]
    )
    activate_a_ms = round((time.monotonic() - t0) * 1000.0, 2)
    receipt_a = json.loads(receipt_a_path.read_text(encoding="utf-8"))
    require(receipt_a["ok"] is True, f"{fmt}: Slot A probe failed: {receipt_a}")
    require(receipt_a["probe"]["visibility_status"] == 200, f"{fmt}: visibility not 200")
    require(receipt_a["probe"]["generate_ok"] is True, f"{fmt}: generate.ts failed")
    require(receipt_a["probe"]["recovery_probe_ok"] is True, f"{fmt}: recovery_probe.ts failed")
    require(receipt_a["probe"]["drained_cleanly"] is True, f"{fmt}: stop-file drain not clean")
    require(receipt_a["probe"]["in_flight_on_drain"] == 0, f"{fmt}: non-zero in_flight on drain")
    require(receipt_a["canary_card"]["card_kind"] == "e_fdr", f"{fmt}: missing e_fdr card")
    require(receipt_a["canary_card"]["decision"] == "promote", f"{fmt}: expected promote card")
    require(
        (deploy_root / "current").resolve() == slot_a.resolve(),
        f"{fmt}: current symlink does not point to slot-a",
    )
    # Verify signed canary card was embedded into slot-a/slot-manifest.json and manifest verifies cleanly.
    run_cmd([str(deploy_script), "verify-manifest", "--slot", str(slot_a)])
    embedded_a = json.loads((slot_a / "slot-manifest.json").read_text(encoding="utf-8"))
    require(
        embedded_a["canary_card"]["id"] == receipt_a["canary_card"]["id"],
        f"{fmt}: embedded canary card mismatch",
    )

    # 3. Source-checkout mutation isolation proof:
    # Corrupt temp_repo/web/src/viewer/generate.ts with broken syntax AFTER Slot A was staged,
    # and prove active Slot A's manifest and compatibility probe remain 100% unaffected!
    (temp_repo / "web" / "src" / "viewer" / "generate.ts").write_text(
        "SYNTAX_ERROR_MUTATED_DEV_CHECKOUT {{{ !@#\n", encoding="utf-8"
    )
    isolation_receipt = area / "receipt-isolation.json"
    run_cmd(
        [
            str(deploy_script), "probe",
            "--slot", str(deploy_root / "current"),
            "--object-format", fmt,
            "--canary-samples", "2",
            "--receipt-out", str(isolation_receipt),
        ]
    )
    iso_data = json.loads(isolation_receipt.read_text(encoding="utf-8"))
    require(iso_data["ok"] is True, f"{fmt}: Slot A affected by dev checkout mutation!")

    # 4. Incompatible Slot B refusal (real historical pre-visibility binary returning HTTP 405/404,
    # plus 1-byte tampered manifest/web refusal). Both MUST refuse switchover and leave Slot A active!
    used_real_405_binary = False
    slot_b_vis_status = None
    slot_b_decision = None
    if old_fg_bin is not None and old_fg_bin.is_file():
        used_real_405_binary = True
        run_cmd(
            [
                str(deploy_script), "stage",
                "--deploy-root", str(deploy_root),
                "--repo-root", str(temp_repo),
                "--git-sha", git_sha,
                "--fg-bin", str(old_fg_bin),
                "--slot-id", "slot-b-skew",
                "--object-format", fmt,
                "--min-free-mib", "64",
            ]
        )
        slot_b = deploy_root / "releases" / "slot-b-skew"
        receipt_b_path = area / "receipt-b-skew.json"
        act_b = run_cmd(
            [
                str(deploy_script), "activate",
                "--deploy-root", str(deploy_root),
                "--slot", str(slot_b),
                "--object-format", fmt,
                "--canary-samples", "2",
                "--service-hook", str(service_hook),
                "--post-check", str(post_ok),
                "--receipt-out", str(receipt_b_path),
            ],
            check=False,
        )
        require(act_b.returncode != 0, f"{fmt}: incompatible skew Slot B was NOT refused!")
        require(
            (deploy_root / "current").resolve() == slot_a.resolve(),
            f"{fmt}: failed Slot B altered current symlink!",
        )
        rb = json.loads(receipt_b_path.read_text(encoding="utf-8"))
        slot_b_vis_status = rb["probe"]["visibility_status"]
        slot_b_decision = rb["canary_card"]["decision"]
        require(rb["ok"] is False, f"{fmt}: Slot B receipt unexpectedly ok")
        require(
            slot_b_decision == "rollback",
            f"{fmt}: degraded Slot B canary card must select rollback, got {slot_b_decision}",
        )

    # Tampered-manifest refusal control (always runs regardless of OLD_FG_BIN).
    run_cmd(
        [
            str(deploy_script), "stage",
            "--deploy-root", str(deploy_root),
            "--repo-root", str(temp_repo),
            "--git-sha", git_sha,
            "--fg-bin", str(fg_bin),
            "--slot-id", "slot-b-tampered",
            "--object-format", fmt,
            "--min-free-mib", "64",
        ]
    )
    slot_tampered = deploy_root / "releases" / "slot-b-tampered"
    with (slot_tampered / "web" / "src" / "viewer" / "generate.ts").open("a", encoding="utf-8") as fh:
        fh.write("\n// 1-byte tamper\n")
    tamper_act = run_cmd(
        [
            str(deploy_script), "activate",
            "--deploy-root", str(deploy_root),
            "--slot", str(slot_tampered),
            "--object-format", fmt,
            "--service-hook", str(service_hook),
            "--post-check", str(post_ok),
        ],
        check=False,
    )
    require(tamper_act.returncode != 0, f"{fmt}: tampered slot was NOT refused!")
    require(
        (deploy_root / "current").resolve() == slot_a.resolve(),
        f"{fmt}: tampered slot altered current symlink!",
    )

    # 5. Stage & activate Slot C -> current == C, previous == A.
    run_cmd(
        [
            str(deploy_script), "stage",
            "--deploy-root", str(deploy_root),
            "--repo-root", str(temp_repo),
            "--git-sha", git_sha,
            "--fg-bin", str(fg_bin),
            "--slot-id", "slot-c",
            "--object-format", fmt,
            "--min-free-mib", "64",
        ]
    )
    slot_c = deploy_root / "releases" / "slot-c"
    run_cmd(
        [
            str(deploy_script), "activate",
            "--deploy-root", str(deploy_root),
            "--slot", str(slot_c),
            "--object-format", fmt,
            "--canary-samples", "2",
            "--service-hook", str(service_hook),
            "--post-check", str(post_ok),
        ]
    )
    require((deploy_root / "current").resolve() == slot_c.resolve(), f"{fmt}: current != slot-c")
    require((deploy_root / "previous").resolve() == slot_a.resolve(), f"{fmt}: previous != slot-a")

    # 6. Automatic rollback on post-switchover health failure (Slot D).
    run_cmd(
        [
            str(deploy_script), "stage",
            "--deploy-root", str(deploy_root),
            "--repo-root", str(temp_repo),
            "--git-sha", git_sha,
            "--fg-bin", str(fg_bin),
            "--slot-id", "slot-d-postfail",
            "--object-format", fmt,
            "--min-free-mib", "64",
        ]
    )
    slot_d = deploy_root / "releases" / "slot-d-postfail"
    auto_rb = run_cmd(
        [
            str(deploy_script), "activate",
            "--deploy-root", str(deploy_root),
            "--slot", str(slot_d),
            "--object-format", fmt,
            "--canary-samples", "1",
            "--service-hook", str(service_hook),
            "--post-check", str(post_fail),
        ],
        check=False,
    )
    require(auto_rb.returncode != 0, f"{fmt}: failing post-check must exit non-zero")
    require(
        (deploy_root / "current").resolve() == slot_c.resolve(),
        f"{fmt}: automatic rollback failed to restore current=slot-c",
    )
    require(
        (deploy_root / "previous").resolve() == slot_a.resolve(),
        f"{fmt}: automatic rollback failed to restore previous=slot-a",
    )

    # 7. Pruning check beyond MAX_RETAINED_SLOTS=5 (never deleting current or previous!).
    for extra_idx in range(4):
        run_cmd(
            [
                str(deploy_script), "stage",
                "--deploy-root", str(deploy_root),
                "--repo-root", str(temp_repo),
                "--git-sha", git_sha,
                "--fg-bin", str(fg_bin),
                "--slot-id", f"slot-extra-{extra_idx}",
                "--object-format", fmt,
                "--min-free-mib", "64",
            ]
        )
    remaining_slots = sorted(p.name for p in (deploy_root / "releases").iterdir() if p.is_dir())
    require(
        len(remaining_slots) <= 5,
        f"{fmt}: pruning did not enforce MAX_RETAINED_SLOTS=5: {remaining_slots}",
    )
    require(
        "slot-c" in remaining_slots and "slot-a" in remaining_slots,
        f"{fmt}: pruning deleted current or previous slot! remaining={remaining_slots}",
    )

    # 8. Explicit manual rollback from Slot C -> Slot A!
    rb_out = run_cmd(
        [
            str(deploy_script), "rollback",
            "--deploy-root", str(deploy_root),
            "--service-hook", str(service_hook),
            "--post-check", str(post_ok),
        ]
    ).stdout
    rb_json = json.loads(rb_out)
    require(rb_json["ok"] is True and rb_json["action"] == "rolled_back", f"{fmt}: rollback failed")
    require((deploy_root / "current").resolve() == slot_a.resolve(), f"{fmt}: rollback did not restore slot-a")

    # 9. Verify integer E-Process + Policy Loss Matrix counterfactual transitions directly:
    # clean -> promote; noisy -> hold; degraded -> rollback.
    card_clean = json.loads(
        run_cmd([str(canary_py), "eval-canary", "--observations", "clean,clean,clean"]).stdout
    )
    card_noisy = json.loads(
        run_cmd([str(canary_py), "eval-canary", "--observations", "clean,noisy,noisy"]).stdout
    )
    card_degraded = json.loads(
        run_cmd([str(canary_py), "eval-canary", "--observations", "clean,clean,degraded"]).stdout
    )
    require(card_clean["decision"] == "promote", f"expected promote: {card_clean}")
    require(card_noisy["decision"] == "hold", f"expected hold: {card_noisy}")
    require(card_degraded["decision"] == "rollback", f"expected rollback: {card_degraded}")

    hook_events = hook_log.read_text(encoding="utf-8").splitlines()
    require(
        any(line.startswith("hold-and-drain") for line in hook_events)
        and any(line.startswith("start") for line in hook_events),
        f"{fmt}: service hook lifecycle incomplete: {hook_events}",
    )

    return {
        "format": fmt,
        "git_sha": git_sha,
        "slot_a_fg_sha256": manifest_a["fg_sha256"],
        "slot_a_web_tree_sha256": manifest_a["web_tree_sha256"],
        "activate_a_ms": activate_a_ms,
        "slot_a_fg_mode_octal": "0500",
        "slot_a_canary_card_id": receipt_a["canary_card"]["id"],
        "mutation_isolation_ok": True,
        "used_real_historical_405_binary": used_real_405_binary,
        "slot_b_skew_visibility_status": slot_b_vis_status,
        "slot_b_skew_decision": slot_b_decision,
        "tampered_manifest_refused": True,
        "disk_ceiling_refused": True,
        "auto_rollback_on_postfail_ok": True,
        "max_retained_slots_pruned_count": len(remaining_slots),
        "manual_rollback_c_to_a_ok": True,
        "canary_counterfactuals": {
            "clean": card_clean["decision"],
            "noisy": card_noisy["decision"],
            "degraded": card_degraded["decision"],
        },
        "orphans": [],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--old-fg", default="")
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    deploy_script = repo_root / "ops" / "forge" / "deploy-slot.sh"
    canary_py = repo_root / "ops" / "forge" / "slot_canary.py"
    fg_bin = Path(args.fg).resolve()
    old_fg_bin = Path(args.old_fg).resolve() if args.old_fg else None
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)

    systemd_audit = audit_systemd_templates(repo_root)
    results = {
        "systemd_audit": systemd_audit,
        "live_host_mutated": False,
        "formats": {},
    }
    for fmt in ("sha1", "sha256"):
        results["formats"][fmt] = run_format_campaign(
            repo_root, deploy_script, canary_py, fg_bin, old_fg_bin, work, fmt
        )

    summary_path = Path(args.summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
