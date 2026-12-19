#!/usr/bin/env python3
"""Canonical manifest verification, integer-only E-Process + Policy Delivery
Loss Matrix shadow-canary decision core, and hermetic loopback slot probe for
ops/forge/deploy-slot.sh (`frankengit-decouple-live-forge-deploy-slot-85na`).

Strict invariants:
- Pure Python 3 stdlib; zero floating-point arithmetic in the E-Process or
  expected-loss minimization (exact integer parts-per-million, scale 1_000_000).
- Never touches live host directories, systemd units, or Cloudflare KV.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib

PPM_ONE = 1_000_000

# Compiled Asymmetric Policy Delivery Loss Matrix (A11 / B10):
#   states  = ["clean", "noisy", "degraded"]
#   actions = ["promote", "hold", "rollback"]
# Conservative tie-break order: rollback (index 2) > hold (index 1) > promote (index 0)
POLICY_STATES = ("clean", "noisy", "degraded")
POLICY_ACTIONS = ("promote", "hold", "rollback")
POLICY_LOSS_MATRIX = {
    "promote": {"clean": 0, "noisy": 12, "degraded": 50},
    "hold": {"clean": 4, "noisy": 1, "degraded": 15},
    "rollback": {"clean": 15, "noisy": 6, "degraded": 1},
}
# Conservative precedence on exact integer expected-loss tie (higher = safer).
ACTION_CONSERVATISM_RANK = {"rollback": 2, "hold": 1, "promote": 0}
E_ALARM_THRESHOLD_PPM = 20 * PPM_ONE  # 1 / alpha = 20 (alpha = 0.05)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_web_tree_sha256(web_dir: Path) -> str:
    if not web_dir.is_dir() or web_dir.is_symlink():
        raise RuntimeError(f"web directory invalid or symlink: {web_dir}")
    h = hashlib.sha256()
    h.update(b"frankengit-deploy-slot-web-tree-v1\0")
    entries: list[Path] = []
    for root, dirs, files in os.walk(web_dir, followlinks=False):
        dirs.sort()
        files.sort()
        for name in files:
            p = Path(root) / name
            if p.is_symlink():
                raise RuntimeError(f"symlink disallowed in immutable web snapshot: {p}")
            entries.append(p)
    entries.sort(key=lambda p: p.relative_to(web_dir).as_posix().encode("utf-8"))
    if not entries:
        raise RuntimeError(f"empty web snapshot: {web_dir}")
    for p in entries:
        rel = p.relative_to(web_dir).as_posix().encode("utf-8")
        digest = sha256_file(p).encode("ascii")
        h.update(rel)
        h.update(b"\0")
        h.update(digest)
        h.update(b"\n")
    return h.hexdigest()


def policy_matrix_id() -> str:
    canonical = json.dumps(
        {
            "schema": "frankengit.policy-delivery-loss-matrix.v1",
            "states": list(POLICY_STATES),
            "actions": list(POLICY_ACTIONS),
            "loss_matrix": POLICY_LOSS_MATRIX,
            "alarm_threshold_ppm": E_ALARM_THRESHOLD_PPM,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def evaluate_canary_eprocess(
    observations: list[str],
    *,
    claim_id: str,
    evidence_id: str,
    trace_id: str,
    git_sha: str,
) -> dict:
    """Anytime-valid integer-only E-Process + Policy Delivery Loss Matrix.

    Each observation is one of `"clean"`, `"noisy"`, `"degraded"`.
    - E-process wealth starts at E_0 = 1_000_000 ppm (1.0).
      Under H0 (P0(clean)=0.99, P0(noisy)=0.008, P0(degraded)=0.002), betting
      likelihood ratios satisfy E_H0[lambda] = 0.9615 <= 1.0 (valid supermartingale):
        clean    -> * 850_000 / 1_000_000   (0.85x)
        noisy    -> * 2_500_000 / 1_000_000 (2.50x)
        degraded -> * 50_000_000 / 1_000_000 (50.0x -> alarm >= 20x even after 5 clean probes!)
    - Exact integer empirical posterior over {clean, noisy, degraded} summing
      EXACTLY to 1_000_000 ppm (rounding remainder goes conservatively to the
      most-severe state with non-zero count, never fabricating degraded mass
      when counts["degraded"] == 0).
    - Exact integer Bayes expected loss:
        EL_ppm(a) = sum_s L(a, s) * P_ppm(s)
      selecting argmin_a EL_ppm(a) with conservative tie-break.
    - Anytime-valid alarm guard: if max_e_ppm >= E_ALARM_THRESHOLD_PPM or any
      observation is unknown/empty, force conservative fallback ("rollback").
    """
    policy_id = policy_matrix_id()
    valid_set = set(POLICY_STATES)
    if not observations or any(obs not in valid_set for obs in observations):
        # Proof Obligation #1: fail closed to conservative rollback.
        return _build_galaxy_card(
            action="rollback",
            fallback_triggered=True,
            fallback_reason="empty_or_invalid_observations",
            counts={"clean": 0, "noisy": 0, "degraded": len(observations)},
            posterior_ppm={"clean": 0, "noisy": 0, "degraded": PPM_ONE},
            expected_losses={
                a: POLICY_LOSS_MATRIX[a]["degraded"] * PPM_ONE for a in POLICY_ACTIONS
            },
            e_wealth_ppm=E_ALARM_THRESHOLD_PPM,
            max_e_wealth_ppm=E_ALARM_THRESHOLD_PPM,
            alarm_triggered=True,
            claim_id=claim_id,
            evidence_id=evidence_id,
            policy_id=policy_id,
            trace_id=trace_id,
            git_sha=git_sha,
        )

    counts = {s: 0 for s in POLICY_STATES}
    e_wealth_ppm = PPM_ONE
    max_e_wealth_ppm = PPM_ONE
    multipliers = {
        "clean": 850_000,
        "noisy": 2_500_000,
        "degraded": 50_000_000,
    }
    e_cap_ppm = 10_000 * PPM_ONE
    for obs in observations:
        counts[obs] += 1
        e_wealth_ppm = min(e_cap_ppm, max(1, (e_wealth_ppm * multipliers[obs]) // PPM_ONE))
        if e_wealth_ppm > max_e_wealth_ppm:
            max_e_wealth_ppm = e_wealth_ppm

    total = len(observations)
    p_clean = (counts["clean"] * PPM_ONE) // total
    p_noisy = (counts["noisy"] * PPM_ONE) // total
    p_degraded = (counts["degraded"] * PPM_ONE) // total
    rem = PPM_ONE - (p_clean + p_noisy + p_degraded)
    if rem > 0:
        if counts["degraded"] > 0:
            p_degraded += rem
        elif counts["noisy"] > 0:
            p_noisy += rem
        else:
            p_clean += rem
    posterior_ppm = {"clean": p_clean, "noisy": p_noisy, "degraded": p_degraded}
    assert sum(posterior_ppm.values()) == PPM_ONE

    expected_losses: dict[str, int] = {}
    for action in POLICY_ACTIONS:
        expected_losses[action] = sum(
            POLICY_LOSS_MATRIX[action][state] * posterior_ppm[state]
            for state in POLICY_STATES
        )

    alarm_triggered = max_e_wealth_ppm >= E_ALARM_THRESHOLD_PPM
    if alarm_triggered:
        chosen = "rollback"
        fallback_triggered = True
        fallback_reason = "e_process_alarm_exceeded_20x"
    else:
        # Exact argmin with conservative tie-break (higher conservatism rank wins ties).
        chosen = min(
            POLICY_ACTIONS,
            key=lambda a: (expected_losses[a], -ACTION_CONSERVATISM_RANK[a]),
        )
        fallback_triggered = False
        fallback_reason = None

    return _build_galaxy_card(
        action=chosen,
        fallback_triggered=fallback_triggered,
        fallback_reason=fallback_reason,
        counts=counts,
        posterior_ppm=posterior_ppm,
        expected_losses=expected_losses,
        e_wealth_ppm=e_wealth_ppm,
        max_e_wealth_ppm=max_e_wealth_ppm,
        alarm_triggered=alarm_triggered,
        claim_id=claim_id,
        evidence_id=evidence_id,
        policy_id=policy_id,
        trace_id=trace_id,
        git_sha=git_sha,
    )


def _build_galaxy_card(
    *,
    action: str,
    fallback_triggered: bool,
    fallback_reason: str | None,
    counts: dict[str, int],
    posterior_ppm: dict[str, int],
    expected_losses: dict[str, int],
    e_wealth_ppm: int,
    max_e_wealth_ppm: int,
    alarm_triggered: bool,
    claim_id: str,
    evidence_id: str,
    policy_id: str,
    trace_id: str,
    git_sha: str,
) -> dict:
    # Counterfactual threshold: promoting flips to hold when P(noisy) >= 4/15
    # (266_667 ppm) or flips immediately to rollback when any degraded probe
    # pushes E_t >= 20_000_000 ppm (alpha = 0.05).
    if action == "promote":
        counterfactual = (
            "1 degraded observation (E_t >= 20,000,000 ppm) flips promote -> rollback; "
            "or P_ppm(noisy) >= 266,667 ppm (with P_ppm(degraded)=0) flips promote -> hold."
        )
    elif action == "hold":
        counterfactual = (
            "Reducing P_ppm(noisy) below 266,667 ppm with E_t < 20,000,000 ppm flips hold -> promote; "
            "reaching E_t >= 20,000,000 ppm flips hold -> rollback."
        )
    else:
        counterfactual = (
            "Zero degraded observations (E_t < 20,000,000 ppm) and P_ppm(noisy) < 266,667 ppm "
            "are required to flip rollback -> promote."
        )

    card_body = {
        "schema_version": 1,
        "card_kind": "e_fdr",
        "title": "Shadow-Canary Delivery Promotion Gate (Anytime-Valid E-Process x Policy Loss Matrix)",
        "decision": action,
        "fallback_triggered": fallback_triggered,
        "fallback_reason": fallback_reason,
        "equation": "a* = argmin_a sum_s L(a,s)*P_ppm(s); rollback if max_t E_t >= 20,000,000 ppm",
        "substituted": (
            f"EL(promote)={expected_losses['promote']}, "
            f"EL(hold)={expected_losses['hold']}, "
            f"EL(rollback)={expected_losses['rollback']}; "
            f"max_E_ppm={max_e_wealth_ppm} vs threshold={E_ALARM_THRESHOLD_PPM}"
        ),
        "values": {
            "counts": counts,
            "posterior_ppm": posterior_ppm,
            "expected_losses_ppm": expected_losses,
            "e_wealth_ppm": e_wealth_ppm,
            "max_e_wealth_ppm": max_e_wealth_ppm,
            "alarm_threshold_ppm": E_ALARM_THRESHOLD_PPM,
            "alarm_triggered": alarm_triggered,
        },
        "intuition": (
            "Asymmetric losses penalize promoting a degraded slot 50x vs 1x for rollback, "
            "and the martingale e-process enforces anytime-valid alpha<=0.05 stopping without p-hacking."
        ),
        "assumptions": [
            "integer_only_ppm_arithmetic_zero_f64",
            "independent_probe_observations_under_null_clean_slot",
            "advisory_promotion_gate_never_widens_authorization",
        ],
        "counterfactual": counterfactual,
        "evidence_links": {
            "claim_id": claim_id,
            "evidence_id": evidence_id,
            "policy_id": policy_id,
            "trace_id": trace_id,
            "git_sha": git_sha,
        },
    }
    card_digest = hashlib.sha256(
        json.dumps(card_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    card_body["id"] = f"gb-efdr-{card_digest[:16]}"
    card_body["card_sha256"] = card_digest
    return card_body


def write_manifest(args: argparse.Namespace) -> int:
    slot = Path(args.slot)
    fg_bin = slot / "bin" / "fg"
    web_dir = slot / "web"
    st = fg_bin.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"staged fg must be a regular file: {fg_bin}")
    if stat.S_IMODE(st.st_mode) != 0o500:
        raise RuntimeError(f"staged fg mode must be 0500, got {oct(stat.S_IMODE(st.st_mode))}")

    manifest = {
        "schema_version": 1,
        "slot_id": args.slot_id,
        "git_sha": args.git_sha,
        "object_format": args.object_format,
        "fg_relpath": "bin/fg",
        "fg_mode_octal": "0500",
        "fg_sha256": sha256_file(fg_bin),
        "web_relpath": "web",
        "web_tree_sha256": compute_web_tree_sha256(web_dir),
        "daemons": [
            "frankengit-forge.service",
            "frankengit-forge-asupersync.service",
            "frankengit-forge-pages.service",
        ],
        "policy_delivery_policy_id": policy_matrix_id(),
        "policy_delivery_loss_matrix": POLICY_LOSS_MATRIX,
        "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "canary_card": None,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_path = slot / "slot-manifest.json"
    manifest_path.write_bytes(manifest_bytes)
    (slot / "slot-manifest.sha256").write_text(
        f"{hashlib.sha256(manifest_bytes).hexdigest()}  slot-manifest.json\n",
        encoding="utf-8",
    )
    print(json.dumps(manifest, sort_keys=True))
    return 0


def verify_manifest(slot: Path) -> dict:
    manifest_path = slot / "slot-manifest.json"
    sha_path = slot / "slot-manifest.sha256"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise RuntimeError(f"missing or symlink manifest: {manifest_path}")
    if not sha_path.is_file() or sha_path.is_symlink():
        raise RuntimeError(f"missing or symlink manifest digest: {sha_path}")
    raw = manifest_path.read_bytes()
    expected_sha = sha_path.read_text(encoding="utf-8").strip().split()[0]
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != expected_sha:
        raise RuntimeError(
            f"slot-manifest.json digest mismatch: expected={expected_sha} actual={actual_sha}"
        )
    manifest = json.loads(raw.decode("utf-8"))
    if manifest.get("schema_version") != 1:
        raise RuntimeError(f"unsupported slot-manifest schema_version: {manifest.get('schema_version')}")
    fg_bin = slot / manifest["fg_relpath"]
    st = fg_bin.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"staged fg invalid: {fg_bin}")
    if stat.S_IMODE(st.st_mode) != 0o500:
        raise RuntimeError(f"staged fg mode drifted from 0500: {oct(stat.S_IMODE(st.st_mode))}")
    actual_fg_sha = sha256_file(fg_bin)
    if actual_fg_sha != manifest["fg_sha256"]:
        raise RuntimeError(
            f"fg_sha256 mismatch: expected={manifest['fg_sha256']} actual={actual_fg_sha}"
        )
    actual_web_sha = compute_web_tree_sha256(slot / manifest["web_relpath"])
    if actual_web_sha != manifest["web_tree_sha256"]:
        raise RuntimeError(
            f"web_tree_sha256 mismatch: expected={manifest['web_tree_sha256']} actual={actual_web_sha}"
        )
    return manifest


def _hash_git(fmt: str, data: bytes) -> bytes:
    return hashlib.sha1(data).digest() if fmt == "sha1" else hashlib.sha256(data).digest()


def _write_loose(git_dir: Path, fmt: str, kind: str, body: bytes) -> bytes:
    raw = f"{kind} {len(body)}\0".encode("ascii") + body
    oid = _hash_git(fmt, raw)
    hx = oid.hex()
    d = git_dir / "objects" / hx[:2]
    d.mkdir(parents=True, exist_ok=True)
    p = d / hx[2:]
    if not p.exists():
        p.write_bytes(zlib.compress(raw))
    return oid


def _seed_bare_repo(git_dir: Path, fmt: str, marker: str) -> str:
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        cfg = "[core]\nrepositoryformatversion = 0\nbare = true\n"
    else:
        cfg = (
            "[core]\nrepositoryformatversion = 1\nbare = true\n"
            "[extensions]\nobjectformat = sha256\n"
        )
    (git_dir / "config").write_text(cfg, encoding="utf-8")
    readme = f"# FrankenGit Deploy Slot Probe\n\nMarker: {marker}\n".encode("utf-8")
    src = f'pub fn slot_probe() -> &\'static str {{ "{marker}" }}\n'.encode("utf-8")
    readme_oid = _write_loose(git_dir, fmt, "blob", readme)
    src_oid = _write_loose(git_dir, fmt, "blob", src)
    tree_body = (
        b"100644 README.md\0" + readme_oid + b"100644 probe.rs\0" + src_oid
    )
    tree_oid = _write_loose(git_dir, fmt, "tree", tree_body)
    commit_body = (
        f"tree {tree_oid.hex()}\n"
        "author Slot Probe <slot-probe@example.invalid> 1700000000 +0000\n"
        "committer Slot Probe <slot-probe@example.invalid> 1700000000 +0000\n\n"
        f"slot probe commit {marker}\n"
    ).encode("utf-8")
    commit_oid = _write_loose(git_dir, fmt, "commit", commit_body)
    (git_dir / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")
    return commit_oid.hex()


def _write_private(path: Path, contents: str) -> None:
    if path.exists():
        path.unlink()
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, contents.encode("utf-8"))
    finally:
        os.close(fd)


def _run_cmd(args: list[str], *, cwd: Path | None = None, timeout: int = 90) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _http_get(url: str, headers: dict[str, str] | None = None, timeout: float = 15.0) -> tuple[int, bytes]:
    req = urllib.request.Request(url, method="GET", headers=headers or {})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        body = err.read()
        err.close()
        return err.code, body


def _start_static_server(home_html: bytes, route_prefix: str) -> tuple[socketserver.TCPServer, int, threading.Thread]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == route_prefix:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "public, max-age=60")
                self.send_header("Content-Length", str(len(home_html)))
                self.end_headers()
                self.wfile.write(home_html)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    class ReusableServer(socketserver.TCPServer):
        allow_reuse_address = True

    srv = ReusableServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, port, thread


def _load_generated_home_html(local_out: Path, slug: str, repo_id: str) -> bytes | None:
    def local_key_path(key: str) -> Path:
        return local_out / hashlib.sha256(key.encode("utf-8")).hexdigest()

    chrome_path = local_key_path(f"c:{slug}")
    if not chrome_path.is_file():
        return None
    chrome = json.loads(chrome_path.read_text(encoding="utf-8"))
    scope = f"{slug}:{repo_id}"
    logical_home = f"p:{scope}:"
    page_id = hashlib.sha256(logical_home.encode("utf-8")).hexdigest()
    physical_key = logical_home
    index = chrome.get("pageIndex") or chrome.get("index")
    if isinstance(index, dict) and isinstance(index.get("entries"), dict):
        entry_val = index["entries"].get(page_id)
        if isinstance(entry_val, str):
            physical_key = f"v:{scope}:{page_id}:{entry_val}"
    page_path = local_key_path(physical_key)
    if not page_path.is_file():
        return None
    raw = page_path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        return gzip.decompress(raw)
    return raw


def run_slot_probe(args: argparse.Namespace) -> int:
    slot = Path(args.slot).resolve()
    manifest = verify_manifest(slot)
    fmt = args.object_format or manifest.get("object_format") or "sha1"
    fg_bin = str(slot / manifest["fg_relpath"])
    web_dir = slot / manifest["web_relpath"]
    bun_bin = shutil.which("bun")
    if not bun_bin:
        raise RuntimeError("bun is required for slot compatibility probe")

    tenant = "10" * 16
    id_repo = "20" * 16
    repo_id = "30" * 16
    admin = "40" * 16
    alice = "50" * 16
    slug = "slotprobe"
    route = f"/{repo_id}.git"
    marker = f"DEPLOY_SLOT_PROBE_{manifest['slot_id']}_{fmt}"
    observations: list[str] = []
    probe_details: dict[str, object] = {
        "slot_id": manifest["slot_id"],
        "git_sha": manifest["git_sha"],
        "fg_sha256": manifest["fg_sha256"],
        "web_tree_sha256": manifest["web_tree_sha256"],
        "object_format": fmt,
        "visibility_status": None,
        "visibility_ok": False,
        "generate_ok": False,
        "recovery_probe_ok": False,
        "drained_cleanly": False,
        "in_flight_on_drain": None,
        "errors": [],
    }
    errors: list[str] = []

    work = Path(tempfile.mkdtemp(prefix="fg-deploy-slot-probe-"))
    proc: subprocess.Popen[str] | None = None
    out_f = None
    err_f = None
    static_srv = None
    try:
        id_root = work / "identity"
        repo_root = work / "repo"
        bare_dir = work / "bare.git"
        _seed_bare_repo(bare_dir, fmt, marker)

        r_init = _run_cmd([fg_bin, "init", str(repo_root), tenant, repo_id, fmt])
        if r_init.returncode != 0:
            errors.append(f"fg init repo failed: {r_init.stderr.strip()[-400:]}")
            observations.append("degraded")
        else:
            r_imp = _run_cmd(
                [fg_bin, "import", str(repo_root), tenant, repo_id, alice, f"slot-seed-{fmt}", str(bare_dir)]
            )
            if r_imp.returncode != 0:
                errors.append(f"fg import failed: {r_imp.stderr.strip()[-400:]}")
                observations.append("degraded")

        # Try setting up canonical owner account + public visibility (supported on modern fg;
        # older pre-visibility binaries fail `account` subcommand and fall back to plain serve-http
        # so we still observe their genuine HTTP 405/404 response on GET /api/v1/visibility!).
        has_identity = False
        if not errors:
            r_id_init = _run_cmd([fg_bin, "init", str(id_root), tenant, id_repo, "sha1"])
            r_acct = _run_cmd(
                [
                    fg_bin, "account", "create", str(id_root), tenant, id_repo,
                    "--trusted-local", "--principal", admin,
                    "--idempotency-key", "slot-acct-1", "--number", "1",
                    "--account-principal", alice, "--handle", "slotprobe",
                ]
            )
            if r_id_init.returncode == 0 and r_acct.returncode == 0:
                r_assign = _run_cmd(
                    [
                        fg_bin, "account", "repo", "assign", str(id_root), tenant, id_repo,
                        "--trusted-local", "--principal", admin,
                        "--idempotency-key", "slot-assign-1", "--account", "1",
                        "--repo-id", repo_id, "--route", route,
                    ]
                )
                r_pub = _run_cmd(
                    [
                        fg_bin, "account", "repo", "set-visibility", str(id_root), tenant, id_repo,
                        "--trusted-local", "--principal", alice,
                        "--idempotency-key", "slot-pub-1", "--repo-id", repo_id,
                        "--visibility", "public",
                    ]
                )
                has_identity = r_assign.returncode == 0 and r_pub.returncode == 0

        if not errors:
            hdr_res = _run_cmd(
                [
                    fg_bin, "serve-http", str(repo_root), tenant, repo_id, "127.0.0.1:0",
                    "--trusted-local", "--print-credentials-header",
                ]
            )
            if hdr_res.returncode != 0:
                errors.append(f"print-credentials-header failed: {hdr_res.stderr.strip()[-300:]}")
                observations.append("degraded")
            else:
                header = hdr_res.stdout.strip()
                token = secrets.token_hex(32)
                token_file = work / "read.token"
                _write_private(token_file, token + "\n")
                token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
                creds_file = work / "credentials"
                scopes = "read,issues-read,pulls-read,protection-read,queues-read,discussions-read"
                if header.startswith("frankengit-http-credentials-v4 "):
                    cred_line = f"{token_hash} {alice} {scopes} all token never\n"
                elif header.startswith("frankengit-http-credentials-v3 "):
                    cred_line = f"{token_hash} {alice} {scopes} all token\n"
                elif header.startswith("frankengit-http-credentials-v2 "):
                    cred_line = f"{token_hash} {alice} {scopes} all\n"
                else:
                    cred_line = f"{token_hash} {alice} {scopes}\n"
                _write_private(creds_file, f"{header}\n{cred_line}")

                stop_dir = work / "stop"
                stop_dir.mkdir(mode=0o700, exist_ok=True)
                stop_file = stop_dir / "stop"
                out_path = work / "fg.out"
                err_path = work / "fg.err"
                srv_args = [
                    fg_bin, "serve-http", str(repo_root), tenant, repo_id, "127.0.0.1:0",
                    "--trusted-local", "--credentials-file", str(creds_file),
                    "--allow-source", "--allow-issues", "--allow-pulls",
                    "--allow-discussions", "--allow-protection", "--allow-queues",
                    "--continuous", "--stop-file", str(stop_file),
                    "--max-in-flight", "8", "--session-timeout-secs", "60",
                    "--processing-timeout-secs", "60",
                ]
                if has_identity:
                    srv_args.extend(
                        [
                            "--identity-storage-root", str(id_root),
                            "--identity-tenant", tenant,
                            "--identity-repository", id_repo,
                            "--identity-object-format", "sha1",
                        ]
                    )

                out_f = out_path.open("w", encoding="utf-8")
                err_f = err_path.open("w", encoding="utf-8")
                proc = subprocess.Popen(srv_args, stdout=out_f, stderr=err_f)
                deadline = time.monotonic() + 25.0
                base_url = None
                while time.monotonic() < deadline:
                    for line in out_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if obj.get("type") == "smart_http_listening":
                            base_url = obj["url"].rstrip("/")
                            break
                    if base_url is not None:
                        break
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)

                if base_url is None:
                    errors.append(
                        f"fg serve-http did not listen: {err_path.read_text(encoding='utf-8', errors='replace')[-400:]}"
                    )
                    observations.append("degraded")
                else:
                    # Probe 1: GET /api/v1/visibility canonical v1 JSON check (repeated canary_samples times).
                    samples = max(1, int(args.canary_samples))
                    vis_url = f"{base_url}/api/v1/visibility"
                    vis_all_ok = True
                    for _ in range(samples):
                        status, raw_body = _http_get(
                            vis_url, headers={"Authorization": f"Bearer {token}"}
                        )
                        probe_details["visibility_status"] = status
                        if status != 200:
                            vis_all_ok = False
                            errors.append(f"GET /api/v1/visibility returned HTTP {status}")
                            observations.append("degraded")
                            break
                        try:
                            vjson = json.loads(raw_body.decode("utf-8"))
                        except Exception as exc:
                            vis_all_ok = False
                            errors.append(f"GET /api/v1/visibility invalid JSON: {exc}")
                            observations.append("degraded")
                            break
                        if (
                            vjson.get("type") != "repository_visibility"
                            or vjson.get("schema_version") != 1
                            or vjson.get("visibility") != "public"
                            or vjson.get("controlled") is not True
                        ):
                            vis_all_ok = False
                            errors.append(f"GET /api/v1/visibility non-public payload: {vjson}")
                            observations.append("degraded")
                            break
                        observations.append("clean")
                    probe_details["visibility_ok"] = vis_all_ok

                    # Probe 2: Dry-run static generation using THIS slot's immutable web/src/viewer/generate.ts
                    if vis_all_ok:
                        local_out = work / "generated-pages"
                        state_dir = work / "viewer-state"
                        local_out.mkdir(parents=True, exist_ok=True)
                        state_dir.mkdir(parents=True, exist_ok=True)
                        viewer_cfg = work / "viewer.json"
                        viewer_cfg.write_text(
                            json.dumps(
                                {
                                    "slug": slug,
                                    "owner": "slotprobe",
                                    "name": "slotprobe",
                                    "description": "Deploy slot preflight probe",
                                    "forge": base_url,
                                    "repositoryId": repo_id,
                                    "tokenFile": str(token_file),
                                    "state": str(state_dir),
                                    "namespaceId": "00000000000000000000000000000000",
                                }
                            ),
                            encoding="utf-8",
                        )
                        gen_res = _run_cmd(
                            [
                                bun_bin,
                                str(web_dir / "src/viewer/generate.ts"),
                                "--config",
                                str(viewer_cfg),
                                "--local",
                                str(local_out),
                                "--no-mirror-fallback",
                            ],
                            cwd=web_dir,
                            timeout=90,
                        )
                        if gen_res.returncode != 0:
                            errors.append(
                                f"generate.ts failed ({gen_res.returncode}): {gen_res.stderr.strip()[-500:]}"
                            )
                            observations.append("degraded")
                        else:
                            probe_details["generate_ok"] = True
                            observations.append("clean")

                            # Probe 3: recovery_probe.ts against generated home page served over loopback!
                            home_html = _load_generated_home_html(local_out, slug, repo_id)
                            if not home_html:
                                errors.append("generate.ts produced no home page artifact")
                                observations.append("degraded")
                            else:
                                home_sha = hashlib.sha256(home_html).hexdigest()
                                route_prefix = f"/forge/{slug}/"
                                static_srv, static_port, _th = _start_static_server(
                                    home_html, route_prefix
                                )
                                probe_runner = work / "run_recovery_probe.ts"
                                probe_runner.write_text(
                                    (
                                        f'import {{ probePublishedPage }} from {json.dumps(str(web_dir / "src/viewer/recovery_probe.ts"))};\n'
                                        f'const obs = await probePublishedPage("http://127.0.0.1:{static_port}{route_prefix}", {{\n'
                                        f'  expectedPath: {json.dumps(route_prefix)},\n'
                                        f'  expectedBodySha256: {json.dumps(home_sha)},\n'
                                        f'  expectedContentToken: {json.dumps(marker)},\n'
                                        '});\n'
                                        'console.log(JSON.stringify(obs));\n'
                                        'process.exit(obs.ok ? 0 : 1);\n'
                                    ),
                                    encoding="utf-8",
                                )
                                rp_res = _run_cmd([bun_bin, str(probe_runner)], cwd=web_dir, timeout=30)
                                if rp_res.returncode != 0:
                                    errors.append(
                                        f"recovery_probe.ts failed: {rp_res.stdout.strip()} {rp_res.stderr.strip()}"
                                    )
                                    observations.append("degraded")
                                else:
                                    probe_details["recovery_probe_ok"] = True
                                    observations.append("clean")

                    # Probe 4: Graceful stop-file drain (`accepted == completed + refused`, `in_flight == 0`).
                    stop_file.write_text("stop\n", encoding="utf-8")
                    proc.wait(timeout=30)
                    out_f.close()
                    err_f.close()
                    out_f = None
                    err_f = None
                    drained_events = []
                    for line in out_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if obj.get("type") == "smart_http_drained":
                            drained_events.append(obj)
                    if proc.returncode == 0 and len(drained_events) == 1:
                        ev = drained_events[0]
                        accepted = int(ev.get("accepted", -1))
                        completed = int(ev.get("completed_transports", -1))
                        refused = int(ev.get("refused_transports", -1))
                        in_flight = accepted - (completed + refused)
                        probe_details["in_flight_on_drain"] = in_flight
                        if in_flight == 0:
                            probe_details["drained_cleanly"] = True
                            observations.append("clean")
                        else:
                            errors.append(f"non-zero in_flight on drain: {ev}")
                            observations.append("degraded")
                    else:
                        errors.append(
                            f"stop-file drain failed (rc={proc.returncode}, drained={len(drained_events)})"
                        )
                        observations.append("degraded")
    finally:
        if static_srv is not None:
            static_srv.shutdown()
            static_srv.server_close()
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        if out_f is not None:
            out_f.close()
        if err_f is not None:
            err_f.close()
        shutil.rmtree(work, ignore_errors=True)

    probe_details["errors"] = errors
    card = evaluate_canary_eprocess(
        observations,
        claim_id="CLM-DEPLOY-SLOT-COMPAT",
        evidence_id=f"probe-{manifest['slot_id']}-{fmt}",
        trace_id=f"slot-probe-{manifest['slot_id']}",
        git_sha=manifest["git_sha"],
    )
    receipt = {
        "schema_version": 1,
        "ok": (not errors) and card["decision"] == "promote",
        "probe": probe_details,
        "canary_card": card,
    }

    if args.receipt_out:
        Path(args.receipt_out).write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    # Embed signed canary card into slot-manifest.json ONLY when probe passes and --update-manifest is set.
    if receipt["ok"] and args.update_manifest:
        manifest["canary_card"] = card
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (slot / "slot-manifest.json").write_bytes(manifest_bytes)
        (slot / "slot-manifest.sha256").write_text(
            f"{hashlib.sha256(manifest_bytes).hexdigest()}  slot-manifest.json\n",
            encoding="utf-8",
        )

    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["ok"] else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_wr = sub.add_parser("write-manifest")
    p_wr.add_argument("--slot", required=True)
    p_wr.add_argument("--slot-id", required=True)
    p_wr.add_argument("--git-sha", required=True)
    p_wr.add_argument("--object-format", default="sha1", choices=("sha1", "sha256"))

    p_vf = sub.add_parser("verify-manifest")
    p_vf.add_argument("--slot", required=True)

    p_pr = sub.add_parser("probe")
    p_pr.add_argument("--slot", required=True)
    p_pr.add_argument("--object-format", default="")
    p_pr.add_argument("--canary-samples", type=int, default=3)
    p_pr.add_argument("--receipt-out", default="")
    p_pr.add_argument("--update-manifest", action="store_true")

    p_ev = sub.add_parser("eval-canary")
    p_ev.add_argument("--observations", required=True, help="comma-separated clean,noisy,degraded")
    p_ev.add_argument("--git-sha", default="0" * 40)

    args = parser.parse_args()
    try:
        if args.cmd == "write-manifest":
            return write_manifest(args)
        if args.cmd == "verify-manifest":
            m = verify_manifest(Path(args.slot).resolve())
            print(json.dumps({"ok": True, "slot_id": m["slot_id"], "fg_sha256": m["fg_sha256"], "web_tree_sha256": m["web_tree_sha256"]}, sort_keys=True))
            return 0
        if args.cmd == "probe":
            return run_slot_probe(args)
        if args.cmd == "eval-canary":
            obs = [s for s in args.observations.split(",") if s]
            card = evaluate_canary_eprocess(
                obs,
                claim_id="CLM-DEPLOY-SLOT-COMPAT",
                evidence_id="eval-canary-cli",
                trace_id="eval-canary-cli",
                git_sha=args.git_sha,
            )
            print(json.dumps(card, indent=2, sort_keys=True))
            return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
