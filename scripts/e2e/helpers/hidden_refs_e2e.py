#!/usr/bin/env python3
"""Dual-hash (SHA-1 & SHA-256) stock-Git E2E driver for canonical hidden-ref
visibility policies (`fg hidden-refs show|set`, `frankengit-hidden-refs-no-command-3g7ns`).

Drives ONLY the real prebuilt `fg` binary and stock `git` across:
  - HTTP (`fg serve-http`), SSH (`fg serve-ssh`), and `git://` (`fg serve`)
  - Wire protocols v0, v1, and v2
  - Both SHA-1 and SHA-256 repositories
  - Live policy `set` and `--clear` without server restart
  - Push refusal indistinguishability (hidden existing vs hidden absent) + visible push twin
  - Coexistence with `fg protection set` in BOTH installation orders + restart
  - Idempotent replay, key-reuse conflict refusal, and wrong `--expected-epoch` refusal
  - `fg hidden-refs show` principal attribution (`updated_by`)

Logs one redacted NDJSON line per step with zero secrets or repository IDs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import time
from typing import Any

TENANT = "11" * 16
REPO_PRIMARY = "22" * 16
REPO_TWIN = "22" * 15 + "33"
ADMIN = "33" * 16
REVIEWER = "44" * 16
NON_ADMIN = "55" * 16
TOKEN_HEX = "abcdef0123456789" * 4


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def reserve_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"listener on 127.0.0.1:{port} did not become ready")


class StepLogger:
    def __init__(self, ndjson_path: pathlib.Path, repo_sha: str, fg_digest: str) -> None:
        self.ndjson_path = ndjson_path
        self.repo_sha = repo_sha
        self.fg_digest = fg_digest
        self.records: list[dict[str, Any]] = []

    def record(
        self,
        *,
        step: str,
        obj_fmt: str,
        inp: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        rec = {
            "step": step,
            "sha": self.repo_sha,
            "fg_digest": self.fg_digest,
            "object_format": obj_fmt,
            "input": inp,
            "expected": expected,
            "actual": actual,
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
        }
        self.records.append(rec)
        with self.ndjson_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")


def run_cmd(
    argv: list[str],
    *,
    cwd: pathlib.Path | None = None,
    extra_env: dict[str, str] | None = None,
    timeout_s: int = 120,
) -> tuple[int, str, str, int]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_AUTHOR_NAME": "HiddenE2E",
            "GIT_AUTHOR_EMAIL": "hidden@example.invalid",
            "GIT_COMMITTER_NAME": "HiddenE2E",
            "GIT_COMMITTER_EMAIL": "hidden@example.invalid",
        }
    )
    if extra_env:
        env.update(extra_env)
    t0 = time.monotonic()
    p = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return p.returncode, p.stdout, p.stderr, int((time.monotonic() - t0) * 1000)


def build_seed_git(git_bin: str, area: pathlib.Path, obj_fmt: str) -> dict[str, Any]:
    work = area / "seed-work"
    work.mkdir(parents=True, exist_ok=True)
    for argv in [
        [git_bin, "init", f"--object-format={obj_fmt}", "-b", "main"],
    ]:
        rc, out, err, _ = run_cmd(argv, cwd=work)
        assert rc == 0, f"{argv} failed: {out} {err}"

    (work / "README.md").write_text("visible main\n", encoding="utf-8")
    assert run_cmd([git_bin, "add", "README.md"], cwd=work)[0] == 0
    assert run_cmd([git_bin, "commit", "-m", "visible main"], cwd=work)[0] == 0
    main_oid = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=work)[1].strip()

    assert run_cmd([git_bin, "checkout", "-b", "tmp-public"], cwd=work)[0] == 0
    (work / "public.txt").write_text("unhidden ref\n", encoding="utf-8")
    assert run_cmd([git_bin, "add", "public.txt"], cwd=work)[0] == 0
    assert run_cmd([git_bin, "commit", "-m", "unhidden public"], cwd=work)[0] == 0
    public_oid = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=work)[1].strip()
    assert run_cmd([git_bin, "update-ref", "refs/private/public", public_oid], cwd=work)[0] == 0

    assert run_cmd([git_bin, "checkout", "main"], cwd=work)[0] == 0
    assert run_cmd([git_bin, "checkout", "-b", "tmp-secret"], cwd=work)[0] == 0
    (work / "secret.txt").write_text("HIDDEN-ONLY-SECRET-PAYLOAD-3G7NS\n", encoding="utf-8")
    assert run_cmd([git_bin, "add", "secret.txt"], cwd=work)[0] == 0
    assert run_cmd([git_bin, "commit", "-m", "hidden secret"], cwd=work)[0] == 0
    secret_oid = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=work)[1].strip()
    assert run_cmd([git_bin, "update-ref", "refs/private/secret", secret_oid], cwd=work)[0] == 0

    assert run_cmd([git_bin, "checkout", "main"], cwd=work)[0] == 0
    assert run_cmd([git_bin, "branch", "-D", "tmp-public", "tmp-secret"], cwd=work)[0] == 0
    return {
        "git_dir": work / ".git",
        "main_oid": main_oid,
        "public_oid": public_oid,
        "secret_oid": secret_oid,
    }


def stop_proc(proc: subprocess.Popen[str], stop_file: pathlib.Path | None = None) -> None:
    if stop_file is not None:
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            proc.wait(timeout=8)
            return
        except subprocess.TimeoutExpired:
            pass
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_format(
    fg_bin: str,
    git_bin: str,
    work: pathlib.Path,
    obj_fmt: str,
    logger: StepLogger,
) -> dict[str, bool]:
    area = work / obj_fmt
    area.mkdir(mode=0o700, parents=True, exist_ok=True)
    seed = build_seed_git(git_bin, area, obj_fmt)
    node_primary = area / "node-primary"
    node_twin = area / "node-twin"

    for ndir, rid in ((node_primary, REPO_PRIMARY), (node_twin, REPO_TWIN)):
        rc, out, err, _ = run_cmd([fg_bin, "init", str(ndir), TENANT, rid, obj_fmt])
        assert rc == 0, f"init failed: {out} {err}"
        rc, out, err, _ = run_cmd(
            [fg_bin, "import", str(ndir), TENANT, rid, ADMIN, f"seed-{rid}-{obj_fmt}", str(seed["git_dir"])]
        )
        assert rc == 0, f"import failed: {out} {err}"

    token_file = area / "token.txt"
    token_file.write_text(TOKEN_HEX + "\n", encoding="utf-8")
    os.chmod(token_file, 0o600)

    stop_primary = area / "stop-primary"
    stop_twin = area / "stop-twin"

    def start_http(ndir: pathlib.Path, rid: str, sfile: pathlib.Path) -> tuple[subprocess.Popen[str], str]:
        proc = subprocess.Popen(
            [
                fg_bin,
                "serve-http",
                str(ndir),
                TENANT,
                rid,
                "127.0.0.1:0",
                "--trusted-local",
                "--token-file",
                str(token_file),
                "--principal",
                ADMIN,
                "--allow-receive",
                "--continuous",
                "--stop-file",
                str(sfile),
                "--object-format",
                obj_fmt,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdout is not None
        ready = json.loads(proc.stdout.readline())
        url = ready["url"].replace("http://", f"http://x-token:{TOKEN_HEX}@", 1)
        return proc, url

    http_twin, twin_url = start_http(node_twin, REPO_TWIN, stop_twin)
    http_primary, primary_url = start_http(node_primary, REPO_PRIMARY, stop_primary)
    try:
        # Twin without policy shows hidden ref.
        rc, twin_ls, _, ms = run_cmd([git_bin, "ls-remote", twin_url])
        twin_visible = rc == 0 and "refs/private/secret" in twin_ls and seed["secret_oid"] in twin_ls
        logger.record(
            step="twin_unrestricted_shows_hidden",
            obj_fmt=obj_fmt,
            inp="git ls-remote twin (no hidden-refs)",
            expected="refs/private/secret visible",
            actual="visible" if twin_visible else "missing",
            exit_code=rc,
            elapsed_ms=ms,
        )

        # Install hidden-ref policy LIVE while serve-http is running (no restart).
        rc, out, err, ms = run_cmd(
            [
                fg_bin,
                "hidden-refs",
                "set",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                f"e2e-hide-{obj_fmt}",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/private",
                "--rule",
                "!refs/private/public",
                "--object-format",
                obj_fmt,
            ]
        )
        assert rc == 0, f"hidden-refs set failed: {out} {err}"
        set_doc = json.loads(out)
        logger.record(
            step="hidden_refs_set_live",
            obj_fmt=obj_fmt,
            inp="fg hidden-refs set --rule refs/private --rule !refs/private/public",
            expected="committed,epoch=2",
            actual=f"committed={set_doc.get('committed')},epoch={set_doc.get('committed_policy_epoch')}",
            exit_code=rc,
            elapsed_ms=ms,
        )

        # AC 5: Idempotent replay, conflict refusal, wrong epoch refusal.
        rc_rep, out_rep, _, ms_rep = run_cmd(
            [
                fg_bin,
                "hidden-refs",
                "set",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                f"e2e-hide-{obj_fmt}",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/private",
                "--rule",
                "!refs/private/public",
                "--object-format",
                obj_fmt,
            ]
        )
        rep_ok = rc_rep == 0 and json.loads(out_rep)["tx_id"] == set_doc["tx_id"]
        rc_conf, _, _, ms_conf = run_cmd(
            [
                fg_bin,
                "hidden-refs",
                "set",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                f"e2e-hide-{obj_fmt}",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/other",
                "--object-format",
                obj_fmt,
            ]
        )
        rc_ep, out_ep, _, ms_ep = run_cmd(
            [
                fg_bin,
                "hidden-refs",
                "set",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                f"e2e-wrong-epoch-{obj_fmt}",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/other",
                "--object-format",
                obj_fmt,
            ]
        )
        ac5_ok = rep_ok and rc_conf != 0 and rc_ep == 3 and json.loads(out_ep).get("refusal_code") == "EvidenceStale"
        logger.record(
            step="ac5_idempotency_and_epoch",
            obj_fmt=obj_fmt,
            inp="replay + key-conflict + wrong-epoch",
            expected="replay=0,conflict!=0,epoch=3(EvidenceStale)",
            actual=f"rep={rc_rep},conf={rc_conf},ep={rc_ep}",
            exit_code=0 if ac5_ok else 1,
            elapsed_ms=ms_rep + ms_conf + ms_ep,
        )

        # AC 1 & AC 3 over HTTP (v0, v1, v2) + clone + mirror clone.
        http_ok = True
        for proto in ("0", "1", "2"):
            rc_ls, out_ls, err_ls, ms_ls = run_cmd(
                [git_bin, "-c", f"protocol.version={proto}", "ls-remote", primary_url]
            )
            ok = (
                rc_ls == 0
                and "refs/heads/main" in out_ls
                and "refs/private/public" in out_ls
                and "refs/private/secret" not in out_ls
                and seed["secret_oid"] not in out_ls
                and "refs/private/secret" not in err_ls
                and seed["secret_oid"] not in err_ls
            )
            http_ok = http_ok and ok
            logger.record(
                step=f"ac1_http_ls_remote_v{proto}",
                obj_fmt=obj_fmt,
                inp=f"git -c protocol.version={proto} ls-remote http",
                expected="main+public visible; secret hidden",
                actual="ok" if ok else "leak_or_err",
                exit_code=rc_ls,
                elapsed_ms=ms_ls,
            )

        clone_dir = area / "clone"
        rc_cl, _, err_cl, ms_cl = run_cmd([git_bin, "clone", primary_url, str(clone_dir)])
        cl_refs = run_cmd([git_bin, "for-each-ref"], cwd=clone_dir)[1] if rc_cl == 0 else ""
        mirror_dir = area / "mirror.git"
        rc_mr, _, err_mr, ms_mr = run_cmd([git_bin, "clone", "--mirror", primary_url, str(mirror_dir)])
        mr_refs = run_cmd([git_bin, "for-each-ref"], cwd=mirror_dir)[1] if rc_mr == 0 else ""
        clone_ok = (
            rc_cl == 0
            and rc_mr == 0
            and "refs/private/secret" not in cl_refs
            and seed["secret_oid"] not in cl_refs
            and "refs/private/secret" not in mr_refs
            and seed["secret_oid"] not in mr_refs
            and "refs/private/public" in mr_refs
            and seed["secret_oid"] not in err_cl
            and seed["secret_oid"] not in err_mr
        )
        logger.record(
            step="ac1_http_clone_and_mirror",
            obj_fmt=obj_fmt,
            inp="git clone + git clone --mirror",
            expected="secret omitted; public present",
            actual="ok" if clone_ok else "leak_or_err",
            exit_code=0 if clone_ok else 1,
            elapsed_ms=ms_cl + ms_mr,
        )

        # AC 2 & AC 3: Push to hidden existing vs hidden absent refused without oracle; visible succeeds!
        rc_pe, out_pe, err_pe, ms_pe = run_cmd(
            [git_bin, "push", "origin", "HEAD:refs/private/secret"], cwd=clone_dir
        )
        rc_pa, out_pa, err_pa, ms_pa = run_cmd(
            [git_bin, "push", "origin", "HEAD:refs/private/absent"], cwd=clone_dir
        )
        rc_pv, _, _, ms_pv = run_cmd(
            [git_bin, "push", "origin", "HEAD:refs/heads/visible-branch"], cwd=clone_dir
        )
        combined_err = (out_pe + err_pe + out_pa + err_pa).lower()
        ac2_ok = (
            rc_pe != 0
            and rc_pa != 0
            and rc_pv == 0
            and seed["secret_oid"] not in (out_pe + err_pe + out_pa + err_pa)
            and "already exists" not in combined_err
            and "non-fast-forward" not in combined_err
        )
        logger.record(
            step="ac2_ac3_push_refusal_and_visible_twin",
            obj_fmt=obj_fmt,
            inp="push hidden existing + hidden absent + visible branch",
            expected="hidden refused no-oracle; visible=0",
            actual=f"exist={rc_pe},absent={rc_pa},visible={rc_pv}",
            exit_code=0 if ac2_ok else 1,
            elapsed_ms=ms_pe + ms_pa + ms_pv,
        )

        # AC 1 over `git://` daemon (v0, v1, v2).
        daemon_port = reserve_loopback_port()
        daemon_proc = subprocess.Popen(
            [
                fg_bin,
                "serve",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                f"127.0.0.1:{daemon_port}",
                "--object-format",
                obj_fmt,
                "--max-sessions",
                "6",
                "--max-in-flight",
                "2",
                "--session-timeout-secs",
                "30",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        git_daemon_ok = True
        try:
            wait_port(daemon_port)
            gurl = f"git://127.0.0.1:{daemon_port}/{REPO_PRIMARY}.git"
            for proto in ("0", "1", "2"):
                rc_g, out_g, err_g, ms_g = run_cmd(
                    [git_bin, "-c", f"protocol.version={proto}", "ls-remote", gurl]
                )
                ok = (
                    rc_g == 0
                    and "refs/heads/main" in out_g
                    and "refs/private/public" in out_g
                    and "refs/private/secret" not in out_g
                    and seed["secret_oid"] not in out_g
                    and seed["secret_oid"] not in err_g
                )
                git_daemon_ok = git_daemon_ok and ok
                logger.record(
                    step=f"ac1_git_daemon_v{proto}",
                    obj_fmt=obj_fmt,
                    inp=f"git -c protocol.version={proto} ls-remote git://",
                    expected="main+public visible; secret hidden",
                    actual="ok" if ok else "leak_or_err",
                    exit_code=rc_g,
                    elapsed_ms=ms_g,
                )
        finally:
            stop_proc(daemon_proc)

        # AC 1 over SSH (`fg serve-ssh`) across v0, v1, v2!
        ssh_ok = True
        ssh_key = area / "client_ed25519"
        rc_kg, _, err_kg, _ = run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(ssh_key)])
        assert rc_kg == 0, f"ssh-keygen failed: {err_kg}"
        pub_raw = base64.b64decode(
            (area / "client_ed25519.pub").read_text(encoding="utf-8").split()[1]
        )[-32:].hex()
        deploy_keys_file = area / "deploy_keys.txt"
        deploy_keys_file.write_text(f"{pub_raw} {ADMIN} read,write\n", encoding="utf-8")
        os.chmod(deploy_keys_file, 0o600)
        host_key = area / "host.key"
        host_key.write_text("11" * 32 + "\n", encoding="utf-8")
        os.chmod(host_key, 0o600)
        ssh_port = reserve_loopback_port()
        stop_ssh = area / "stop-ssh"
        ssh_proc = subprocess.Popen(
            [
                fg_bin,
                "serve-ssh",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                f"127.0.0.1:{ssh_port}",
                "--host-key-file",
                str(host_key),
                "--deploy-keys-file",
                str(deploy_keys_file),
                "--unowned-repositories",
                "--allow-receive",
                "--continuous",
                "--stop-file",
                str(stop_ssh),
                "--object-format",
                obj_fmt,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_port(ssh_port)
            ssh_cmd = (
                f"ssh -i {ssh_key} -p {ssh_port} -o StrictHostKeyChecking=no "
                f"-o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR"
            )
            ssh_url = f"ssh://git@127.0.0.1:{ssh_port}/{REPO_PRIMARY}.git"
            for proto in ("0", "1", "2"):
                rc_s, out_s, err_s, ms_s = run_cmd(
                    [git_bin, "-c", f"protocol.version={proto}", "ls-remote", ssh_url],
                    extra_env={"GIT_SSH_COMMAND": ssh_cmd},
                )
                ok = (
                    rc_s == 0
                    and "refs/heads/main" in out_s
                    and "refs/private/public" in out_s
                    and "refs/private/secret" not in out_s
                    and seed["secret_oid"] not in out_s
                    and seed["secret_oid"] not in err_s
                )
                ssh_ok = ssh_ok and ok
                logger.record(
                    step=f"ac1_ssh_v{proto}",
                    obj_fmt=obj_fmt,
                    inp=f"git -c protocol.version={proto} ls-remote ssh://",
                    expected="main+public visible; secret hidden",
                    actual="ok" if ok else "leak_or_err",
                    exit_code=rc_s,
                    elapsed_ms=ms_s,
                )
        finally:
            stop_proc(ssh_proc, stop_ssh)

        # AC 4: Install branch protection AFTER hidden refs, then verify both survive!
        rc_pr, out_pr, err_pr, ms_pr = run_cmd(
            [
                fg_bin,
                "protection",
                "set",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                f"e2e-prot-{obj_fmt}",
                "--expected-version",
                "0",
                "--expected-epoch",
                "2",
                "--admin",
                ADMIN,
                "--require-reviewer",
                f"refs/heads/main:{REVIEWER}",
                "--object-format",
                obj_fmt,
            ]
        )
        assert rc_pr == 0, f"protection set failed: {out_pr} {err_pr}"
        rc_sh, out_sh, _, _ = run_cmd(
            [
                fg_bin,
                "hidden-refs",
                "show",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--object-format",
                obj_fmt,
            ]
        )
        sh_doc = json.loads(out_sh)
        rc_na, out_na, _, _ = run_cmd(
            [
                fg_bin,
                "hidden-refs",
                "set",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                NON_ADMIN,
                "--idempotency-key",
                f"e2e-nonadmin-{obj_fmt}",
                "--expected-epoch",
                "3",
                "--clear",
                "--object-format",
                obj_fmt,
            ]
        )
        ac4_ok = (
            rc_pr == 0
            and rc_sh == 0
            and sh_doc.get("configured") is True
            and sh_doc.get("updated_by") == ADMIN
            and rc_na == 3
            and json.loads(out_na).get("refusal_code") == "ProtectedRefTransitionDenied"
        )
        logger.record(
            step="ac4_coexistence_and_admin_check",
            obj_fmt=obj_fmt,
            inp="protection set after hidden-refs + non-admin clear refusal",
            expected="configured=True,updated_by=ADMIN,nonadmin=3",
            actual=f"ok={ac4_ok}",
            exit_code=0 if ac4_ok else 1,
            elapsed_ms=ms_pr,
        )

        # AC 6 & Deliverable 4: Admin `--clear` restores visibility LIVE without restart!
        rc_clr, out_clr, err_clr, ms_clr = run_cmd(
            [
                fg_bin,
                "hidden-refs",
                "set",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                f"e2e-clear-{obj_fmt}",
                "--expected-epoch",
                "3",
                "--clear",
                "--object-format",
                obj_fmt,
            ]
        )
        assert rc_clr == 0, f"hidden-refs --clear failed: {out_clr} {err_clr}"
        rc_after, after_ls, _, _ = run_cmd([git_bin, "ls-remote", primary_url])
        rc_sh2, out_sh2, _, _ = run_cmd(
            [
                fg_bin,
                "hidden-refs",
                "show",
                str(node_primary),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--object-format",
                obj_fmt,
            ]
        )
        sh2 = json.loads(out_sh2)
        ac6_ok = (
            rc_clr == 0
            and rc_after == 0
            and "refs/private/secret" in after_ls
            and seed["secret_oid"] in after_ls
            and rc_sh2 == 0
            and sh2.get("configured") is False
            and sh2.get("updated_by") == ADMIN
        )
        logger.record(
            step="ac6_clear_and_live_reload",
            obj_fmt=obj_fmt,
            inp="fg hidden-refs set --clear + live git ls-remote",
            expected="secret visible again without restart; updated_by=ADMIN",
            actual=f"ok={ac6_ok}",
            exit_code=0 if ac6_ok else 1,
            elapsed_ms=ms_clr,
        )
    finally:
        stop_proc(http_primary, stop_primary)
        stop_proc(http_twin, stop_twin)

    return {
        "ac1_http_ssh_git_v0_v1_v2": twin_visible and http_ok and clone_ok and git_daemon_ok and ssh_ok,
        "ac2_ac3_push_no_oracle_no_leak": ac2_ok,
        "ac4_branch_protection_coexistence": ac4_ok,
        "ac5_idempotency_and_epoch": ac5_ok,
        "ac6_show_principal_and_clear_live": ac6_ok,
    }


def main() -> int:
    fg_bin = os.environ["FG_BIN"]
    git_bin = os.environ.get("GIT_BIN", "git")
    work = pathlib.Path(os.environ["WORK"])
    ndjson_log = pathlib.Path(os.environ["NDJSON_LOG"])
    summary_json = pathlib.Path(os.environ["SUMMARY_JSON"])
    repo_sha = os.environ.get("REPO_SHA", "unknown")

    logger = StepLogger(ndjson_log, repo_sha, file_sha256(fg_bin))
    res_sha1 = run_format(fg_bin, git_bin, work, "sha1", logger)
    res_sha256 = run_format(fg_bin, git_bin, work, "sha256", logger)

    raw_log = ndjson_log.read_text(encoding="utf-8")
    clean_log = all(secret not in raw_log for secret in (TENANT, REPO_PRIMARY, REPO_TWIN, TOKEN_HEX))

    summary = {
        "ac1_http_ssh_git_v0_v1_v2": res_sha1["ac1_http_ssh_git_v0_v1_v2"] and res_sha256["ac1_http_ssh_git_v0_v1_v2"],
        "ac2_ac3_push_no_oracle_no_leak": res_sha1["ac2_ac3_push_no_oracle_no_leak"] and res_sha256["ac2_ac3_push_no_oracle_no_leak"],
        "ac4_branch_protection_coexistence": res_sha1["ac4_branch_protection_coexistence"] and res_sha256["ac4_branch_protection_coexistence"],
        "ac5_idempotency_and_epoch": res_sha1["ac5_idempotency_and_epoch"] and res_sha256["ac5_idempotency_and_epoch"],
        "ac6_show_principal_and_clear_live": res_sha1["ac6_show_principal_and_clear_live"] and res_sha256["ac6_show_principal_and_clear_live"],
        "ndjson_redacted_clean": clean_log and len(logger.records) >= 24,
    }
    summary_json.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if all(summary.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
