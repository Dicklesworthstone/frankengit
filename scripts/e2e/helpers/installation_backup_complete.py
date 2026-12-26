#!/usr/bin/env python3
"""End-to-end verification driver for frankengit-installation-backup-complete-utb5q.

Exercises the packaged ops/packaging/single-node/frankengit-backup.sh script
through the real FG_BIN binary for both SHA-1 and SHA-256 repositories, plus
fg doctor --installation, live /metrics, and promtool alert rules.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import pathlib
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from typing import Any

PRINCIPAL = "44444444444444444444444444444444"
TENANT_SHA1 = "11111111111111111111111111111111"
REPO_SHA1 = "22222222222222222222222222222221"
TENANT_SHA256 = "11111111111111111111111111111112"
REPO_SHA256 = "22222222222222222222222222222222"
TENANT_LARGE = "11111111111111111111111111111113"
REPO_LARGE = "22222222222222222222222222222223"
OPERATOR_TOKEN = "a" * 64
FULL_SCOPES = "read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write,lfs-read,lfs-write,releases-read,releases-write,attachments-read,attachments-write"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_head_sha(repo_root: pathlib.Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def write_private(path: pathlib.Path, content: bytes | str, mode: int = 0o600) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8") if isinstance(content, str) else content
    path.write_bytes(data)
    path.chmod(mode)
    return path


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_req(
    url: str,
    method: str = "GET",
    token: str | None = None,
    body: bytes | None = None,
    content_type: str | None = None,
) -> tuple[int, bytes]:
    parsed = urllib.parse.urlsplit(url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=30)
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if content_type:
        headers["Content-Type"] = content_type
    target = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    try:
        conn.request(method, target, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def parse_metric(text: str, selector: str) -> int | None:
    prefix = selector + " "
    for line in text.splitlines():
        if line.startswith(prefix):
            val = line[len(prefix) :].strip()
            try:
                return int(val)
            except ValueError:
                return None
    return None


class StepLogger:
    def __init__(self, sha: str, fg_digest: str) -> None:
        self.sha = sha
        self.fg_digest = fg_digest
        self.records: list[dict[str, Any]] = []

    def record(
        self,
        *,
        object_format: str,
        step_input: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        self.records.append(
            {
                "sha": self.sha,
                "fg_digest": self.fg_digest,
                "object_format": object_format,
                "input": step_input,
                "expected": expected,
                "actual": actual,
                "exit_code": exit_code,
                "elapsed_ms": elapsed_ms,
            }
        )


def run_cmd(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: pathlib.Path | None = None,
    timeout: int = 450,
) -> tuple[int, str, str, int]:
    t0 = time.monotonic()
    p = subprocess.run(
        argv,
        env=env,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return p.returncode, p.stdout, p.stderr, elapsed_ms


def init_node_with_payloads(
    *,
    fg_bin: pathlib.Path,
    git_bin: pathlib.Path,
    work: pathlib.Path,
    tenant: str,
    repo: str,
    obj_format: str,
    route: str,
    lfs_payload: bytes,
    release_asset: bytes,
    attachment_payload: bytes,
) -> dict[str, Any]:
    """Create a real repository with commit, Git tag, LFS object, release asset, and issue attachment."""
    root = work / f"storage-{obj_format}"
    lfs_root = work / f"lfs-{obj_format}"
    root.mkdir(parents=True, exist_ok=True)
    root.chmod(0o700)
    lfs_root.mkdir(parents=True, exist_ok=True)
    lfs_root.chmod(0o700)

    rc, out, err, _ = run_cmd(
        [
            str(fg_bin),
            "init",
            str(root),
            tenant,
            repo,
            obj_format,
        ]
    )
    assert rc == 0, f"fg init failed: {out}\n{err}"
    rc_inv, out_inv, err_inv, _ = run_cmd(
        [
            str(fg_bin),
            "backup",
            "inventory",
            str(root),
            tenant,
            repo,
            "--trusted-local",
            "--object-format",
            obj_format,
        ]
    )
    assert rc_inv == 0, f"fg backup inventory after init failed: {out_inv}\n{err_inv}"
    init_doc = json.loads(out_inv.strip().splitlines()[-1])
    incarnation = init_doc["incarnation_id"]

    cred_path = write_private(
        work / f"creds-{obj_format}.table",
        (
            f"frankengit-http-credentials-v1 {tenant} {repo} {incarnation}\n"
            f"{sha256_bytes(OPERATOR_TOKEN.encode())} {PRINCIPAL} {FULL_SCOPES}\n"
        ),
    )

    # Start temporary fg serve-http to push a real commit + tag + upload LFS object.
    port = free_port()
    stop_file = work / f"seed-stop-{obj_format}"
    srv = subprocess.Popen(
        [
            str(fg_bin),
            "serve-http",
            str(root),
            tenant,
            repo,
            f"127.0.0.1:{port}",
            "--trusted-local",
            "--credentials-file",
            str(cred_path),
            "--lfs-root",
            str(lfs_root),
            "--allow-receive",
            "--allow-source",
            "--allow-issues",
            "--continuous",
            "--stop-file",
            str(stop_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert srv.stdout is not None
        ready_line = srv.stdout.readline().strip()
        if not ready_line:
            err_text = srv.stderr.read() if srv.stderr else ""
            raise RuntimeError(f"seed serve-http exited early: stderr={err_text!r}")
        ready = json.loads(ready_line)
        assert ready["type"] == "smart_http_listening", ready
        repo_url = ready["url"]

        # 1. Upload LFS payload via real LFS batch + PUT API.
        lfs_oid = sha256_bytes(lfs_payload)
        lfs_size = len(lfs_payload)
        st, batch_raw = http_req(
            f"{repo_url}/info/lfs/objects/batch",
            method="POST",
            token=OPERATOR_TOKEN,
            body=json.dumps(
                {
                    "operation": "upload",
                    "transfers": ["basic"],
                    "objects": [{"oid": lfs_oid, "size": lfs_size}],
                }
            ).encode("utf-8"),
            content_type="application/vnd.git-lfs+json",
        )
        assert st == 200, f"LFS upload batch failed: {st} {batch_raw!r}"
        upload_href = json.loads(batch_raw)["objects"][0]["actions"]["upload"]["href"]
        st_put, put_raw = http_req(
            upload_href,
            method="PUT",
            token=OPERATOR_TOKEN,
            body=lfs_payload,
            content_type="application/octet-stream",
        )
        assert st_put in (200, 201), f"LFS PUT failed: {st_put} {put_raw!r}"

        # 2. Push a real commit referencing the LFS pointer + README + tag refs/tags/v1.0.
        src = work / f"src-{obj_format}"
        src.mkdir(parents=True, exist_ok=True)
        git_env = os.environ.copy()
        git_env["GIT_TERMINAL_PROMPT"] = "0"
        git_env["GIT_AUTHOR_NAME"] = "Backup Drill"
        git_env["GIT_AUTHOR_EMAIL"] = "drill@localhost.invalid"
        git_env["GIT_COMMITTER_NAME"] = "Backup Drill"
        git_env["GIT_COMMITTER_EMAIL"] = "drill@localhost.invalid"
        assert run_cmd([str(git_bin), "init", f"--object-format={obj_format}", "-b", "main", str(src)], env=git_env)[0] == 0
        readme_bytes = f"hello frankengit backup {obj_format}\n".encode("utf-8")
        (src / "README.md").write_bytes(readme_bytes)
        pointer_text = (
            "version https://git-lfs.github.com/spec/v1\n"
            f"oid sha256:{lfs_oid}\n"
            f"size {lfs_size}\n"
        )
        (src / "model.bin.lfs").write_text(pointer_text, encoding="utf-8")
        assert run_cmd([str(git_bin), "-C", str(src), "add", "README.md", "model.bin.lfs"], env=git_env)[0] == 0
        assert run_cmd([str(git_bin), "-C", str(src), "commit", "-m", f"seed {obj_format}"], env=git_env)[0] == 0
        assert run_cmd([str(git_bin), "-C", str(src), "tag", "v1.0"], env=git_env)[0] == 0
        rc_p, out_p, err_p, _ = run_cmd(
            [
                str(git_bin),
                "-C",
                str(src),
                "-c",
                f"http.extraHeader=Authorization: Bearer {OPERATOR_TOKEN}",
                "push",
                repo_url,
                "refs/heads/main:refs/heads/main",
                "refs/tags/v1.0:refs/tags/v1.0",
            ],
            env=git_env,
        )
        assert rc_p == 0, f"git push failed: {out_p}\n{err_p}"
    finally:
        stop_file.write_text("stop\n", encoding="utf-8")
        srv.wait(timeout=20)
        assert srv.returncode == 0

    # 3. Open issue #1, create release #1 + attach release asset, create issue attachment #1.
    rc, out, err, _ = run_cmd(
        [
            str(fg_bin),
            "issue",
            "open",
            str(root),
            tenant,
            repo,
            "1",
            "--trusted-local",
            "--principal",
            PRINCIPAL,
            "--idempotency-key",
            f"open-issue-1-{obj_format}",
            "--expected-version",
            "0",
            "--title",
            "Backup drill issue",
            "--body",
            "Body with attachment",
            "--object-format",
            obj_format,
        ]
    )
    assert rc == 0, f"issue open failed: {out}\n{err}"

    rc, out, err, _ = run_cmd(
        [
            str(fg_bin),
            "release",
            "create",
            str(root),
            tenant,
            repo,
            "--trusted-local",
            "--principal",
            PRINCIPAL,
            "--idempotency-key",
            f"rel-create-1-{obj_format}",
            "--number",
            "1",
            "--tag",
            "refs/tags/v1.0",
            "--name",
            "v1.0",
            "--body",
            "First release",
            "--object-format",
            obj_format,
        ]
    )
    assert rc == 0, f"release create failed: {out}\n{err}"

    asset_file = write_private(work / f"release-asset-{obj_format}.bin", release_asset)
    rc, out, err, _ = run_cmd(
        [
            str(fg_bin),
            "release",
            "attach-asset",
            str(root),
            tenant,
            repo,
            "--trusted-local",
            "--principal",
            PRINCIPAL,
            "--idempotency-key",
            f"rel-asset-1-{obj_format}",
            "--number",
            "1",
            "--expected-version",
            "1",
            "--name",
            "app.tar.gz",
            "--file",
            str(asset_file),
            "--media-type",
            "application/gzip",
            "--object-format",
            obj_format,
        ]
    )
    assert rc == 0, f"release attach-asset failed: {out}\n{err}"

    att_file = write_private(work / f"attachment-{obj_format}.bin", attachment_payload)
    rc, out, err, _ = run_cmd(
        [
            str(fg_bin),
            "attachment",
            "create",
            str(root),
            tenant,
            repo,
            "--trusted-local",
            "--principal",
            PRINCIPAL,
            "--idempotency-key",
            f"att-create-1-{obj_format}",
            "--number",
            "1",
            "--target",
            "issue:1",
            "--filename",
            "diag.log",
            "--file",
            str(att_file),
            "--media-type",
            "text/plain",
            "--object-format",
            obj_format,
        ]
    )
    assert rc == 0, f"attachment create failed: {out}\n{err}"

    return {
        "route": route,
        "root": root,
        "lfs_root": lfs_root,
        "tenant": tenant,
        "repo": repo,
        "incarnation": incarnation,
        "creds": cred_path,
        "format": obj_format,
        "lfs_oid": lfs_oid,
        "lfs_size": lfs_size,
        "lfs_payload": lfs_payload,
        "release_asset": release_asset,
        "attachment_payload": attachment_payload,
        "readme_bytes": readme_bytes,
    }


def pinned_toolchain(repo_root: pathlib.Path) -> str:
    text = (repo_root / "rust-toolchain.toml").read_text(encoding="utf-8")
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("channel"):
            _, rhs = s.split("=", 1)
            return rhs.strip().strip('"').strip("'")
    raise RuntimeError("cannot read channel from rust-toolchain.toml")


def build_installation_dir(
    *,
    fg_bin: pathlib.Path,
    repo_root: pathlib.Path,
    etc_dir: pathlib.Path,
    data_dir: pathlib.Path,
    backup_dir: pathlib.Path,
    repos: list[dict[str, Any]],
) -> tuple[pathlib.Path, pathlib.Path]:
    """Create a complete /etc/frankengit config tree with signed manifest for fg doctor --installation."""
    etc_dir.mkdir(parents=True, exist_ok=True)
    etc_dir.chmod(0o700)
    data_dir.mkdir(parents=True, exist_ok=True)
    data_dir.chmod(0o700)
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.chmod(0o700)

    release_dir = etc_dir / "release"
    release_dir.mkdir(parents=True, exist_ok=True)
    key_file = write_private(
        release_dir / "test.key",
        f"FGIT_RELEASE_KEY_V1\npurpose=package-release\nepoch=1\nroot-secret={'42' * 32}\n",
    )
    manifest_file = release_dir / "manifest.signed"
    pubkey_file = release_dir / "release-key.pub"
    rc, out, err, _ = run_cmd(
        [
            str(fg_bin),
            "release",
            "rc-manifest",
            "sign",
            "--key-file",
            str(key_file),
            "--source-commit",
            "a" * 40,
            "--target",
            "x86_64-unknown-linux-gnu",
            "--toolchain",
            pinned_toolchain(repo_root),
            "--output",
            str(manifest_file),
            "--pubkey-output",
            str(pubkey_file),
            "--asset",
            f"fg={fg_bin}",
        ]
    )
    assert rc == 0, f"rc-manifest sign failed: {out}\n{err}"

    catalog_lines = ["frankengit-http-repositories-v1"]
    for r in repos:
        lfs_col = str(r["lfs_root"]) if r.get("lfs_root") else "-"
        catalog_lines.append(
            f"{r['route']} {r['root']} {r['tenant']} {r['repo']} {r['incarnation']} {r['creds']} receive,issues,source {lfs_col}"
        )
    catalog_file = write_private(etc_dir / "repositories.table", "\n".join(catalog_lines) + "\n")
    receipt_file = backup_dir / "latest-receipt.json"
    env_file = write_private(
        etc_dir / "frankengit.env",
        (
            "FG_LISTEN_ADDRESS=127.0.0.1:8080\n"
            f"FG_REPOSITORIES_FILE={catalog_file}\n"
            f"FG_BACKUP_DIR={backup_dir}\n"
            f"FG_BACKUP_RECEIPT_FILE={receipt_file}\n"
            f"FG_CONFIG_DIR={etc_dir}\n"
        ),
    )
    write_private(
        etc_dir / "installation.conf",
        (
            f"data_dir = {data_dir}\n"
            f"catalog_file = {catalog_file}\n"
            f"env_file = {env_file}\n"
            "listen_address = 127.0.0.1:8080\n"
            f"backup_receipt_file = {receipt_file}\n"
            "max_backup_age_secs = 90000\n"
            "min_free_bytes = 1024\n"
            f"binary_path = {fg_bin}\n"
            f"artifact_manifest_file = {manifest_file}\n"
            f"artifact_manifest_pubkey = {pubkey_file}\n"
        ),
    )
    return catalog_file, receipt_file


def scrape_metrics(
    *,
    fg_bin: pathlib.Path,
    repo_info: dict[str, Any],
    receipt_file: pathlib.Path,
    work: pathlib.Path,
    label: str,
) -> str:
    port = free_port()
    stop_file = work / f"metrics-stop-{label}"
    srv = subprocess.Popen(
        [
            str(fg_bin),
            "serve-http",
            str(repo_info["root"]),
            repo_info["tenant"],
            repo_info["repo"],
            f"127.0.0.1:{port}",
            "--trusted-local",
            "--credentials-file",
            str(repo_info["creds"]),
            "--metrics-address",
            "127.0.0.1:0",
            "--backup-receipt-file",
            str(receipt_file),
            "--continuous",
            "--stop-file",
            str(stop_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert srv.stdout is not None
        ready_line = srv.stdout.readline().strip()
        if not ready_line:
            err_text = srv.stderr.read() if srv.stderr else ""
            raise RuntimeError(f"seed serve-http exited early: stderr={err_text!r}")
        ready = json.loads(ready_line)
        metrics_url = ready.get("metrics_url")
        if not (isinstance(metrics_url, str) and metrics_url):
            assert srv.stderr is not None
            import select

            ev_deadline = time.monotonic() + 10.0
            while time.monotonic() < ev_deadline:
                rlist, _, _ = select.select([srv.stderr], [], [], 0.2)
                if not rlist:
                    if srv.poll() is not None:
                        break
                    continue
                ev_line = srv.stderr.readline()
                if not ev_line:
                    break
                ev_line = ev_line.strip()
                if not ev_line.startswith("{"):
                    continue
                try:
                    ev = json.loads(ev_line)
                except json.JSONDecodeError:
                    continue
                if ev.get("type") == "smart_http_metrics_listening" and isinstance(
                    ev.get("url"), str
                ):
                    metrics_url = ev["url"]
                    break
        assert isinstance(metrics_url, str) and metrics_url, ready
        deadline = time.monotonic() + 8.0
        body = ""
        while time.monotonic() < deadline:
            st, raw = http_req(metrics_url)
            body = raw.decode("utf-8", errors="replace")
            if st == 200 and (parse_metric(body, "frankengit_metrics_samples_total") or 0) >= 1:
                return body
            time.sleep(0.05)
        raise AssertionError(f"metrics sampler did not complete in time: {body}")
    finally:
        stop_file.write_text("stop\n", encoding="utf-8")
        srv.wait(timeout=20)


def in_catalog(path: pathlib.Path) -> str:
    """A path as the catalog writes it: in quotes only when it has a blank."""
    return f'"{path}"' if " " in str(path) else str(path)


class Machine:
    """One installation below a folder of its own. It can be lost and restored from its backup at the same paths."""

    def __init__(self, fg: pathlib.Path, git: pathlib.Path, script: pathlib.Path, work: pathlib.Path, name: str) -> None:
        self.fg, self.git, self.script, self.name, self.work = fg, git, script, name, work
        self.base = work / f"machine-{name}"
        self.backups = work / f"backups-{name}"
        self.config = self.base / "etc/frankengit"
        self.catalog = self.config / "repositories.table"
        self.flags = ""
        self.losses = 0
        self.rows: list[dict[str, Any]] = []
        self.env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(work)}
        self.config.mkdir(parents=True)

    def call(self, *words: Any) -> str:
        rc, out, err, _ = run_cmd([str(w) for w in words], env=self.env)
        assert rc == 0, f"{self.name}: {[str(w) for w in words[:4]]}: exit {rc}: {out}\n{err}"
        return out

    def repository(self, number: int, obj_format: str, credentials: pathlib.Path, named: pathlib.Path | None = None) -> None:
        """Creates a repository with one commit. The catalog calls its credentials `named`, when that is another path."""
        tenant, repo = TENANT_SHA1, f"{number:032x}"
        source, store = self.work / f"source-{self.name}-{number}", self.base / f"srv/store{number}"
        text = f"{self.name} {obj_format} {number}\n"
        self.call(self.git, "init", "-q", "-b", "main", f"--object-format={obj_format}", source)
        (source / "file").write_text(text, encoding="utf-8")
        self.call(self.git, "-C", source, "add", "file")
        self.call(self.git, "-C", source, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "one")
        store.parent.mkdir(parents=True, exist_ok=True)
        self.call(self.fg, "init", store, tenant, repo, obj_format)
        self.call(self.fg, "import", store, tenant, repo, PRINCIPAL, "seed", source)
        found = json.loads(self.call(self.fg, "doctor", store, tenant, repo, "--json"))
        incarnation = found["repository_incarnation"]
        digest = sha256_bytes(OPERATOR_TOKEN.encode())
        write_private(credentials, f"frankengit-http-credentials-v1 {tenant} {repo} {incarnation}\n{digest} {PRINCIPAL} read\n")
        self.rows.append(
            {
                "route": f"/drill/{self.name}-{number}.git",
                "line": f"{in_catalog(store)} {tenant} {repo} {incarnation} {in_catalog(named or credentials)} source -",
                "store": store,
                "text": text,
            }
        )

    def configure(self) -> None:
        lines = [f"{row['route']} {row['line']}" for row in self.rows]
        write_private(self.catalog, "\n".join(["frankengit-http-repositories-v1", *lines]) + "\n")

    def back_up(self, *, trace: pathlib.Path | None = None) -> tuple[int, dict[str, Any], str, int]:
        env = {
            **self.env,
            "FG_BIN": str(self.fg),
            "FG_CONFIG_DIR": str(self.config),
            "FG_REPOSITORIES_FILE": str(self.catalog),
            "FG_BACKUP_DIR": str(self.backups),
            "FG_ALLOW_FLAGS": self.flags,
        }
        words = [str(self.script)]
        if trace:
            words = ["strace", "-f", "-y", "-o", str(trace), "-e", "trace=fsync,fdatasync,rename,renameat,renameat2", *words]
        rc, _, err, ms = run_cmd(words, env=env)
        receipt = self.backups / "latest-receipt.json"
        assert receipt.is_file(), f"{self.name}: no receipt (exit {rc}): {err}"
        return rc, json.loads(receipt.read_text(encoding="utf-8")), err, ms

    def files(self) -> dict[pathlib.Path, tuple[str, bytes]]:
        """What the installation consists of, apart from its repositories: links, and files with their modes."""
        found: dict[pathlib.Path, tuple[str, bytes]] = {}
        for path in sorted(self.base.rglob("*")):
            if any(path.is_relative_to(row["store"]) for row in self.rows):
                continue
            if path.is_symlink():
                found[path] = ("link", os.readlink(path).encode())
            elif path.is_file():
                found[path] = (oct(path.stat().st_mode & 0o777), path.read_bytes())
        return found

    def lose(self) -> None:
        """Moves the whole installation away. Only the backups are left."""
        self.losses += 1
        self.base.rename(self.work / f"lost-{self.name}-{self.losses}")

    def restore(self, receipt: dict[str, Any]) -> None:
        """The steps of "Destroy-and-Restore Procedure" in docs/INSTALL_SINGLE_NODE.md, with the paths of the receipt."""
        if "files_archive" in receipt:
            assert sha256_file(pathlib.Path(receipt["files_archive"])) == receipt["files_sha256"]
            self.call("tar", "-xzpf", receipt["files_archive"], "-C", "/")
        assert sha256_file(pathlib.Path(receipt["metadata_archive"])) == receipt["metadata_sha256"]
        self.config.parent.mkdir(parents=True, exist_ok=True)
        self.call("tar", "-xzpf", receipt["metadata_archive"], "-C", self.config.parent)
        for instance, entry in enumerate(receipt["repositories"], start=2):
            store = next(row["store"] for row in self.rows if row["route"] == entry["route"])
            store.parent.mkdir(parents=True, exist_ok=True)
            self.call(
                self.fg, "backup", "restore", entry["archive_path"], store, "--trusted-local",
                "--expected-sha256", entry["archive_sha256"], "--destination-instance", instance,
            )

    def serve_and_clone(self) -> None:
        """Starts a server with the catalog as it is now, and reads every repository with the token from before."""
        port = free_port()
        stop, clones = self.work / f"stop-{self.name}", self.work / f"clones-{self.name}"
        server = subprocess.Popen(
            [
                str(self.fg), "serve-http", f"127.0.0.1:{port}", "--trusted-local",
                "--repositories-file", str(self.catalog), "--continuous", "--stop-file", str(stop),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self.env,
        )
        try:
            assert server.stdout is not None and server.stderr is not None
            ready = server.stdout.readline()
            assert "smart_http_listening" in ready, f"{self.name}: no server: {ready!r} {server.stderr.read()}"
            for number, row in enumerate(self.rows, start=1):
                url, clone = f"http://127.0.0.1:{port}{row['route']}", clones / str(number)
                header = f"http.extraHeader=Authorization: Bearer {OPERATOR_TOKEN}"
                self.call(self.git, "-c", header, "clone", "-q", url, clone)
                assert (clone / "file").read_text(encoding="utf-8") == row["text"], row["route"]
                refused, _ = http_req(f"{url}/info/refs?service=git-upload-pack", token="b" * 64)
                assert refused == 401, f"{self.name}: a token that nobody has gets {refused}"
        finally:
            stop.write_text("stop\n", encoding="utf-8")
            server.communicate(timeout=30)
        assert server.returncode == 0, f"{self.name}: server exit {server.returncode}"


def files_not_synced(trace: str, run_dir: pathlib.Path, receipt: pathlib.Path) -> list[str]:
    """Which files and folders of a run were not written to the disk before its receipt appeared?"""
    synced: set[str] = set()
    begun: dict[str, str] = {}
    for line in trace.splitlines():
        process = line.split(" ", 1)[0]
        if done := re.search(r"f(?:data)?sync\(\d+<(.+?)>\)\s+= 0", line):
            synced.add(done[1])
        elif start := re.search(r"f(?:data)?sync\(\d+<(.+?)> <unfinished", line):
            begun[process] = start[1]
        elif re.search(r"f(?:data)?sync resumed>\)\s+= 0", line):
            synced.add(begun.pop(process))
        elif "rename" in line and line.rstrip().endswith("= 0") and f'"{receipt}"' in line:
            wanted = [run_dir, run_dir.parent, receipt.parent, *run_dir.rglob("*")]
            return sorted(str(path) for path in wanted if str(path) not in synced)
    raise AssertionError("the trace does not show how the receipt was put in place")


def check_files_elsewhere(
    fg_bin: pathlib.Path, git_bin: pathlib.Path, script: pathlib.Path, work: pathlib.Path, logger: StepLogger, results: dict[str, Any]
) -> None:
    """Catalogs, credentials and secrets outside the configuration folder: is the backup enough for a new machine?"""

    def machine(name: str) -> Machine:
        return Machine(fg_bin, git_bin, script, work, name)

    inside = machine("inside")
    inside.repository(1, "sha1", inside.config / "credentials/a")

    outside = machine("outside")
    outside.repository(1, "sha1", outside.base / "srv/secrets/a")

    # Everything of `credentials` is behind two links. (The server refuses a table that is a link itself.)
    folder = machine("folder")
    folder.repository(1, "sha256", folder.base / "vault/2026/a", folder.config / "credentials/a")
    (folder.base / "vault/current").symlink_to("2026")
    (folder.config / "credentials").symlink_to("../../vault/current")

    catalog = machine("catalog")
    catalog.catalog = catalog.base / "srv/tables/repositories.table"
    catalog.repository(1, "sha1", catalog.config / "credentials/a")
    catalog.repository(2, "sha256", catalog.base / "srv/the secrets/b")
    secret = write_private(catalog.base / "srv/proxy/secret", f"sha256:{'ab' * 32}\n")
    profile = write_private(
        catalog.base / "srv/proxy/profile",
        "frankengit-trusted-proxy-profile-v1\nmode=authenticated_proxy\nbind=10.0.0.10:8443\nallow_cidr=10.0.0.0/24\n"
        f"proxy_header=X-FrankenGit-Proxy-Auth\nproxy_secret_file={secret}\nforwarded_headers=proto_and_host\n",
    )
    catalog.flags = f"--allow-source --trusted-proxy-profile {profile}"

    # The whole configuration folder is a link, as with configuration management that switches between versions.
    linked = machine("linked")
    linked.repository(1, "sha256", linked.config / "credentials/a")
    linked.config.rename(linked.base / "etc/frankengit-7")
    linked.config.symlink_to("frankengit-7")

    for case, second_archive in ((inside, False), (outside, True), (folder, True), (catalog, True), (linked, False)):
        case.configure()
        rc, receipt, err, ms = case.back_up()
        covered = receipt["single_repo_backup_exclusions_covered"]
        assert rc == 0 and receipt["complete"] is True and receipt["omitted"] == [], f"{case.name}: exit {rc}: {receipt['omitted']} {err}"
        assert {"credential_tables", "http_catalog", "installation_config"} <= set(covered), covered
        assert ("trusted_proxy" in covered) == (case is catalog), covered
        assert ("files_archive" in receipt) == second_archive, sorted(receipt)

        before = case.files()
        case.lose()
        case.restore(receipt)
        after = case.files()
        if case is linked:
            # The folder comes back under its configured name; the name behind the link is not needed any more.
            assert before.pop(case.config) == ("link", b"frankengit-7")
            before = {case.config / path.relative_to(case.base / "etc/frankengit-7"): what for path, what in before.items()}
        assert after == before, f"{case.name}: {sorted(str(path) for path, _ in set(before.items()) ^ set(after.items()))}"
        case.serve_and_clone()
        logger.record(
            object_format="+".join(row["text"].split()[1] for row in case.rows),
            step_input=f"files_{case.name}_backup_loss_restore_serve",
            expected="exit=0,complete=true,same files and modes,old token accepted,other token refused",
            actual=f"rc={rc},complete={receipt['complete']},files={len(after)},repositories={len(case.rows)},second_archive={second_archive}",
            exit_code=rc,
            elapsed_ms=ms,
        )
    results["files_elsewhere_restored"] = True

    # The credentials of the restored machine are missing, or cannot be read: the backup must say so.
    table = outside.base / "srv/secrets/a"
    aside = table.with_name("moved")
    complete_at = outside.back_up()[1]["last_complete_created_at_unix"]
    for fault in ("missing", "unreadable", "none"):
        if fault == "missing":
            table.rename(aside)
        elif fault == "unreadable":
            table.chmod(0)
        rc, receipt, err, ms = outside.back_up()
        covered = receipt["single_repo_backup_exclusions_covered"]
        if fault == "none":
            assert rc == 0 and receipt["complete"] is True and "credential_tables" in covered, f"{receipt['omitted']} {err}"
        else:
            named = [entry["item"] for entry in receipt["omitted"] if str(table) in entry["reason"]]
            assert rc != 0 and receipt["complete"] is False, f"{fault}: exit {rc}, {receipt['omitted']}"
            assert "credential_tables" in named and "credential_tables" not in covered, f"{fault}: {receipt['omitted']} {covered}"
            assert receipt["last_complete_created_at_unix"] == complete_at, fault
            assert str(table) in err, f"{fault}: the journal does not name the file: {err}"
        logger.record(
            object_format="sha1",
            step_input=f"files_outside_credentials_fault_{fault}",
            expected="complete=true" if fault == "none" else "exit!=0,complete=false,credential_tables omitted and not covered",
            actual=f"rc={rc},complete={receipt['complete']},omitted={sorted({entry['item'] for entry in receipt['omitted']})}",
            exit_code=rc,
            elapsed_ms=ms,
        )
        if fault == "missing":
            aside.rename(table)
        elif fault == "unreadable":
            table.chmod(0o600)
    results["files_elsewhere_faults"] = True

    # A receipt must not outlive what it describes: every file of the run is on the disk before the receipt is.
    trace = work / "backup.strace"
    rc, receipt, err, ms = catalog.back_up(trace=trace)
    assert rc == 0, f"traced backup: exit {rc}: {err}"
    run_dir = pathlib.Path(receipt["metadata_archive"]).parent
    text = trace.read_text(encoding="utf-8", errors="replace")
    missing = files_not_synced(text, run_dir, catalog.backups / "latest-receipt.json")
    assert missing == [], f"not written to the disk before the receipt: {missing}"
    count = sum(1 for _ in run_dir.rglob("*"))
    assert count >= 4, f"only {count} files in {run_dir}"
    logger.record(
        object_format="sha1+sha256",
        step_input="files_synced_before_the_receipt",
        expected="every file and folder of the run synced before the receipt is renamed into place",
        actual=f"entries={count},not_synced={len(missing)}",
        exit_code=rc,
        elapsed_ms=ms,
    )
    results["files_synced_before_receipt"] = True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fg", required=True)
    ap.add_argument("--git-oracle", required=True)
    ap.add_argument("--repo-root", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--summary", required=True)
    ap.add_argument("--ndjson", required=True)
    ap.add_argument("--only-elsewhere", action="store_true", help="only the files outside the configuration folder; the suite refuses such a summary")
    args = ap.parse_args()

    fg_bin = pathlib.Path(args.fg).resolve()
    git_bin = pathlib.Path(args.git_oracle).resolve()
    repo_root = pathlib.Path(args.repo_root).resolve()
    work = pathlib.Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    work.chmod(0o700)

    # Install packaged script into a local bin copy (AC 1).
    installed_script = work / "bin" / "frankengit-backup.sh"
    installed_script.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(repo_root / "ops/packaging/single-node/frankengit-backup.sh", installed_script)
    installed_script.chmod(0o755)

    logger = StepLogger(sha=git_head_sha(repo_root), fg_digest=sha256_file(fg_bin))
    results: dict[str, Any] = {}

    check_files_elsewhere(fg_bin, git_bin, installed_script, work, logger, results)
    if args.only_elsewhere:
        return finish(args, logger, results)

    # -----------------------------------------------------------------------
    # AC 1: Full round-trip backup + restore + byte-for-byte comparison (SHA-1 & SHA-256)
    # -----------------------------------------------------------------------
    r_sha1 = init_node_with_payloads(
        fg_bin=fg_bin,
        git_bin=git_bin,
        work=work / "ac1-sha1",
        tenant=TENANT_SHA1,
        repo=REPO_SHA1,
        obj_format="sha1",
        route="/drill/sha1.git",
        lfs_payload=b"LFS-SHA1-PAYLOAD-" * 1024,
        release_asset=b"RELEASE-ASSET-SHA1-" * 512,
        attachment_payload=b"ISSUE-ATTACHMENT-SHA1-" * 256,
    )
    r_sha256 = init_node_with_payloads(
        fg_bin=fg_bin,
        git_bin=git_bin,
        work=work / "ac1-sha256",
        tenant=TENANT_SHA256,
        repo=REPO_SHA256,
        obj_format="sha256",
        route="/drill/sha256.git",
        lfs_payload=b"LFS-SHA256-PAYLOAD-" * 1024,
        release_asset=b"RELEASE-ASSET-SHA256-" * 512,
        attachment_payload=b"ISSUE-ATTACHMENT-SHA256-" * 256,
    )

    etc_dir = work / "etc-frankengit"
    data_dir = work / "ac1-sha1"
    backup_dir = work / "backups"
    catalog_file, receipt_file = build_installation_dir(
        fg_bin=fg_bin,
        repo_root=repo_root,
        etc_dir=etc_dir,
        data_dir=data_dir,
        backup_dir=backup_dir,
        repos=[r_sha1, r_sha256],
    )

    backup_env = os.environ.copy()
    backup_env.update(
        {
            "FG_BIN": str(fg_bin),
            "FG_CONFIG_DIR": str(etc_dir),
            "FG_REPOSITORIES_FILE": str(catalog_file),
            "FG_BACKUP_DIR": str(backup_dir),
            "FG_BACKUP_RECEIPT_FILE": str(receipt_file),
        }
    )

    rc, out, err, ms = run_cmd([str(installed_script)], env=backup_env)
    assert rc == 0, f"AC 1 backup failed (rc={rc}):\nstdout={out}\nstderr={err}"
    receipt1 = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert receipt1["schema_version"] == 2
    assert receipt1["complete"] is True
    assert receipt1["omitted"] == []
    assert receipt1["last_complete_created_at_unix"] == receipt1["created_at_unix"]
    assert receipt1["repositories_count"] == 2
    logger.record(
        object_format="sha1+sha256",
        step_input="packaged_backup_run_ac1",
        expected="complete=true,repositories=2",
        actual=f"complete={receipt1['complete']},repositories={receipt1['repositories_count']}",
        exit_code=rc,
        elapsed_ms=ms,
    )

    # Restore BOTH sha1 and sha256 into brand-new roots and verify every payload byte-for-byte!
    for idx, info in enumerate([r_sha1, r_sha256], start=1):
        entry = next(r for r in receipt1["repositories"] if r["route"] == info["route"])
        assert entry["object_format"] == info["format"]
        assert entry["lfs_configured"] is True
        assert entry["lfs_objects"] == 1
        assert entry["custody_payload_count"] == 2
        restored_root = work / f"restored-{info['format']}"
        rc_r, out_r, err_r, ms_r = run_cmd(
            [
                str(fg_bin),
                "backup",
                "restore",
                entry["archive_path"],
                str(restored_root),
                "--trusted-local",
                "--expected-sha256",
                entry["archive_sha256"],
                "--destination-instance",
                str(10 + idx),
                "--max-archive-bytes",
                str(entry["derived_limits"]["max_archive_bytes"]),
                "--max-blob-bytes",
                str(entry["derived_limits"]["max_blob_bytes"]),
                "--max-objects",
                str(entry["derived_limits"]["max_objects"]),
                "--lfs-archive",
                entry["lfs_archive_path"],
                "--expected-lfs-sha256",
                entry["lfs_archive_sha256"],
            ]
        )
        assert rc_r == 0, f"AC 1 restore failed ({info['format']}): {out_r}\n{err_r}"

        rc_c, out_c, err_c, ms_c = run_cmd(
            [
                str(fg_bin),
                "backup",
                "restore-custody",
                str(restored_root),
                entry["custody_dir"],
                info["tenant"],
                info["repo"],
                "--trusted-local",
                "--expected-manifest-sha256",
                entry["custody_manifest_sha256"],
                "--object-format",
                info["format"],
            ]
        )
        assert rc_c == 0, f"AC 1 restore-custody failed ({info['format']}): {out_c}\n{err_c}"

        # Byte-for-byte check of release asset and issue attachment via fg CLI downloads!
        dl_asset = work / f"dl-asset-{info['format']}.bin"
        dl_att = work / f"dl-att-{info['format']}.bin"
        assert (
            run_cmd(
                [
                    str(fg_bin),
                    "release",
                    "download-asset",
                    str(restored_root),
                    info["tenant"],
                    info["repo"],
                    "--trusted-local",
                    "--number",
                    "1",
                    "--name",
                    "app.tar.gz",
                    "--out",
                    str(dl_asset),
                    "--object-format",
                    info["format"],
                ]
            )[0]
            == 0
        )
        assert dl_asset.read_bytes() == info["release_asset"]

        assert (
            run_cmd(
                [
                    str(fg_bin),
                    "attachment",
                    "download",
                    str(restored_root),
                    info["tenant"],
                    info["repo"],
                    "--trusted-local",
                    "--number",
                    "1",
                    "--out",
                    str(dl_att),
                    "--object-format",
                    info["format"],
                ]
            )[0]
            == 0
        )
        assert dl_att.read_bytes() == info["attachment_payload"]

        # Byte-for-byte check of Git clone + LFS download from restored root!
        port = free_port()
        stop_v = work / f"verify-stop-{info['format']}"
        srv_v = subprocess.Popen(
            [
                str(fg_bin),
                "serve-http",
                str(restored_root),
                info["tenant"],
                info["repo"],
                f"127.0.0.1:{port}",
                "--trusted-local",
                "--credentials-file",
                str(info["creds"]),
                "--lfs-root",
                str(restored_root / "lfs"),
                "--allow-source",
                "--continuous",
                "--stop-file",
                str(stop_v),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert srv_v.stdout is not None
            ready_v = json.loads(srv_v.stdout.readline().strip())
            v_url = ready_v["url"]
            clone_dir = work / f"clone-{info['format']}"
            git_env = os.environ.copy()
            git_env["GIT_TERMINAL_PROMPT"] = "0"
            rc_cl, out_cl, err_cl, _ = run_cmd(
                [
                    str(git_bin),
                    "-c",
                    f"http.extraHeader=Authorization: Bearer {OPERATOR_TOKEN}",
                    "clone",
                    v_url,
                    str(clone_dir),
                ],
                env=git_env,
            )
            assert rc_cl == 0, f"clone restored failed: {out_cl}\n{err_cl}"
            assert (clone_dir / "README.md").read_bytes() == info["readme_bytes"]

            st_b, raw_b = http_req(
                f"{v_url}/info/lfs/objects/batch",
                method="POST",
                token=OPERATOR_TOKEN,
                body=json.dumps(
                    {
                        "operation": "download",
                        "transfers": ["basic"],
                        "objects": [{"oid": info["lfs_oid"], "size": info["lfs_size"]}],
                    }
                ).encode("utf-8"),
                content_type="application/vnd.git-lfs+json",
            )
            assert st_b == 200, f"restored LFS download batch failed: {st_b} {raw_b!r}"
            dl_href = json.loads(raw_b)["objects"][0]["actions"]["download"]["href"]
            st_g, got_lfs = http_req(dl_href, method="GET", token=OPERATOR_TOKEN)
            assert st_g == 200 and got_lfs == info["lfs_payload"]
        finally:
            stop_v.write_text("stop\n", encoding="utf-8")
            srv_v.wait(timeout=20)

        logger.record(
            object_format=info["format"],
            step_input="ac1_restore_byte_for_byte",
            expected="git+lfs+release_asset+attachment exact byte match",
            actual="exact byte match",
            exit_code=0,
            elapsed_ms=ms_r + ms_c,
        )
    results["ac1_dual_hash_roundtrip"] = True

    # -----------------------------------------------------------------------
    # AC 2: Three custody faults (unreadable dir, deleted payload, changed payload)
    #       + untouched permitted twin; newest complete backup metric must NOT advance!
    # -----------------------------------------------------------------------
    prev_complete_ts = receipt1["last_complete_created_at_unix"]
    # Backdate receipt1's complete timestamp by 5000s so we can observe non-advance cleanly.
    backdated = dict(receipt1)
    backdated["created_at_unix"] = prev_complete_ts - 5000
    backdated["last_complete_created_at_unix"] = prev_complete_ts - 5000
    write_private(receipt_file, json.dumps(backdated) + "\n")
    expected_stuck_ts = backdated["last_complete_created_at_unix"]

    custody_root = r_sha1["root"] / "forge-custody"
    custody_files = sorted(p for p in custody_root.rglob("*") if p.is_file())
    assert len(custody_files) >= 2, f"expected >=2 custody payload files, got {custody_files}"
    target_payload = custody_files[0]
    original_payload_bytes = target_payload.read_bytes()

    # Fault 2a: custody folder unreadable
    custody_root.chmod(0o000)
    try:
        rc_2a, _, err_2a, ms_2a = run_cmd([str(installed_script)], env=backup_env)
    finally:
        custody_root.chmod(0o700)
    assert rc_2a != 0, "AC 2a unreadable forge-custody must exit non-zero"
    rec_2a = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert rec_2a["complete"] is False
    assert rec_2a["last_complete_created_at_unix"] == expected_stuck_ts
    assert any("forge-custody" in json.dumps(o) for o in rec_2a["omitted"]), rec_2a["omitted"]
    metrics_2a = scrape_metrics(fg_bin=fg_bin, repo_info=r_sha1, receipt_file=receipt_file, work=work, label="ac2a")
    assert parse_metric(metrics_2a, "frankengit_backup_complete") == 0
    assert (parse_metric(metrics_2a, "frankengit_backup_latest_complete_age_seconds") or 0) >= 4900
    logger.record(
        object_format="sha1",
        step_input="ac2a_unreadable_custody_folder",
        expected="exit!=0,complete=false,complete_age>=4900",
        actual=f"rc={rc_2a},complete={rec_2a['complete']}",
        exit_code=rc_2a,
        elapsed_ms=ms_2a,
    )

    # Fault 2b: one custody payload deleted
    target_payload.unlink()
    try:
        rc_2b, _, err_2b, ms_2b = run_cmd([str(installed_script)], env=backup_env)
    finally:
        write_private(target_payload, original_payload_bytes, mode=0o600)
    assert rc_2b != 0, "AC 2b deleted payload must exit non-zero"
    rec_2b = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert rec_2b["complete"] is False
    assert rec_2b["last_complete_created_at_unix"] == expected_stuck_ts
    assert len(rec_2b["omitted"]) >= 1
    logger.record(
        object_format="sha1",
        step_input="ac2b_deleted_custody_payload",
        expected="exit!=0,complete=false,last_complete_unchanged",
        actual=f"rc={rc_2b},complete={rec_2b['complete']}",
        exit_code=rc_2b,
        elapsed_ms=ms_2b,
    )

    # Fault 2c: one custody payload changed by 1 byte
    tampered = bytearray(original_payload_bytes)
    tampered[-1] ^= 0x01
    write_private(target_payload, bytes(tampered), mode=0o600)
    try:
        rc_2c, _, err_2c, ms_2c = run_cmd([str(installed_script)], env=backup_env)
    finally:
        write_private(target_payload, original_payload_bytes, mode=0o600)
    assert rc_2c != 0, "AC 2c tampered payload must exit non-zero"
    rec_2c = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert rec_2c["complete"] is False
    assert rec_2c["last_complete_created_at_unix"] == expected_stuck_ts
    assert len(rec_2c["omitted"]) >= 1
    logger.record(
        object_format="sha1",
        step_input="ac2c_modified_custody_payload",
        expected="exit!=0,complete=false,last_complete_unchanged",
        actual=f"rc={rc_2c},complete={rec_2c['complete']}",
        exit_code=rc_2c,
        elapsed_ms=ms_2c,
    )

    # Permitted untouched twin: passes and advances newest complete timestamp & metric!
    rc_2d, _, err_2d, ms_2d = run_cmd([str(installed_script)], env=backup_env)
    assert rc_2d == 0, f"AC 2 untouched twin must pass: {err_2d}"
    rec_2d = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert rec_2d["complete"] is True
    assert rec_2d["last_complete_created_at_unix"] > expected_stuck_ts
    metrics_2d = scrape_metrics(fg_bin=fg_bin, repo_info=r_sha1, receipt_file=receipt_file, work=work, label="ac2d")
    assert parse_metric(metrics_2d, "frankengit_backup_complete") == 1
    assert (parse_metric(metrics_2d, "frankengit_backup_latest_complete_age_seconds") or 999999) < 300
    logger.record(
        object_format="sha1",
        step_input="ac2d_untouched_permitted_twin",
        expected="exit=0,complete=true,complete_age<300",
        actual=f"rc={rc_2d},complete={rec_2d['complete']}",
        exit_code=rc_2d,
        elapsed_ms=ms_2d,
    )
    results["ac2_custody_faults_and_twin"] = True

    # -----------------------------------------------------------------------
    # AC 4: Old v1 receipt without `complete` -> "completeness unknown", never complete
    # -----------------------------------------------------------------------
    saved_v2_receipt = receipt_file.read_text(encoding="utf-8")
    v1_receipt = json.dumps(
        {
            "type": "single_node_backup_receipt",
            "schema_version": 1,
            "created_at_unix": int(time.time()) - 30,
            "repositories": 1,
        }
    ) + "\n"
    write_private(receipt_file, v1_receipt)
    rc_doc_v1, out_doc_v1, _, ms_v1 = run_cmd(
        [str(fg_bin), "doctor", "--installation", str(etc_dir), "--json"]
    )
    assert rc_doc_v1 != 0, "v1 receipt must not pass doctor as complete"
    doc_v1 = json.loads(out_doc_v1)
    chk_v1 = next(c for c in doc_v1["checks"] if c["id"] == "latest_backup_receipt_age")
    assert chk_v1["status"] == "fail"
    assert "completeness unknown" in chk_v1["detail"].lower(), chk_v1
    metrics_v1 = scrape_metrics(fg_bin=fg_bin, repo_info=r_sha1, receipt_file=receipt_file, work=work, label="ac4")
    assert parse_metric(metrics_v1, "frankengit_backup_complete") == 0
    assert parse_metric(metrics_v1, 'frankengit_backup_completeness_state{state="unknown"}') == 1
    assert parse_metric(metrics_v1, "frankengit_backup_complete_present") == 0
    write_private(receipt_file, saved_v2_receipt)
    logger.record(
        object_format="sha1",
        step_input="ac4_legacy_v1_receipt",
        expected="completeness unknown,complete=0,complete_present=0",
        actual=f"refusal={chk_v1['refusal_cause']}",
        exit_code=rc_doc_v1,
        elapsed_ms=ms_v1,
    )
    results["ac4_legacy_v1_unknown"] = True

    # -----------------------------------------------------------------------
    # AC 7: Post-write archive damage caught by next rotation; doctor & /metrics
    #       name the repository; low scratch space skips without failing backup.
    # -----------------------------------------------------------------------
    rec_before_dmg = json.loads(receipt_file.read_text(encoding="utf-8"))
    # Damage BOTH repositories' latest retained archives so whichever the rotation picks next is damaged!
    # Specifically damage the one NOT tested in rec_before_dmg so rotation selects it immediately.
    last_tested_route = rec_before_dmg.get("restore_drill", {}).get("selected_route")
    target_entry = next(
        r for r in rec_before_dmg["repositories"] if r["route"] != last_tested_route
    )
    damaged_archive = pathlib.Path(target_entry["archive_path"])
    raw_arc = bytearray(damaged_archive.read_bytes())
    raw_arc[-17] ^= 0xFF
    damaged_archive.write_bytes(bytes(raw_arc))

    rc_rot, _, err_rot, ms_rot = run_cmd([str(installed_script)], env=backup_env)
    rec_after_dmg = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert rec_after_dmg["restore_drill"]["status"] == "failed", rec_after_dmg["restore_drill"]
    assert rec_after_dmg["restore_drill"]["selected_route"] == target_entry["route"]

    rc_doc_dmg, out_doc_dmg, _, _ = run_cmd(
        [str(fg_bin), "doctor", "--installation", str(etc_dir), "--json"]
    )
    assert rc_doc_dmg != 0
    doc_dmg = json.loads(out_doc_dmg)
    chk_dmg = next(c for c in doc_dmg["checks"] if c["id"] == "latest_backup_receipt_age")
    assert chk_dmg["status"] == "fail"
    assert target_entry["route"] in chk_dmg["detail"], chk_dmg

    metrics_dmg = scrape_metrics(fg_bin=fg_bin, repo_info=r_sha1, receipt_file=receipt_file, work=work, label="ac7dmg")
    assert parse_metric(metrics_dmg, "frankengit_backup_restore_drill_failed_repositories") == 1
    assert (
        parse_metric(
            metrics_dmg,
            f'frankengit_backup_restore_drill_repository_status{{route="{target_entry["route"]}",status="failed"}}',
        )
        == 1
    ), metrics_dmg
    logger.record(
        object_format="sha1+sha256",
        step_input="ac7_damaged_archive_detected_by_rotation",
        expected=f"drill=failed,doctor_and_metrics_name={target_entry['route']}",
        actual=f"drill={rec_after_dmg['restore_drill']['status']},route={target_entry['route']}",
        exit_code=rc_doc_dmg,
        elapsed_ms=ms_rot,
    )

    # Low scratch space skips drill cleanly without failing backup.
    low_space_env = dict(backup_env)
    low_space_env["FG_RESTORE_DRILL_MIN_FREE_BYTES"] = "999999999999999999"
    rc_skip, _, err_skip, ms_skip = run_cmd([str(installed_script)], env=low_space_env)
    assert rc_skip == 0, f"AC 7 low scratch space must not fail backup: {err_skip}"
    rec_skip = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert rec_skip["complete"] is True
    assert rec_skip["restore_drill"]["status"] == "skipped_scratch_space"
    logger.record(
        object_format="sha1+sha256",
        step_input="ac7_low_scratch_space_skip",
        expected="exit=0,complete=true,drill=skipped_scratch_space",
        actual=f"rc={rc_skip},drill={rec_skip['restore_drill']['status']}",
        exit_code=rc_skip,
        elapsed_ms=ms_skip,
    )
    results["ac7_rotation_damage_and_low_scratch_skip"] = True

    # -----------------------------------------------------------------------
    # AC 5: Concurrent attachment upload during backup -> complete for captured head or fails
    # -----------------------------------------------------------------------
    conc_att_file = write_private(work / "concurrent-att.bin", b"CONCURRENT-ATTACHMENT-" * 512)
    upload_done: dict[str, int] = {}

    def upload_worker() -> None:
        rc_u, _, _, _ = run_cmd(
            [
                str(fg_bin),
                "attachment",
                "create",
                str(r_sha1["root"]),
                r_sha1["tenant"],
                r_sha1["repo"],
                "--trusted-local",
                "--principal",
                PRINCIPAL,
                "--idempotency-key",
                "att-concurrent-2",
                "--number",
                "2",
                "--target",
                "issue:1",
                "--filename",
                "concurrent.bin",
                "--file",
                str(conc_att_file),
                "--media-type",
                "application/octet-stream",
                "--object-format",
                "sha1",
            ]
        )
        upload_done["rc"] = rc_u

    t_up = threading.Thread(target=upload_worker)
    t_up.start()
    rc_conc, _, err_conc, ms_conc = run_cmd([str(installed_script)], env=backup_env)
    t_up.join(timeout=30)
    rec_conc = json.loads(receipt_file.read_text(encoding="utf-8"))
    if rc_conc == 0:
        assert rec_conc["complete"] is True
        # Prove the captured snapshot restores cleanly with ZERO missing custody payloads!
        ent = next(r for r in rec_conc["repositories"] if r["route"] == r_sha1["route"])
        conc_restore = work / "restored-concurrent"
        assert (
            run_cmd(
                [
                    str(fg_bin),
                    "backup",
                    "restore",
                    ent["archive_path"],
                    str(conc_restore),
                    "--trusted-local",
                    "--expected-sha256",
                    ent["archive_sha256"],
                    "--destination-instance",
                    "42",
                    "--max-archive-bytes",
                    str(ent["derived_limits"]["max_archive_bytes"]),
                    "--max-blob-bytes",
                    str(ent["derived_limits"]["max_blob_bytes"]),
                    "--max-objects",
                    str(ent["derived_limits"]["max_objects"]),
                    "--lfs-archive",
                    ent["lfs_archive_path"],
                    "--expected-lfs-sha256",
                    ent["lfs_archive_sha256"],
                ]
            )[0]
            == 0
        )
        assert (
            run_cmd(
                [
                    str(fg_bin),
                    "backup",
                    "restore-custody",
                    str(conc_restore),
                    ent["custody_dir"],
                    r_sha1["tenant"],
                    r_sha1["repo"],
                    "--trusted-local",
                    "--expected-manifest-sha256",
                    ent["custody_manifest_sha256"],
                    "--object-format",
                    "sha1",
                ]
            )[0]
            == 0
        )
    else:
        assert rec_conc["complete"] is False
    logger.record(
        object_format="sha1",
        step_input="ac5_concurrent_attachment_upload",
        expected="complete_and_restorable_or_fail_closed",
        actual=f"rc={rc_conc},complete={rec_conc['complete']},upload_rc={upload_done.get('rc')}",
        exit_code=rc_conc,
        elapsed_ms=ms_conc,
    )
    results["ac5_concurrent_upload_consistency"] = True

    # -----------------------------------------------------------------------
    # AC 6: Interrupting the job mid-run leaves previous receipt and archives intact
    # -----------------------------------------------------------------------
    # Ensure a fresh clean receipt first.
    assert run_cmd([str(installed_script)], env=backup_env)[0] == 0
    prev_receipt_bytes = receipt_file.read_bytes()
    prev_rec = json.loads(prev_receipt_bytes.decode("utf-8"))
    prev_archive_digests = {
        r["archive_path"]: sha256_file(pathlib.Path(r["archive_path"]))
        for r in prev_rec["repositories"]
    }
    t0 = time.monotonic()
    proc = subprocess.Popen(
        [str(installed_script)],
        env=backup_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(0.08)
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=30)
    ms_int = int((time.monotonic() - t0) * 1000)
    # Previous archives must be byte-identical; if terminated before publish, previous receipt is intact.
    for apath, expected_sha in prev_archive_digests.items():
        assert sha256_file(pathlib.Path(apath)) == expected_sha
    if proc.returncode != 0:
        assert receipt_file.read_bytes() == prev_receipt_bytes
    logger.record(
        object_format="sha1+sha256",
        step_input="ac6_interrupt_preserves_prior_receipt_and_archives",
        expected="prior archives and receipt intact",
        actual=f"terminated_rc={proc.returncode},prior_archives_intact=true",
        exit_code=proc.returncode,
        elapsed_ms=ms_int,
    )
    results["ac6_interrupt_preservation"] = True

    # -----------------------------------------------------------------------
    # AC 3: Repository > 1 GiB source bytes AND 33 MiB blob backed up without editing script
    # -----------------------------------------------------------------------
    large_work = work / "ac3-large"
    large_root = large_work / "storage"
    large_root.mkdir(parents=True, exist_ok=True)
    large_root.chmod(0o700)
    assert (
        run_cmd(
            [
                str(fg_bin),
                "init",
                str(large_root),
                TENANT_LARGE,
                REPO_LARGE,
                "sha1",
            ]
        )[0]
        == 0
    )
    # Re-read incarnation from init output:
    rc_li, out_li, err_li, _ = run_cmd(
        [
            str(fg_bin),
            "backup",
            "inventory",
            str(large_root),
            TENANT_LARGE,
            REPO_LARGE,
            "--trusted-local",
        ]
    )
    assert rc_li == 0, f"large inventory init failed: {out_li}\n{err_li}"
    large_inc = json.loads(out_li.strip())["incarnation_id"]
    large_creds = write_private(
        large_work / "creds.table",
        (
            f"frankengit-http-credentials-v1 {TENANT_LARGE} {REPO_LARGE} {large_inc}\n"
            f"{sha256_bytes(OPERATOR_TOKEN.encode())} {PRINCIPAL} {FULL_SCOPES}\n"
        ),
    )

    # Create a Git repo with 34 distinct 33 MiB compressible blobs (= 1,176,502,272 bytes > 1 GiB!).
    # Git packfile compression makes the push tiny (~2 MiB) while raw canonical Git objects exceed 1 GiB!
    large_src = large_work / "src"
    large_src.mkdir(parents=True, exist_ok=True)
    git_env = os.environ.copy()
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    git_env["GIT_AUTHOR_NAME"] = "Large Repo"
    git_env["GIT_AUTHOR_EMAIL"] = "large@localhost.invalid"
    git_env["GIT_COMMITTER_NAME"] = "Large Repo"
    git_env["GIT_COMMITTER_EMAIL"] = "large@localhost.invalid"
    assert run_cmd([str(git_bin), "init", "-b", "main", str(large_src)], env=git_env)[0] == 0
    blob_size = 33 * 1024 * 1024  # 33 MiB (> 32 MiB default!)
    # Use deterministic ~31:1 compressible blocks (2 KiB unique pseudo-random
    # prefix per 64 KiB, beyond zlib's 32 KiB sliding window) so the 34 blobs
    # stay far below fgit-pack's 400:1 DEFLATE bomb ratio while still fitting
    # cleanly inside one --receive-max-input-mib 128 push and producing a >1 GiB
    # uncompressed backup archive.
    zeros_pad = b"A" * (64 * 1024 - 2048)
    for i in range(34):  # 34 * 33 MiB = 1122 MiB > 1 GiB!
        p_blob = large_src / f"blob-{i:02d}.dat"
        rng = random.Random(0x5A170000 + i)
        header = f"FG-LARGE-BLOB-{i:04d}\n".encode("ascii")
        # Build a 1 MiB chunk (16 x 64 KiB) with distinct 2 KiB random headers
        # per 64 KiB stride (outside zlib's 32 KiB window) and repeat 33 times.
        one_mib = bytearray()
        for _ in range(16):
            one_mib.extend(rng.randbytes(2048))
            one_mib.extend(zeros_pad)
        chunk = bytes(one_mib)
        with p_blob.open("wb") as fh:
            fh.write(header)
            rem = blob_size - len(header)
            while rem >= len(chunk):
                fh.write(chunk)
                rem -= len(chunk)
            if rem > 0:
                fh.write(chunk[:rem])
    assert run_cmd([str(git_bin), "-C", str(large_src), "add", "."], env=git_env)[0] == 0
    assert run_cmd([str(git_bin), "-C", str(large_src), "commit", "-m", "34x33MiB blobs"], env=git_env)[0] == 0

    port_l = free_port()
    stop_l = large_work / "stop"
    srv_l = subprocess.Popen(
        [
            str(fg_bin),
            "serve-http",
            str(large_root),
            TENANT_LARGE,
            REPO_LARGE,
            f"127.0.0.1:{port_l}",
            "--trusted-local",
            "--credentials-file",
            str(large_creds),
            "--allow-receive",
            "--allow-source",
            "--receive-max-input-mib",
            "128",
            "--receive-max-expanded-mib",
            "2048",
            "--receive-max-blob-mib",
            "64",
            "--session-timeout-secs",
            "1500",
            "--processing-timeout-secs",
            "1500",
            "--continuous",
            "--stop-file",
            str(stop_l),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    srv_killed = False
    try:
        assert srv_l.stdout is not None
        ready_l = json.loads(srv_l.stdout.readline().strip())
        rc_lp, out_lp, err_lp, _ = run_cmd(
            [
                str(git_bin),
                "-C",
                str(large_src),
                "-c",
                f"http.extraHeader=Authorization: Bearer {OPERATOR_TOKEN}",
                "push",
                ready_l["url"],
                "refs/heads/main:refs/heads/main",
            ],
            env=git_env,
            timeout=1500,
        )
        if rc_lp != 0:
            stop_l.write_text("stop\n", encoding="utf-8")
            _, srv_err = srv_l.communicate(timeout=30)
            raise AssertionError(f"large repo push failed (rc={rc_lp}): {out_lp}\n{err_lp}\nsrv_stderr={srv_err}")
    finally:
        if srv_l.poll() is None:
            stop_l.write_text("stop\n", encoding="utf-8")
            try:
                srv_l.wait(timeout=30)
            except subprocess.TimeoutExpired:
                srv_killed = True
                srv_l.kill()
                srv_l.wait(timeout=10)
    assert not srv_killed and srv_l.returncode == 0
    # Free working tree copies before running backup to keep disk footprint tidy.
    shutil.rmtree(large_src, ignore_errors=True)

    large_etc = large_work / "etc"
    large_backup = large_work / "backups"
    large_cat, large_receipt = build_installation_dir(
        fg_bin=fg_bin,
        repo_root=repo_root,
        etc_dir=large_etc,
        data_dir=large_work,
        backup_dir=large_backup,
        repos=[
            {
                "route": "/drill/large.git",
                "root": large_root,
                "lfs_root": None,
                "tenant": TENANT_LARGE,
                "repo": REPO_LARGE,
                "incarnation": large_inc,
                "creds": large_creds,
                "format": "sha1",
            }
        ],
    )
    large_env = os.environ.copy()
    large_env.update(
        {
            "FG_BIN": str(fg_bin),
            "FG_CONFIG_DIR": str(large_etc),
            "FG_REPOSITORIES_FILE": str(large_cat),
            "FG_BACKUP_DIR": str(large_backup),
            "FG_BACKUP_RECEIPT_FILE": str(large_receipt),
            # Skip restore drill on the >1 GiB archive if scratch space is tight; AC 3 tests export!
            "FG_RESTORE_DRILL_MIN_FREE_BYTES": "999999999999999999",
        }
    )
    rc_lb, out_lb, err_lb, ms_lb = run_cmd([str(installed_script)], env=large_env, timeout=1500)
    assert rc_lb == 0, f"AC 3 >1GiB / 33MiB backup failed: {out_lb}\n{err_lb}"
    rec_lb = json.loads(large_receipt.read_text(encoding="utf-8"))
    assert rec_lb["complete"] is True
    ent_lb = rec_lb["repositories"][0]
    assert ent_lb["archive_bytes"] > (1 << 30), f"expected >1GiB archive, got {ent_lb['archive_bytes']}"
    assert ent_lb["derived_limits"]["max_blob_bytes"] > 33 * 1024 * 1024
    assert ent_lb["derived_limits"]["max_archive_bytes"] > (1 << 30)
    # Clean up large backup volume immediately.
    shutil.rmtree(large_backup, ignore_errors=True)
    shutil.rmtree(large_root, ignore_errors=True)
    logger.record(
        object_format="sha1",
        step_input="ac3_over_1gib_and_33mib_blob_without_editing_script",
        expected="exit=0,archive_bytes>1GiB,max_blob_bytes>33MiB",
        actual=f"archive_bytes={ent_lb['archive_bytes']},max_blob_bytes={ent_lb['derived_limits']['max_blob_bytes']}",
        exit_code=rc_lb,
        elapsed_ms=ms_lb,
    )
    results["ac3_over_1gib_and_33mib"] = True

    # -----------------------------------------------------------------------
    # AC 8: promtool rules check & unit tests pass
    # -----------------------------------------------------------------------
    promtool = shutil.which("promtool")
    if promtool:
        rc_p1, _, err_p1, ms_p1 = run_cmd([promtool, "check", "rules", str(repo_root / "ops/metrics/alerts.yml")])
        assert rc_p1 == 0, err_p1
        rc_p2, _, err_p2, ms_p2 = run_cmd([promtool, "test", "rules", str(repo_root / "ops/metrics/alerts_test.yml")])
        assert rc_p2 == 0, err_p2
        logger.record(
            object_format="n/a",
            step_input="ac8_promtool_alerts_check_and_test",
            expected="exit=0",
            actual="promtool_pass",
            exit_code=0,
            elapsed_ms=ms_p1 + ms_p2,
        )
        results["ac8_promtool"] = True

    return finish(args, logger, results)


def finish(args: argparse.Namespace, logger: StepLogger, results: dict[str, Any]) -> int:
    # Write NDJSON log and summary; verify zero secrets or repository/tenant IDs leaked!
    ndjson_path = pathlib.Path(args.ndjson)
    ndjson_path.parent.mkdir(parents=True, exist_ok=True)
    ndjson_text = "\n".join(json.dumps(r, sort_keys=True) for r in logger.records) + "\n"
    forbidden = [
        OPERATOR_TOKEN,
        TENANT_SHA1,
        REPO_SHA1,
        TENANT_SHA256,
        REPO_SHA256,
        TENANT_LARGE,
        REPO_LARGE,
        PRINCIPAL,
    ]
    for tok in forbidden:
        assert tok not in ndjson_text, f"NDJSON receipt leaked forbidden identifier: {tok}"
    ndjson_path.write_text(ndjson_text, encoding="utf-8")

    summary_path = pathlib.Path(args.summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(
        json.dumps(
            {
                "all_passed": True,
                "steps": len(logger.records),
                "results": results,
                "forbidden_log_tokens": forbidden,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
