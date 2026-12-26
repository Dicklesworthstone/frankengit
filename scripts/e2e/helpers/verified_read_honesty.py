#!/usr/bin/env python3
"""Dual-hash real-binary E2E campaign for frankengit-verified-read-default-honesty-wtnrm.

Drives the real prebuilt `fg` binary over real loopback HTTP in both SHA-1 and
SHA-256 object formats and emits one redacted NDJSON record per step with:
  sha, fg_digest, object_format, input, expected, actual, exit_code, elapsed_ms.
No bearer secret or repository ID appears in any logged field.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

TENANT = "11111111111111111111111111111111"
REPO_A = "22222222222222222222222222222222"
REPO_B = "33333333333333333333333333333333"
PRINCIPAL = "44444444444444444444444444444444"
TOKEN_HEX = "b" * 64


def file_sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def redact(text: str) -> str:
    for secret in (TOKEN_HEX, TENANT, REPO_A, REPO_B, PRINCIPAL):
        text = text.replace(secret, "[REDACTED]")
    return text


def write_private(path: pathlib.Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o600)


class Runner:
    def __init__(self, fg_bin: pathlib.Path, work_dir: pathlib.Path, ndjson_path: pathlib.Path, git_sha: str):
        self.fg = fg_bin
        self.work = work_dir
        self.ndjson = ndjson_path
        self.git_sha = git_sha
        self.fg_digest = file_sha256(fg_bin)
        self.records: list[dict] = []

    def log_step(self, fmt: str, step_input: str, expected: str, actual: str, exit_code: int, elapsed_ms: int) -> None:
        rec = {
            "sha": self.git_sha,
            "fg_digest": self.fg_digest,
            "object_format": fmt,
            "input": redact(step_input),
            "expected": redact(expected),
            "actual": redact(actual),
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
        }
        line = json.dumps(rec, sort_keys=True)
        for forbidden in (TOKEN_HEX, TENANT, REPO_A, REPO_B):
            if forbidden in line:
                raise AssertionError(f"forbidden secret/repo id leaked into NDJSON log: {forbidden}")
        self.records.append(rec)
        with self.ndjson.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    def run_fg(self, args: list[str]) -> tuple[int, str, str, int]:
        t0 = time.monotonic()
        proc = subprocess.run([str(self.fg), *args], capture_output=True, text=True, timeout=60)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return proc.returncode, proc.stdout, proc.stderr, elapsed_ms

    def commit_readme(
        self,
        storage: pathlib.Path,
        repo: str,
        fmt: str,
        tag: str,
        base_commit: str | None,
        old_line: str | None,
        new_line: str,
    ) -> str:
        patch_path = self.work / f"p-{tag}.patch"
        bundle_path = self.work / f"p-{tag}.bundle"
        if base_commit is None:
            patch = f"diff --git a/README.md b/README.md\nnew file mode 100644\n--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+{new_line}\n"
            prep_args = [
                "patch", "prepare-initial", str(storage), TENANT, repo, "refs/heads/main",
                str(patch_path), str(bundle_path),
                "--trusted-local", "--profile", "exact-v1", "--object-format", fmt,
                "--author", "E2E <e2e@example.invalid>", "--message", tag, "--timestamp", "200",
            ]
        else:
            patch = f"diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-{old_line}\n+{new_line}\n"
            prep_args = [
                "patch", "prepare", str(storage), TENANT, repo, "refs/heads/main",
                str(patch_path), str(bundle_path),
                "--trusted-local", "--profile", "exact-v1",
                "--workspace-id", "55555555555555555555555555555555",
                "--expected-base", base_commit,
                "--author", "E2E <e2e@example.invalid>", "--message", tag, "--timestamp", "201",
            ]
        patch_path.write_text(patch, encoding="utf-8")
        rc, prep_out, err, _ = self.run_fg(prep_args)
        if rc != 0:
            raise RuntimeError(f"patch prepare ({tag}) failed: stdout={prep_out} stderr={err}")
        candidate_commit = json.loads(prep_out)["candidate_commit"]
        if base_commit is None:
            apply_args = [
                "patch", "apply-initial", str(storage), TENANT, repo, "refs/heads/main",
                str(bundle_path), "--trusted-local", "--principal", PRINCIPAL,
                "--idempotency-key", f"key-{tag}", "--expected-commit", candidate_commit,
            ]
        else:
            apply_args = [
                "patch", "apply", str(storage), TENANT, repo, "refs/heads/main",
                str(bundle_path), "--trusted-local", "--principal", PRINCIPAL,
                "--idempotency-key", f"key-{tag}",
                "--expected-base", base_commit, "--expected-commit", candidate_commit,
            ]
        rc, apply_out, err, _ = self.run_fg(apply_args)
        if rc != 0:
            raise RuntimeError(f"patch apply ({tag}) failed: stdout={apply_out} stderr={err}")
        return candidate_commit

    def current_head(self, storage: pathlib.Path, repo: str, _fmt: str) -> str:
        rc, out, err, _ = self.run_fg([
            "at", str(storage), TENANT, repo, "latest",
        ])
        if rc != 0:
            raise RuntimeError(f"fg at latest failed: {err}")
        if "(head " not in out:
            raise RuntimeError(f"missing `(head ` in fg at output: {out}")
        after = out.split("(head ", 1)[1]
        for sep in (",", ")", " "):
            after = after.split(sep, 1)[0]
        return after

    def read_incarnation(self, storage: pathlib.Path, repo: str) -> str:
        rc, out, err, _ = self.run_fg(["doctor", str(storage), TENANT, repo])
        if rc != 0:
            raise RuntimeError(f"fg doctor failed ({rc}): stdout={out} stderr={err}")
        for tok in out.split():
            if tok.startswith("repository_incarnation="):
                return tok.split("=", 1)[1].strip(",);")
        raise RuntimeError(f"could not parse repository_incarnation from fg doctor output: {out!r}")

    def start_http(self, storage: pathlib.Path, repo: str, label: str) -> tuple[subprocess.Popen, pathlib.Path, str, pathlib.Path]:
        tok_file = self.work / f"tok-{label}"
        write_private(tok_file, f"{TOKEN_HEX}\n")
        incarnation = self.read_incarnation(storage, repo)
        creds_file = self.work / f"creds-{label}"
        token_sha = hashlib.sha256(TOKEN_HEX.encode("utf-8")).hexdigest()
        write_private(
            creds_file,
            f"frankengit-http-credentials-v4 {TENANT} {repo} {incarnation}\n"
            f"{token_sha} {PRINCIPAL} read,source-read,source-verified-read none token never\n",
        )
        stop_file = self.work / f"stop-{label}"
        proc = subprocess.Popen(
            [
                str(self.fg), "serve-http", str(storage), TENANT, repo, "127.0.0.1:0",
                "--trusted-local", "--credentials-file", str(creds_file),
                "--allow-source", "--continuous", "--stop-file", str(stop_file),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdout is not None
        deadline = time.monotonic() + 20.0
        repo_url = ""
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError(f"serve-http exited early: {proc.stderr.read() if proc.stderr else ''}")
            if "smart_http_listening" in line:
                repo_url = json.loads(line)["url"]
                break
        if not repo_url:
            raise RuntimeError("timed out waiting for serve-http")
        return proc, stop_file, repo_url, tok_file

    @staticmethod
    def stop_http(proc: subprocess.Popen, stop_file: pathlib.Path) -> None:
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    def run_format(self, fmt: str) -> None:
        base = self.work / fmt
        base.mkdir(parents=True, exist_ok=True)

        # 1. Default legacy repo: doctor & verify-read name layout, missing ability, and option.
        legacy = base / "legacy"
        rc, _, err, _ = self.run_fg(["init", str(legacy), TENANT, REPO_A, fmt])
        assert rc == 0, err
        self.commit_readme(legacy, REPO_A, fmt, f"{fmt}-leg1", None, None, "legacy-v1")
        rc, doc_out, doc_err, ms = self.run_fg(["doctor", str(legacy), TENANT, REPO_A, "--json"])
        assert rc == 0 and '"root_layout":"legacy"' in doc_out and '"path_absence_proven":false' in doc_out, doc_out + doc_err
        self.log_step(fmt, "doctor legacy --json", "exit=0 root_layout=legacy path_absence_proven=false", "root_layout=legacy", rc, ms)

        leg_head = self.current_head(legacy, REPO_A, fmt)
        p_leg, s_leg, u_leg, t_leg = self.start_http(legacy, REPO_A, f"{fmt}-leg")
        try:
            rc, _, vr_err, ms = self.run_fg([
                "verify-read", "--url", u_leg, "--token-file", str(t_leg),
                "--trusted-head", leg_head, "--ref", "refs/heads/main", "--path", "README.md",
            ])
            assert rc == 2 and '"server_code":"verified_blob_layout_unavailable"' in vr_err and "--root-layout ref-merkle-v2" in vr_err, vr_err
            self.log_step(fmt, "verify-read legacy", "exit=2 server_code=verified_blob_layout_unavailable", "verified_blob_layout_unavailable", rc, ms)
        finally:
            self.stop_http(p_leg, s_leg)

        # 2. Merkle repo + backup copy at h1 + fork copy from h1.
        merkle = base / "merkle"
        rc, _, err, _ = self.run_fg(["init", str(merkle), TENANT, REPO_A, fmt, "--root-layout", "ref-merkle-v2"])
        assert rc == 0, err
        c1 = self.commit_readme(merkle, REPO_A, fmt, f"{fmt}-m1", None, None, "v1")
        h1 = self.current_head(merkle, REPO_A, fmt)
        backup_h1 = base / "backup-h1"
        fork_h1 = base / "fork-h1"
        shutil.copytree(merkle, backup_h1)
        shutil.copytree(merkle, fork_h1)

        c2 = self.commit_readme(merkle, REPO_A, fmt, f"{fmt}-m2", c1, "v1", "v2")
        self.commit_readme(merkle, REPO_A, fmt, f"{fmt}-m3", c2, "v2", "v3")
        h3 = self.current_head(merkle, REPO_A, fmt)

        self.commit_readme(fork_h1, REPO_A, fmt, f"{fmt}-f2", c1, "v1", "fork-v2")
        h_fork = self.current_head(fork_h1, REPO_A, fmt)

        rc, doc_m, _, ms = self.run_fg(["doctor", str(merkle), TENANT, REPO_A, "--json"])
        assert rc == 0 and '"root_layout":"ref-merkle-v2"' in doc_m, doc_m
        self.log_step(fmt, "doctor merkle --json", "exit=0 root_layout=ref-merkle-v2", "root_layout=ref-merkle-v2", rc, ms)

        p_m, s_m, u_m, t_m = self.start_http(merkle, REPO_A, f"{fmt}-m3")
        p_b, s_b, u_b, t_b = self.start_http(backup_h1, REPO_A, f"{fmt}-b1")
        p_f, s_f, u_f, t_f = self.start_http(fork_h1, REPO_A, f"{fmt}-f2")
        try:
            # Stale head vs unknown head distinct codes
            rc, _, err_s, ms = self.run_fg([
                "verify-read", "--url", u_m, "--token-file", str(t_m),
                "--trusted-head", h1, "--ref", "refs/heads/main", "--path", "README.md",
            ])
            assert rc == 2 and '"server_code":"snapshot_moved"' in err_s, err_s
            self.log_step(fmt, "verify-read stale head", "exit=2 server_code=snapshot_moved", "snapshot_moved", rc, ms)

            fake_head = h1[:-1] + ("1" if h1[-1] == "0" else "0")
            rc, _, err_u, ms = self.run_fg([
                "verify-read", "--url", u_m, "--token-file", str(t_m),
                "--trusted-head", fake_head, "--ref", "refs/heads/main", "--path", "README.md",
            ])
            assert rc == 2 and '"server_code":"unknown_trusted_head"' in err_u, err_u
            self.log_step(fmt, "verify-read unknown head", "exit=2 server_code=unknown_trusted_head", "unknown_trusted_head", rc, ms)

            # First use at h1, multi-step advance h1 -> h3, backup rollback refused, fresh client accepted
            floor = base / "client.floor"
            out1 = base / "out1.txt"
            rc, r1, e1, ms = self.run_fg([
                "verify-read", "--url", u_b, "--token-file", str(t_b),
                "--trusted-head", h1, "--ref", "refs/heads/main", "--path", "README.md",
                "--head-floor", str(floor), "--output", str(out1),
            ])
            assert rc == 0 and '"head_floor_status":"first_seen_no_history"' in r1, r1 + e1
            self.log_step(fmt, "verify-read head-floor first-use", "exit=0 first_seen_no_history", "first_seen_no_history", rc, ms)

            out3 = base / "out3.txt"
            rc, r3, e3, ms = self.run_fg([
                "verify-read", "--url", u_m, "--token-file", str(t_m),
                "--trusted-head", h3, "--ref", "refs/heads/main", "--path", "README.md",
                "--head-floor", str(floor), "--output", str(out3),
            ])
            assert rc == 0 and '"head_floor_status":"advanced"' in r3 and out3.read_text() == "v3\n", r3 + e3
            self.log_step(fmt, "verify-read head-floor multi-step advance", "exit=0 advanced", "advanced", rc, ms)

            out_rb = base / "out-rb.txt"
            rc, _, e_rb, ms = self.run_fg([
                "verify-read", "--url", u_b, "--token-file", str(t_b),
                "--trusted-head", h1, "--ref", "refs/heads/main", "--path", "README.md",
                "--head-floor", str(floor), "--output", str(out_rb),
            ])
            assert rc == 2 and '"code":"head_floor_stale"' in e_rb and h1 in e_rb and h3 in e_rb and not out_rb.exists(), e_rb
            self.log_step(fmt, "verify-read backup rollback refused", "exit=2 head_floor_stale", "head_floor_stale", rc, ms)

            # Forked history refused
            f_floor = base / "fork.floor"
            rc, _, _, _ = self.run_fg([
                "verify-read", "--url", u_f, "--token-file", str(t_f),
                "--trusted-head", h_fork, "--ref", "refs/heads/main", "--path", "README.md",
                "--head-floor", str(f_floor), "--output", str(base / "f1.txt"),
            ])
            assert rc == 0
            rc, _, e_fk, ms = self.run_fg([
                "verify-read", "--url", u_m, "--token-file", str(t_m),
                "--trusted-head", h3, "--ref", "refs/heads/main", "--path", "README.md",
                "--head-floor", str(f_floor), "--output", str(base / "f2.txt"),
            ])
            assert rc == 2 and '"code":"head_floor_forked"' in e_fk and h_fork in e_fk and h3 in e_fk, e_fk
            self.log_step(fmt, "verify-read forked history refused", "exit=2 head_floor_forked", "head_floor_forked", rc, ms)

            # Corrupt floor file fails closed with remedy
            bad_floor = base / "bad.floor"
            bad_floor.write_text("{broken", encoding="utf-8")
            rc, _, e_bad, ms = self.run_fg([
                "verify-read", "--url", u_m, "--token-file", str(t_m),
                "--trusted-head", h3, "--ref", "refs/heads/main", "--path", "README.md",
                "--head-floor", str(bad_floor),
            ])
            assert rc == 2 and '"code":"head_floor_corrupt"' in e_bad and "remove or replace" in e_bad, e_bad
            self.log_step(fmt, "verify-read corrupt floor refused", "exit=2 head_floor_corrupt", "head_floor_corrupt", rc, ms)

            # 3. Large head-chain gap over real HTTP: 256 steps (1 part >64 KiB JSON) + 257 steps (2 parts)
            gap_floor = base / "gap.floor"
            rc, r_g0, e_g0, _ = self.run_fg([
                "verify-read", "--url", u_m, "--token-file", str(t_m),
                "--trusted-head", h3, "--ref", "refs/heads/main", "--path", "README.md",
                "--head-floor", str(gap_floor), "--output", str(base / "gap-init.txt"),
            ])
            assert rc == 0 and '"head_floor_status":"first_seen_no_history"' in r_g0, r_g0 + e_g0
            tip_commit = c2
            for step_count in (256, 257):
                for idx in range(step_count):
                    rc_b, _, err_b, _ = self.run_fg([
                        "branch", "create", str(merkle), TENANT, REPO_A,
                        "--trusted-local", "--principal", PRINCIPAL,
                        "--idempotency-key", f"{fmt}-gap-{step_count}-{idx}",
                        "--ref", f"refs/heads/gap-{step_count}-{idx}",
                        "--target", tip_commit, "--object-format", fmt,
                    ])
                    assert rc_b == 0, f"branch create {fmt} {step_count}/{idx} failed: {err_b}"
                h_gap = self.current_head(merkle, REPO_A, fmt)
                rc_g, out_g, err_g, ms_g = self.run_fg([
                    "verify-read", "--url", u_m, "--token-file", str(t_m),
                    "--trusted-head", h_gap, "--ref", "refs/heads/main", "--path", "README.md",
                    "--head-floor", str(gap_floor), "--output", str(base / f"gap-{step_count}.txt"),
                ])
                assert rc_g == 0 and '"head_floor_status":"advanced"' in out_g, out_g + err_g
                self.log_step(
                    fmt,
                    f"verify-read head-floor {step_count}-step gap",
                    "exit=0 advanced",
                    "advanced",
                    rc_g,
                    ms_g,
                )
        finally:
            self.stop_http(p_f, s_f)
            self.stop_http(p_b, s_b)
            self.stop_http(p_m, s_m)

        # 4. >50 repositories (>64 KiB JSON) in one shared --head-floor file; all 56 accepted and #1 reaffirms.
        many_count = 56
        many_floor = base / "many.floor"

        def make_many(idx: int) -> tuple[str, pathlib.Path, str]:
            repo_id = f"{0xE000 + idx:032x}"
            store = base / f"many-store-{idx}"
            rc_i, _, err_i, _ = self.run_fg([
                "init", str(store), TENANT, repo_id, fmt, "--root-layout", "ref-merkle-v2",
            ])
            assert rc_i == 0, err_i
            self.commit_readme(store, repo_id, fmt, f"{fmt}-many-{idx}", None, None, f"m-{idx}")
            return repo_id, store, self.current_head(store, repo_id, fmt)

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            many_repos = list(pool.map(make_many, range(many_count)))

        t_many = time.monotonic()
        for idx, (repo_id, store, head_tok) in enumerate(many_repos):
            proc_i, stop_i, url_i, tok_i = self.start_http(store, repo_id, f"{fmt}-many-{idx}")
            try:
                rc_m, out_m, err_m, _ = self.run_fg([
                    "verify-read", "--url", url_i, "--token-file", str(tok_i),
                    "--trusted-head", head_tok, "--ref", "refs/heads/main", "--path", "README.md",
                    "--head-floor", str(many_floor), "--output", str(base / f"many-out-{idx}.txt"),
                ])
                assert rc_m == 0 and '"head_floor_status":"first_seen_no_history"' in out_m, (
                    f"{fmt} repo {idx + 1}/{many_count} failed: rc={rc_m} out={out_m} err={err_m}"
                )
            finally:
                self.stop_http(proc_i, stop_i)

        floor_bytes = many_floor.stat().st_size
        assert floor_bytes > 65_536, f"expected 56-repo floor >64 KiB, got {floor_bytes}"

        # Re-read repository #1 from the >64 KiB floor file to prove round-trip readability.
        repo0, store0, head0 = many_repos[0]
        proc0, stop0, url0, tok0 = self.start_http(store0, repo0, f"{fmt}-many-recheck-0")
        try:
            rc0, out0, err0, _ = self.run_fg([
                "verify-read", "--url", url0, "--token-file", str(tok0),
                "--trusted-head", head0, "--ref", "refs/heads/main", "--path", "README.md",
                "--head-floor", str(many_floor), "--output", str(base / "many-out-0-again.txt"),
            ])
            assert rc0 == 0 and '"head_floor_status":"reaffirmed"' in out0, out0 + err0
        finally:
            self.stop_http(proc0, stop0)

        ms_many = int((time.monotonic() - t_many) * 1000)
        self.log_step(
            fmt,
            f"verify-read {many_count} repos in one head-floor ({floor_bytes} bytes) + repo 1 reaffirm",
            "exit=0 all_56_accepted_and_reaffirmed",
            f"accepted={many_count} bytes={floor_bytes} repo1=reaffirmed",
            0,
            ms_many,
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--ndjson", required=True)
    parser.add_argument("--git-sha", default="unknown")
    args = parser.parse_args()

    runner = Runner(pathlib.Path(args.fg), pathlib.Path(args.work_dir), pathlib.Path(args.ndjson), args.git_sha)
    for fmt in ("sha1", "sha256"):
        runner.run_format(fmt)
    print(json.dumps({"status": "ok", "steps": len(runner.records), "formats": ["sha1", "sha256"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
