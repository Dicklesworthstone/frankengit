#!/usr/bin/env python3
"""Real-binary E2E for frankengit-relied-on-errors-dropped-petfr (AC 7).

Proves against the real prebuilt `fg` binary across both SHA-1 and SHA-256:
1. On a filesystem where directory `fsync()` is refused (simulated strictly
   outside production code via a tiny E2E-only `LD_PRELOAD` interposer that
   returns EINVAL only for S_ISDIR descriptors):
   - `fg doctor --json` reports `FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE` and
     names the lower durability class (never treating unsupported folder sync
     as full crash durability).
   - `fg release attach-asset` refuses with an explicit custody/sync error.
2. Permitted twin (normal directory `fsync()`):
   - `fg doctor --json` passes with directory sync supported.
   - `fg release attach-asset` succeeds and `fg release download-asset` reads
     back the exact bytes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

TENANT = "11111111111111111111111111111111"
REPO = "22222222222222222222222222222222"
PRINCIPAL = "44444444444444444444444444444444"

INTERPOSER_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

static int (*real_fsync)(int) = 0;

int fsync(int fd) {
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    if (!real_fsync) {
        real_fsync = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    }
    return real_fsync(fd);
}
"""


def build_interposer(work_dir: pathlib.Path) -> pathlib.Path | None:
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        return None
    src = work_dir / "fail_dir_fsync.c"
    so = work_dir / "libfail_dir_fsync.so"
    src.write_text(INTERPOSER_C, encoding="utf-8")
    proc = subprocess.run(
        [cc, "-shared", "-fPIC", "-O2", str(src), "-o", str(so), "-ldl"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        return None
    return so


def run_fg(fg: pathlib.Path, args: list[str], preload: pathlib.Path | None = None) -> tuple[int, str, str, int]:
    env = os.environ.copy()
    if preload is not None:
        env["LD_PRELOAD"] = str(preload)
    t0 = time.monotonic()
    proc = subprocess.run([str(fg), *args], env=env, capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout, proc.stderr, int((time.monotonic() - t0) * 1000)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work-dir", required=True)
    args = parser.parse_args()

    fg = pathlib.Path(args.fg)
    work = pathlib.Path(args.work_dir)
    preload = build_interposer(work)
    if preload is None:
        print(json.dumps({"status": "skipped", "reason": "no_c_compiler_for_e2e_fsync_interposer"}))
        return 77

    results = []
    for fmt in ("sha1", "sha256"):
        base = work / fmt
        store = base / "store"
        base.mkdir(parents=True, exist_ok=True)

        rc, _, err, _ = run_fg(fg, ["init", str(store), TENANT, REPO, fmt])
        assert rc == 0, f"init {fmt} failed: {err}"

        # Create initial commit & tag so a release can attach to it.
        patch = base / "init.patch"
        bundle = base / "init.bundle"
        patch.write_text(
            "diff --git a/README.md b/README.md\nnew file mode 100644\n--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+hello\n",
            encoding="utf-8",
        )
        rc, prep_out, err, _ = run_fg(fg, [
            "patch", "prepare-initial", str(store), TENANT, REPO, "refs/heads/main",
            str(patch), str(bundle),
            "--trusted-local", "--profile", "exact-v1", "--object-format", fmt,
            "--author", "E2E <e2e@example.invalid>", "--message", "init", "--timestamp", "100",
        ])
        assert rc == 0, f"patch prepare-initial failed: {prep_out} {err}"
        cand_commit = json.loads(prep_out)["candidate_commit"]
        rc, apply_out, err, _ = run_fg(fg, [
            "patch", "apply-initial", str(store), TENANT, REPO, "refs/heads/main",
            str(bundle), "--trusted-local", "--principal", PRINCIPAL,
            "--idempotency-key", f"k-init-{fmt}", "--expected-commit", cand_commit,
        ])
        assert rc == 0, f"patch apply-initial failed: {apply_out} {err}"

        # Create tag refs/tags/v1.0.0 pointing at cand_commit so release #1 binds to it.
        rc, tag_out, err, _ = run_fg(fg, [
            "tag", "create", str(store), TENANT, REPO, "--trusted-local",
            "--principal", PRINCIPAL, "--idempotency-key", f"k-tag-{fmt}",
            "--ref", "refs/tags/v1.0.0", "--target", cand_commit,
            "--object-format", fmt,
        ])
        assert rc == 0, f"tag create failed: {tag_out} {err}"

        # Create release #1 on normal filesystem.
        rc, _, err, _ = run_fg(fg, [
            "release", "create", str(store), TENANT, REPO, "--trusted-local",
            "--principal", PRINCIPAL, "--idempotency-key", f"k-rel-{fmt}",
            "--number", "1", "--tag", "refs/tags/v1.0.0", "--name", "v1.0.0",
            "--object-format", fmt,
        ])
        assert rc == 0, f"release create failed: {err}"

        # 1. Under directory-fsync refusal: fg doctor reports FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE.
        rc_doc_bad, out_doc_bad, err_doc_bad, ms_doc_bad = run_fg(
            fg, ["doctor", str(store), TENANT, REPO, "--json"], preload=preload
        )
        assert "FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE" in out_doc_bad, (
            f"{fmt} doctor under refused dir fsync must report FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE: "
            f"rc={rc_doc_bad} out={out_doc_bad} err={err_doc_bad}"
        )
        assert "lower_durability" in out_doc_bad or "directory_sync_unsupported" in out_doc_bad, out_doc_bad

        # 2. Under directory-fsync refusal: release asset upload is refused with a reason.
        asset_file = base / "release-asset.bin"
        payload = b"frankengit-release-payload-v1\n"
        asset_file.write_bytes(payload)
        rc_up_bad, out_up_bad, err_up_bad, ms_up_bad = run_fg(
            fg,
            [
                "release", "attach-asset", str(store), TENANT, REPO, "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"k-up-bad-{fmt}",
                "--number", "1", "--expected-version", "1",
                "--name", "release-asset.bin", "--file", str(asset_file),
                "--object-format", fmt,
            ],
            preload=preload,
        )
        assert rc_up_bad != 0, f"{fmt} release upload must refuse when dir fsync fails: out={out_up_bad}"
        combined_err = out_up_bad + err_up_bad
        assert "sync" in combined_err.lower() or "custody" in combined_err.lower() or "invalid argument" in combined_err.lower(), combined_err

        # 3. Permitted twin (normal dir fsync): doctor has no dir-sync warning and release upload succeeds.
        rc_doc_ok, out_doc_ok, err_doc_ok, ms_doc_ok = run_fg(
            fg, ["doctor", str(store), TENANT, REPO, "--json"]
        )
        assert rc_doc_ok == 0 and "FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE" not in out_doc_ok, out_doc_ok + err_doc_ok

        rc_up_ok, out_up_ok, err_up_ok, ms_up_ok = run_fg(
            fg,
            [
                "release", "attach-asset", str(store), TENANT, REPO, "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"k-up-ok-{fmt}",
                "--number", "1", "--expected-version", "1",
                "--name", "release-asset.bin", "--file", str(asset_file),
                "--object-format", fmt,
            ],
        )
        assert rc_up_ok == 0, f"{fmt} permitted release upload failed: {out_up_ok} {err_up_ok}"

        dl_path = base / "downloaded.bin"
        rc_dl, _, err_dl, _ = run_fg(
            fg,
            [
                "release", "download-asset", str(store), TENANT, REPO, "--trusted-local",
                "--number", "1", "--name", "release-asset.bin", "--out", str(dl_path),
                "--object-format", fmt,
            ],
        )
        assert rc_dl == 0 and dl_path.read_bytes() == payload, err_dl
        results.append({
            "format": fmt,
            "doctor_bad_ms": ms_doc_bad,
            "upload_bad_rc": rc_up_bad,
            "upload_bad_ms": ms_up_bad,
            "doctor_ok_ms": ms_doc_ok,
            "upload_ok_ms": ms_up_ok,
        })

    print(json.dumps({"status": "ok", "results": results}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
