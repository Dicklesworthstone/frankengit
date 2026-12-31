#!/usr/bin/env python3
"""Real-binary E2E for frankengit-relied-on-errors-dropped-petfr (AC 1, 2, 7).

Proves against the real prebuilt `fg` binary across both SHA-1 and SHA-256:
1. Broad directory-fsync refusal (all S_ISDIR descriptors return EINVAL):
   - `fg doctor --json` reports `FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE` and
     names the lower durability class (`lower_durability`).
   - Permitted twin passes `fg doctor --json` cleanly.
2. Targeted `forge-custody` parent-directory fsync refusal (only folders
   containing `forge-custody` return EINVAL, reaching the attachment custody
   code directly instead of stopping earlier in the object store):
   - `fg release attach-asset` refuses with `sync_custody_root_parent` (exit 2).
   - Healthy retry succeeds (exit 0), syncs `<store>` explicitly, and
     `fg release download-asset` reads back exact bytes.
3. Targeted `assets/releases` directory fsync refusal for `fg release export-sidecar`:
   - Healthy twin exits 0 and syncs `<out>`, `<out>/assets`,
     `<out>/assets/releases`, and `<out>/assets/attachments` after creating them.
   - Refused sync of `assets/releases` exits 2 naming `sync_export_parent`.
   - Healthy retry on the same `<out>` directory exits 0 AND explicitly syncs
     `<out>/assets/releases` and `<out>/assets` in that retry run.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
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

CUSTODY_PARENT_INTERPOSER_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static int (*real_fsync)(int) = 0;

int fsync(int fd) {
    struct stat st;
    struct stat child;
    if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
        fstatat(fd, "forge-custody", &child, 0) == 0) {
        errno = EINVAL;
        return -1;
    }
    if (!real_fsync) {
        real_fsync = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    }
    return real_fsync(fd);
}
"""

RELEASES_DIR_INTERPOSER_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int (*real_fsync)(int) = 0;

static int named_releases(int fd) {
    char link[64], path[4096];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    if (n < 9) return 0;
    path[n] = 0;
    return strcmp(path + n - 9, "/releases") == 0;
}

int fsync(int fd) {
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && named_releases(fd)) {
        errno = EINVAL;
        return -1;
    }
    if (!real_fsync) {
        real_fsync = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    }
    return real_fsync(fd);
}
"""


def compile_interposer(work_dir: pathlib.Path, stem: str, source: str) -> pathlib.Path | None:
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        return None
    src = work_dir / f"{stem}.c"
    so = work_dir / f"lib{stem}.so"
    src.write_text(source, encoding="utf-8")
    proc = subprocess.run(
        [cc, "-shared", "-fPIC", "-O2", str(src), "-o", str(so), "-ldl"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        return None
    return so


def build_interposer(work_dir: pathlib.Path) -> pathlib.Path | None:
    return compile_interposer(work_dir, "fail_dir_fsync", INTERPOSER_C)


def run_fg(fg: pathlib.Path, args: list[str], preload: pathlib.Path | None = None) -> tuple[int, str, str, int]:
    env = os.environ.copy()
    if preload is not None:
        env["LD_PRELOAD"] = str(preload)
    t0 = time.monotonic()
    proc = subprocess.run([str(fg), *args], env=env, capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout, proc.stderr, int((time.monotonic() - t0) * 1000)


def run_fg_straced_dir_syncs(
    fg: pathlib.Path,
    args: list[str],
    trace_log: pathlib.Path,
    root_filter: pathlib.Path,
) -> tuple[int, str, str, dict[str, list[str]], set[str]]:
    strace = shutil.which("strace")
    if not strace:
        rc, out, err, _ = run_fg(fg, args)
        return rc, out, err, {}, set()
    proc = subprocess.run(
        [
            strace,
            "-f",
            "-y",
            "-qq",
            "-e",
            "trace=fsync,fdatasync,mkdir,mkdirat,link,linkat,rename,renameat,renameat2",
            "-o",
            str(trace_log),
            str(fg),
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    changed: dict[str, list[str]] = {}
    synced: set[str] = set()
    root_s = str(root_filter)
    for line in trace_log.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.endswith("= 0"):
            continue
        if re.search(r"\b(mkdir|mkdirat|link|linkat|rename|renameat|renameat2)\(", line):
            quoted = re.findall(r'"([^"]+)"', line)
            if quoted:
                target = quoted[-1]
                if root_s in target:
                    folder = str(pathlib.Path(target).parent)
                    changed.setdefault(folder, []).append(pathlib.Path(target).name)
                    synced.discard(folder)
        else:
            m = re.search(r"f(?:data)?sync\(\d+<([^>]+)>\)", line)
            if m:
                synced.add(m.group(1))
    return proc.returncode, proc.stdout, proc.stderr, changed, synced


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work-dir", required=True)
    args = parser.parse_args()

    fg = pathlib.Path(args.fg)
    work = pathlib.Path(args.work_dir)
    preload_all = build_interposer(work)
    preload_custody = compile_interposer(work, "fail_custody_parent_fsync", CUSTODY_PARENT_INTERPOSER_C)
    preload_releases = compile_interposer(work, "fail_releases_dir_fsync", RELEASES_DIR_INTERPOSER_C)
    if preload_all is None or preload_custody is None or preload_releases is None:
        print(json.dumps({"status": "skipped", "reason": "no_c_compiler_for_e2e_fsync_interposer"}))
        return 77

    has_strace = shutil.which("strace") is not None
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

        rc, tag_out, err, _ = run_fg(fg, [
            "tag", "create", str(store), TENANT, REPO, "--trusted-local",
            "--principal", PRINCIPAL, "--idempotency-key", f"k-tag-{fmt}",
            "--ref", "refs/tags/v1.0.0", "--target", cand_commit,
            "--object-format", fmt,
        ])
        assert rc == 0, f"tag create failed: {tag_out} {err}"

        rc, _, err, _ = run_fg(fg, [
            "release", "create", str(store), TENANT, REPO, "--trusted-local",
            "--principal", PRINCIPAL, "--idempotency-key", f"k-rel-{fmt}",
            "--number", "1", "--tag", "refs/tags/v1.0.0", "--name", "v1.0.0",
            "--object-format", fmt,
        ])
        assert rc == 0, f"release create failed: {err}"

        # 1. Broad dir-fsync refusal: fg doctor reports FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE.
        rc_doc_bad, out_doc_bad, err_doc_bad, ms_doc_bad = run_fg(
            fg, ["doctor", str(store), TENANT, REPO, "--json"], preload=preload_all
        )
        assert "FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE" in out_doc_bad, (
            f"{fmt} doctor under refused dir fsync must report FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE: "
            f"rc={rc_doc_bad} out={out_doc_bad} err={err_doc_bad}"
        )
        assert "lower_durability" in out_doc_bad or "directory_sync_unsupported" in out_doc_bad, out_doc_bad

        # 2a. Broad dir-fsync refusal: release upload refuses (object-store layer).
        asset_file = base / "release-asset.bin"
        payload = b"frankengit-release-payload-v1\n"
        asset_file.write_bytes(payload)
        rc_up_broad, out_up_broad, err_up_broad, _ = run_fg(
            fg,
            [
                "release", "attach-asset", str(store), TENANT, REPO, "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"k-up-broad-{fmt}",
                "--number", "1", "--expected-version", "1",
                "--name", "release-asset.bin", "--file", str(asset_file),
                "--object-format", fmt,
            ],
            preload=preload_all,
        )
        assert rc_up_broad != 0, f"{fmt} broad dir fsync refusal must fail upload: out={out_up_broad}"

        # 2b. Narrow forge-custody parent refusal: reaches attachment custody code directly
        #     and MUST refuse naming `sync_custody_root_parent`, then succeed on healthy retry.
        rc_up_custody, out_up_custody, err_up_custody, ms_up_bad = run_fg(
            fg,
            [
                "release", "attach-asset", str(store), TENANT, REPO, "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"k-up-custody-{fmt}",
                "--number", "1", "--expected-version", "1",
                "--name", "release-asset.bin", "--file", str(asset_file),
                "--object-format", fmt,
            ],
            preload=preload_custody,
        )
        assert rc_up_custody != 0, f"{fmt} custody parent fsync refusal must fail upload"
        combined_custody = out_up_custody + err_up_custody
        assert "sync_custody_root_parent" in combined_custody, (
            f"{fmt} expected sync_custody_root_parent refusal, got: {combined_custody}"
        )

        # 3. Permitted twin & healthy retry: doctor passes, attach-asset retry syncs <store> and succeeds.
        rc_doc_ok, out_doc_ok, err_doc_ok, ms_doc_ok = run_fg(
            fg, ["doctor", str(store), TENANT, REPO, "--json"]
        )
        assert rc_doc_ok == 0 and "FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE" not in out_doc_ok, out_doc_ok + err_doc_ok

        t0 = time.monotonic()
        rc_up_ok, out_up_ok, err_up_ok, _, synced_upload = run_fg_straced_dir_syncs(
            fg,
            [
                "release", "attach-asset", str(store), TENANT, REPO, "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"k-up-ok-{fmt}",
                "--number", "1", "--expected-version", "1",
                "--name", "release-asset.bin", "--file", str(asset_file),
                "--object-format", fmt,
            ],
            base / "trace-attach-retry.log",
            store,
        )
        ms_up_ok = int((time.monotonic() - t0) * 1000)
        assert rc_up_ok == 0, f"{fmt} permitted release upload retry failed: {out_up_ok} {err_up_ok}"
        if has_strace:
            assert str(store.resolve()) in synced_upload, (
                f"{fmt} attach-asset retry did not sync store root {store.resolve()}: synced={synced_upload}"
            )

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

        # 4. export-sidecar durability table (AC 1 & 2):
        #    (a) healthy twin syncs every directory that received new entries (<out>, <out>/assets, <out>/assets/releases);
        #    (b) refused sync of assets/releases exits non-zero naming sync_export_parent;
        #    (c) healthy retry on the same <out> dir exits 0 AND explicitly syncs assets/releases & assets.
        out_twin = base / "export-twin"
        rc_exp_twin, exp_twin_out, exp_twin_err, changed_twin, synced_twin = run_fg_straced_dir_syncs(
            fg,
            [
                "release", "export-sidecar", str(store), TENANT, REPO, "--trusted-local",
                "--out", str(out_twin), "--object-format", fmt,
            ],
            base / "trace-export-twin.log",
            out_twin,
        )
        assert rc_exp_twin == 0, f"{fmt} export-sidecar twin failed: {exp_twin_out} {exp_twin_err}"
        if has_strace:
            unsynced_twin = [folder for folder in changed_twin if folder not in synced_twin]
            assert not unsynced_twin, (
                f"{fmt} export-sidecar twin left newly populated directories unsynced: "
                f"{unsynced_twin} (changed={changed_twin}, synced={synced_twin})"
            )
            assert str((out_twin / "assets" / "releases").resolve()) in synced_twin, synced_twin

        out_retry = base / "export-retry"
        rc_exp_refused, exp_ref_out, exp_ref_err, _ = run_fg(
            fg,
            [
                "release", "export-sidecar", str(store), TENANT, REPO, "--trusted-local",
                "--out", str(out_retry), "--object-format", fmt,
            ],
            preload=preload_releases,
        )
        assert rc_exp_refused != 0, f"{fmt} export-sidecar must refuse when assets/releases sync fails"
        combined_exp_ref = exp_ref_out + exp_ref_err
        assert "sync_export_parent" in combined_exp_ref, (
            f"{fmt} expected sync_export_parent refusal on export-sidecar, got: {combined_exp_ref}"
        )

        rc_exp_retry, exp_ret_out, exp_ret_err, changed_retry, synced_retry = run_fg_straced_dir_syncs(
            fg,
            [
                "release", "export-sidecar", str(store), TENANT, REPO, "--trusted-local",
                "--out", str(out_retry), "--object-format", fmt,
            ],
            base / "trace-export-retry.log",
            out_retry,
        )
        assert rc_exp_retry == 0, f"{fmt} export-sidecar retry failed: {exp_ret_out} {exp_ret_err}"
        if has_strace:
            unsynced_retry = [folder for folder in changed_retry if folder not in synced_retry]
            assert not unsynced_retry, (
                f"{fmt} export-sidecar retry left directories unsynced: {unsynced_retry}"
            )
            releases_dir_s = str((out_retry / "assets" / "releases").resolve())
            assets_dir_s = str((out_retry / "assets").resolve())
            assert releases_dir_s in synced_retry, (
                f"{fmt} export-sidecar retry did not sync {releases_dir_s}: synced={synced_retry}"
            )
            assert assets_dir_s in synced_retry, (
                f"{fmt} export-sidecar retry did not sync {assets_dir_s}: synced={synced_retry}"
            )

        results.append({
            "format": fmt,
            "doctor_bad_ms": ms_doc_bad,
            "upload_custody_bad_rc": rc_up_custody,
            "upload_bad_ms": ms_up_bad,
            "doctor_ok_ms": ms_doc_ok,
            "upload_ok_ms": ms_up_ok,
            "export_refused_rc": rc_exp_refused,
            "export_retry_rc": rc_exp_retry,
            "strace_verified": has_strace,
        })

    print(json.dumps({"status": "ok", "results": results}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
