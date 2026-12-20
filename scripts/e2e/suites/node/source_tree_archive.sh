#!/usr/bin/env bash
# GCM-035: End-to-end deterministic source tree archive generation via real
# prebuilt `fg tree --output` (tar ustar & stored zip) and live HTTP
# `POST /<repo>.git/api/v1/source/archive` across BOTH SHA-1 and SHA-256
# repositories (frankengit-p1rs).
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init node-source-tree-archive
fge_kind e2e-binary
fge_context bead frankengit-fg028b-e2e-campaign-ld7
fge_context related_beads frankengit-p1rs
fge_context helper_runtime python3
fge_context crates fgit-forge,fgit-node,fgit-cli
fge_context evidence_class e2e_binary_source_tree_archive
fge_context non_claim 'Covers deterministic tar (ustar) and stored zip archives over committed trees via CLI and loopback HTTP in SHA-1 and SHA-256; does not claim compression, ZIP64, gitattributes export-subst, or submodule fetching.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd FG-GCM035-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN"
if [ ! -f "$FG_BIN" ] || [ ! -x "$FG_BIN" ]; then
  fge_die "FG_BIN must name a prebuilt executable fg binary (got: ${FG_BIN:-<empty>})"
fi
command -v python3 >/dev/null || fge_die 'python3 is required to verify tar/zip archive bytes and drive HTTP requests'
FG_SHA256="$(fge_digest_file "$FG_BIN")"
fge_context fg_sha256 "$FG_SHA256"
fge_context fg_digest "$FG_SHA256"

WORK="$(fge_tempdir source-tree-archive)"
DRIVER="$WORK/driver.py"
SUMMARY="$FGE_ARTIFACT_DIR/evidence/source-tree-archive-summary.ndjson"
mkdir -p "$(dirname "$SUMMARY")"

cat > "$DRIVER" <<'PYEOF'
#!/usr/bin/env python3
import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path

TENANT = "11" * 16
REPOSITORY = "22" * 16
ACTOR = "33" * 16


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def write_loose_object(git_dir: Path, alg: str, otype: str, body: bytes) -> bytes:
    header = f"{otype} {len(body)}\0".encode("ascii")
    raw = header + body
    oid = hashlib.sha1(raw).digest() if alg == "sha1" else hashlib.sha256(raw).digest()
    hex_id = oid.hex()
    obj_path = git_dir / "objects" / hex_id[:2] / hex_id[2:]
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    if not obj_path.exists():
        obj_path.write_bytes(zlib.compress(raw, level=1))
    return oid


def build_tree(git_dir: Path, alg: str, entries: list[tuple[str, bytes, bytes]]) -> bytes:
    """entries: list of (mode_str, raw_name_bytes, oid_bytes)"""
    def sort_key(item: tuple[str, bytes, bytes]) -> bytes:
        mode, name, _ = item
        return name + (b"/" if mode == "40000" else b"")

    parts = []
    for mode, name, oid in sorted(entries, key=sort_key):
        parts.append(mode.encode("ascii") + b" " + name + b"\0" + oid)
    return write_loose_object(git_dir, alg, "tree", b"".join(parts))


def build_commit(
    git_dir: Path,
    alg: str,
    tree_oid: bytes,
    parents: list[bytes],
    timestamp: int,
    message: str,
) -> bytes:
    lines = [f"tree {tree_oid.hex()}"]
    for p in parents:
        lines.append(f"parent {p.hex()}")
    lines.append(f"author Archive Test <archive@frankengit.invalid> {timestamp} +0000")
    lines.append(f"committer Archive Test <archive@frankengit.invalid> {timestamp} +0000")
    lines.append("")
    lines.append(message)
    return write_loose_object(git_dir, alg, "commit", ("\n".join(lines) + "\n").encode("utf-8"))


def build_fixture_repo(git_dir: Path, alg: str) -> dict:
    (git_dir / "objects").mkdir(parents=True, exist_ok=True)
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    if alg == "sha1":
        cfg = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    else:
        cfg = "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
    (git_dir / "config").write_text(cfg, encoding="utf-8")
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    readme_bytes = f"# FrankenGit Archive Fixture ({alg})\n".encode("utf-8")
    exec_bytes = b"#!/bin/sh\nprintf 'ok\\n'\n"
    binary_bytes = bytes(range(256)) + b"\x00\xff\xfe\x01binary-payload-" + alg.encode("ascii")
    rel_link_target = b"README.md"
    escape_link_target = b"../../etc/passwd"
    gitlink_oid = hashlib.sha1(b"submod-pin").digest() if alg == "sha1" else hashlib.sha256(b"submod-pin").digest()

    readme_oid = write_loose_object(git_dir, alg, "blob", readme_bytes)
    exec_oid = write_loose_object(git_dir, alg, "blob", exec_bytes)
    bin_oid = write_loose_object(git_dir, alg, "blob", binary_bytes)
    rel_link_oid = write_loose_object(git_dir, alg, "blob", rel_link_target)
    esc_link_oid = write_loose_object(git_dir, alg, "blob", escape_link_target)

    # clean/: regular file, executable script, binary blob, contained relative symlink, gitlink
    bin_tree = build_tree(git_dir, alg, [("100755", b"run.sh", exec_oid)])
    data_tree = build_tree(git_dir, alg, [("100644", b"blob.bin", bin_oid)])
    clean_tree = build_tree(
        git_dir,
        alg,
        [
            ("100644", b"README.md", readme_oid),
            ("120000", b"rel_readme", rel_link_oid),
            ("40000", b"bin", bin_tree),
            ("40000", b"data", data_tree),
            ("160000", b"submod", gitlink_oid),
        ],
    )

    # raw/: non-UTF-8 raw filename bytes (valid in tar ustar, refused in zip!)
    raw_name = b"entry_\xff_raw.bin"
    raw_tree = build_tree(git_dir, alg, [("100644", raw_name, bin_oid)])

    # badlink/: escaping symlink (refused in both tar and zip!)
    badlink_tree = build_tree(git_dir, alg, [("120000", b"escape", esc_link_oid)])

    # deep/: 66 nested directories (> 64 level archive depth budget -> budget refusal!)
    cur_tree = build_tree(git_dir, alg, [("100644", b"leaf.txt", readme_oid)])
    for lvl in range(66):
        cur_tree = build_tree(git_dir, alg, [("40000", f"d{lvl:02d}".encode("ascii"), cur_tree)])
    deep_tree = cur_tree

    root_tree = build_tree(
        git_dir,
        alg,
        [
            ("40000", b"clean", clean_tree),
            ("40000", b"raw", raw_tree),
            ("40000", b"badlink", badlink_tree),
            ("40000", b"deep", deep_tree),
        ],
    )
    commit_oid = build_commit(git_dir, alg, root_tree, [], 1700001000, f"archive fixture ({alg})")
    (git_dir / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")

    return {
        "commit": commit_oid.hex(),
        "readme": readme_bytes,
        "exec": exec_bytes,
        "binary": binary_bytes,
        "raw_name": raw_name,
    }


def run_fg(fg_bin: str, args: list[str], expected_exit: int, label: str) -> subprocess.CompletedProcess:
    proc = subprocess.run([fg_bin, *args], capture_output=True, text=True, check=False)
    if proc.returncode != expected_exit:
        raise RuntimeError(
            f"{label}: expected exit {expected_exit}, got {proc.returncode}\n"
            f"stdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-2000:]}"
        )
    return proc


def verify_clean_tar(tar_bytes: bytes, fixture: dict) -> None:
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        members = {m.name: m for m in tf.getmembers()}
        require("source" in members or "source/" in members, f"missing source root dir in tar: {sorted(members)}")
        for name in ("source/README.md", "source/bin/run.sh", "source/data/blob.bin", "source/rel_readme"):
            require(name in members, f"missing {name} in tar: {sorted(members)}")
        require(
            "source/submod" in members or "source/submod/" in members,
            f"missing gitlink directory source/submod in tar: {sorted(members)}",
        )
        sub = members.get("source/submod") or members["source/submod/"]
        require(sub.isdir(), f"gitlink must be empty directory in tar, got type {sub.type!r}")
        for m in members.values():
            require(m.mtime == 0, f"tar entry {m.name} must have deterministic mtime 0, got {m.mtime}")
        require(members["source/bin/run.sh"].mode & 0o777 == 0o755, f"exec mode lost: {oct(members['source/bin/run.sh'].mode)}")
        require(members["source/README.md"].mode & 0o777 == 0o644, f"reg mode wrong: {oct(members['source/README.md'].mode)}")
        require(members["source/rel_readme"].issym(), "rel_readme must be symlink")
        require(members["source/rel_readme"].linkname == "README.md", f"wrong symlink target: {members['source/rel_readme'].linkname!r}")
        require(tf.extractfile("source/README.md").read() == fixture["readme"], "tar README bytes mismatch")
        require(tf.extractfile("source/bin/run.sh").read() == fixture["exec"], "tar run.sh bytes mismatch")
        require(tf.extractfile("source/data/blob.bin").read() == fixture["binary"], "tar binary bytes mismatch")


def verify_clean_zip(zip_bytes: bytes, fixture: dict) -> None:
    with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zf:
        infos = {i.filename: i for i in zf.infolist()}
        for name in ("source/", "source/README.md", "source/bin/run.sh", "source/data/blob.bin", "source/rel_readme", "source/submod/"):
            require(name in infos, f"missing {name} in zip: {sorted(infos)}")
        for info in infos.values():
            require(info.compress_type == zipfile.ZIP_STORED, f"zip entry {info.filename} must be stored")
            require(info.date_time == (1980, 1, 1, 0, 0, 0), f"zip entry {info.filename} mtime must be 1980-01-01, got {info.date_time}")
        exec_mode = (infos["source/bin/run.sh"].external_attr >> 16) & 0o777
        reg_mode = (infos["source/README.md"].external_attr >> 16) & 0o777
        link_type = (infos["source/rel_readme"].external_attr >> 16) & 0o170000
        require(exec_mode == 0o755, f"zip exec mode lost: {oct(exec_mode)}")
        require(reg_mode == 0o644, f"zip reg mode wrong: {oct(reg_mode)}")
        require(link_type == 0o120000, f"zip symlink mode wrong: {oct(link_type)}")
        require(zf.read("source/README.md") == fixture["readme"], "zip README bytes mismatch")
        require(zf.read("source/bin/run.sh") == fixture["exec"], "zip run.sh bytes mismatch")
        require(zf.read("source/data/blob.bin") == fixture["binary"], "zip binary bytes mismatch")
        require(zf.read("source/rel_readme") == b"README.md", "zip symlink payload mismatch")


def http_post_archive(url: str, token: str, form: dict[str, str], method: str = "POST") -> tuple[int, dict[str, str], bytes]:
    body = urllib.parse.urlencode(form).encode("ascii") if method == "POST" else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def run_format(fg_bin: str, alg: str) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"fg-gcm035-{alg}-") as td:
        root = Path(td)
        git_src = root / "src.git"
        storage = root / "primary"
        fixture = build_fixture_repo(git_src, alg)

        run_fg(fg_bin, ["init", str(storage), TENANT, REPOSITORY, alg], 0, f"fg init ({alg})")
        doc_proc = run_fg(fg_bin, ["doctor", str(storage), TENANT, REPOSITORY, "--json"], 0, f"fg doctor ({alg})")
        incarnation = json.loads(doc_proc.stdout)["repository_incarnation"]
        run_fg(
            fg_bin,
            ["import", str(storage), TENANT, REPOSITORY, ACTOR, f"gcm035-{alg}", str(git_src)],
            0,
            f"fg import ({alg})",
        )

        # 1) CLI tar (ustar) deterministic twice + full structural/content verification
        tar_1 = root / "clean-1.tar"
        tar_2 = root / "clean-2.tar"
        base_tree_args = [
            "tree",
            str(storage),
            TENANT,
            REPOSITORY,
            "--trusted-local",
            "--ref",
            "refs/heads/main",
            "--object-format",
            alg,
        ]
        p_tar1 = run_fg(fg_bin, [*base_tree_args, "--path", "clean", "--output", str(tar_1)], 0, f"fg tree tar 1 ({alg})")
        run_fg(fg_bin, [*base_tree_args, "--path", "clean", "--output", str(tar_2), "--archive-format", "tar"], 0, f"fg tree tar 2 ({alg})")
        tar_receipt = json.loads(p_tar1.stdout)
        require(tar_receipt["type"] == "source_tree_export", f"unexpected receipt: {tar_receipt}")
        require(tar_receipt["gitlink_directories"] == 1, f"expected 1 gitlink dir, got {tar_receipt}")
        require(tar_receipt["symlink_followed"] is False and tar_receipt["submodules_materialized"] is False, "safety flags false")
        tar_bytes = tar_1.read_bytes()
        require(tar_bytes == tar_2.read_bytes(), f"tar output non-deterministic ({alg})")
        verify_clean_tar(tar_bytes, fixture)

        # 2) CLI zip deterministic twice + full structural/content verification
        zip_1 = root / "clean-1.zip"
        zip_2 = root / "clean-2.zip"
        run_fg(fg_bin, [*base_tree_args, "--path", "clean", "--output", str(zip_1), "--archive-format", "zip"], 0, f"fg tree zip 1 ({alg})")
        run_fg(fg_bin, [*base_tree_args, "--path", "clean", "--output", str(zip_2), "--archive-format", "zip"], 0, f"fg tree zip 2 ({alg})")
        zip_bytes = zip_1.read_bytes()
        require(zip_bytes == zip_2.read_bytes(), f"zip output non-deterministic ({alg})")
        verify_clean_zip(zip_bytes, fixture)

        # 3) Raw non-UTF-8 filename: preserved in tar ustar, refused in zip!
        raw_tar = root / "raw.tar"
        raw_zip = root / "raw.zip"
        run_fg(fg_bin, [*base_tree_args, "--path", "raw", "--output", str(raw_tar), "--archive-format", "tar"], 0, f"raw filename tar ({alg})")
        require(b"source/" + fixture["raw_name"] in raw_tar.read_bytes(), "raw non-UTF-8 filename missing in tar header")
        run_fg(fg_bin, [*base_tree_args, "--path", "raw", "--output", str(raw_zip), "--archive-format", "zip"], 2, f"raw filename zip refused ({alg})")
        require(not raw_zip.exists(), "refused zip must not create output file")

        # 4) Escaping symlink refused in both tar and zip, creating no file!
        bad_tar = root / "bad.tar"
        bad_zip = root / "bad.zip"
        run_fg(fg_bin, [*base_tree_args, "--path", "badlink", "--output", str(bad_tar)], 2, f"escaping symlink tar refused ({alg})")
        run_fg(fg_bin, [*base_tree_args, "--path", "badlink", "--output", str(bad_zip), "--archive-format", "zip"], 2, f"escaping symlink zip refused ({alg})")
        require(not bad_tar.exists() and not bad_zip.exists(), "escaping symlink refusal must not publish files")

        # 5) Over-budget nesting (>64 levels) refused fail-closed!
        deep_tar = root / "deep.tar"
        run_fg(fg_bin, [*base_tree_args, "--path", "deep", "--output", str(deep_tar)], 2, f"over-depth budget tar refused ({alg})")
        require(not deep_tar.exists(), "over-budget refusal must not publish file")

        # 6) Existing-file non-overwrite + unknown --archive-format refusal!
        sentinel = root / "existing.tar"
        sentinel_bytes = b"DO-NOT-OVERWRITE-SENTINEL\n"
        sentinel.write_bytes(sentinel_bytes)
        run_fg(fg_bin, [*base_tree_args, "--path", "clean", "--output", str(sentinel)], 2, f"existing output non-overwrite ({alg})")
        require(sentinel.read_bytes() == sentinel_bytes, "existing file must remain untouched on refusal")
        run_fg(fg_bin, [*base_tree_args, "--path", "clean", "--output", str(root / "badfmt.out"), "--archive-format", "gzip"], 2, f"unknown archive format refused ({alg})")

        # 7) Live HTTP POST /<repo>.git/api/v1/source/archive via fg serve-http!
        stop_file = root / "http.stop"
        token_value = hashlib.sha256(f"gcm035-http-token-{alg}".encode("ascii")).hexdigest()
        token_digest = hashlib.sha256(token_value.encode("ascii")).hexdigest()
        creds_file = root / "http.credentials"
        creds_file.write_text(
            f"frankengit-http-credentials-v3 {TENANT} {REPOSITORY} {incarnation}\n"
            f"{token_digest} {ACTOR} read all token\n",
            encoding="ascii",
        )
        os.chmod(creds_file, 0o600)
        srv_out = root / "http.stdout"
        srv_err = root / "http.stderr"
        with srv_out.open("w", encoding="utf-8") as out_fh, srv_err.open("w", encoding="utf-8") as err_fh:
            srv = subprocess.Popen(
                [
                    fg_bin,
                    "serve-http",
                    str(storage),
                    TENANT,
                    REPOSITORY,
                    "127.0.0.1:0",
                    "--trusted-local",
                    "--credentials-file",
                    str(creds_file),
                    "--allow-source",
                    "--continuous",
                    "--stop-file",
                    str(stop_file),
                ],
                stdout=out_fh,
                stderr=err_fh,
                text=True,
            )
            http_url = None
            try:
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline:
                    for line in srv_out.read_text(encoding="utf-8").splitlines():
                        line = line.strip()
                        if line.startswith("{"):
                            doc = json.loads(line)
                            if doc.get("type") == "smart_http_listening":
                                http_url = doc["url"]
                                break
                    if http_url is not None or srv.poll() is not None:
                        break
                    time.sleep(0.05)
                require(http_url is not None, f"fg serve-http failed to listen: {srv_err.read_text(encoding='utf-8')[-2000:]}")
                archive_url = f"{http_url}/api/v1/source/archive"

                # HTTP TAR matches CLI TAR byte-for-byte!
                st, hdrs, body = http_post_archive(
                    archive_url,
                    token_value,
                    {"ref": "refs/heads/main", "object_format": alg, "path_hex": b"clean".hex(), "archive_format": "tar"},
                )
                require(st == 200, f"HTTP tar expected 200, got {st}: {body[:200]!r}")
                require(hdrs.get("content-type") == "application/x-tar", f"bad tar content-type: {hdrs}")
                require(hdrs.get("x-frankengit-archive-gitlinks") == "1", f"missing gitlinks header: {hdrs}")
                require(body == tar_bytes, f"HTTP tar bytes diverged from CLI tar ({alg})")

                # HTTP ZIP matches CLI ZIP byte-for-byte!
                st, hdrs, body = http_post_archive(
                    archive_url,
                    token_value,
                    {"ref": "refs/heads/main", "object_format": alg, "path_hex": b"clean".hex(), "archive_format": "zip"},
                )
                require(st == 200, f"HTTP zip expected 200, got {st}: {body[:200]!r}")
                require(hdrs.get("content-type") == "application/zip", f"bad zip content-type: {hdrs}")
                require(body == zip_bytes, f"HTTP zip bytes diverged from CLI zip ({alg})")

                # HTTP escaping symlink -> 409 Conflict!
                st, _, body = http_post_archive(
                    archive_url,
                    token_value,
                    {"ref": "refs/heads/main", "object_format": alg, "path_hex": b"badlink".hex(), "archive_format": "tar"},
                )
                require(st == 409, f"HTTP escaping symlink expected 409, got {st}: {body[:200]!r}")

                # HTTP over-depth nesting -> 413 Payload Too Large!
                st, _, body = http_post_archive(
                    archive_url,
                    token_value,
                    {"ref": "refs/heads/main", "object_format": alg, "path_hex": b"deep".hex(), "archive_format": "tar"},
                )
                require(st == 413, f"HTTP over-depth archive expected 413, got {st}: {body[:200]!r}")

                # HTTP unknown format -> 400 Bad Request, GET -> 405 Method Not Allowed!
                st, _, _ = http_post_archive(
                    archive_url,
                    token_value,
                    {"ref": "refs/heads/main", "object_format": alg, "path_hex": b"clean".hex(), "archive_format": "tar.gz"},
                )
                require(st == 400, f"HTTP unknown archive_format expected 400, got {st}")
                st, _, _ = http_post_archive(archive_url, token_value, {}, method="GET")
                require(st == 405, f"HTTP GET archive expected 405, got {st}")
            finally:
                stop_file.write_text("stop\n", encoding="utf-8")
                try:
                    srv.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    srv.terminate()
                    srv.wait(timeout=5)

        return {
            "object_format": alg,
            "commit": fixture["commit"],
            "tar_bytes": len(tar_bytes),
            "tar_sha256": hashlib.sha256(tar_bytes).hexdigest(),
            "zip_bytes": len(zip_bytes),
            "zip_sha256": hashlib.sha256(zip_bytes).hexdigest(),
            "cli_http_byte_identical": True,
            "raw_non_utf8_tar_ok_zip_refused": True,
            "escaping_symlink_refused": True,
            "over_depth_budget_refused": True,
            "existing_file_non_overwrite": True,
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg-bin", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()
    records = [run_format(args.fg_bin, "sha1"), run_format(args.fg_bin, "sha256")]
    Path(args.summary).write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in records) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
PYEOF
chmod 0755 "$DRIVER"

fge_phase action
rc=0
fge_capture driver_run python3 -IB "$DRIVER" --fg-bin "$FG_BIN" --summary "$SUMMARY" || rc=$?
if [ "$rc" -ne 0 ] && [ -f "$FGE_ARTIFACT_DIR/capture/driver_run.stderr" ]; then
  cat "$FGE_ARTIFACT_DIR/capture/driver_run.stderr" >&2
fi

fge_phase assert
fge_assert_eq FG-GCM035-002 0 "$rc" 'CLI fg tree --output and HTTP POST /api/v1/source/archive tar/zip determinism, fidelity, and refusals pass in SHA-1 and SHA-256'
fge_assert_file FG-GCM035-003 "$SUMMARY" 'Structured SHA-1 & SHA-256 archive verification summary artifact written'

fge_phase teardown
fge_note summary 'Verified GCM-035 deterministic tar (ustar) & stored zip source archives across SHA-1 and SHA-256 via fg tree --output and live fg serve-http POST /api/v1/source/archive.'
