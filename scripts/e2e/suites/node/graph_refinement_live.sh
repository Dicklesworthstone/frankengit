#!/usr/bin/env bash
# E2E suite: Live Graph + Offline Semantic Refinement & Integer Knapsack-CELF
# Context Packets across `fg search`, `fg related`, `fg serve-http`, and `fg mcp`
# (`frankengit-6f16`, Plan §27 / §47 D10 / DoD 11).
#
# Drives the prebuilt fg, shipped Node source client and pinned sandboxed
# Git oracle on isolated loopback. Use the Node version in tests/node-version.
#
# Usage:
#   FGE_NODE=/abs/path/to/node FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/node/graph_refinement_live.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init node-graph-refinement-live
fge_kind e2e-binary
fge_context bead frankengit-6f16
fge_context helper_runtime python3
NODE="${FGE_NODE:-$(command -v node || true)}"
fge_context evidence_class e2e_binary_graph_refinement_live
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Verifies live OneNode::refine_source_initial_local_in hybrid graph+semantic refinement and integer Knapsack-CELF context packets across real fg search (--initial/--context/--progressive), fg related, fg serve-http, and fg mcp in both SHA-1 and SHA-256 locally, including budget=0 fallback, private-repo authorization refusal, and invalid-flag refusal; does not claim external neural model quality or multi-region replication.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
elif [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/release/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/release/fg"
fi

fge_assert_cmd REFINE-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
refinement_tools_available() {
  command -v python3 && test -x "$GIT_ORACLE_BIN" && test -x "$NODE" &&
    "$NODE" "$REPO_ROOT/scripts/verify_js.mjs" runtime
}
refinement_integer_sources() {
  python3 -IB - "$@" <<'PY'
import re
import sys
from pathlib import Path

for path in sys.argv[1:]:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    assert lines[0] == "#![forbid(unsafe_code)]"
    for line in lines:
        if not line.lstrip().startswith("//"):
            assert not re.search(r"\bf(?:32|64)\b", line), (path, line)
PY
}
fge_assert_cmd REFINE-002 'python3, pinned Node and pinned git oracle are available' refinement_tools_available
fge_assert_cmd REFINE-003 'celf_context.rs and local_semantic.rs forbid unsafe and use zero floats in code' \
  refinement_integer_sources \
    "$REPO_ROOT/crates/fgit-graph/src/refinement/celf_context.rs" \
    "$REPO_ROOT/crates/fgit-graph/src/refinement/local_semantic.rs"

FG_DIGEST="$(fge_digest_file "$FG_BIN")"
fge_context fg_digest "$FG_DIGEST"

WORK="$(fge_tempdir node-graph-refinement-live)"
SUMMARY_REL="graph_refinement_live_summary.json"
NDJSON_REL="graph_refinement_live_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 180 graph-refinement-live-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB - \
    "$FG_BIN" "$GIT_ORACLE_BIN" "$WORK" "$SUMMARY_JSON" "$NDJSON_LOG" \
    "$NODE" "$REPO_ROOT/scripts/fg_source_context.mjs" "$FG_DIGEST" <<'PY' || true
import hashlib
import http.client
import json
import os
import select
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlencode, urlparse

fg_bin = Path(sys.argv[1]).resolve()
git_bin = Path(sys.argv[2]).resolve()
work = Path(sys.argv[3]).resolve()
summary_path = Path(sys.argv[4]).resolve()
ndjson_path = Path(sys.argv[5]).resolve()
context_cli = sys.argv[6:8]

TENANT = "61616161616161616161616161616161"
OTHER_TENANT = "64646464646464646464646464646464"
OTHER_PATH = "private/second_tenant.rs"
OWNER = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OUTSIDER = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
HTTP_TOKEN_A = "c" * 64
HTTP_TOKEN_B = "d" * 64


def run_cmd(cmd: list[str], *, cwd: Path | None = None, env: dict | None = None,
            stdin_text: str | None = None, allow_fail: bool = False) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if not allow_fail and proc.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def parse_json_output(text: str, label: str) -> dict:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            return json.loads(s)
    raise RuntimeError(f"no JSON object found in {label}: {text!r}")


def build_git_corpus(src_dir: Path, obj_fmt: str, private: bool) -> None:
    src_dir.mkdir(parents=True, exist_ok=True)
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Refine Test",
        "GIT_AUTHOR_EMAIL": "refine@frankengit.invalid",
        "GIT_COMMITTER_NAME": "Refine Test",
        "GIT_COMMITTER_EMAIL": "refine@frankengit.invalid",
        "GIT_AUTHOR_DATE": "2026-12-19T12:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-19T12:00:00Z",
    }
    init_args = [str(git_bin), "init", "-b", "main"]
    if obj_fmt == "sha256":
        init_args.append("--object-format=sha256")
    run_cmd(init_args, cwd=src_dir, env=git_env)

    # Commit 1: multi-package corpus (standalone word `authority` across packages).
    files_c1 = {
        "crates/auth/consensus_head.rs": "// authority consensus head\npub fn consensus_head() -> u64 { witness_check() }\n",
        "crates/auth/witness.rs": "// authority witness verification\npub fn witness_check() -> u64 { seal_check() }\n",
        "crates/auth/seal.rs": "// authority seal check\npub fn seal_check() -> u64 { 7 }\n",
        "crates/ui/banner.rs": "// authority banner\npub fn render_banner() { let _ = \"authority\"; }\n",
        "crates/storage/pack.rs": "// authority pack writer\npub fn pack_write() -> u64 { 11 }\n",
    }
    if private:
        files_c1[OTHER_PATH] = "// authority for second tenant only\n"
    # Keep the five authority hits for the small-pool control. The separate
    # catalog query reaches the CELF threshold at the node's 32-file limit.
    for i in range(32):
        files_c1[f"crates/inventory/item_{i:02}.rs"] = (
            f"// catalog inventory group {i % 4}\npub fn item_{i:02}() -> u64 {{ {i} }}\n"
        )
    for rel, body in files_c1.items():
        p = src_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    run_cmd([str(git_bin), "add", "."], cwd=src_dir, env=git_env)
    run_cmd([str(git_bin), "commit", "-m", "initial multi-package corpus"], cwd=src_dir, env=git_env)

    # Commit 2: co-change consensus_head.rs + witness.rs + seal.rs.
    (src_dir / "crates/auth/consensus_head.rs").write_text(
        "// authority consensus head v2\npub fn consensus_head() -> u64 { witness_check() + 1 }\n", encoding="utf-8"
    )
    (src_dir / "crates/auth/witness.rs").write_text(
        "// authority witness verification v2\npub fn witness_check() -> u64 { seal_check() + 2 }\n", encoding="utf-8"
    )
    (src_dir / "crates/auth/seal.rs").write_text(
        "// authority seal check v2\npub fn seal_check() -> u64 { 9 }\n", encoding="utf-8"
    )
    run_cmd([str(git_bin), "add", "."], cwd=src_dir, env=git_env)
    run_cmd([str(git_bin), "commit", "-m", "co-change auth modules"], cwd=src_dir, env=git_env)

    # Commit 3: co-change consensus_head.rs + pack.rs.
    (src_dir / "crates/auth/consensus_head.rs").write_text(
        "// authority consensus head v3\npub fn consensus_head() -> u64 { witness_check() + pack_write() }\n",
        encoding="utf-8",
    )
    (src_dir / "crates/storage/pack.rs").write_text(
        "// authority pack writer v3\npub fn pack_write() -> u64 { 13 }\n", encoding="utf-8"
    )
    run_cmd([str(git_bin), "add", "."], cwd=src_dir, env=git_env)
    run_cmd([str(git_bin), "commit", "-m", "co-change consensus and storage"], cwd=src_dir, env=git_env)


def wait_for_http_ready(proc: subprocess.Popen[str]) -> tuple[int, str]:
    deadline = time.monotonic() + 20.0
    assert proc.stdout is not None
    pending = bytearray()
    # A blocking readline can outlive the deadline even after a partial write.
    while (remaining := deadline - time.monotonic()) > 0:
        if not select.select([proc.stdout], [], [], remaining)[0]:
            break
        chunk = os.read(proc.stdout.fileno(), 4096)
        if not chunk:
            raise RuntimeError(f"fg serve-http closed stdout before readiness (exit={proc.poll()})")
        pending.extend(chunk)
        if len(pending) > 64 * 1024:
            raise RuntimeError("oversized fg serve-http readiness line")
        while b"\n" in pending:
            line, _, pending = pending.partition(b"\n")
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict) and rec.get("type") == "smart_http_listening":
                parsed = urlparse(rec["url"])
                assert parsed.port is not None
                return parsed.port, parsed.path.rstrip("/")
    raise RuntimeError("fg serve-http timed out waiting for smart_http_listening")


def http_post(port: int, path: str, form_body: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    req_headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)",
    }
    if headers:
        req_headers.update(headers)
    try:
        conn.request("POST", path, body=form_body.encode("utf-8"), headers=req_headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


def require_source_error(response: tuple[int, str], status: int, code: str) -> None:
    actual, body = response
    assert actual == status, (actual, status)
    error = json.loads(body)
    assert error["type"] == "source_error" and error["code"] == code, error
    assert "refinement" not in error and "files" not in error, error


term_hex = b"authority".hex()
catalog_hex = b"catalog".hex()
seed_path = "crates/auth/consensus_head.rs"
seed_hex = seed_path.encode("utf-8").hex()

formats_summary: dict[str, dict] = {}
receipts: list[dict] = []
servers: list[subprocess.Popen[str]] = []

def seed(fmt_dir, obj_fmt, tenant, repo_hex, owner):
    git_src = fmt_dir / "git-src"
    store = fmt_dir / "node-store"
    build_git_corpus(git_src, obj_fmt, tenant == OTHER_TENANT)

    run_cmd([str(fg_bin), "init", str(store), tenant, repo_hex, obj_fmt])

    run_cmd([
        str(fg_bin), "import", str(store), tenant, repo_hex, owner,
        f"refine-import-{obj_fmt}", str(git_src / ".git"),
    ])
    run_cmd([
        str(fg_bin), "index", str(store), tenant, repo_hex, obj_fmt,
        "refs/heads/main", "build", "genesis",
    ])

    legacy_doc = parse_json_output(
        run_cmd([
            str(fg_bin), "search", "--initial", str(store), tenant, repo_hex,
            "--trusted-local", "--object-format", obj_fmt,
            "ref=refs/heads/main", f"term_hex={term_hex}",
        ]).stdout,
        f"cli legacy initial {obj_fmt}",
    )
    assert legacy_doc["semantic_refinement"] is False, legacy_doc
    assert "refinement" not in legacy_doc, legacy_doc
    assert (legacy_doc["tenant_id"], legacy_doc["repository_id"]) == (tenant, repo_hex)
    return store, legacy_doc["repository_incarnation"]


@contextmanager
def source_server(store, tenant, repo_hex, incarnation, owner, token, label):
    creds_file = store.parent / f"{label}.creds"
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    creds_file.write_text(
        f"frankengit-http-credentials-v1 {tenant} {repo_hex} {incarnation}\n"
        f"{digest} {owner} read\n",
        encoding="utf-8",
    )
    creds_file.chmod(0o600)
    stop_file = store.parent / f"{label}.stop"
    proc = subprocess.Popen([
        str(fg_bin), "serve-http", str(store), tenant, repo_hex, "127.0.0.1:0",
        "--trusted-local", "--credentials-file", str(creds_file),
        "--allow-source", "--continuous", "--stop-file", str(stop_file),
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    servers.append(proc)
    try:
        port, route = wait_for_http_ready(proc)
        yield port, route, {"Authorization": f"Bearer {token}"}
    finally:
        try:
            stop_file.write_text("stop\n", encoding="utf-8")
            _, server_err = proc.communicate(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            raise
        assert proc.returncode == 0, (proc.returncode, server_err)


def operator_packet(directory, endpoint, scope, expected, current):
    # The CLI requires private files. Keep the synthetic read token off argv.
    root = directory / ("operator-current" if current else "operator-strict")
    root.mkdir(mode=0o700)

    def private(name, text):
        path = root / name
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            out.write(text)
        return str(path)

    def partial(*args):
        result = run_cmd([*context_cli, *args], allow_fail=True)
        assert result.returncode == 3, (result.returncode, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    query = {
        "schema": "frankengit-source-context-query-v1", "scope": scope,
        "reference": "refs/heads/main", "terms": ["catalog"], "selection": "context-celf-v1",
        "limits": {"context_max_files": 32, "refine_budget_ms": 50, "celf_token_budget": 128},
    }
    if current:
        query["index_source"] = "current-native-v1"
    token = private("token", HTTP_TOKEN_A)
    base = root / "base"
    initial, saved = partial("capture", "--progressive", "--endpoint", endpoint, "--token-file", token,
                             "--query-file", private("query", json.dumps(query)), "--output", str(base))
    assert (initial["phase"], saved["phase"]) == ("Initial", "Refined") and not initial["exported"]
    assert initial["source"] == saved["source"] and not saved["complete"]
    assert saved.get("index_source") == query.get("index_source")
    original = {name: (base / name).read_bytes() for name in ("capture.json", "manifest.json", "context.txt")}
    assert hashlib.sha256(original["manifest.json"]).hexdigest() == saved["manifest_sha256"]
    assert hashlib.sha256(original["capture.json"]).hexdigest() == saved["capture_sha256"]
    captured = json.loads(original["capture.json"])
    assert captured["native_response"]["refinement"]["celf_packet"] == expected
    pin = ["--bundle", str(base), "--expected-sha256", saved["manifest_sha256"]]
    reads = []
    for tokens in (36, 1):
        inspected, = partial("inspect", *pin, "--preview-tokens", str(tokens))
        preview = inspected["budget_preview"]
        positions = sorted((c["preview_position"], c["path_hex"]) for c in preview["candidates"]
                           if c["preview_position"] is not None)
        followup = {"terms": query["terms"], "limits": {"celf_token_budget": tokens}}
        destination = root / f"child-{tokens}"
        child, = partial("continue", *pin, "--followup-file", private(f"query-{tokens}", json.dumps(followup)),
                         "--token-file", token, "--output", str(destination))
        assert child["continued_from"]["manifest_sha256"] == saved["manifest_sha256"]
        assert child["source"] == saved["source"] and child.get("index_source") == query.get("index_source")
        material = json.loads((destination / "capture.json").read_bytes())
        assert material["summary"]["query"]["minimum_lexical"] == saved["lexical_checkpoint"]
        reply = material["native_response"]
        packet = reply["refinement"]["celf_packet"]
        assert packet["token_budget"] == tokens
        assert list(enumerate(packet["selected_paths_hex"], 1)) == positions
        for key in ("mode", "fallback_reason", "token_budget", "total_tokens", "achieved_ppm", "upper_bound_ppm"):
            assert preview[key] == packet[key], key
        assert [f["path_hex"] for f in reply["files"]] == sorted(packet["selected_paths_hex"])
        assert reply["source_blobs_read"] == preview["selected_count"] == len(positions)
        reads.append(reply["source_blobs_read"])
    assert reads == [2, 0], reads
    assert all((base / name).read_bytes() == data for name, data in original.items())
    return reads


def tenant_context(server, obj_fmt, tenant, repo_hex):
    port, route, grant = server
    form = urlencode([
        ("object_format", obj_fmt), ("ref", "refs/heads/main"), ("term_hex", term_hex),
        ("context_selection", "context-weighted-rrf-q16-v1"), ("refine_mode", "hybrid"),
    ])
    status, body = http_post(port, f"{route}/api/v1/source/context-initial", form, grant)
    assert status == 200, (status, body)
    doc = json.loads(body)
    assert doc["complete"] and doc["semantic_refinement"]
    assert doc["retrieval"]["tenant_id"] == tenant and doc["retrieval"]["repository_id"] == repo_hex
    assert doc["source_blobs_read"] == doc["candidate_files"] == len(doc["files"])
    return doc


def progressive_context(body):
    initial, refined = [json.loads(line) for line in body.splitlines()]
    assert (initial["phase"], refined["phase"]) == ("Initial", "Refined")
    assert initial["answer"] == refined["answer"]["retrieval"]
    return refined["answer"]


def check_lexical_floor(server, store, obj_fmt, repo_hex, own, foreign):
    # Both indexes are at the same ordinal. Change only the checkpoint token
    # while holding the tenant, read grant, ref, query and index mode fixed.
    assert own["index_number"] == foreign["index_number"]
    assert own["index_token"] != foreign["index_token"]
    port, route, grant = server
    for current in (False, True):
        query = dict(ref="refs/heads/main", term_hex=catalog_hex, context_selection="context-celf-v1",
                     context_max_files=32, celf_token_budget=128, minimum_lexical_number=own["index_number"])
        if current:
            query["index_source"] = "current-native-v1"
        for token, matches in ((own["index_token"], True), (foreign["index_token"], False)):
            query["minimum_lexical_token"] = token
            form = urlencode(dict(object_format=obj_fmt, **query))
            for mode in ("context-initial", "search-progressive"):
                response = http_post(port, f"{route}/api/v1/source/{mode}", form, grant)
                if not matches:
                    # Even the progressive route must refuse before emitting Initial.
                    require_source_error(response, 409, "index_checkpoint_unavailable")
                    continue
                status, body = response
                assert status == 200, (status, mode)
                doc = progressive_context(body) if mode == "search-progressive" else json.loads(body)
                assert doc["retrieval"]["generation_vector"]["lexical"] == own
                assert doc["files"] and doc.get("index_source") == query.get("index_source")

            result = run_cmd([
                str(fg_bin), "search", "--progressive", str(store), TENANT, repo_hex,
                "--trusted-local", "--object-format", obj_fmt, *(f"{k}={v}" for k, v in query.items()),
            ], allow_fail=True)
            if not matches:
                assert result.returncode == 2 and not result.stdout, result.returncode
                assert "index_checkpoint_unavailable" in result.stderr, result.stderr
            else:
                assert result.returncode == 3, (result.returncode, result.stderr)
                doc = progressive_context(result.stdout)
                assert doc["retrieval"]["generation_vector"]["lexical"] == own
                assert doc["files"] and doc.get("index_source") == query.get("index_source")


formats = (("sha1", "62" * 16), ("sha256", "63" * 16))
sources = {}
for obj_fmt, repo_hex in formats:
    # Keep A's read grant and snapshot live while B imports and queries an
    # extra matching file in a distinct tenant with the same repository ID.
    store, incarnation = seed(work / obj_fmt, obj_fmt, TENANT, repo_hex, OWNER)
    sources[obj_fmt] = store, incarnation
    with source_server(store, TENANT, repo_hex, incarnation, OWNER, HTTP_TOKEN_A, "first") as a:
        before = tenant_context(a, obj_fmt, TENANT, repo_hex)
        other, other_inc = seed(work / obj_fmt / "other", obj_fmt, OTHER_TENANT, repo_hex, OUTSIDER)
        with source_server(other, OTHER_TENANT, repo_hex, other_inc, OUTSIDER, HTTP_TOKEN_B, "second") as b:
            second = tenant_context(b, obj_fmt, OTHER_TENANT, repo_hex)
            check_lexical_floor(a, store, obj_fmt, repo_hex, before["retrieval"]["generation_vector"]["lexical"],
                                second["retrieval"]["generation_vector"]["lexical"])
            after = tenant_context(a, obj_fmt, TENANT, repo_hex)
            first_paths = {file["path_hex"] for file in before["files"]}
            second_paths = {file["path_hex"] for file in second["files"]}
            assert len(first_paths) == 5 and len(second_paths) == 6
            assert second_paths - first_paths == {OTHER_PATH.encode().hex()}
            assert before == after, "the first tenant's context or witnesses changed"
    print(f"{obj_fmt} two granted tenants: {len(first_paths)} and {len(second_paths)} paths, "
          "foreign checkpoint refused at equal ordinal, first response unchanged", flush=True)


for obj_fmt, repo_hex in formats:
    store, incarnation = sources[obj_fmt]
    # 1. CLI hybrid, packet, progressive, budget and refusal cases.

    hybrid_initial = parse_json_output(
        run_cmd([
            str(fg_bin), "search", "--initial", str(store), TENANT, repo_hex,
            "--trusted-local", "--object-format", obj_fmt,
            "--refine-mode", "hybrid", "--refine-budget-ms", "50",
            "ref=refs/heads/main", f"term_hex={term_hex}",
        ]).stdout,
        f"cli hybrid initial {obj_fmt}",
    )
    assert hybrid_initial["semantic_refinement"] is True, hybrid_initial
    assert hybrid_initial["refinement"]["terminal_phase"] == "Refined", hybrid_initial
    assert hybrid_initial["refinement"]["advisory_only"] is True, hybrid_initial
    assert len(hybrid_initial["refinement"]["rank_changes"]) >= 3, hybrid_initial
    assert hybrid_initial["refinement"]["celf_packet"]["submodularity_violations"] == 0, hybrid_initial

    hybrid_context = parse_json_output(
        run_cmd([
            str(fg_bin), "search", "--context", str(store), TENANT, repo_hex,
            "--trusted-local", "--object-format", obj_fmt,
            "--refine-mode", "hybrid", "--refine-budget-ms", "50", "--celf-token-budget", "4096",
            "ref=refs/heads/main", f"term_hex={term_hex}",
            "context_selection=context-weighted-rrf-q16-v1",
        ]).stdout,
        f"cli hybrid context {obj_fmt}",
    )
    assert hybrid_context["semantic_refinement"] is True, hybrid_context
    assert hybrid_context["refinement"]["celf_packet"]["token_budget"] == 4096, hybrid_context
    assert hybrid_context["refinement"]["celf_packet"]["submodularity_violations"] == 0, hybrid_context
    small = hybrid_context["refinement"]["celf_packet"]
    assert small["mode"] == "deterministic_topk_fallback", small
    assert small["fallback_reason"] == "below_candidate_threshold", small

    def catalog_packet(limit: int) -> dict:
        result = run_cmd([
            str(fg_bin), "search", "--context", str(store), TENANT, repo_hex,
            "--trusted-local", "--object-format", obj_fmt,
            "--refine-mode", "hybrid", "--refine-budget-ms", "50", "--celf-token-budget", "128",
            "ref=refs/heads/main", f"term_hex={catalog_hex}", f"context_max_files={limit}",
            "context_selection=context-weighted-rrf-q16-v1",
        ], allow_fail=limit == 31)
        assert result.returncode == (3 if limit == 31 else 0), (result.returncode, result.stderr)
        doc = parse_json_output(result.stdout, f"cli catalog {obj_fmt} limit={limit}")
        assert doc["complete"] is (limit == 32)
        assert (doc["candidate_files"], doc["returned_files"], doc["omitted_files"]) == (32, limit, 32 - limit)
        assert doc["semantic_refinement"] is True, doc["refinement"]["fallback_reason"]
        return doc["refinement"]["celf_packet"]

    below = catalog_packet(31)
    assert below["candidate_count"] == 31 and below["fallback_reason"] == "below_candidate_threshold", below
    packet = catalog_packet(32)
    assert packet["candidate_count"] == 32 and packet["mode"] == "knapsack_celf_density", packet
    assert packet["fallback_reason"] is None and packet["token_budget"] == 128, packet
    trace = packet["trace"]
    paths = packet["selected_paths_hex"]
    assert 1 < len(paths) < 32 and len(set(paths)) == len(paths), packet
    assert [step["path_hex"] for step in trace] == paths, packet
    assert 0 < sum(step["token_cost"] for step in trace) == packet["total_tokens"] <= 128, packet
    assert packet["submodularity_checks"] > 0 and packet["submodularity_violations"] == 0, packet
    score = 0
    for i, step in enumerate(trace, 1):
        gain, cost = step["marginal_gain_ppm"], step["token_cost"]
        score += gain
        assert step["step"] == i and step["cumulative_value_ppm"] == score, step
        assert cost > 0 and step["gain_per_token_ppm"] == gain * 1_000_000 // cost, step
    assert 0 < score == packet["achieved_ppm"] <= packet["upper_bound_ppm"], packet
    assert packet["guarantee_ratio_ppm"] == score * 1_000_000 // packet["upper_bound_ppm"], packet

    def check_reads(doc: dict, expected: dict | None = None) -> dict:
        assert doc["selection"] == "context-celf-v1" and "ranking" not in doc
        receipt = doc["refinement"]["celf_packet"]
        if expected is not None:
            assert receipt == expected, (receipt, expected)
        selected = receipt["selected_paths_hex"]
        assert receipt["candidate_count"] == doc["candidate_files"] == 32
        assert len(set(selected)) == len(selected) <= doc["context_max_files"]
        assert [file["path_hex"] for file in doc["files"]] == sorted(selected)
        assert doc["returned_files"] == doc["source_blobs_read"] == len(selected)
        assert doc["source_bytes_read"] == sum(file["source_bytes"] for file in doc["files"])
        assert doc["omitted_files"] == 32 - len(selected) and not doc["complete"]
        assert all(file["authorization_labels"] and file["excerpts"] for file in doc["files"])
        return receipt

    def packet_context(limit=32, tokens=128, budget=50, progressive=False, current=False):
        result = run_cmd([
            str(fg_bin), "search", "--progressive" if progressive else "--context",
            str(store), TENANT, repo_hex, "--trusted-local", "--object-format", obj_fmt,
            "--refine-mode", "hybrid", "--refine-budget-ms", str(budget), "--celf-token-budget", str(tokens),
            "ref=refs/heads/main", f"term_hex={catalog_hex}", f"context_max_files={limit}",
            "context_selection=context-celf-v1", *(["index_source=current-native-v1"] if current else []),
        ], allow_fail=True)
        assert result.returncode == 3, (result.returncode, result.stderr)
        if progressive:
            doc = progressive_context(result.stdout)
        else:
            doc = parse_json_output(result.stdout, f"packet context {obj_fmt}")
        assert (doc.get("index_source") == "current-native-v1") == current
        return doc

    hydrated = packet_context()
    check_reads(hydrated, packet)
    check_reads(packet_context(progressive=True), packet)
    tight = check_reads(packet_context(limit=2, current=True))
    assert tight["mode"] == "knapsack_celf_density" and len(tight["selected_paths_hex"]) == 2
    assert check_reads(packet_context(tokens=1))["selected_paths_hex"] == []
    lexical = check_reads(packet_context(limit=2, budget=0))
    assert lexical["mode"] == "deterministic_topk_fallback" and len(lexical["selected_paths_hex"]) == 2

    prog_out = run_cmd([
        str(fg_bin), "search", "--progressive", str(store), TENANT, repo_hex,
        "--trusted-local", "--object-format", obj_fmt,
        "--refine-mode", "hybrid", "--refine-budget-ms", "50",
        "ref=refs/heads/main", f"term_hex={term_hex}",
    ]).stdout
    prog_lines = [json.loads(l) for l in prog_out.splitlines() if l.strip().startswith("{")]
    assert len(prog_lines) == 2, prog_lines
    assert prog_lines[0]["phase"] == "Initial", prog_lines[0]
    assert prog_lines[0]["answer"]["semantic_refinement"] is False, prog_lines[0]
    assert prog_lines[1]["phase"] == "Refined", prog_lines[1]
    assert prog_lines[1]["answer"]["semantic_refinement"] is True, prog_lines[1]

    fallback_doc = parse_json_output(
        run_cmd([
            str(fg_bin), "search", "--context", str(store), TENANT, repo_hex,
            "--trusted-local", "--object-format", obj_fmt,
            "--refine-mode", "hybrid", "--refine-budget-ms", "0",
            "ref=refs/heads/main", f"term_hex={term_hex}",
        ]).stdout,
        f"cli budget=0 fallback {obj_fmt}",
    )
    assert fallback_doc["semantic_refinement"] is False, fallback_doc
    assert fallback_doc["refinement"]["fallback_reason"] == "disabled_by_policy", fallback_doc
    assert fallback_doc["refinement"]["celf_packet"]["mode"] == "deterministic_topk_fallback", fallback_doc

    bad_flag = run_cmd(
        [
            str(fg_bin), "search", "--context", str(store), TENANT, repo_hex,
            "--trusted-local", "--object-format", obj_fmt,
            "--refine-budget-ms", "-5",
            "ref=refs/heads/main", f"term_hex={term_hex}",
        ],
        allow_fail=True,
    )
    assert bad_flag.returncode == 2 and "refine budget must be an integer" in bad_flag.stderr, bad_flag.stderr

    # 2. CLI `fg related` (hybrid + fallback).
    related_hybrid = parse_json_output(
        run_cmd([
            str(fg_bin), "related", str(store), TENANT, repo_hex,
            "--trusted-local", "--object-format", obj_fmt,
            "--ref", "refs/heads/main", "--path", seed_path,
            "--refine-mode", "hybrid", "--refine-budget-ms", "50",
        ]).stdout,
        f"cli related hybrid {obj_fmt}",
    )
    assert related_hybrid["semantic_refinement"] is True, related_hybrid
    assert len(related_hybrid["refinement"]["rank_changes"]) >= 2, related_hybrid
    assert related_hybrid["refinement"]["celf_packet"]["submodularity_violations"] == 0, related_hybrid

    related_fb = parse_json_output(
        run_cmd([
            str(fg_bin), "related", str(store), TENANT, repo_hex,
            "--trusted-local", "--object-format", obj_fmt,
            "--ref", "refs/heads/main", "--path", seed_path,
            "--refine-mode", "lexical-only", "--refine-budget-ms", "0",
        ]).stdout,
        f"cli related fallback {obj_fmt}",
    )
    assert related_fb["semantic_refinement"] is False, related_fb
    assert related_fb["refinement"]["fallback_reason"] == "disabled_by_policy", related_fb

    # 3. Live Smart HTTP (`fg serve-http`: search-initial, context-initial, related, 401/400 refusals).
    with source_server(store, TENANT, repo_hex, incarnation, OWNER, HTTP_TOKEN_A, "http") as (port, route, auth_a):
        auth_b = {"Authorization": f"Bearer {HTTP_TOKEN_B}"}

        ctx_form = urlencode([
            ("object_format", obj_fmt),
            ("ref", "refs/heads/main"),
            ("term_hex", term_hex),
            ("context_selection", "context-weighted-rrf-q16-v1"),
            ("refine_mode", "hybrid"),
            ("refine_budget_ms", "50"),
            ("celf_token_budget", "4096"),
        ])
        st_ctx, body_ctx = http_post(port, f"{route}/api/v1/source/context-initial", ctx_form, auth_a)
        assert st_ctx == 200, f"HTTP context-initial {obj_fmt}: {st_ctx} {body_ctx}"
        http_ctx = json.loads(body_ctx)
        assert http_ctx["semantic_refinement"] is True, http_ctx
        assert http_ctx["refinement"]["terminal_phase"] == "Refined", http_ctx
        assert http_ctx["refinement"]["celf_packet"]["submodularity_violations"] == 0, http_ctx

        catalog_form = urlencode([
            ("object_format", obj_fmt), ("ref", "refs/heads/main"), ("term_hex", catalog_hex),
            ("context_selection", "context-weighted-rrf-q16-v1"), ("context_max_files", "32"),
            ("refine_mode", "hybrid"), ("refine_budget_ms", "50"), ("celf_token_budget", "128"),
        ])
        status, body = http_post(port, f"{route}/api/v1/source/context-initial", catalog_form, auth_a)
        assert status == 200, (status, body)
        assert json.loads(body)["refinement"]["celf_packet"] == packet, "HTTP catalog packet differs from CLI"
        packet_form = catalog_form.replace("context-weighted-rrf-q16-v1", "context-celf-v1")
        packet_route = f"{route}/api/v1/source/context-initial"
        status, body = http_post(port, packet_route, packet_form, auth_a)
        assert status == 200, (status, body)
        check_reads(json.loads(body), packet)
        status, body = http_post(port, f"{route}/api/v1/source/search-progressive", packet_form, auth_a)
        assert status == 200, (status, body)
        check_reads(progressive_context(body), packet)
        require_source_error(http_post(port, packet_route, packet_form, auth_b), 401, "unauthorized")

        scope = dict(tenant_id=TENANT, repository_id=repo_hex, repository_incarnation=incarnation,
                     object_format=obj_fmt)
        operator_reads = {
            mode: operator_packet(store.parent, f"http://127.0.0.1:{port}{route}", scope, packet, mode == "current")
            for mode in ("strict", "current")
        }

        rel_form = urlencode([
            ("object_format", obj_fmt),
            ("ref", "refs/heads/main"),
            ("path_hex", seed_hex),
            ("refine_mode", "hybrid"),
            ("refine_budget_ms", "50"),
        ])
        st_rel, body_rel = http_post(port, f"{route}/api/v1/source/related", rel_form, auth_a)
        assert st_rel == 200, f"HTTP related {obj_fmt}: {st_rel} {body_rel}"
        http_rel = json.loads(body_rel)
        assert http_rel["semantic_refinement"] is True, http_rel

        # Unauthenticated & unauthorized Principal B must fail closed (401).
        context_route = f"{route}/api/v1/source/context-initial"
        require_source_error(http_post(port, context_route, ctx_form), 401, "unauthorized")
        require_source_error(http_post(port, context_route, ctx_form, auth_b), 401, "unauthorized")

        # Invalid negative budget must fail closed (400).
        bad_form = urlencode([
            ("object_format", obj_fmt),
            ("ref", "refs/heads/main"),
            ("term_hex", term_hex),
            ("refine_budget_ms", "-5"),
        ])
        require_source_error(http_post(port, context_route, bad_form, auth_a), 400, "invalid_refine_budget_ms")

    # 4. Live MCP stdio (`fg mcp`: frankengit_source_initial, frankengit_source_context, frankengit_source_related).
    mcp_payload = "\n".join([
        json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "refine-e2e", "version": "1"}},
        }),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "frankengit_source_context",
                "arguments": {
                    "reference": "refs/heads/main",
                    "terms_hex": [term_hex],
                    "context_selection": "context-weighted-rrf-q16-v1",
                    "refine_mode": "hybrid",
                    "refine_budget_ms": 50,
                    "celf_token_budget": 4096,
                },
            },
        }),
        json.dumps({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "frankengit_source_related",
                "arguments": {
                    "reference": "refs/heads/main",
                    "paths_hex": [seed_hex],
                    "refine_mode": "hybrid",
                    "refine_budget_ms": 50,
                },
            },
        }),
        json.dumps({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "frankengit_source_context",
                "arguments": {
                    "reference": "refs/heads/main",
                    "terms_hex": [term_hex],
                    "refine_mode": "hybrid",
                    "refine_budget_ms": 0,
                },
            },
        }),
        json.dumps({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "frankengit_source_context",
                "arguments": {
                    "reference": "refs/heads/main",
                    "terms_hex": [term_hex],
                    "refine_mode": "cloud-llm",
                },
            },
        }),
        json.dumps({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "frankengit_source_context",
                "arguments": {
                    "reference": "refs/heads/main",
                    "terms_hex": [catalog_hex],
                    "context_selection": "context-weighted-rrf-q16-v1",
                    "context_max_files": 32,
                    "refine_mode": "hybrid",
                    "refine_budget_ms": 50,
                    "celf_token_budget": 128,
                },
            },
        }),
        *(json.dumps({
            "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {
                "name": "frankengit_source_context",
                "arguments": {
                    "reference": "refs/heads/main", "terms_hex": [catalog_hex],
                    "context_selection": "context-celf-v1", "context_max_files": 32,
                    "celf_token_budget": 128, **options,
                },
            },
        }) for request_id, options in [(7, {}), (8, {"operation": "progressive"})]),
    ]) + "\n"

    mcp_res = run_cmd(
        [
            str(fg_bin), "mcp", str(store), TENANT, repo_hex,
            "--trusted-local", "--object-format", obj_fmt, "--allow-source",
        ],
        stdin_text=mcp_payload,
    )
    mcp_msgs = {
        m["id"]: m
        for m in (json.loads(l) for l in mcp_res.stdout.splitlines() if l.strip())
        if "id" in m
    }
    mcp_ctx = json.loads(mcp_msgs[2]["result"]["content"][0]["text"])
    assert mcp_ctx["semantic_refinement"] is True, mcp_ctx
    assert mcp_ctx["refinement"]["terminal_phase"] == "Refined", mcp_ctx

    mcp_rel = json.loads(mcp_msgs[3]["result"]["content"][0]["text"])
    assert mcp_rel["semantic_refinement"] is True, mcp_rel
    assert mcp_rel["refinement"]["terminal_phase"] == "Refined", mcp_rel

    mcp_fb = json.loads(mcp_msgs[4]["result"]["content"][0]["text"])
    assert mcp_fb["semantic_refinement"] is False, mcp_fb
    assert mcp_fb["refinement"]["fallback_reason"] == "disabled_by_policy", mcp_fb

    mcp_bad = mcp_msgs[5]
    assert mcp_bad.get("error") or mcp_bad.get("result", {}).get("isError"), mcp_bad
    mcp_catalog = json.loads(mcp_msgs[6]["result"]["content"][0]["text"])
    assert mcp_catalog["refinement"]["celf_packet"] == packet, "MCP catalog packet differs from CLI"
    check_reads(json.loads(mcp_msgs[7]["result"]["content"][0]["text"]), packet)
    first, last = json.loads(mcp_msgs[8]["result"]["content"][0]["text"])["phases"]
    assert (first["phase"], last["phase"]) == ("Initial", "Refined")
    assert first["answer"] == last["answer"]["retrieval"]
    check_reads(last["answer"], packet)

    formats_summary[obj_fmt] = {
        "cli_hybrid_initial_ok": True,
        "cli_hybrid_context_ok": True,
        "cli_progressive_ok": True,
        "cli_budget_zero_fallback_ok": True,
        "cli_related_hybrid_ok": True,
        "http_context_hybrid_ok": True,
        "http_related_hybrid_ok": True,
        "http_auth_and_invalid_refusals_ok": True,
        "mcp_context_hybrid_ok": True,
        "mcp_related_hybrid_ok": True,
        "mcp_fallback_and_refusal_ok": True,
        "generation_vector_digest": hybrid_context["refinement"]["generation_vector_digest"],
        "celf_certificate_digest": hybrid_context["refinement"]["celf_packet"]["certificate_digest"],
        "rank_changes_count": len(hybrid_context["refinement"]["rank_changes"]),
        "catalog_mode": packet["mode"],
        "catalog_tokens": packet["total_tokens"],
        "catalog_items": len(paths),
        "catalog_packet_blob_reads": hydrated["source_blobs_read"],
        "catalog_packet_source_bytes": hydrated["source_bytes_read"],
        "operator_reads_at_36_and_1_tokens": operator_reads,
    }
    receipts.append({
        "schema": "frankengit.graph_refinement_live_receipt.v1",
        "object_format": obj_fmt,
        "cli_generation_vector_digest": hybrid_context["refinement"]["generation_vector_digest"],
        "http_generation_vector_digest": http_ctx["refinement"]["generation_vector_digest"],
        "mcp_generation_vector_digest": mcp_ctx["refinement"]["generation_vector_digest"],
        "cli_celf_digest": hybrid_context["refinement"]["celf_packet"]["certificate_digest"],
        "http_celf_digest": http_ctx["refinement"]["celf_packet"]["certificate_digest"],
        "mcp_celf_digest": mcp_ctx["refinement"]["celf_packet"]["certificate_digest"],
        "catalog_celf_digest": packet["certificate_digest"],
        "catalog_total_tokens": packet["total_tokens"],
        "catalog_upper_bound_ppm": packet["upper_bound_ppm"],
        "catalog_achieved_ppm": score,
    })
    assert (
        hybrid_context["refinement"]["generation_vector_digest"]
        == http_ctx["refinement"]["generation_vector_digest"]
        == mcp_ctx["refinement"]["generation_vector_digest"]
    ), "CLI, HTTP, and MCP must produce identical generation_vector_digest!"
    assert (
        hybrid_context["refinement"]["celf_packet"]["certificate_digest"]
        == http_ctx["refinement"]["celf_packet"]["certificate_digest"]
        == mcp_ctx["refinement"]["celf_packet"]["certificate_digest"]
    ), "CLI, HTTP, and MCP must produce identical CELF certificate_digest!"

# Check that the receipt still names the executable seen at setup. Debug
# builds can approach a gigabyte, so keep only one chunk in memory.
digest = hashlib.sha256()
with fg_bin.open("rb") as binary:
    while chunk := binary.read(1024 * 1024):
        digest.update(chunk)
assert digest.hexdigest() == sys.argv[8], "fg changed during the refinement run"
summary = {
    "schema": "frankengit.graph_refinement_live_summary.v1",
    "bead": "frankengit-6f16",
    "status": "pass",
    "fg_sha256": digest.hexdigest(),
    "formats": formats_summary,
    "orphans": [server.pid for server in servers if server.poll() is None],
}
ndjson_path.write_text(
    "".join(json.dumps(r, sort_keys=True) + "\n" for r in receipts),
    encoding="utf-8",
)
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2, sort_keys=True))
PY

fge_assert_exit REFINE-004 0 "$FGE_LAST_EXIT" \
  'dual-hash CLI, HTTP, MCP and operator packet reads agree with refinement, fallback and refusal controls'
if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" graph_refinement_live_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" graph_refinement_live_receipts
fi

fge_phase assert
fge_assert_file REFINE-005 "$SUMMARY_JSON" 'graph_refinement_live_summary.json emitted'
fge_assert_file REFINE-006 "$NDJSON_LOG" 'graph_refinement_live_receipts.ndjson emitted'
fge_assert_cmd REFINE-007 'summary confirms cross-surface CLI/HTTP/MCP parity in SHA-1 & SHA-256 and 0 orphans' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, sys
s = json.loads(open(sys.argv[1], encoding="utf-8").read())
assert s["status"] == "pass", s
assert s["orphans"] == [], s
for fmt in ("sha1", "sha256"):
    row = s["formats"][fmt]
    assert row["catalog_mode"] == "knapsack_celf_density", row
    assert 0 < row["catalog_tokens"] <= 128 and 1 < row["catalog_items"] < 32, row
    assert row["catalog_packet_blob_reads"] == row["catalog_items"] and row["catalog_packet_source_bytes"] > 0, row
    assert row["operator_reads_at_36_and_1_tokens"] == {"strict": [2, 0], "current": [2, 0]}, row
    assert row["cli_hybrid_initial_ok"] is True, row
    assert row["cli_hybrid_context_ok"] is True, row
    assert row["cli_progressive_ok"] is True, row
    assert row["cli_budget_zero_fallback_ok"] is True, row
    assert row["cli_related_hybrid_ok"] is True, row
    assert row["http_context_hybrid_ok"] is True, row
    assert row["http_related_hybrid_ok"] is True, row
    assert row["http_auth_and_invalid_refusals_ok"] is True, row
    assert row["mcp_context_hybrid_ok"] is True, row
    assert row["mcp_related_hybrid_ok"] is True, row
    assert row["mcp_fallback_and_refusal_ok"] is True, row
' "$SUMMARY_JSON"

fge_note graph-refinement-live-complete 'See REFINE-004 through REFINE-007 for the driver outcome, parity and cleanup checks.'
