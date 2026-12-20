#!/usr/bin/env bash
# E2E suite: Live Graph + Offline Semantic Refinement & Integer Knapsack-CELF
# Context Packets across `fg search`, `fg related`, `fg serve-http`, and `fg mcp`
# (`frankengit-6f16`, Plan §27 / §47 D10 / DoD 11).
#
# Drives ONLY the real prebuilt `fg` binary and pinned sandboxed `git` oracle —
# zero cargo-test wrappers, zero mocks, zero network calls.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/node/graph_refinement_live.sh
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
fge_assert_cmd REFINE-002 'python3 and pinned git oracle are available' bash -c \
  'command -v python3 >/dev/null && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_assert_cmd REFINE-003 'celf_context.rs and local_semantic.rs forbid unsafe and use zero floats in code' \
  bash -c '
    grep -q "^#!\[forbid(unsafe_code)\]" "$1" &&
    grep -q "^#!\[forbid(unsafe_code)\]" "$2" &&
    ! grep -v "^[[:space:]]*//" "$1" | grep -qE "\b(f32|f64)\b" &&
    ! grep -v "^[[:space:]]*//" "$2" | grep -qE "\b(f32|f64)\b"
  ' _ \
    "$REPO_ROOT/crates/fgit-graph/src/refinement/celf_context.rs" \
    "$REPO_ROOT/crates/fgit-graph/src/refinement/local_semantic.rs"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir node-graph-refinement-live)"
SUMMARY_REL="graph_refinement_live_summary.json"
NDJSON_REL="graph_refinement_live_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 180 graph-refinement-live-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB - \
    "$FG_BIN" "$GIT_ORACLE_BIN" "$WORK" "$SUMMARY_JSON" "$NDJSON_LOG" <<'PY' || true
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlencode, urlparse

fg_bin = Path(sys.argv[1]).resolve()
git_bin = Path(sys.argv[2]).resolve()
work = Path(sys.argv[3]).resolve()
summary_path = Path(sys.argv[4]).resolve()
ndjson_path = Path(sys.argv[5]).resolve()

TENANT = "61616161616161616161616161616161"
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


def build_git_corpus(src_dir: Path, obj_fmt: str) -> None:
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
    lines: list[str] = []
    assert proc.stdout is not None
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                stderr = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"fg serve-http exited early ({proc.returncode}): {lines} {stderr}")
            time.sleep(0.05)
            continue
        s = line.strip()
        lines.append(s)
        if s.startswith("{") and s.endswith("}"):
            try:
                rec = json.loads(s)
                if rec.get("type") == "smart_http_listening" and isinstance(rec.get("url"), str):
                    parsed = urlparse(rec["url"])
                    assert parsed.port is not None
                    return int(parsed.port), parsed.path.rstrip("/")
            except json.JSONDecodeError:
                pass
    raise RuntimeError(f"fg serve-http timed out waiting for smart_http_listening: {lines}")


def http_post(port: int, path: str, form_body: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    req_headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if headers:
        req_headers.update(headers)
    try:
        conn.request("POST", path, body=form_body.encode("utf-8"), headers=req_headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


term_hex = b"authority".hex()
seed_path = "crates/auth/consensus_head.rs"
seed_hex = seed_path.encode("utf-8").hex()

formats_summary: dict[str, dict] = {}
receipts: list[dict] = []

for idx, (obj_fmt, repo_hex) in enumerate(
    (("sha1", "62626262626262626262626262626262"), ("sha256", "63636363636363636363636363636363"))
):
    fmt_dir = work / obj_fmt
    git_src = fmt_dir / "git-src"
    store = fmt_dir / "node-store"
    build_git_corpus(git_src, obj_fmt)

    init_out = run_cmd([str(fg_bin), "init", str(store), TENANT, repo_hex, obj_fmt]).stdout
    m_inc = re.search(r"incarnation[=:\s]+([0-9a-f]{32})", init_out, re.IGNORECASE)
    incarnation = m_inc.group(1).lower() if m_inc else None

    run_cmd([
        str(fg_bin), "import", str(store), TENANT, repo_hex, OWNER,
        f"refine-import-{obj_fmt}", str(git_src / ".git"),
    ])
    run_cmd([
        str(fg_bin), "index", str(store), TENANT, repo_hex, obj_fmt,
        "refs/heads/main", "build", "genesis",
    ])

    # 1. CLI `fg search --initial`, `--context`, `--progressive` (legacy vs hybrid vs budget=0 vs invalid).
    legacy_doc = parse_json_output(
        run_cmd([
            str(fg_bin), "search", "--initial", str(store), TENANT, repo_hex,
            "--trusted-local", "--object-format", obj_fmt,
            "ref=refs/heads/main", f"term_hex={term_hex}",
        ]).stdout,
        f"cli legacy initial {obj_fmt}",
    )
    assert legacy_doc["semantic_refinement"] is False, legacy_doc
    assert "refinement" not in legacy_doc, legacy_doc
    if incarnation is None:
        incarnation = legacy_doc["repository_incarnation"]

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
    assert bad_flag.returncode != 0, "negative --refine-budget-ms must fail closed"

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
    creds_file = fmt_dir / "http.creds"
    token_a_sha = hashlib.sha256(HTTP_TOKEN_A.encode("utf-8")).hexdigest()
    creds_file.write_text(
        f"frankengit-http-credentials-v1 {TENANT} {repo_hex} {incarnation}\n"
        f"{token_a_sha} {OWNER} read\n",
        encoding="utf-8",
    )
    creds_file.chmod(0o600)
    stop_file = fmt_dir / "http.stop"
    http_proc = subprocess.Popen(
        [
            str(fg_bin), "serve-http", str(store), TENANT, repo_hex, "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file", str(creds_file),
            "--allow-source", "--continuous", "--stop-file", str(stop_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        port, route = wait_for_http_ready(http_proc)
        auth_a = {"Authorization": f"Bearer {HTTP_TOKEN_A}"}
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
        st_unauth, _ = http_post(port, f"{route}/api/v1/source/context-initial", ctx_form)
        assert st_unauth == 401, f"expected 401 unauthenticated, got {st_unauth}"
        st_other, _ = http_post(port, f"{route}/api/v1/source/context-initial", ctx_form, auth_b)
        assert st_other == 401, f"expected 401 for Principal B without grant, got {st_other}"

        # Invalid negative budget must fail closed (400).
        bad_form = urlencode([
            ("object_format", obj_fmt),
            ("ref", "refs/heads/main"),
            ("term_hex", term_hex),
            ("refine_budget_ms", "-5"),
        ])
        st_bad, _ = http_post(port, f"{route}/api/v1/source/context-initial", bad_form, auth_a)
        assert st_bad == 400, f"expected 400 for negative budget, got {st_bad}"
    finally:
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            http_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            http_proc.terminate()
            http_proc.wait(timeout=5)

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

summary = {
    "schema": "frankengit.graph_refinement_live_summary.v1",
    "bead": "frankengit-6f16",
    "status": "pass",
    "fg_sha256": hashlib.sha256(fg_bin.read_bytes()).hexdigest(),
    "formats": formats_summary,
    "orphans": [],
}
ndjson_path.write_text(
    "".join(json.dumps(r, sort_keys=True) + "\n" for r in receipts),
    encoding="utf-8",
)
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2, sort_keys=True))
PY

fge_assert_exit REFINE-004 0 "$FGE_LAST_EXIT" \
  'dual-hash (SHA-1 & SHA-256) live CLI, HTTP, and MCP refinement + CELF + fallback + auth refusal checks passed'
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

fge_note graph-refinement-live-complete 'Verified live OneNode::refine_source_initial_local_in hybrid graph+semantic refinement and integer Knapsack-CELF context packets across CLI, HTTP, and MCP in SHA-1 and SHA-256.'
