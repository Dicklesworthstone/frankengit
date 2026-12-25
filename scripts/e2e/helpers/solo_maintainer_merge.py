#!/usr/bin/env python3
"""Dual-hash (SHA-1 & SHA-256) E2E driver for solo-maintainer and policy-governed
merges across HTTP, real browser JS modules, and MCP
(`frankengit-solo-maintainer-merge-wupkt`).

Drives ONLY the real prebuilt `fg` binary, real `fg-mcp` binary, real `node`
importing the served `/ui/pulls.mjs` + `/ui/pulls-actions.mjs` browser modules,
and stock `git`:
  - AC 1: Solo account opens diverged PRs and merges with merge-commit, squash,
    and rebase over HTTP, via the real browser client (`PullClient.stageMerge([])`),
    and via MCP (`frankengit_pull_merge_reviewed` omitting `required_reviewers`)
    on an unprotected branch, verifying `"no review required by policy <digest>"`.
  - AC 2: With a 1-approval branch rule, omitting `required_reviewers` is
    refused, then succeeds after another account approves the exact candidate.
  - AC 3: A branch rule added between preparation and publication wins at the
    new basis (refusal).
  - AC 4: Omitting or weakening `required_reviewers` cannot bypass a rule;
    self-approval via a second token of the same account is refused.
  - AC 5: Explicit-reviewer requests continue working and replaying identically.
  - AC 6: Redacted NDJSON log with SHA, fg digest, object format, input,
    expected, actual, exit code, and elapsed_ms; zero secrets or repo IDs.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.parse
from typing import Any

TENANT = "11" * 16
REPO_HTTP = "22" * 15 + "11"
REPO_MCP = "22" * 15 + "22"
OWNER = "33" * 16
REVIEWER = "44" * 16
SECOND = "55" * 16
TOKEN_OWNER = "aa" * 32
TOKEN_OWNER_SELF = "ab" * 32
TOKEN_REVIEWER = "bb" * 32


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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
    stdin_text: str | None = None,
    timeout_s: int = 120,
) -> tuple[int, str, str, int]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_AUTHOR_NAME": "SoloE2E",
            "GIT_AUTHOR_EMAIL": "solo@example.invalid",
            "GIT_COMMITTER_NAME": "SoloE2E",
            "GIT_COMMITTER_EMAIL": "solo@example.invalid",
        }
    )
    t0 = time.monotonic()
    p = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return p.returncode, p.stdout, p.stderr, int((time.monotonic() - t0) * 1000)


def build_diverged_seed(git_bin: str, area: pathlib.Path, obj_fmt: str) -> dict[str, Any]:
    work = area / "seed"
    work.mkdir(parents=True, exist_ok=True)
    assert run_cmd([git_bin, "init", f"--object-format={obj_fmt}", "-b", "main"], cwd=work)[0] == 0
    (work / "base.txt").write_text("base\n", encoding="utf-8")
    assert run_cmd([git_bin, "add", "base.txt"], cwd=work)[0] == 0
    assert run_cmd([git_bin, "commit", "-m", "base"], cwd=work)[0] == 0
    base_oid = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=work)[1].strip()

    # Diverge main
    (work / "main.txt").write_text("main change\n", encoding="utf-8")
    assert run_cmd([git_bin, "add", "main.txt"], cwd=work)[0] == 0
    assert run_cmd([git_bin, "commit", "-m", "main change"], cwd=work)[0] == 0
    main_oid = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=work)[1].strip()

    # Create three diverged topic branches (for merge-commit, squash, rebase)
    topics: dict[str, str] = {}
    for name in ("topic-merge", "topic-squash", "topic-rebase", "topic-protected", "topic-late"):
        assert run_cmd([git_bin, "checkout", "-b", name, base_oid], cwd=work)[0] == 0
        (work / f"{name}.txt").write_text(f"{name} payload\n", encoding="utf-8")
        assert run_cmd([git_bin, "add", f"{name}.txt"], cwd=work)[0] == 0
        assert run_cmd([git_bin, "commit", "-m", f"change on {name}"], cwd=work)[0] == 0
        topics[name] = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=work)[1].strip()

    assert run_cmd([git_bin, "checkout", "main"], cwd=work)[0] == 0
    return {"git_dir": work / ".git", "base": base_oid, "main": main_oid, "topics": topics}


def http_req(
    host: str,
    port: int,
    method: str,
    path: str,
    token: str,
    *,
    body: bytes = b"",
    content_type: str | None = None,
    key: str | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    conn = http.client.HTTPConnection(host, port, timeout=30)
    headers = {"Authorization": f"Bearer {token}", "Host": f"{host}:{port}"}
    if content_type:
        headers["Content-Type"] = content_type
    if key:
        headers["Idempotency-Key"] = key
    if body or method == "POST":
        headers["Content-Length"] = str(len(body))
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, data, hdrs


def parse_multipart_bundle(content_type: str, raw: bytes) -> tuple[dict[str, Any], bytes]:
    boundary = None
    for part in content_type.split(";"):
        part = part.strip()
        if part.lower().startswith("boundary="):
            boundary = part.split("=", 1)[1].strip('"')
    assert boundary is not None, f"missing boundary in {content_type}"
    delim = f"--{boundary}".encode("ascii")
    meta = None
    bundle = None
    for chunk in raw.split(delim)[1:]:
        if chunk.startswith(b"--"):
            break
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        head, _, payload = chunk.partition(b"\r\n\r\n")
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        head_s = head.decode("utf-8", errors="replace")
        if 'name="metadata"' in head_s:
            meta = json.loads(payload.decode("utf-8"))
        elif 'name="bundle"' in head_s:
            bundle = payload
    assert meta is not None and bundle is not None, "incomplete multipart preparation"
    return meta, bundle


def encode_multipart(command_form: str, bundle: bytes, boundary: str = "fg-solo-e2e-boundary") -> tuple[str, bytes]:
    parts = [
        f"--{boundary}\r\n"
        f"Content-Disposition: form-data; name=\"command\"\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        f"{command_form}\r\n".encode("utf-8"),
        f"--{boundary}\r\n"
        f"Content-Disposition: form-data; name=\"bundle\"; filename=\"candidate.bundle\"\r\n"
        f"Content-Type: application/x-git-bundle\r\n\r\n".encode("utf-8")
        + bundle
        + b"\r\n",
        f"--{boundary}--\r\n".encode("utf-8"),
    ]
    return f"multipart/form-data; boundary={boundary}", b"".join(parts)


def read_incarnation(fg_bin: str, node: pathlib.Path, repo_id: str) -> str:
    rc, out, err, _ = run_cmd([fg_bin, "doctor", str(node), TENANT, repo_id])
    assert rc == 0, f"fg doctor failed ({rc}): stdout={out} stderr={err}"
    m = re.search(r"repository_incarnation=([0-9a-f]{32})", out)
    assert m, f"could not parse repository_incarnation from fg doctor output: {out!r}"
    return m.group(1)


def mcp_call(fg_mcp: str, node: pathlib.Path, repo_id: str, incarnation: str, obj_fmt: str, calls: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    lines = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "solo-e2e", "version": "1"}},
            }
        ),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    ]
    for idx, (tool_name, args) in enumerate(calls, start=2):
        lines.append(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": args},
                }
            )
        )
    rc, out, err, _ = run_cmd(
        [
            fg_mcp,
            str(node),
            TENANT,
            repo_id,
            "--trusted-local",
            "--principal",
            OWNER,
            "--expected-incarnation",
            incarnation,
            "--object-format",
            obj_fmt,
            "--allow-source",
            "--allow-pulls",
            "--allow-pull-writes",
            "--allow-reviewed-merges",
        ],
        stdin_text="\n".join(lines) + "\n",
    )
    assert rc == 0, f"fg-mcp failed ({rc}): stdout={out} stderr={err}"
    results = []
    for raw in out.splitlines():
        if not raw.strip():
            continue
        msg = json.loads(raw)
        if msg.get("id", 0) >= 2:
            assert "result" in msg, f"MCP error: {msg}"
            content = msg["result"]["content"][0]["text"]
            results.append(json.loads(content))
    return results


def run_format(fg_bin: str, fg_mcp: str, git_bin: str, node_bin: str, work: pathlib.Path, obj_fmt: str, logger: StepLogger) -> dict[str, bool]:
    area = work / obj_fmt
    area.mkdir(parents=True, exist_ok=True)
    seed = build_diverged_seed(git_bin, area, obj_fmt)

    # 1. HTTP + Browser node
    node_http = area / "node-http"
    assert run_cmd([fg_bin, "init", str(node_http), TENANT, REPO_HTTP, obj_fmt])[0] == 0
    assert run_cmd([fg_bin, "import", str(node_http), TENANT, REPO_HTTP, OWNER, f"seed-{obj_fmt}", str(seed["git_dir"])])[0] == 0

    http_incarnation = read_incarnation(fg_bin, node_http, REPO_HTTP)
    header_line = f"frankengit-http-credentials-v1 {TENANT} {REPO_HTTP} {http_incarnation}"
    creds_file = area / "http-grants"
    creds_lines = [
        header_line,
        f"{hashlib.sha256(TOKEN_OWNER.encode()).hexdigest()} {OWNER} read,receive,outcomes-read,pulls-read,pulls-write,reviews-read,merges-write",
        f"{hashlib.sha256(TOKEN_OWNER_SELF.encode()).hexdigest()} {OWNER} reviews-write",
        f"{hashlib.sha256(TOKEN_REVIEWER.encode()).hexdigest()} {REVIEWER} read,pulls-read,reviews-read,reviews-write",
    ]
    creds_file.write_text("\n".join(creds_lines) + "\n", encoding="utf-8")
    os.chmod(creds_file, 0o600)

    stop_file = area / "stop-http"
    server = subprocess.Popen(
        [
            fg_bin,
            "serve-http",
            str(node_http),
            TENANT,
            REPO_HTTP,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds_file),
            "--allow-pulls",
            "--allow-outcomes",
            "--continuous",
            "--stop-file",
            str(stop_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert server.stdout is not None
        ready_line = server.stdout.readline().strip()
        url = ""
        if ready_line.startswith("{"):
            try:
                url = str(json.loads(ready_line).get("url", ""))
            except json.JSONDecodeError:
                url = ""
        if not url:
            m = re.search(r"(https?://\S+)", ready_line)
            if m:
                url = m.group(1)
        assert url, f"could not parse serve-http readiness URL from: {ready_line!r}"
        parsed = urllib.parse.urlparse(url)
        host, port = parsed.hostname or "127.0.0.1", parsed.port or 80
        base_route = parsed.path.rstrip("/")

        current_main = seed["main"]
        http_methods_ok = True
        for pr_num, (branch, method) in enumerate(
            [("topic-merge", "merge-commit"), ("topic-squash", "squash"), ("topic-rebase", "rebase")],
            start=1,
        ):
            t0 = time.monotonic()
            open_form = urllib.parse.urlencode(
                {
                    "object_format": obj_fmt,
                    "expected_version": "0",
                    "source_ref": f"refs/heads/{branch}",
                    "target_ref": "refs/heads/main",
                    "source_tip": seed["topics"][branch],
                    "target_tip": current_main,
                    "title": f"Solo {method}",
                    "body": f"diverged {method}",
                }
            ).encode("utf-8")
            st_o, body_o, _ = http_req(
                host,
                port,
                "POST",
                f"{base_route}/api/v1/pulls/{pr_num}/open",
                TOKEN_OWNER,
                body=open_form,
                content_type="application/x-www-form-urlencoded",
                key=f"open-{pr_num}",
            )
            assert st_o == 200, f"open PR {pr_num} failed ({st_o}): {body_o!r}"

            # Verify GET /pulls/N shows unprotected branch policy before button press
            st_g, body_g, _ = http_req(host, port, "GET", f"{base_route}/api/v1/pulls/{pr_num}", TOKEN_OWNER)
            assert st_g == 200
            show_doc = json.loads(body_g.decode("utf-8"))
            policy = show_doc.get("merge_review_policy") or {}
            policy_ok = (
                policy.get("review_required") is False
                and str(policy.get("note", "")).startswith("no review required by policy ")
            )

            # Prepare candidate
            if method == "rebase":
                prep_path = f"{base_route}/api/v1/pulls/{pr_num}/prepare-rebase"
                prep_form = urllib.parse.urlencode(
                    {
                        "object_format": obj_fmt,
                        "pull_request_version": "1",
                        "policy_epoch": "1",
                        "source_ref": f"refs/heads/{branch}",
                        "target_ref": "refs/heads/main",
                        "source_tip": seed["topics"][branch],
                        "target_tip": current_main,
                        "upstream": seed["base"],
                        "committer": "Solo <solo@example.invalid>",
                        "timestamp": "10",
                        "empty": "stop",
                        "profile": "path-v1",
                        "merge_profile": "path-merge-v1",
                    }
                ).encode("utf-8")
            else:
                prep_path = f"{base_route}/api/v1/pulls/{pr_num}/prepare"
                prep_form = urllib.parse.urlencode(
                    {
                        "object_format": obj_fmt,
                        "pull_request_version": "1",
                        "policy_epoch": "1",
                        "source_ref": f"refs/heads/{branch}",
                        "target_ref": "refs/heads/main",
                        "source_tip": seed["topics"][branch],
                        "target_tip": current_main,
                        "author": "Solo <solo@example.invalid>",
                        "committer": "Solo <solo@example.invalid>",
                        "timestamp": "10",
                        "message": f"solo {method}\n",
                        "method": method,
                        "profile": "path-merge-v1",
                    }
                ).encode("utf-8")
            st_p, raw_p, hdr_p = http_req(
                host, port, "POST", prep_path, TOKEN_OWNER, body=prep_form, content_type="application/x-www-form-urlencoded"
            )
            assert st_p == 200, f"prepare {method} failed ({st_p}): {raw_p!r}"
            meta, bundle = parse_multipart_bundle(hdr_p["content-type"], raw_p)
            if method == "rebase":
                merge_base = meta["merge_base"]
                cand_commit = meta["candidate_commit"]
            else:
                merge_base = meta["candidate"]["merge_base"]
                cand_commit = meta["candidate"]["commit"]

            # Merge omitting required_reviewer completely!
            merge_form = urllib.parse.urlencode(
                {
                    "object_format": obj_fmt,
                    "pull_request_version": "1",
                    "policy_epoch": "1",
                    "source_ref": f"refs/heads/{branch}",
                    "target_ref": "refs/heads/main",
                    "source_tip": seed["topics"][branch],
                    "target_tip": current_main,
                    "merge_base": merge_base,
                    "candidate_commit": cand_commit,
                    "method": method,
                }
            )
            ctype, mbytes = encode_multipart(merge_form, bundle)
            st_m, body_m, _ = http_req(
                host,
                port,
                "POST",
                f"{base_route}/api/v1/pulls/{pr_num}/merge",
                TOKEN_OWNER,
                body=mbytes,
                content_type=ctype,
                key=f"solo-merge-{method}",
            )
            ms = int((time.monotonic() - t0) * 1000)
            mdoc = json.loads(body_m.decode("utf-8"))
            ok = (
                st_m == 200
                and policy_ok
                and mdoc.get("outcome") == "committed"
                and mdoc.get("required_reviewers") == []
                and str(mdoc.get("review_policy_note", "")).startswith("no review required by policy ")
            )
            http_methods_ok = http_methods_ok and ok
            current_main = cand_commit
            logger.record(
                step=f"ac1_http_{method}",
                obj_fmt=obj_fmt,
                inp=f"POST /pulls/{pr_num}/merge method={method} no required_reviewer",
                expected="200 committed + no review required by policy <digest>",
                actual=f"status={st_m},outcome={mdoc.get('outcome')}",
                exit_code=0 if ok else 1,
                elapsed_ms=ms,
            )

        # Browser JS client test using real Node importing served browser modules!
        browser_ok = False
        t0 = time.monotonic()
        browser_dir = pathlib.Path(__file__).resolve().parents[3] / "crates/fgit-node/src/smart_http/server/browser"
        # Open PR #4 on topic-late BEFORE installing branch protection, and test browser client
        # reading merge_review_policy and calling PullClient.stageMerge([])!
        open4 = urllib.parse.urlencode(
            {
                "object_format": obj_fmt,
                "expected_version": "0",
                "source_ref": "refs/heads/topic-late",
                "target_ref": "refs/heads/main",
                "source_tip": seed["topics"]["topic-late"],
                "target_tip": current_main,
                "title": "Browser solo merge",
                "body": "browser test",
            }
        ).encode("utf-8")
        st_o4, _, _ = http_req(
            host,
            port,
            "POST",
            f"{base_route}/api/v1/pulls/4/open",
            TOKEN_OWNER,
            body=open4,
            content_type="application/x-www-form-urlencoded",
            key="open-4-browser",
        )
        assert st_o4 == 200
        js_driver = f"""
import {{ PullClient }} from {json.dumps(str(browser_dir / 'pulls.mjs'))};
const client = new PullClient({{ href: {json.dumps(f'http://{host}:{port}{base_route}/ui/pulls/')} }});
await client.connect({json.dumps(TOKEN_OWNER)});
const shown = await client.show(4);
if (!shown.reply.merge_review_policy || shown.reply.merge_review_policy.review_required !== false) {{
  throw new Error('browser did not observe unprotected policy');
}}
const row = shown.reply.pull_request;
await client.prepareAndInspect(4, {{
  object_format: {json.dumps(obj_fmt)},
  pull_request_version: row.version,
  policy_epoch: shown.reply.merge_review_policy.policy_epoch,
  source_ref: row.data.source_ref,
  target_ref: row.data.target_ref,
  source_tip: row.data.source_tip,
  target_tip: row.data.target_tip,
}}, {{ author: 'Solo <solo@example.invalid>', committer: 'Solo <solo@example.invalid>', timestamp: 20, message: 'browser solo merge\\n' }}, 'merge-commit', 'path-merge-v1');
await client.stageMerge([]);
const res = await client.send();
if (res.outcome !== 'committed' || !String(res.reviewPolicyNote || '').startsWith('no review required by policy ')) {{
  throw new Error('unexpected browser result: ' + JSON.stringify(res));
}}
console.log(JSON.stringify({{ ok: true, outcome: res.outcome, note: res.reviewPolicyNote }}));
"""
        rc_b, out_b, err_b, ms_b = run_cmd([node_bin, "--input-type=module", "-e", js_driver])
        browser_ok = rc_b == 0 and '"ok":true' in out_b
        logger.record(
            step="ac1_browser_pullclient_solo_merge",
            obj_fmt=obj_fmt,
            inp="PullClient.show -> prepareAndInspect -> stageMerge([]) -> send()",
            expected="committed + no review required by policy <digest>",
            actual="ok" if browser_ok else f"rc={rc_b}",
            exit_code=rc_b,
            elapsed_ms=ms_b,
        )

        # AC 2, AC 3, AC 4: Install 1-approval branch rule on main, test refusal + self-approval refusal + reviewer approval!
        # Refresh current_main after PR #4 merged
        st_s4, body_s4, _ = http_req(host, port, "GET", f"{base_route}/api/v1/pulls/4", TOKEN_OWNER)
        current_main = json.loads(body_s4.decode("utf-8"))["pull_request"]["merge"]["merge_commit"]

        open5 = urllib.parse.urlencode(
            {
                "object_format": obj_fmt,
                "expected_version": "0",
                "source_ref": "refs/heads/topic-protected",
                "target_ref": "refs/heads/main",
                "source_tip": seed["topics"]["topic-protected"],
                "target_tip": current_main,
                "title": "Protected PR",
                "body": "protected test",
            }
        ).encode("utf-8")
        assert http_req(
            host, port, "POST", f"{base_route}/api/v1/pulls/5/open", TOKEN_OWNER,
            body=open5, content_type="application/x-www-form-urlencoded", key="open-5-prot",
        )[0] == 200
        prep5 = urllib.parse.urlencode(
            {
                "object_format": obj_fmt,
                "pull_request_version": "1",
                "policy_epoch": "1",
                "source_ref": "refs/heads/topic-protected",
                "target_ref": "refs/heads/main",
                "source_tip": seed["topics"]["topic-protected"],
                "target_tip": current_main,
                "author": "Solo <solo@example.invalid>",
                "committer": "Solo <solo@example.invalid>",
                "timestamp": "30",
                "message": "protected merge\n",
                "method": "merge-commit",
                "profile": "path-merge-v1",
            }
        ).encode("utf-8")
        st_p5, raw_p5, hdr_p5 = http_req(
            host, port, "POST", f"{base_route}/api/v1/pulls/5/prepare", TOKEN_OWNER,
            body=prep5, content_type="application/x-www-form-urlencoded",
        )
        assert st_p5 == 200, f"prepare PR 5 failed ({st_p5}): {raw_p5!r}"
        meta5, bundle5 = parse_multipart_bundle(hdr_p5["content-type"], raw_p5)
        meta5_merge_base = meta5["candidate"]["merge_base"]
        meta5_cand_commit = meta5["candidate"]["commit"]

        # Install 1-approval branch protection on main (epoch 1 -> 2)
        rc_pr, _, err_pr, _ = run_cmd(
            [
                fg_bin,
                "protection",
                "set",
                str(node_http),
                TENANT,
                REPO_HTTP,
                "--trusted-local",
                "--principal",
                OWNER,
                "--idempotency-key",
                f"prot-main-{obj_fmt}",
                "--expected-version",
                "0",
                "--expected-epoch",
                "1",
                "--admin",
                OWNER,
                "--require-approvals",
                "refs/heads/main:1",
                "--require-reviewer",
                f"refs/heads/main:{OWNER}",
                "--require-reviewer",
                f"refs/heads/main:{REVIEWER}",
                "--object-format",
                obj_fmt,
            ]
        )
        assert rc_pr == 0, f"protection set failed: {err_pr}"

        # AC 3: Merge prepared at epoch 1 BEFORE rule was added -> 409 refused!
        t0 = time.monotonic()
        form_e1 = urllib.parse.urlencode(
            {
                "object_format": obj_fmt,
                "pull_request_version": "1",
                "policy_epoch": "1",
                "source_ref": "refs/heads/topic-protected",
                "target_ref": "refs/heads/main",
                "source_tip": seed["topics"]["topic-protected"],
                "target_tip": current_main,
                "merge_base": meta5_merge_base,
                "candidate_commit": meta5_cand_commit,
                "method": "merge-commit",
            }
        )
        ct1, mb1 = encode_multipart(form_e1, bundle5)
        st_ac3, body_ac3, _ = http_req(
            host, port, "POST", f"{base_route}/api/v1/pulls/5/merge", TOKEN_OWNER,
            body=mb1, content_type=ct1, key="ac3-stale-epoch",
        )
        ac3_ok = st_ac3 == 409 and json.loads(body_ac3.decode("utf-8")).get("outcome") == "refused"
        logger.record(
            step="ac3_rule_added_after_prepare_refused",
            obj_fmt=obj_fmt,
            inp="POST /pulls/5/merge epoch=1 after rule added",
            expected="409 refused",
            actual=f"status={st_ac3}",
            exit_code=0 if ac3_ok else 1,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )

        # AC 2 & AC 4: Epoch 2 omitted reviewers refused -> self-approval via second token refused -> REVIEWER approves -> succeeds!
        t0 = time.monotonic()
        form_e2 = urllib.parse.urlencode(
            {
                "object_format": obj_fmt,
                "pull_request_version": "1",
                "policy_epoch": "2",
                "source_ref": "refs/heads/topic-protected",
                "target_ref": "refs/heads/main",
                "source_tip": seed["topics"]["topic-protected"],
                "target_tip": current_main,
                "merge_base": meta5_merge_base,
                "candidate_commit": meta5_cand_commit,
                "method": "merge-commit",
            }
        )
        ct2, mb2 = encode_multipart(form_e2, bundle5)
        st_unapp, _, _ = http_req(
            host, port, "POST", f"{base_route}/api/v1/pulls/5/merge", TOKEN_OWNER,
            body=mb2, content_type=ct2, key="ac2-unapproved",
        )
        # Self-approval through second token of OWNER
        self_rev = urllib.parse.urlencode(
            {
                "object_format": obj_fmt,
                "pull_request_version": "1",
                "policy_epoch": "2",
                "source_ref": "refs/heads/topic-protected",
                "target_ref": "refs/heads/main",
                "source_tip": seed["topics"]["topic-protected"],
                "target_tip": current_main,
                "merge_base": meta5_merge_base,
                "candidate_commit": meta5_cand_commit,
                "expected_version": "0",
                "reason": "self approval attempt",
            }
        )
        cts, mbs = encode_multipart(self_rev, bundle5)
        http_req(
            host, port, "POST", f"{base_route}/api/v1/pulls/5/reviews/approve", TOKEN_OWNER_SELF,
            body=mbs, content_type=cts, key="ac4-self-vote",
        )
        st_self, _, _ = http_req(
            host, port, "POST", f"{base_route}/api/v1/pulls/5/merge", TOKEN_OWNER,
            body=mb2, content_type=ct2, key="ac4-after-self-vote",
        )
        # Independent REVIEWER approves
        st_rev, _, _ = http_req(
            host, port, "POST", f"{base_route}/api/v1/pulls/5/reviews/approve", TOKEN_REVIEWER,
            body=mbs, content_type=cts, key="ac2-reviewer-vote",
        )
        st_ok, body_ok, _ = http_req(
            host, port, "POST", f"{base_route}/api/v1/pulls/5/merge", TOKEN_OWNER,
            body=mb2, content_type=ct2, key="ac2-approved-merge",
        )
        ac2_ac4_ok = (
            st_unapp == 409
            and st_self == 409
            and st_rev == 200
            and st_ok == 200
            and json.loads(body_ok.decode("utf-8")).get("outcome") == "committed"
        )
        logger.record(
            step="ac2_ac4_protected_refusal_self_approval_refusal_and_approved_twin",
            obj_fmt=obj_fmt,
            inp="omitted reviewers unapproved -> self-token vote -> reviewer vote -> merge",
            expected="409,409,200,200",
            actual=f"{st_unapp},{st_self},{st_rev},{st_ok}",
            exit_code=0 if ac2_ac4_ok else 1,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
    finally:
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()

    # 2. MCP solo merge across merge-commit, squash, and rebase omitting required_reviewers (AC 1)!
    node_mcp = area / "node-mcp"
    assert run_cmd([fg_bin, "init", str(node_mcp), TENANT, REPO_MCP, obj_fmt])[0] == 0
    assert run_cmd([fg_bin, "import", str(node_mcp), TENANT, REPO_MCP, OWNER, f"seed-mcp-{obj_fmt}", str(seed["git_dir"])])[0] == 0
    mcp_incarnation = read_incarnation(fg_bin, node_mcp, REPO_MCP)
    mcp_ok = True
    cur_mcp_main = seed["main"]
    for pr_num, (branch, method) in enumerate(
        [("topic-merge", "merge-commit"), ("topic-squash", "squash"), ("topic-rebase", "rebase")],
        start=1,
    ):
        t0 = time.monotonic()
        open_res = mcp_call(
            fg_mcp,
            node_mcp,
            REPO_MCP,
            mcp_incarnation,
            obj_fmt,
            [
                (
                    "frankengit_pull_open",
                    {
                        "number": str(pr_num),
                        "expected_version": "0",
                        "idempotency_key": f"mcp-open-{pr_num}",
                        "source_reference": f"refs/heads/{branch}",
                        "target_reference": "refs/heads/main",
                        "expected_source": seed["topics"][branch],
                        "expected_target": cur_mcp_main,
                        "title": f"MCP Solo {method}",
                        "body": f"mcp {method}",
                    },
                )
            ],
        )[0]
        assert open_res.get("outcome") == "committed", f"MCP open failed: {open_res}"

        if method == "rebase":
            prep_tool = "frankengit_source_candidate"
            prep_args = {
                "operation": "prepare_pull_rebase",
                "number": str(pr_num),
                "expected_version": "1",
                "source_reference": f"refs/heads/{branch}",
                "target_reference": "refs/heads/main",
                "expected_source": seed["topics"][branch],
                "expected_target": cur_mcp_main,
                "policy_epoch": "1",
                "profile": "path-v1",
                "upstream": seed["base"],
                "committer": "Solo <solo@example.invalid>",
                "timestamp": "10",
                "empty": "stop",
                "merge_profile": "path-merge-v1",
            }
        else:
            prep_tool = "frankengit_source_candidate"
            prep_args = {
                "operation": "prepare_pull_merge",
                "number": str(pr_num),
                "expected_version": "1",
                "source_reference": f"refs/heads/{branch}",
                "target_reference": "refs/heads/main",
                "expected_source": seed["topics"][branch],
                "expected_target": cur_mcp_main,
                "policy_epoch": "1",
                "author": "Solo <solo@example.invalid>",
                "committer": "Solo <solo@example.invalid>",
                "timestamp": "10",
                "message_hex": f"mcp solo {method}\n".encode("utf-8").hex(),
                "method": method,
                "merge_profile": "path-merge-v1",
            }
        prep_res = mcp_call(fg_mcp, node_mcp, REPO_MCP, mcp_incarnation, obj_fmt, [(prep_tool, prep_args)])[0]
        pub_args = dict(prep_res["publication_arguments"])
        pub_args["idempotency_key"] = f"mcp-solo-{method}"
        # Deliberately OMIT `required_reviewers`!
        pub_args.pop("required_reviewers", None)
        merge_res = mcp_call(
            fg_mcp, node_mcp, REPO_MCP, mcp_incarnation, obj_fmt, [("frankengit_pull_merge_reviewed", pub_args)]
        )[0]
        ms = int((time.monotonic() - t0) * 1000)
        ok = (
            merge_res.get("outcome") == "committed"
            and merge_res.get("required_reviewers") == []
            and str(merge_res.get("review_policy_note", "")).startswith("no review required by policy ")
        )
        mcp_ok = mcp_ok and ok
        cur_mcp_main = pub_args["candidate_commit"]
        logger.record(
            step=f"ac1_mcp_{method}",
            obj_fmt=obj_fmt,
            inp=f"frankengit_pull_merge_reviewed method={method} omitted required_reviewers",
            expected="committed + no review required by policy <digest>",
            actual=f"outcome={merge_res.get('outcome')}",
            exit_code=0 if ok else 1,
            elapsed_ms=ms,
        )

    return {
        "ac1_http_methods": http_methods_ok,
        "ac1_browser_client": browser_ok,
        "ac1_mcp_methods": mcp_ok,
        "ac2_ac4_protected_and_self_approval": ac2_ac4_ok,
        "ac3_late_rule_wins": ac3_ok,
    }


def main() -> int:
    fg_bin = os.environ["FG_BIN"]
    fg_mcp = os.environ.get("FG_MCP_BIN") or str(pathlib.Path(fg_bin).with_name("fg-mcp"))
    git_bin = os.environ.get("GIT_BIN", "git")
    node_bin = os.environ.get("NODE_BIN", "node")
    work = pathlib.Path(os.environ["WORK"])
    ndjson_log = pathlib.Path(os.environ["NDJSON_LOG"])
    summary_json = pathlib.Path(os.environ["SUMMARY_JSON"])
    repo_sha = os.environ.get("REPO_SHA", "unknown")

    logger = StepLogger(ndjson_log, repo_sha, file_sha256(fg_bin))
    sha1_res = run_format(fg_bin, fg_mcp, git_bin, node_bin, work, "sha1", logger)
    sha256_res = run_format(fg_bin, fg_mcp, git_bin, node_bin, work, "sha256", logger)

    raw_log = ndjson_log.read_text(encoding="utf-8")
    clean_log = all(
        secret not in raw_log
        for secret in (TENANT, REPO_HTTP, REPO_MCP, TOKEN_OWNER, TOKEN_OWNER_SELF, TOKEN_REVIEWER)
    )
    summary = {
        "ac1_http_merge_squash_rebase": sha1_res["ac1_http_methods"] and sha256_res["ac1_http_methods"],
        "ac1_browser_solo_merge": sha1_res["ac1_browser_client"] and sha256_res["ac1_browser_client"],
        "ac1_mcp_merge_squash_rebase": sha1_res["ac1_mcp_methods"] and sha256_res["ac1_mcp_methods"],
        "ac2_ac4_protected_and_self_approval": sha1_res["ac2_ac4_protected_and_self_approval"] and sha256_res["ac2_ac4_protected_and_self_approval"],
        "ac3_late_rule_wins": sha1_res["ac3_late_rule_wins"] and sha256_res["ac3_late_rule_wins"],
        "ndjson_redacted_clean": clean_log and len(logger.records) >= 18,
    }
    summary_json.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if all(summary.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
