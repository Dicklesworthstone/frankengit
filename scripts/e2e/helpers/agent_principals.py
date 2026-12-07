#!/usr/bin/env python3
"""Real-binary E2E campaign for frankengit-root-doctrine-x2mv.4.34.

Drives prebuilt `fg` across `fg serve-http`, `fg mcp`, `fg agent-credential`,
`fg protection`, `fg pr`, `fg merge`, and `fg outcome` in both SHA-1 and SHA-256.
Never silences stderr; fails fast with full context on any unexpected response.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time
from urllib.parse import urlencode, urlsplit

E2E_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(E2E_ROOT))
sys.path.insert(0, str(E2E_ROOT / "helpers"))
from patch_smoke import loose, oid  # noqa: E402
from source_result_tree import complete_tree  # noqa: E402

TENANT = "b1" * 16
REPO1 = "b2" * 16
REPO2 = "b3" * 16
REPO3 = "b4" * 16
SPONSOR = "c1" * 16
AGENT_A = "c2" * 16
AGENT_REVIEWER = "c3" * 16
HUMAN_REVIEWER = "c4" * 16
SUBMITTER = "c5" * 16
AUTHOR = "Agent Test <agent@example.invalid>"
MERGE_TS = "1700000100"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


class RepoFixture:
    def __init__(self, fg: str, root: Path, repo_id: str, fmt: str) -> None:
        self.fg = fg
        self.root = root
        self.repo_id = repo_id
        self.fmt = fmt
        self.root.mkdir(parents=True, exist_ok=True)
        self.node = self.root / "node"
        self.source = self.root / "source"
        self.scope = [str(self.node), TENANT, repo_id]
        self.seq = 0

        self.files = {b"src/app.txt": (b"100644", b"v0\n")}
        (self.source / "refs/heads").mkdir(parents=True)
        (self.source / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (self.source / "config").write_text(
            "[core]\nbare=true\nrepositoryformatversion="
            + ("0\n" if fmt == "sha1" else "1\n[extensions]\nobjectformat=sha256\n"),
            encoding="utf-8",
        )
        base_tree = complete_tree(fmt, self.files, lambda k, b: loose(self.source, fmt, k, b))
        self.base = loose(
            self.source,
            fmt,
            "commit",
            f"tree {base_tree}\nauthor {AUTHOR} 1 +0000\ncommitter {AUTHOR} 1 +0000\n\ninitial\n".encode(),
        )
        (self.source / "refs/heads/main").write_text(self.base + "\n", encoding="utf-8")

        self.cmd("init", ["init", *self.scope, fmt])
        imported = json.loads(self.cmd("import", ["import", *self.scope, SPONSOR, "seed", self.source, "--json"]))
        self.incarnation = imported["repository_incarnation_id"]

        self.operator_token = secrets.token_hex(32)
        header = self.cmd(
            "cred-header",
            ["serve-http", *self.scope, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"],
        ).decode().strip()
        self.grants = self.root / "grants"
        self.grants.write_text(
            header
            + "\n"
            + hashlib.sha256(self.operator_token.encode()).hexdigest()
            + f" {SPONSOR} read,receive,outcomes-read,pulls-read,pulls-write\n",
            encoding="utf-8",
        )
        self.grants.chmod(0o600)

    def cmd(self, label: str, args: list, stdin: bytes | None = None, expect: int = 0) -> bytes:
        self.seq += 1
        proc = subprocess.run(
            [self.fg, *[str(a) for a in args]],
            input=stdin,
            capture_output=True,
            timeout=120,
        )
        prefix = self.root / f"{self.seq:03d}-{label}"
        prefix.with_suffix(".out").write_bytes(proc.stdout)
        prefix.with_suffix(".err").write_bytes(proc.stderr)
        if proc.stderr:
            sys.stderr.buffer.write(proc.stderr)
            sys.stderr.buffer.flush()
        require(
            proc.returncode == expect,
            f"{label}: expected exit {expect}, got {proc.returncode}\n"
            f"stdout={proc.stdout[-2000:]!r}\nstderr={proc.stderr[-2000:]!r}",
        )
        return proc.stdout

    def issue_agent(
        self,
        label: str,
        agent: str,
        operations: str,
        ref_scope: str | None = None,
        paths: tuple[bytes, ...] = (),
        sponsor_kind: str = "human",
    ) -> dict:
        tok_path = self.root / f"{label}.token"
        self.cmd(f"gen-{label}", ["agent-credential", "generate-token", "--output", tok_path])
        now = int(time.time())
        args = [
            "agent-credential",
            "issue",
            *self.scope,
            "--trusted-local",
            "--incarnation",
            self.incarnation,
            "--principal",
            SPONSOR,
            "--agent",
            agent,
            "--sponsor-kind",
            sponsor_kind,
            "--token-file",
            tok_path,
            "--issued-at",
            now - 5,
            "--expires-at",
            now + 3600,
            "--operations",
            operations,
            "--idempotency-key",
            f"issue-{label}",
            "--object-format",
            self.fmt,
        ]
        if ref_scope is not None:
            args += ["--source-ref-scope", ref_scope]
            for prefix in paths:
                args += ["--source-path-hex", prefix.hex()]
        receipt = json.loads(self.cmd(f"issue-{label}", args))
        require(receipt["outcome"] == "committed", f"issue {label} failed: {receipt}")
        return {
            "path": tok_path,
            "token": tok_path.read_text(encoding="utf-8").strip(),
            "id": receipt["credential_id"],
            "agent": agent,
            "sponsor": SPONSOR,
            "sponsor_kind": sponsor_kind,
        }

    def revoke_agent(self, label: str, grant: dict) -> dict:
        receipt = json.loads(
            self.cmd(
                f"revoke-{label}",
                [
                    "agent-credential",
                    "revoke",
                    *self.scope,
                    "--trusted-local",
                    "--incarnation",
                    self.incarnation,
                    "--principal",
                    SPONSOR,
                    "--credential-id",
                    grant["id"],
                    "--expected-version",
                    "1",
                    "--idempotency-key",
                    f"revoke-{label}",
                    "--object-format",
                    self.fmt,
                ],
            )
        )
        require(receipt["outcome"] == "committed", f"revoke {label} failed: {receipt}")
        return receipt


class HttpServer:
    def __init__(self, fixture: RepoFixture, label: str) -> None:
        self.f = fixture
        self.label = label
        self.stop = fixture.root / f"{label}.stop"
        self.out = fixture.root / f"{label}.out"
        self.err = fixture.root / f"{label}.err"
        self.proc: subprocess.Popen | None = None
        self.url = None

    def __enter__(self) -> "HttpServer":
        args = [
            self.f.fg,
            "serve-http",
            *self.f.scope,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(self.f.grants),
            "--allow-source",
            "--allow-receive",
            "--allow-pulls",
            "--allow-outcomes",
            "--continuous",
            "--stop-file",
            str(self.stop),
        ]
        with self.out.open("wb") as out, self.err.open("wb") as err:
            self.proc = subprocess.Popen(args, stdout=out, stderr=err)
        deadline = time.monotonic() + 40
        try:
            while time.monotonic() < deadline:
                require(self.proc.poll() is None, f"serve-http exited early: {self.err.read_bytes()!r}")
                for line in self.out.read_text(encoding="utf-8").splitlines():
                    if line.startswith("{") and "smart_http_listening" in line:
                        self.url = urlsplit(json.loads(line)["url"])
                        return self
                time.sleep(0.02)
            raise AssertionError("HTTP server readiness expired")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *args) -> None:
        self.stop.touch()
        assert self.proc is not None
        try:
            code = self.proc.wait(timeout=40)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise
        finally:
            err_bytes = self.err.read_bytes()
            if err_bytes:
                sys.stderr.buffer.write(err_bytes)
                sys.stderr.buffer.flush()
        require(code == 0, f"serve-http exit {code}: {self.out.read_bytes()[-1500:]!r}")

    def post(
        self,
        route: str,
        token: str,
        key: str,
        body: bytes,
        content_type: str = "application/x-www-form-urlencoded",
        expected_status: int = 200,
    ) -> dict:
        conn = http.client.HTTPConnection(self.url.hostname, self.url.port, timeout=90)
        try:
            conn.request(
                "POST",
                self.url.path.rstrip("/") + "/api/v1/" + route,
                body,
                {
                    "Authorization": "Bearer " + token,
                    "Idempotency-Key": key,
                    "Content-Type": content_type,
                },
            )
            resp = conn.getresponse()
            data = resp.read()
            require(
                resp.status == expected_status,
                f"POST {route}: expected {expected_status}, got {resp.status}, body={data[-2000:]!r}",
            )
            return json.loads(data) if data else {}
        finally:
            conn.close()

    def prepare_patch(self, token: str, ref: str, expected_commit: str, patch: bytes, msg: str, ts: str) -> tuple[dict, bytes]:
        boundary = "agent-principals-prepare"
        fields = {
            "object_format": self.f.fmt,
            "ref": ref,
            "expected_commit": expected_commit,
            "author": AUTHOR,
            "committer": AUTHOR,
            "timestamp": ts,
            "message": msg,
        }
        parts = [
            ("command", "application/x-www-form-urlencoded", urlencode(fields).encode()),
            ("patch", "text/x-diff", patch),
        ]
        body = (
            b"".join(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{n}"\r\nContent-Type: {m}\r\n\r\n'.encode()
                + d
                + b"\r\n"
                for n, m, d in parts
            )
            + f"--{boundary}--\r\n".encode()
        )
        conn = http.client.HTTPConnection(self.url.hostname, self.url.port, timeout=90)
        try:
            conn.request(
                "POST",
                self.url.path.rstrip("/") + "/api/v1/source/prepare",
                body,
                {
                    "Authorization": "Bearer " + token,
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                },
            )
            resp = conn.getresponse()
            data = resp.read()
            require(resp.status == 200, f"prepare failed {resp.status}: {data[-2000:]!r}")
            ctype = resp.getheader("Content-Type") or ""
            b_marker = "boundary="
            require(b_marker in ctype, f"missing multipart boundary in {ctype}")
            resp_boundary = ctype.split(b_marker, 1)[1].split(";", 1)[0].strip().strip('"').encode()
            raw_parts = data.split(b"--" + resp_boundary)[1:-1]
            meta = None
            bundle = None
            for part in raw_parts:
                header_blob, payload = part.lstrip(b"\r\n").split(b"\r\n\r\n", 1)
                payload = payload[:-2] if payload.endswith(b"\r\n") else payload
                if b'name="metadata"' in header_blob:
                    meta = json.loads(payload)
                elif b'name="bundle"' in header_blob:
                    bundle = payload
            require(meta is not None and bundle is not None, "incomplete prepare multipart reply")
            return meta, bundle
        finally:
            conn.close()

    def apply_source(
        self,
        token: str,
        key: str,
        ref: str,
        expected_commit: str,
        candidate_commit: str,
        bundle: bytes,
        expected_status: int = 200,
    ) -> dict:
        boundary = "agent-principals-apply"
        fields = {
            "object_format": self.f.fmt,
            "ref": ref,
            "expected_commit": expected_commit,
            "candidate_commit": candidate_commit,
        }
        parts = [
            ("command", "application/x-www-form-urlencoded", urlencode(fields).encode()),
            ("bundle", "application/x-git-bundle", bundle),
        ]
        body = (
            b"".join(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{n}"\r\nContent-Type: {m}\r\n\r\n'.encode()
                + d
                + b"\r\n"
                for n, m, d in parts
            )
            + f"--{boundary}--\r\n".encode()
        )
        return self.post(
            "source/apply",
            token,
            key,
            body,
            f"multipart/form-data; boundary={boundary}",
            expected_status=expected_status,
        )


def mcp_call(fixture: RepoFixture, token_path: Path, calls: list[tuple[str, dict]], label: str) -> list[dict]:
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "agent-principals-e2e", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ]
    for idx, (tool_name, tool_args) in enumerate(calls, 2):
        messages.append(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": tool_args},
            }
        )
    raw = fixture.cmd(
        label,
        [
            "mcp",
            *fixture.scope,
            "--agent-token-file",
            token_path,
            "--expected-incarnation",
            fixture.incarnation,
            "--allow-source",
            "--allow-source-writes",
            "--allow-pulls",
            "--allow-pull-writes",
            "--allow-outcomes",
            "--object-format",
            fixture.fmt,
        ],
        stdin=b"".join(json.dumps(m).encode() + b"\n" for m in messages),
    )
    by_id = {r["id"]: r for r in (json.loads(line) for line in raw.splitlines() if line) if "id" in r}
    require(by_id[1]["result"]["protocolVersion"] == "2025-06-18", f"bad mcp init: {by_id[1]}")
    return [by_id[idx] for idx in range(2, 2 + len(calls))]


def assert_fg_outcome(fixture: RepoFixture, grant: dict, key: str, expected_state: str, label: str) -> dict:
    expected_exit = 0 if expected_state == "committed" else 3
    out = json.loads(
        fixture.cmd(
            f"outcome-{label}",
            [
                "outcome",
                *fixture.scope,
                "--trusted-local",
                "--principal",
                grant["agent"],
                "--idempotency-key",
                key,
                "--object-format",
                fixture.fmt,
            ],
            expect=expected_exit,
        )
    )
    require(out["state"] == expected_state, f"outcome {key}: expected {expected_state}, got {out}")
    prov = out["principal_provenance"]
    require(prov["state"] == "recorded", f"outcome {key} missing provenance: {out}")
    require(prov["principal_id"] == grant["agent"], f"outcome {key} principal mismatch: {prov}")
    require(prov["authentication"] == "agent_credential", f"outcome {key} auth mismatch: {prov}")
    agent_prov = prov["agent_provenance"]
    require(agent_prov["agent"] == grant["agent"], f"outcome {key} agent mismatch: {agent_prov}")
    require(agent_prov["sponsor"] == grant["sponsor"], f"outcome {key} sponsor mismatch: {agent_prov}")
    require(
        agent_prov["sponsor_kind"] == grant["sponsor_kind"],
        f"outcome {key} sponsor_kind mismatch: {agent_prov}",
    )
    require(agent_prov["credential_id"] == grant["id"], f"outcome {key} cred_id mismatch: {agent_prov}")
    return out


def edit_patch(fmt: str, before: str, after: str) -> bytes:
    old = oid(fmt, "blob", (before + "\n").encode())
    new = oid(fmt, "blob", (after + "\n").encode())
    return (
        f"diff --git a/src/app.txt b/src/app.txt\n"
        f"index {old}..{new} 100644\n"
        f"--- a/src/app.txt\n"
        f"+++ b/src/app.txt\n"
        f"@@ -1 +1 @@\n"
        f"-{before}\n"
        f"+{after}\n"
    ).encode()


def run_format(fg: str, work: Path, fmt: str) -> dict:
    fmt_root = work / fmt
    r1 = RepoFixture(fg, fmt_root / "repo1", REPO1, fmt)
    r2 = RepoFixture(fg, fmt_root / "repo2", REPO2, fmt)

    agent_ops = "source-candidates,source-branch-create,source-publish,pulls-read,pulls-write,outcomes-read"
    agent_scope = "prefix:" + b"refs/heads/agent/".hex()
    agent_grant = r1.issue_agent("agent-a", AGENT_A, agent_ops, ref_scope=agent_scope, paths=(b"src",))

    http_branch = "refs/heads/agent/http-task"
    mcp_branch = "refs/heads/agent/mcp-task"
    patch_http = edit_patch(fmt, "v0", "v1-http")
    patch_mcp = edit_patch(fmt, "v0", "v1-mcp")

    # Track every agent write key for AC4 `fg outcome` verification.
    outcome_checks: list[tuple[str, str]] = []

    # ---- AC1: HTTP & MCP scoped push + PR open + forbidden twins (refs/heads/main & Repo R2) ----
    with HttpServer(r1, "r1-ac1") as s1, HttpServer(r2, "r2-ac1") as s2:
        # HTTP permitted: create branch, prepare + publish source commit, open PR #1.
        created = s1.post(
            "source/branches/create",
            agent_grant["token"],
            "http-create-agent-branch",
            urlencode({"object_format": fmt, "ref": http_branch, "new_commit": r1.base}).encode(),
            expected_status=200,
        )
        require(created["outcome"] == "committed" and created["principal_id"] == AGENT_A, f"http create: {created}")
        outcome_checks.append(("http-create-agent-branch", "committed"))

        prep_http, bundle_http = s1.prepare_patch(
            agent_grant["token"], http_branch, r1.base, patch_http, "http agent commit\n", "20"
        )
        http_commit = prep_http["candidate_commit"]
        published = s1.apply_source(
            agent_grant["token"],
            "http-publish-agent-branch",
            http_branch,
            r1.base,
            http_commit,
            bundle_http,
            expected_status=200,
        )
        require(published["outcome"] == "committed" and published["principal_id"] == AGENT_A, f"http pub: {published}")
        outcome_checks.append(("http-publish-agent-branch", "committed"))

        pr_open_http = s1.post(
            "pulls/1/open",
            agent_grant["token"],
            "http-open-pr-1",
            urlencode(
                {
                    "object_format": fmt,
                    "expected_version": "0",
                    "source_ref": http_branch,
                    "target_ref": "refs/heads/main",
                    "source_tip": http_commit,
                    "target_tip": r1.base,
                    "title": "HTTP Agent PR",
                    "body": "Opened by first-class agent credential over HTTP",
                }
            ).encode(),
            expected_status=200,
        )
        require(
            pr_open_http["outcome"] == "committed" and pr_open_http["principal_id"] == AGENT_A,
            f"http pr open: {pr_open_http}",
        )
        outcome_checks.append(("http-open-pr-1", "committed"))

        # HTTP forbidden twin 1a: publish onto refs/heads/main -> 409 CapabilityScopeViolation.
        prep_main, bundle_main = s1.prepare_patch(
            agent_grant["token"], "refs/heads/main", r1.base, patch_http, "forbidden main\n", "21"
        )
        denied_main_pub = s1.apply_source(
            agent_grant["token"],
            "http-forbid-main-pub",
            "refs/heads/main",
            r1.base,
            prep_main["candidate_commit"],
            bundle_main,
            expected_status=409,
        )
        require(
            denied_main_pub["outcome"] == "refused"
            and denied_main_pub["refusal_code"] == "CapabilityScopeViolation",
            f"http main pub refusal: {denied_main_pub}",
        )
        outcome_checks.append(("http-forbid-main-pub", "refused"))

        # HTTP forbidden twin 1b: open PR with source_ref=refs/heads/main -> 409 CapabilityScopeViolation.
        denied_main_pr = s1.post(
            "pulls/99/open",
            agent_grant["token"],
            "http-forbid-main-pr",
            urlencode(
                {
                    "object_format": fmt,
                    "expected_version": "0",
                    "source_ref": "refs/heads/main",
                    "target_ref": http_branch,
                    "source_tip": r1.base,
                    "target_tip": http_commit,
                    "title": "Forbidden main PR",
                    "body": "Outside refs/heads/agent/*",
                }
            ).encode(),
            expected_status=409,
        )
        require(
            denied_main_pr["outcome"] == "refused"
            and denied_main_pr["refusal_code"] == "CapabilityScopeViolation",
            f"http main pr refusal: {denied_main_pr}",
        )
        outcome_checks.append(("http-forbid-main-pr", "refused"))

        # HTTP forbidden twin 2: same R1 agent token presented to R2 -> 401 Unauthorized.
        s2.post(
            "source/branches/create",
            agent_grant["token"],
            "r2-forbid-create",
            urlencode({"object_format": fmt, "ref": "refs/heads/agent/other-repo", "new_commit": r2.base}).encode(),
            expected_status=401,
        )
        s2.post(
            "pulls/1/open",
            agent_grant["token"],
            "r2-forbid-pr",
            urlencode(
                {
                    "object_format": fmt,
                    "expected_version": "0",
                    "source_ref": "refs/heads/main",
                    "target_ref": "refs/heads/main",
                    "source_tip": r2.base,
                    "target_tip": r2.base,
                    "title": "Wrong repo PR",
                    "body": "Must be 401",
                }
            ).encode(),
            expected_status=401,
        )

    # MCP permitted: create branch, prepare + publish commit, open PR #2.
    replies = mcp_call(
        r1,
        agent_grant["path"],
        [
            (
                "frankengit_branch_create",
                {"reference": mcp_branch, "target": r1.base, "idempotency_key": "mcp-create-agent-branch"},
            ),
            (
                "frankengit_source_candidate",
                {
                    "operation": "prepare_patch",
                    "reference": mcp_branch,
                    "expected_base": r1.base,
                    "patch": patch_mcp.decode(),
                    "author": AUTHOR,
                    "committer": AUTHOR,
                    "timestamp": "22",
                    "message_hex": b"mcp agent commit\n".hex(),
                },
            ),
        ],
        "mcp-create-and-prepare",
    )
    mcp_create_res = replies[0]["result"]["structuredContent"]
    require(mcp_create_res["outcome"] == "committed", f"mcp create: {mcp_create_res}")
    outcome_checks.append(("mcp-create-agent-branch", "committed"))

    mcp_prep = replies[1]["result"]["structuredContent"]
    pub_args = dict(mcp_prep["publication_arguments"])
    pub_args["idempotency_key"] = "mcp-publish-agent-branch"
    mcp_commit = pub_args["expected_candidate"]

    # Also prepare a forbidden bundle targeting refs/heads/main via MCP candidate prep.
    replies2 = mcp_call(
        r1,
        agent_grant["path"],
        [
            ("frankengit_source_publish", pub_args),
            (
                "frankengit_pull_open",
                {
                    "number": "2",
                    "expected_version": "0",
                    "idempotency_key": "mcp-open-pr-2",
                    "source_reference": mcp_branch,
                    "target_reference": "refs/heads/main",
                    "expected_source": mcp_commit,
                    "expected_target": r1.base,
                    "title": "MCP Agent PR",
                    "body": "Opened by first-class agent credential over MCP",
                },
            ),
            (
                "frankengit_source_candidate",
                {
                    "operation": "prepare_patch",
                    "reference": "refs/heads/main",
                    "expected_base": r1.base,
                    "patch": patch_mcp.decode(),
                    "author": AUTHOR,
                    "committer": AUTHOR,
                    "timestamp": "23",
                    "message_hex": b"mcp forbidden main\n".hex(),
                },
            ),
            (
                "frankengit_pull_open",
                {
                    "number": "98",
                    "expected_version": "0",
                    "idempotency_key": "mcp-forbid-main-pr",
                    "source_reference": "refs/heads/main",
                    "target_reference": mcp_branch,
                    "expected_source": r1.base,
                    "expected_target": mcp_commit,
                    "title": "MCP Forbidden PR",
                    "body": "Outside refs/heads/agent/*",
                },
            ),
        ],
        "mcp-publish-and-open-pr",
    )
    require(replies2[0]["result"]["structuredContent"]["outcome"] == "committed", f"mcp pub: {replies2[0]}")
    require(replies2[1]["result"]["structuredContent"]["outcome"] == "committed", f"mcp pr open: {replies2[1]}")
    outcome_checks.append(("mcp-publish-agent-branch", "committed"))
    outcome_checks.append(("mcp-open-pr-2", "committed"))

    mcp_forbid_pr = replies2[3]["result"]["structuredContent"]
    require(
        mcp_forbid_pr["outcome"] == "refused" and mcp_forbid_pr["refusal_code"] == "CapabilityScopeViolation",
        f"mcp main pr refusal: {mcp_forbid_pr}",
    )
    outcome_checks.append(("mcp-forbid-main-pr", "refused"))

    # MCP forbidden twin 1a: publish onto refs/heads/main -> CapabilityScopeViolation.
    main_pub_args = dict(replies2[2]["result"]["structuredContent"]["publication_arguments"])
    main_pub_args["idempotency_key"] = "mcp-forbid-main-pub"
    replies3 = mcp_call(r1, agent_grant["path"], [("frankengit_source_publish", main_pub_args)], "mcp-forbid-main-pub")
    mcp_forbid_pub = replies3[0]["result"]["structuredContent"]
    require(
        mcp_forbid_pub["outcome"] == "refused" and mcp_forbid_pub["refusal_code"] == "CapabilityScopeViolation",
        f"mcp main pub refusal: {mcp_forbid_pub}",
    )
    outcome_checks.append(("mcp-forbid-main-pub", "refused"))

    # MCP forbidden twin 2: same R1 agent token file against Repo R2 -> both branch create AND PR open fail!
    r2_mcp = mcp_call(
        r2,
        agent_grant["path"],
        [
            (
                "frankengit_branch_create",
                {
                    "reference": "refs/heads/agent/r2-denied",
                    "target": r2.base,
                    "idempotency_key": "r2-mcp-denied",
                },
            ),
            (
                "frankengit_pull_open",
                {
                    "number": "1",
                    "expected_version": "0",
                    "idempotency_key": "r2-mcp-pr-denied",
                    "source_reference": "refs/heads/agent/r2-denied",
                    "target_reference": "refs/heads/main",
                    "expected_source": r2.base,
                    "expected_target": r2.base,
                    "title": "Wrong repo MCP PR",
                    "body": "Must be refused on R2",
                },
            ),
        ],
        "mcp-forbid-r2",
    )
    for idx, reply in enumerate(r2_mcp):
        require(
            reply["result"].get("isError") is True
            and reply["result"]["structuredContent"]["code"] == "agent_credential_unavailable",
            f"mcp r2 refusal[{idx}]: {reply}",
        )

    # ---- AC2: Protection requiring human approval on agent-authored PRs + PrincipalKind::Agent ref-policy ----
    # Install protection on R1's main requiring 1 approval from [AGENT_REVIEWER, HUMAN_REVIEWER].
    prot = json.loads(
        r1.cmd(
            "protect-main",
            [
                "protection",
                "set",
                *r1.scope,
                "--trusted-local",
                "--principal",
                SPONSOR,
                "--idempotency-key",
                "protect-main-human",
                "--expected-version",
                "0",
                "--expected-epoch",
                "1",
                "--admin",
                SPONSOR,
                "--require-reviewer",
                f"refs/heads/main:{AGENT_REVIEWER}",
                "--require-reviewer",
                f"refs/heads/main:{HUMAN_REVIEWER}",
                "--require-approvals",
                "refs/heads/main:1",
                "--object-format",
                fmt,
            ],
        )
    )
    require(prot["outcome"] == "committed", f"protect main: {prot}")

    # Prepare native squash merge candidate for PR #1 (authored by AGENT_A).
    bundle_pr1 = r1.root / "pr1-squash.bundle"
    prep_pr1 = json.loads(
        r1.cmd(
            "merge-prepare-pr1",
            [
                "merge",
                "prepare",
                *r1.scope,
                "refs/heads/main",
                bundle_pr1,
                "--trusted-local",
                "--profile",
                "path-v1",
                "--source-ref",
                http_branch,
                "--author",
                AUTHOR,
                "--committer",
                AUTHOR,
                "--timestamp",
                MERGE_TS,
                "--message",
                "Squash agent PR #1\n",
                "--method",
                "squash",
                "--object-format",
                fmt,
            ],
        )
    )

    # Even if AGENT_REVIEWER approves PR #1 BEFORE being declared an agent...
    pre_rev = json.loads(
        r1.cmd(
            "pre-agent-review",
            [
                "pr",
                "review",
                *r1.scope,
                "1",
                "--trusted-local",
                "--principal",
                AGENT_REVIEWER,
                "--idempotency-key",
                "pre-agent-approve-pr1",
                "--expected-version",
                "1",
                "--review-version",
                "0",
                "--decision",
                "approve",
                "--source-ref",
                http_branch,
                "--target-ref",
                "refs/heads/main",
                "--source-tip",
                http_commit,
                "--target-tip",
                r1.base,
                "--merge-base",
                prep_pr1["merge_base"],
                "--candidate",
                prep_pr1["candidate_commit"],
                "--policy-epoch",
                "2",
                "--bundle",
                bundle_pr1,
            ],
        )
    )
    require(pre_rev["outcome"] == "committed", f"pre-agent review failed: {pre_rev}")

    # ...once AGENT_REVIEWER is declared an agent credential, new agent reviews AND agent-only merges fail!
    r1.issue_agent("agent-reviewer", AGENT_REVIEWER, "pulls-read")
    post_agent_rev = json.loads(
        r1.cmd(
            "post-agent-review-denied",
            [
                "pr",
                "review",
                *r1.scope,
                "1",
                "--trusted-local",
                "--principal",
                AGENT_A,
                "--idempotency-key",
                "agent-author-review-denied",
                "--expected-version",
                "1",
                "--review-version",
                "0",
                "--decision",
                "approve",
                "--source-ref",
                http_branch,
                "--target-ref",
                "refs/heads/main",
                "--source-tip",
                http_commit,
                "--target-tip",
                r1.base,
                "--merge-base",
                prep_pr1["merge_base"],
                "--candidate",
                prep_pr1["candidate_commit"],
                "--policy-epoch",
                "2",
                "--bundle",
                bundle_pr1,
            ],
            expect=3,
        )
    )
    require(
        post_agent_rev["refusal_code"] == "CapabilityScopeViolation",
        f"declared agent review must be refused: {post_agent_rev}",
    )
    merge_denied = json.loads(
        r1.cmd(
            "merge-agent-only-denied",
            [
                "merge",
                "apply",
                *r1.scope,
                "refs/heads/main",
                bundle_pr1,
                "--trusted-local",
                "--principal",
                SUBMITTER,
                "--idempotency-key",
                "merge-pr1-agent-only",
                "--source-ref",
                http_branch,
                "--expected-source",
                http_commit,
                "--expected-target",
                r1.base,
                "--merge-base",
                prep_pr1["merge_base"],
                "--expected-commit",
                prep_pr1["candidate_commit"],
                "--pull-request",
                "1",
                "--expected-version",
                "1",
                "--method",
                "squash",
            ],
            expect=2,
        )
    )
    require(
        merge_denied["refusal_code"] == "ProtectedRefTransitionDenied",
        f"agent-only merge must be refused: {merge_denied}",
    )

    # Permitted twin: HUMAN_REVIEWER approves PR #1 -> merge COMMITS cleanly!
    human_rev = json.loads(
        r1.cmd(
            "human-review-pr1",
            [
                "pr",
                "review",
                *r1.scope,
                "1",
                "--trusted-local",
                "--principal",
                HUMAN_REVIEWER,
                "--idempotency-key",
                "human-approve-pr1",
                "--expected-version",
                "1",
                "--review-version",
                "0",
                "--decision",
                "approve",
                "--source-ref",
                http_branch,
                "--target-ref",
                "refs/heads/main",
                "--source-tip",
                http_commit,
                "--target-tip",
                r1.base,
                "--merge-base",
                prep_pr1["merge_base"],
                "--candidate",
                prep_pr1["candidate_commit"],
                "--policy-epoch",
                "2",
                "--bundle",
                bundle_pr1,
            ],
        )
    )
    require(human_rev["outcome"] == "committed", f"human review failed: {human_rev}")
    merge_ok = json.loads(
        r1.cmd(
            "merge-pr1-human-ok",
            [
                "merge",
                "apply",
                *r1.scope,
                "refs/heads/main",
                bundle_pr1,
                "--trusted-local",
                "--principal",
                SUBMITTER,
                "--idempotency-key",
                "merge-pr1-human-ok",
                "--source-ref",
                http_branch,
                "--expected-source",
                http_commit,
                "--expected-target",
                r1.base,
                "--merge-base",
                prep_pr1["merge_base"],
                "--expected-commit",
                prep_pr1["candidate_commit"],
                "--pull-request",
                "1",
                "--expected-version",
                "1",
                "--method",
                "squash",
            ],
        )
    )
    require(merge_ok["outcome"] == "committed", f"human-approved merge failed: {merge_ok}")

    # Also verify PrincipalKind::Agent ref-policy (`actor.kind == agent`) via `fg protection set --policy-source` + HTTP!
    r3 = RepoFixture(fg, fmt_root / "repo3-policy", REPO3, fmt)
    policy_file = r3.root / "agent_kind.policy"
    policy_file.write_text(
        'policy agent_kind_gate {\n'
        '  rule allow_agent_ns {\n'
        '    when actor.kind == agent and ref.name matches "refs/heads/agent/**"\n'
        '    then allow\n'
        '  }\n'
        '  default deny "agents restricted to refs/heads/agent/**"\n'
        '}\n',
        encoding="utf-8",
    )
    pk_set = json.loads(
        r3.cmd(
            "set-pk-policy",
            [
                "protection",
                "set",
                *r3.scope,
                "--trusted-local",
                "--principal",
                SPONSOR,
                "--idempotency-key",
                "install-pk-policy",
                "--expected-version",
                "0",
                "--expected-epoch",
                "1",
                "--admin",
                SPONSOR,
                "--policy-source",
                policy_file,
                "--object-format",
                fmt,
            ],
        )
    )
    require(pk_set["outcome"] == "committed", f"pk policy install failed: {pk_set}")
    broad_agent = r3.issue_agent(
        "broad-agent",
        AGENT_A,
        "source-candidates,source-branch-create,source-publish",
        ref_scope="prefix:" + b"refs/heads/".hex(),
        paths=(b"src",),
    )
    with HttpServer(r3, "r3-pk-http") as s3:
        ok_pk = s3.post(
            "source/branches/create",
            broad_agent["token"],
            "pk-allow-agent-branch",
            urlencode(
                {"object_format": fmt, "ref": "refs/heads/agent/pk-allowed", "new_commit": r3.base}
            ).encode(),
            expected_status=200,
        )
        require(ok_pk["outcome"] == "committed", f"pk allow failed: {ok_pk}")
        prep_r3, bundle_r3 = s3.prepare_patch(
            broad_agent["token"], "refs/heads/main", r3.base, patch_http, "pk denied main\n", "30"
        )
        deny_pk = s3.apply_source(
            broad_agent["token"],
            "pk-deny-main",
            "refs/heads/main",
            r3.base,
            prep_r3["candidate_commit"],
            bundle_r3,
            expected_status=409,
        )
        require(
            deny_pk["outcome"] == "refused" and deny_pk["refusal_code"] == "ProtectedRefTransitionDenied",
            f"pk deny main failed: {deny_pk}",
        )
    assert_fg_outcome(r3, broad_agent, "pk-allow-agent-branch", "committed", "r3-pk-allow")
    assert_fg_outcome(r3, broad_agent, "pk-deny-main", "refused", "r3-pk-deny")

    # ---- AC3: Revocation takes effect immediately on the next HTTP and MCP requests ----
    r1.revoke_agent("agent-a", agent_grant)
    with HttpServer(r1, "r1-after-revoke") as s1_rev:
        s1_rev.post(
            "source/branches/create",
            agent_grant["token"],
            "http-after-revoke",
            urlencode({"object_format": fmt, "ref": "refs/heads/agent/after-revoke", "new_commit": r1.base}).encode(),
            expected_status=401,
        )
    mcp_rev = mcp_call(
        r1,
        agent_grant["path"],
        [
            (
                "frankengit_branch_create",
                {
                    "reference": "refs/heads/agent/mcp-after-revoke",
                    "target": r1.base,
                    "idempotency_key": "mcp-after-revoke",
                },
            )
        ],
        "mcp-after-revoke",
    )
    require(
        mcp_rev[0]["result"].get("isError") is True
        and mcp_rev[0]["result"]["structuredContent"]["code"] == "agent_credential_unavailable",
        f"mcp after revoke must fail: {mcp_rev[0]}",
    )

    # ---- AC4: `fg outcome` CLI shows agent principal and sponsor for EVERY agent write ----
    verified_outcomes = {}
    for key, expected_state in outcome_checks:
        rec = assert_fg_outcome(r1, agent_grant, key, expected_state, key)
        verified_outcomes[key] = {
            "state": rec["state"],
            "agent": rec["principal_provenance"]["agent_provenance"]["agent"],
            "sponsor": rec["principal_provenance"]["agent_provenance"]["sponsor"],
            "sponsor_kind": rec["principal_provenance"]["agent_provenance"]["sponsor_kind"],
            "credential_id": rec["principal_provenance"]["agent_provenance"]["credential_id"],
        }

    return {
        "AC1": {
            "status": "pass",
            "http_branch": http_branch,
            "mcp_branch": mcp_branch,
            "http_pr_number": 1,
            "mcp_pr_number": 2,
        },
        "AC2": {
            "status": "pass",
            "agent_only_refusal": merge_denied["refusal_code"],
            "human_approved_merge": merge_ok["outcome"],
            "principal_kind_policy_refusal": deny_pk["refusal_code"],
        },
        "AC3": {
            "status": "pass",
            "revoked_credential_id": agent_grant["id"],
            "http_post_revoke_status": 401,
            "mcp_post_revoke_code": "agent_credential_unavailable",
        },
        "AC4": {
            "status": "pass",
            "verified_write_count": len(verified_outcomes),
            "outcomes": verified_outcomes,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    summary = {"bead": "frankengit-root-doctrine-x2mv.4.34", "formats": {}}
    for fmt in ("sha1", "sha256"):
        summary["formats"][fmt] = run_format(str(Path(args.fg).resolve()), work, fmt)
    Path(args.summary).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
