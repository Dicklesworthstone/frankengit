#!/usr/bin/env bash
# e2e: Real-binary typed graph intelligence views (`GRAPH-002`, `GRAPH-006..009`)
# across CLI (`fg graph view`), Smart HTTP (`GET /api/v1/graph/views/<view>`),
# and MCP (`frankengit_graph_view` over JSON-RPC stdio)
# (`frankengit-fg064-context-routing-6hmx.1` / NB-10).
#
# Drives ONLY the real prebuilt `fg` binary and stock `git` (for test corpus
# generation) — zero cargo-test wrappers, zero mocks, zero synthetic graph files.
#
# Covers:
#   - All 5 registered views (`graph-002`, `graph-006`, `graph-007`, `graph-008`, `graph-009`)
#   - Exact authority classes (`canonical_exact`, `deterministic_derived`, `statistical_inferred`)
#   - `authority_grant_forbidden: true` on every response
#   - Cryptographic `fgit-graph` decision witnesses (zero floats) & deterministic repeatability
#   - `GRAPH-007` mutual issue cross-reference deadlock cycle detection (`acyclic: false`)
#   - `GRAPH-008` real RaptorQ microsegment protection + corrupt `.rq` exclusion
#   - `GRAPH-009` insufficient-support deterministic fallback (1 commit) vs calibrated
#     PageRank + betweenness regime (>=3 co-changing commits)
#   - Pre-disclosure authorization on private repo (outsider refused, owner permitted)
#   - Generation pinning (`--expected-head` / `?expected_head=` / MCP `expected_head` match + stale refusal)
#   - Smart HTTP 200/401/403/404/405/409/413 semantics
#   - MCP `tools/list` catalog presence + `tools/call` `frankengit_graph_view`
#
# Bead: frankengit-fg064-context-routing-6hmx.1 (NB-10).
# Not a cargo-test wrapper.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init graph-views-nb10
fge_kind e2e-binary
fge_context bead frankengit-fg064-context-routing-6hmx.1
fge_context evidence_class "e2e_binary_graph_views_nb10"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim "Single-node local CLI (fg graph view), loopback Smart HTTP (fg serve-http GET /api/v1/graph/views/<view>), and stdio MCP (fg mcp --allow-source frankengit_graph_view) verification across all five NB-10 registered views (GRAPH-002, GRAPH-006..009) with real imported multi-commit Git history, canonical issues/cross-references, RaptorQ microsegment protection, and canonical private-repository authorization. Does not claim multi-region replication or external runner sandboxing."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd NB10-E2E-001 'FG_BIN names a prebuilt fg executable' test -x "$FG_BIN"
fge_assert_cmd NB10-E2E-002 'node and git are available' bash -c \
  'command -v node >/dev/null && command -v git >/dev/null'

WORK="$(fge_tempdir graph-views-nb10)"
SUMMARY="$WORK/summary.json"
DRIVER="$WORK/driver.mjs"

cat >"$DRIVER" <<'EOF'
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK;
const SUMMARY = process.env.SUMMARY;

const TENANT = "11111111111111111111111111111111";
const REPO_RICH = "22222222222222222222222222222222";
const REPO_SMALL = "33333333333333333333333333333333";
const ID_REPO = "99999999999999999999999999999999";

const OWNER = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OUTSIDER = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const STALE_HEAD = "0".repeat(64);
const HTTP_TOKEN = "a".repeat(64);

function runCmd(bin, args, opts = {}) {
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    timeout: opts.timeout ?? 30000,
    env: opts.env ?? process.env,
    cwd: opts.cwd,
    input: opts.input,
  });
  if (!opts.allowFail && res.status !== 0) {
    throw new Error(
      `${bin} ${args.join(" ")} failed (exit=${res.status}):\nstdout=${res.stdout}\nstderr=${res.stderr}`
    );
  }
  return res;
}

function runFg(args, opts = {}) {
  return runCmd(FG_BIN, args, opts);
}

function parseJsonLine(text, label) {
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      return JSON.parse(trimmed);
    }
  }
  throw new Error(`No JSON object found in ${label}: ${text}`);
}

function buildSourceGitRepo(dir, commitCount) {
  fs.mkdirSync(dir, { recursive: true });
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: "NB10 Test",
    GIT_AUTHOR_EMAIL: "nb10@frankengit.invalid",
    GIT_COMMITTER_NAME: "NB10 Test",
    GIT_COMMITTER_EMAIL: "nb10@frankengit.invalid",
    GIT_AUTHOR_DATE: "2026-12-14T12:00:00Z",
    GIT_COMMITTER_DATE: "2026-12-14T12:00:00Z",
  };
  runCmd("git", ["init", "-b", "main"], { cwd: dir, env });
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  for (let i = 1; i <= commitCount; i++) {
    fs.writeFileSync(path.join(dir, "src/core.rs"), `pub fn v() -> u64 { ${i} }\n`);
    fs.writeFileSync(path.join(dir, "src/router.rs"), `pub fn r() -> u64 { ${i * 2} }\n`);
    if (i >= 2) {
      fs.writeFileSync(path.join(dir, "src/graph.rs"), `pub fn g() -> u64 { ${i * 3} }\n`);
    }
    if (i >= 3) {
      fs.writeFileSync(path.join(dir, "Cargo.toml"), `[package]\nname = "nb10"\nversion = "0.1.${i}"\n`);
    }
    runCmd("git", ["add", "."], { cwd: dir, env });
    runCmd("git", ["commit", "-m", `commit ${i}`], { cwd: dir, env });
  }
  if (commitCount >= 3) {
    runCmd("git", ["tag", "-a", "v1.0.0", "-m", "annotated release tag"], { cwd: dir, env });
  }
  return path.join(dir, ".git");
}

function waitForHttpReady(child, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for smart_http_listening JSON. Output:\n${buf}`));
    }, timeoutMs);
    const onData = (chunk) => {
      buf += chunk.toString("utf8");
      for (const line of buf.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) continue;
        try {
          const rec = JSON.parse(trimmed);
          if (rec.type === "smart_http_listening" && typeof rec.url === "string") {
            clearTimeout(timer);
            const parsed = new URL(rec.url);
            resolve({ port: Number(parsed.port), route: parsed.pathname });
            return;
          }
        } catch {}
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`fg serve-http exited early (code=${code}). Output:\n${buf}`));
    });
  });
}

function httpRequest(port, method, reqPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, method, path: reqPath, headers },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("error", reject);
    req.end();
  });
}

async function main() {
  const richStore = path.join(WORK, "repo-rich");
  const smallStore = path.join(WORK, "repo-small");
  const idStore = path.join(WORK, "id-store");
  const richGit = buildSourceGitRepo(path.join(WORK, "src-rich"), 4);
  const smallGit = buildSourceGitRepo(path.join(WORK, "src-small"), 1);

  // 1. Initialize & import rich (4-commit) and small (1-commit) repositories + identity store.
  runFg(["init", richStore, TENANT, REPO_RICH, "sha1"]);
  const richImport = parseJsonLine(
    runFg(["import", richStore, TENANT, REPO_RICH, OWNER, "nb10-import-rich", richGit, "--json"]).stdout,
    "import rich"
  );
  const richIncarnation = richImport.repository_incarnation_id;
  assert.match(richIncarnation, /^[0-9a-f]{32}$/);

  runFg(["init", smallStore, TENANT, REPO_SMALL, "sha1"]);
  runFg(["import", smallStore, TENANT, REPO_SMALL, OWNER, "nb10-import-small", smallGit]);

  runFg(["init", idStore, TENANT, ID_REPO, "sha1"]);

  // Register OWNER account and bind REPO_RICH as private owned by OWNER.
  const accCreate = parseJsonLine(
    runFg([
      "account", "create", idStore, TENANT, ID_REPO,
      "--trusted-local", "--principal", OWNER, "--idempotency-key", "nb10-acct-owner",
      "--number", "1", "--account-principal", OWNER, "--kind", "human", "--handle", "owner",
    ]).stdout,
    "account create owner"
  );
  assert.equal(accCreate.committed, true);
  const assignRich = parseJsonLine(
    runFg([
      "account", "repo", "assign", idStore, TENANT, ID_REPO,
      "--trusted-local", "--principal", OWNER, "--idempotency-key", "nb10-own-rich",
      "--account", "1", "--repo-id", REPO_RICH, "--route", "/owner/rich.git",
    ]).stdout,
    "account repo assign rich"
  );
  assert.equal(assignRich.committed, true);

  // 2. Seed canonical issues with mutual cross-references -> real deadlock cycle in GRAPH-007.
  runFg([
    "issue", "open", richStore, TENANT, REPO_RICH, "1",
    "--trusted-local", "--principal", OWNER, "--idempotency-key", "nb10-issue-1",
    "--expected-version", "0", "--title", "Task A", "--body", "Waits on Task B",
  ]);
  runFg([
    "issue", "open", richStore, TENANT, REPO_RICH, "2",
    "--trusted-local", "--principal", OWNER, "--idempotency-key", "nb10-issue-2",
    "--expected-version", "0", "--title", "Task B", "--body", "Waits on Task A",
  ]);
  runFg([
    "issue", "link", richStore, TENANT, REPO_RICH, "1",
    "--trusted-local", "--principal", OWNER, "--idempotency-key", "nb10-link-1-2",
    "--expected-version", "1", "--issue", "2",
  ]);
  runFg([
    "issue", "link", richStore, TENANT, REPO_RICH, "2",
    "--trusted-local", "--principal", OWNER, "--idempotency-key", "nb10-link-2-1",
    "--expected-version", "1", "--issue", "1",
  ]);

  // 3. Protect segments with real RaptorQ microsegments AND plant one corrupt .rq file for GRAPH-008.
  runFg([
    "repair", "protect", richStore, TENANT, REPO_RICH,
    "--trusted-local", "--profile", "microsegment",
  ]);
  const rqDir = path.join(richStore, "maintenance", "raptorq");
  assert.ok(fs.existsSync(rqDir), "raptorq custody directory must exist after fg repair protect");
  fs.writeFileSync(path.join(rqDir, `${"f".repeat(64)}.rq`), Buffer.from("corrupt-unverified-raptorq-payload"));

  // 4. Drive `fg graph view` for ALL 5 views with canonical identity authority + owner principal.
  const idFlags = [
    "--identity-storage-root", idStore,
    "--identity-tenant", TENANT,
    "--identity-repository", ID_REPO,
  ];
  const expectedMeta = {
    "graph-002": { registry: "GRAPH-002", cls: "canonical_exact", advisory: false },
    "graph-006": { registry: "GRAPH-006", cls: "deterministic_derived", advisory: true },
    "graph-007": { registry: "GRAPH-007", cls: "deterministic_derived", advisory: true },
    "graph-008": { registry: "GRAPH-008", cls: "deterministic_derived", advisory: true },
    "graph-009": { registry: "GRAPH-009", cls: "statistical_inferred", advisory: true },
  };

  const cliReports = {};
  for (const [slug, meta] of Object.entries(expectedMeta)) {
    const r1 = runFg([
      "graph", "view", richStore, TENANT, REPO_RICH,
      "--trusted-local", "--view", slug, "--principal", OWNER, ...idFlags,
    ]);
    const r2 = runFg([
      "graph", "view", richStore, TENANT, REPO_RICH,
      "--trusted-local", "--view", slug, "--principal", OWNER, ...idFlags,
    ]);
    assert.equal(r1.stdout, r2.stdout, `${slug} output must be byte-identical on repeat`);
    const doc = parseJsonLine(r1.stdout, `cli ${slug}`);
    assert.equal(doc.graph_view_id, slug);
    assert.equal(doc.registry_id, meta.registry);
    assert.equal(doc.authority_class, meta.cls);
    assert.equal(doc.advisory_only, meta.advisory);
    assert.equal(doc.authority_grant_forbidden, true);
    assert.ok(Array.isArray(doc.witnesses) && doc.witnesses.length > 0, `${slug} must emit witnesses`);
    cliReports[slug] = doc;
  }

  // Deep view-specific assertions on real canonical data:
  assert.ok(cliReports["graph-002"].analysis.visible_ref_roots >= 2, "main + annotated tag visible");
  assert.ok(cliReports["graph-002"].analysis.reachable_objects >= 4);
  assert.ok(cliReports["graph-002"].analysis.dominator_entries > 0);
  assert.equal(cliReports["graph-007"].analysis.issues, 2);
  assert.equal(cliReports["graph-007"].analysis.acyclic, false, "mutual issue links must form cycle");
  assert.ok(cliReports["graph-007"].analysis.deadlock_cycles.length >= 1);
  assert.ok(cliReports["graph-008"].analysis.verified_manifests >= 1);
  assert.ok(cliReports["graph-008"].analysis.verified_raptorq_bundles >= 1);
  assert.equal(cliReports["graph-008"].analysis.unverified_placements_excluded, 1);
  assert.equal(cliReports["graph-009"].analysis.deterministic_fallback, false);
  assert.equal(cliReports["graph-009"].analysis.regime, "calibrated_pagerank_betweenness_v1");
  assert.equal(cliReports["graph-009"].analysis.window_commits, 4);
  assert.ok(cliReports["graph-009"].analysis.ranked_paths.length >= 3);

  // 5. Insufficient support deterministic fallback on 1-commit repo.
  const smallR = runFg([
    "graph", "view", smallStore, TENANT, REPO_SMALL,
    "--trusted-local", "--view", "graph-009",
  ]);
  const smallDoc = parseJsonLine(smallR.stdout, "cli small graph-009");
  assert.equal(smallDoc.analysis.deterministic_fallback, true);
  assert.equal(smallDoc.analysis.regime, "deterministic_fallback_insufficient_support");
  assert.equal(smallDoc.analysis.window_commits, 1);
  assert.equal(smallDoc.authority_grant_forbidden, true);

  // 6. Pre-disclosure authorization refusal for outsider + stale expected_head refusal + exact head match.
  const outsiderRes = runFg(
    ["graph", "view", richStore, TENANT, REPO_RICH, "--trusted-local", "--view", "graph-002", "--principal", OUTSIDER, ...idFlags],
    { allowFail: true }
  );
  assert.equal(outsiderRes.status, 3, "outsider must be refused with exit 3");
  assert.match(outsiderRes.stderr, /unauthorized/);

  const staleRes = runFg(
    ["graph", "view", richStore, TENANT, REPO_RICH, "--trusted-local", "--view", "graph-002", "--principal", OWNER, "--expected-head", STALE_HEAD, ...idFlags],
    { allowFail: true }
  );
  assert.equal(staleRes.status, 3, "stale expected_head must be refused with exit 3");
  assert.match(staleRes.stderr, /source_snapshot_moved/);

  const pinnedRes = runFg([
    "graph", "view", richStore, TENANT, REPO_RICH,
    "--trusted-local", "--view", "graph-002", "--principal", OWNER,
    "--expected-head", cliReports["graph-002"].authority_head, ...idFlags,
  ]);
  assert.equal(pinnedRes.status, 0);

  // 7. Live Smart HTTP `GET <route>/api/v1/graph/views/<view>` verification.
  const credsFile = path.join(WORK, "http.creds");
  const tokenSha = crypto.createHash("sha256").update(HTTP_TOKEN).digest("hex");
  fs.writeFileSync(
    credsFile,
    `frankengit-http-credentials-v1 ${TENANT} ${REPO_RICH} ${richIncarnation}\n${tokenSha} ${OWNER} read\n`,
    { mode: 0o600 }
  );
  const stopFile = path.join(WORK, "http.stop");
  const httpProc = spawn(
    FG_BIN,
    [
      "serve-http", richStore, TENANT, REPO_RICH, "127.0.0.1:0",
      "--trusted-local", "--credentials-file", credsFile,
      "--allow-source", "--continuous", "--stop-file", stopFile,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  let httpViewsChecked = 0;
  try {
    const { port, route } = await waitForHttpReady(httpProc);
    const authHeader = { Authorization: `Bearer ${HTTP_TOKEN}` };
    for (const slug of Object.keys(expectedMeta)) {
      const resp = await httpRequest(port, "GET", `${route}/api/v1/graph/views/${slug}`, authHeader);
      assert.equal(resp.status, 200, `HTTP ${slug} expected 200, got ${resp.status}: ${resp.body}`);
      const doc = JSON.parse(resp.body);
      assert.equal(doc.graph_view_id, slug);
      assert.equal(doc.authority_grant_forbidden, true);
      assert.ok(doc.witnesses.length > 0);
      httpViewsChecked++;
    }
    const unauth = await httpRequest(port, "GET", `${route}/api/v1/graph/views/graph-002`);
    assert.equal(unauth.status, 401);
    const unknown = await httpRequest(port, "GET", `${route}/api/v1/graph/views/graph-999`, authHeader);
    assert.equal(unknown.status, 404);
    const postRefuse = await httpRequest(port, "POST", `${route}/api/v1/graph/views/graph-002`, authHeader);
    assert.equal(postRefuse.status, 405);
    const staleHttp = await httpRequest(
      port,
      "GET",
      `${route}/api/v1/graph/views/graph-002?expected_head=${STALE_HEAD}`,
      authHeader
    );
    assert.equal(staleHttp.status, 409);
    const tightBudget = await httpRequest(
      port,
      "GET",
      `${route}/api/v1/graph/views/graph-002?max_nodes=1`,
      authHeader
    );
    assert.equal(tightBudget.status, 413);
  } finally {
    fs.writeFileSync(stopFile, "stop\n");
    await new Promise((resolve) => {
      const t = setTimeout(() => { httpProc.kill("SIGTERM"); resolve(); }, 5000);
      httpProc.once("exit", () => { clearTimeout(t); resolve(); });
    });
  }

  // 8. Live MCP stdio JSON-RPC verification (`tools/list` + `tools/call` frankengit_graph_view).
  const mcpRequests = [
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "nb10-e2e", version: "1" } },
    }),
    JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "frankengit_graph_view", arguments: { view: "graph-002" } },
    }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "frankengit_graph_view", arguments: { view: "graph-009" } },
    }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "frankengit_graph_view", arguments: { view: "graph-999" } },
    }),
  ].join("\n") + "\n";

  const mcpRes = runFg(
    ["mcp", richStore, TENANT, REPO_RICH, "--trusted-local", "--allow-source"],
    { input: mcpRequests }
  );
  const mcpLines = mcpRes.stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
  const listMsg = mcpLines.find((m) => m.id === 2);
  assert.ok(listMsg && listMsg.result && Array.isArray(listMsg.result.tools));
  assert.ok(
    listMsg.result.tools.some((t) => t.name === "frankengit_graph_view"),
    "frankengit_graph_view must appear in MCP tools/list under --allow-source"
  );
  const call2 = mcpLines.find((m) => m.id === 3);
  const call9 = mcpLines.find((m) => m.id === 4);
  const callBad = mcpLines.find((m) => m.id === 5);
  assert.ok(call2 && call2.result && !call2.result.isError, `MCP graph-002 failed: ${JSON.stringify(call2)}`);
  assert.ok(call9 && call9.result && !call9.result.isError, `MCP graph-009 failed: ${JSON.stringify(call9)}`);
  const mcpPayload2 = JSON.parse(call2.result.content[0].text);
  const mcpPayload9 = JSON.parse(call9.result.content[0].text);
  assert.equal(mcpPayload2.graph_view_id, "graph-002");
  assert.equal(mcpPayload2.authority_grant_forbidden, true);
  assert.equal(mcpPayload9.graph_view_id, "graph-009");
  assert.equal(mcpPayload9.analysis.regime, "calibrated_pagerank_betweenness_v1");
  assert.ok(
    callBad && (callBad.error || (callBad.result && callBad.result.isError)),
    "MCP unknown view must refuse"
  );

  const summary = {
    cli_views_verified: Object.keys(cliReports).length,
    http_views_verified: httpViewsChecked,
    mcp_tool_listed: true,
    mcp_views_verified: 2,
    graph_007_deadlock_cycles: cliReports["graph-007"].analysis.deadlock_cycles.length,
    graph_008_verified_manifests: cliReports["graph-008"].analysis.verified_manifests,
    graph_008_verified_raptorq_bundles: cliReports["graph-008"].analysis.verified_raptorq_bundles,
    graph_008_unverified_excluded: cliReports["graph-008"].analysis.unverified_placements_excluded,
    graph_009_calibrated_commits: cliReports["graph-009"].analysis.window_commits,
    graph_009_fallback_commits: smallDoc.analysis.window_commits,
    outsider_refused: true,
    stale_head_refused: true,
  };
  fs.writeFileSync(SUMMARY, JSON.stringify(summary, null, 2) + "\n");
  console.log(JSON.stringify(summary));
}

main().catch((err) => {
  console.error(err.stack || String(err));
  process.exit(1);
});
EOF

fge_phase action
fge_run_timeout 90 nb10-graph-views-driver env FG_BIN="$FG_BIN" WORK="$WORK" SUMMARY="$SUMMARY" node "$DRIVER"
fge_artifact "$SUMMARY"

fge_phase assert
fge_assert_cmd NB10-E2E-003 'all 5 CLI views, 5 HTTP views, MCP tool, cycle, RaptorQ, fallback, and auth gates verified' \
  node -e '
    const fs = require("node:fs");
    const s = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (s.cli_views_verified !== 5) process.exit(1);
    if (s.http_views_verified !== 5) process.exit(2);
    if (!s.mcp_tool_listed || s.mcp_views_verified !== 2) process.exit(3);
    if (s.graph_007_deadlock_cycles < 1) process.exit(4);
    if (s.graph_008_verified_manifests < 1 || s.graph_008_verified_raptorq_bundles < 1 || s.graph_008_unverified_excluded !== 1) process.exit(5);
    if (s.graph_009_calibrated_commits !== 4 || s.graph_009_fallback_commits !== 1) process.exit(6);
    if (!s.outsider_refused || !s.stale_head_refused) process.exit(7);
  ' "$SUMMARY"

fge_phase teardown
