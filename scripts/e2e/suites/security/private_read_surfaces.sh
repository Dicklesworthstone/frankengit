#!/usr/bin/env bash
# End-to-end real-binary verification of private repositories, visibility,
# owner-granted collaborator access, and authorization before disclosure on
# every `fg` surface (`frankengit-epic-zy8q.28`).
#
# Drives the real prebuilt `fg` binary, real stock `git`, and raw HTTP clients
# against a live multi-repository `fg serve-http --repositories-file` catalog
# backed by a shared canonical identity authority (`--identity-storage-root`),
# with one Private repository (`/acme/private-vault.git`), one Public
# repository (`/acme/public-showcase.git`), and an absent-route oracle
# (`/acme/absent-ghost.git`).
#
# Emits structured NDJSON probe rows with every required log field:
#   sha, surface, repository_visibility, actor_role, http_status, body_sha256,
#   bytes_out, outcome, refusal_cause, elapsed_ms
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/security/private_read_surfaces.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init security-private-read-surfaces
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.28"
fge_context evidence_class "e2e_binary_private_read_surfaces"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Single-node loopback fg serve-http catalog with shared canonical identity authority, stock git client, and HTTP APIs on one Linux host. Verifies exact status/header/body equivalence between private-unauthorized and absent routes, anonymous public read twin, immediate collaborator revocation across Git/UI/source/search/issues/events/discovery/agent credentials, same-publication public->private flip on /api/v1/visibility and /api/v1/repositories/public, and zero canary disclosure in responses and /metrics. Timing side-channel measurements belong to FG-071 (frankengit-fg071-cross-tenant-oracle-nrpg), and edge Worker/KV surfaces belong to frankengit-epic-zy8q.70."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd PRS-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd PRS-002 "node is available as HTTP/JSON verification driver" \
  command -v node
fge_assert_cmd PRS-003 "git is available for stock git ls-remote/clone/push verification" \
  command -v git
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir security-private-read-surfaces)"
PROBES_NDJSON="$WORK/probes.ndjson"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"
GIT_SHA="$(fge__git_revision "$REPO_ROOT")"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
  WORK_DIR="$WORK" \
  GIT_SHA="$GIT_SHA" \
  PROBES_NDJSON="$PROBES_NDJSON" \
  SUMMARY_JSON="$SUMMARY_JSON" \
node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK_DIR;
const GIT_SHA = process.env.GIT_SHA;
const PROBES_NDJSON = process.env.PROBES_NDJSON;
const SUMMARY_JSON = process.env.SUMMARY_JSON;

const TENANT = "11111111111111111111111111111111";
const ID_REPO = "20000000000000000000000000000000";
const PRIV_REPO = "21111111111111111111111111111111";
const PUB_REPO = "22222222222222222222222222222222";

const ADMIN = "30000000000000000000000000000000";
const ALICE = "41111111111111111111111111111111";
const BOB = "42222222222222222222222222222222";
const CAROL = "43333333333333333333333333333333";
const DAVE = "44444444444444444444444444444444";
const AGENT_BOB = "52222222222222222222222222222222";
const AGENT_CAROL = "53333333333333333333333333333333";

const PRIV_ROUTE = "/acme/private-vault.git";
const PUB_ROUTE = "/acme/public-showcase.git";
const ABSENT_ROUTE = "/acme/absent-ghost.git";
const CANARY = "SECRET_CANARY_VAULT_7741";
const PUB_MARKER = "PUBLIC_SHOWCASE_MARKER_8821";
const RECEIVE_NONCE = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const probeRows = [];
function logProbe(row) {
  probeRows.push(row);
  fs.appendFileSync(PROBES_NDJSON, JSON.stringify(row) + "\n");
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function runCmd(bin, args, opts = {}) {
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0", ...(opts.env || {}) },
    ...opts,
  });
  if (!opts.allowFail && res.status !== 0) {
    throw new Error(
      `Command failed (${res.status}): ${bin} ${args.join(" ")}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`
    );
  }
  return res;
}

function runFg(args, opts = {}) {
  return runCmd(FG_BIN, args, opts);
}

function parseJsonLine(stdout, label) {
  const lines = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("{"));
  assert.ok(lines.length > 0, `${label}: expected JSON output, got:\n${stdout}`);
  return JSON.parse(lines[lines.length - 1]);
}

function rawHttp({ port, method, target, bearer, contentType, extraHeaders, body }) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const payload = body ? Buffer.from(body, "utf8") : Buffer.alloc(0);
    const lines = [`${method} ${target} HTTP/1.1`, `Host: 127.0.0.1:${port}`];
    if (bearer) lines.push(`Authorization: Bearer ${bearer}`);
    if (contentType) lines.push(`Content-Type: ${contentType}`);
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        lines.push(`${k}: ${v}`);
      }
    }
    lines.push(`Content-Length: ${payload.length}`);
    lines.push("Connection: close");
    const reqBuf = Buffer.concat([Buffer.from(lines.join("\r\n") + "\r\n\r\n", "utf8"), payload]);

    const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
      sock.write(reqBuf);
    });
    const chunks = [];
    sock.setTimeout(15000);
    sock.on("data", (c) => chunks.push(c));
    sock.on("end", () => {
      const raw = Buffer.concat(chunks);
      const elapsedMs = Date.now() - started;
      const sep = raw.indexOf("\r\n\r\n");
      const headBuf = sep >= 0 ? raw.subarray(0, sep) : raw;
      const bodyBuf = sep >= 0 ? raw.subarray(sep + 4) : Buffer.alloc(0);
      const headText = headBuf.toString("utf8");
      const firstLine = headText.split("\r\n")[0] || "";
      const status = Number.parseInt(firstLine.split(" ")[1] || "0", 10) || 0;
      resolve({
        raw,
        status,
        headText,
        bodyBuf,
        bodyText: bodyBuf.toString("utf8"),
        elapsedMs,
      });
    });
    sock.on("timeout", () => {
      sock.destroy(new Error(`HTTP timeout on ${method} ${target}`));
    });
    sock.on("error", reject);
  });
}

function assertNoCanary(resp, ctx) {
  const full = resp.raw.toString("utf8");
  const canaryHex = Buffer.from(CANARY, "utf8").toString("hex");
  assert.ok(!full.includes(CANARY), `canary leaked in ${ctx}: ${full}`);
  assert.ok(!full.includes(canaryHex), `hex-encoded canary leaked in ${ctx}: ${full}`);
  assert.ok(!full.includes("private-vault"), `private route leaked in ${ctx}: ${full}`);
  assert.ok(!full.includes(PRIV_REPO), `private repo ID leaked in ${ctx}: ${full}`);
}

function writePrivateFile(filePath, content) {
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  fs.chmodSync(filePath, 0o600);
}

async function main() {
  const idRoot = path.join(WORK, "identity");
  const privRoot = path.join(WORK, "private");
  const pubRoot = path.join(WORK, "public");

  // 1. Initialize identity authority, private repo, and public repo via real `fg init`
  //    and read each canonical `repository_incarnation` via `fg doctor`.
  runFg(["init", idRoot, TENANT, ID_REPO]);
  runFg(["init", privRoot, TENANT, PRIV_REPO]);
  runFg(["init", pubRoot, TENANT, PUB_REPO]);

  function readIncarnation(root, repo) {
    const out = runFg(["doctor", root, TENANT, repo]).stdout;
    const m = out.match(/repository_incarnation=([0-9a-f]{32})/);
    assert.ok(m, `missing repository_incarnation in fg doctor output: ${out}`);
    return m[1];
  }
  const privInc = readIncarnation(privRoot, PRIV_REPO);
  const pubInc = readIncarnation(pubRoot, PUB_REPO);

  // 2. Create accounts Alice (owner), Bob (collab->revoked), Carol (active collab), Dave (stranger).
  const accounts = [
    { num: "1", principal: ALICE, handle: "alice" },
    { num: "2", principal: BOB, handle: "bob" },
    { num: "3", principal: CAROL, handle: "carol" },
    { num: "4", principal: DAVE, handle: "dave" },
  ];
  const pats = {};
  const allScopes =
    "read,receive,source-read,issues-read,issues-write,pulls-read,pulls-write,outcomes-read,releases-read,protection-read,protection-write";
  for (const a of accounts) {
    runFg([
      "account", "create", idRoot, TENANT, ID_REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", `acct-create-${a.num}`,
      "--number", a.num,
      "--account-principal", a.principal,
      "--handle", a.handle,
    ]);
    const tok = parseJsonLine(
      runFg([
        "account", "token", "create", idRoot, TENANT, ID_REPO,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", `pat-create-${a.num}`,
        "--account", a.num,
        "--scopes", allScopes,
        "--label", `${a.handle}-pat`,
      ]).stdout,
      `token ${a.handle}`
    );
    assert.equal(tok.committed, true);
    pats[a.handle] = tok.token;
  }

  // Assign both repositories to Alice (account 1).
  runFg([
    "account", "repo", "assign", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "assign-priv",
    "--account", "1", "--repo-id", PRIV_REPO, "--route", PRIV_ROUTE,
  ]);
  runFg([
    "account", "repo", "assign", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "assign-pub",
    "--account", "1", "--repo-id", PUB_REPO, "--route", PUB_ROUTE,
  ]);

  // Verify private-vault defaults fail-closed to private via CLI.
  const privVisCli = parseJsonLine(
    runFg([
      "account", "repo", "visibility", idRoot, TENANT, ID_REPO,
      "--trusted-local", "--repo-id", PRIV_REPO,
    ]).stdout,
    "cli priv vis"
  );
  assert.equal(privVisCli.visibility, "private");

  // Set public-showcase to public as owner Alice; grant Bob (read) & Carol (write) on private-vault.
  runFg([
    "account", "repo", "set-visibility", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ALICE,
    "--idempotency-key", "set-pub-vis",
    "--repo-id", PUB_REPO, "--visibility", "public",
  ]);
  runFg([
    "account", "repo", "grant-collaborator", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ALICE,
    "--idempotency-key", "grant-bob-read",
    "--repo-id", PRIV_REPO, "--account", "2", "--permission", "read",
  ]);
  runFg([
    "account", "repo", "grant-collaborator", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ALICE,
    "--idempotency-key", "grant-carol-write",
    "--repo-id", PRIV_REPO, "--account", "3", "--permission", "write",
  ]);

  // Provision collaborator-sponsored agent credentials on privRoot for Bob & Carol.
  for (const a of [
    { num: "2", principal: BOB, handle: "bob", agent: AGENT_BOB },
    { num: "3", principal: CAROL, handle: "carol", agent: AGENT_CAROL },
  ]) {
    runFg([
      "account", "create", privRoot, TENANT, PRIV_REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", `priv-acct-${a.num}`,
      "--number", a.num, "--account-principal", a.principal, "--handle", a.handle,
    ]);
  }
  const bobAgent = parseJsonLine(
    runFg([
      "account", "agent-credential", "create", privRoot, TENANT, PRIV_REPO,
      "--trusted-local", "--principal", BOB,
      "--idempotency-key", "bob-agent-1",
      "--account", "2", "--agent", AGENT_BOB,
      "--operations", "issues-read,issues-write,source-read",
      "--ttl-secs", "3600",
    ]).stdout,
    "bob agent"
  );
  const carolAgent = parseJsonLine(
    runFg([
      "account", "agent-credential", "create", privRoot, TENANT, PRIV_REPO,
      "--trusted-local", "--principal", CAROL,
      "--idempotency-key", "carol-agent-1",
      "--account", "3", "--agent", AGENT_CAROL,
      "--operations", "issues-read,issues-write,source-read",
      "--ttl-secs", "3600",
    ]).stdout,
    "carol agent"
  );
  assert.equal(bobAgent.committed, true);
  assert.equal(carolAgent.committed, true);

  // 3. Write empty v4 credential files (so ONLY canonical tokens / anonymous public reads work)
  //    and the multi-repository catalog file.
  const privCreds = path.join(WORK, "priv.creds");
  const pubCreds = path.join(WORK, "pub.creds");
  writePrivateFile(privCreds, `frankengit-http-credentials-v4 ${TENANT} ${PRIV_REPO} ${privInc}\n`);
  writePrivateFile(pubCreds, `frankengit-http-credentials-v4 ${TENANT} ${PUB_REPO} ${pubInc}\n`);

  const catalogFile = path.join(WORK, "repositories.catalog");
  const catalogContent = [
    "frankengit-http-repositories-v1",
    `${PRIV_ROUTE} ${privRoot} ${TENANT} ${PRIV_REPO} ${privInc} ${privCreds} receive,issues,outcomes,pulls,source -`,
    `${PUB_ROUTE} ${pubRoot} ${TENANT} ${PUB_REPO} ${pubInc} ${pubCreds} receive,issues,outcomes,pulls,source -`,
    "",
  ].join("\n");
  writePrivateFile(catalogFile, catalogContent);

  // 4. Spawn real `fg serve-http` in continuous catalog mode with shared identity authority + metrics!
  const stopFile = path.join(WORK, "server.stop");
  const srv = spawn(
    FG_BIN,
    [
      "serve-http", "127.0.0.1:0",
      "--trusted-local",
      "--repositories-file", catalogFile,
      "--identity-storage-root", idRoot,
      "--identity-tenant", TENANT,
      "--identity-repository", ID_REPO,
      "--allow-receive", "--allow-issues", "--allow-outcomes", "--allow-pulls", "--allow-source",
      "--metrics-address", "127.0.0.1:0",
      // This suite compares many refusals from one address, more than the default
      // limit on refused credentials allows in a minute. That limit has its own tests.
      "--auth-failure-limit", "10000",
      "--continuous", "--stop-file", stopFile,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  let srvPort = 0;
  let metricsPort = 0;
  let srvErr = "";
  let srvOut = "";
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`fg serve-http startup timeout\nOUT:\n${srvOut}\nERR:\n${srvErr}`)), 20000);
    const check = (chunk, isErr) => {
      const s = chunk.toString("utf8");
      if (isErr) srvErr += s;
      else srvOut += s;
      for (const line of `${srvOut}\n${srvErr}`.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{")) continue;
        try {
          const obj = JSON.parse(trimmed);
          if (obj.type === "smart_http_listening" && obj.address) {
            srvPort = Number.parseInt(obj.address.split(":").pop(), 10);
          }
          if (obj.type === "smart_http_metrics_listening" && obj.address) {
            metricsPort = Number.parseInt(obj.address.split(":").pop(), 10);
          }
        } catch {}
      }
      if (srvPort > 0 && metricsPort > 0) {
        clearTimeout(timer);
        resolve();
      }
    };
    srv.stdout.on("data", (c) => check(c, false));
    srv.stderr.on("data", (c) => check(c, true));
    srv.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`fg serve-http exited early (${code})\nOUT:\n${srvOut}\nERR:\n${srvErr}`));
    });
  });

  try {
    await ready;

    // 5. Push real Git commits via stock `git` into private-vault and public-showcase as owner Alice!
    for (const seed of [
      { dir: "seed-priv", route: PRIV_ROUTE, file: "vault.txt", content: `secret ${CANARY}\n` },
      { dir: "seed-pub", route: PUB_ROUTE, file: "readme.txt", content: `public ${PUB_MARKER}\n` },
    ]) {
      const repoDir = path.join(WORK, seed.dir);
      fs.mkdirSync(repoDir, { recursive: true });
      runCmd("git", ["init", "-b", "main"], { cwd: repoDir });
      runCmd("git", ["config", "user.name", "Alice Owner"], { cwd: repoDir });
      runCmd("git", ["config", "user.email", "alice@example.invalid"], { cwd: repoDir });
      fs.writeFileSync(path.join(repoDir, seed.file), seed.content);
      runCmd("git", ["add", seed.file], { cwd: repoDir });
      runCmd("git", ["commit", "-m", `seed ${seed.dir}`], { cwd: repoDir });
      const url = `http://x-access-token:${pats.alice}@127.0.0.1:${srvPort}${seed.route}`;
      runCmd("git", ["push", url, "main:refs/heads/main"], { cwd: repoDir });
    }

    // Open canary issues on both repositories as owner Alice.
    const openPriv = await rawHttp({
      port: srvPort,
      method: "POST",
      target: `${PRIV_ROUTE}/api/v1/issues/1/open`,
      bearer: pats.alice,
      contentType: "application/x-www-form-urlencoded",
      extraHeaders: { "Idempotency-Key": "e2e-open-priv-1" },
      body: `expected_version=0&title=Vault+${CANARY}&body=classified+${CANARY}`,
    });
    assert.equal(openPriv.status, 200, openPriv.bodyText);

    const openPub = await rawHttp({
      port: srvPort,
      method: "POST",
      target: `${PUB_ROUTE}/api/v1/issues/1/open`,
      bearer: pats.alice,
      contentType: "application/x-www-form-urlencoded",
      extraHeaders: { "Idempotency-Key": "e2e-open-pub-1" },
      body: `expected_version=0&title=Welcome+${PUB_MARKER}&body=public+${PUB_MARKER}`,
    });
    assert.equal(openPub.status, 200, openPub.bodyText);

    // 6. AC1 + AC2: Byte-for-byte equivalence between private-unauthorized and absent
    //    across EVERY fg surface (including g8fo /.fgit-receive/<nonce>/*) for anonymous & stranger Dave!
    const canaryHex = Buffer.from(CANARY, "utf8").toString("hex");
    const pubMarkerHex = Buffer.from(PUB_MARKER, "utf8").toString("hex");
    const treeQuery = "object_format=sha1&ref=refs/heads/main";
    const privRegexQuery = `object_format=sha1&ref=refs/heads/main&pattern_hex=${canaryHex}`;
    const pubRegexQuery = `object_format=sha1&ref=refs/heads/main&pattern_hex=${pubMarkerHex}`;
    const privIssueSearch = `query=${CANARY}&state=all&after=0&limit=10&max_scan=50`;
    const lfsOid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const lfsDlBatch = JSON.stringify({
      operation: "download",
      transfers: ["basic"],
      objects: [{ oid: lfsOid, size: 16 }],
    });
    const surfaces = [
      { name: "git_upload_discovery", method: "GET", suffix: "/info/refs?service=git-upload-pack" },
      { name: "git_upload_rpc", method: "POST", suffix: "/git-upload-pack", body: "" },
      { name: "git_receive_discovery", method: "GET", suffix: "/info/refs?service=git-receive-pack" },
      { name: "g8fo_attempt_receive_discovery", method: "GET", suffix: `/.fgit-receive/${RECEIVE_NONCE}/info/refs?service=git-receive-pack` },
      { name: "g8fo_attempt_receive_rpc", method: "POST", suffix: `/.fgit-receive/${RECEIVE_NONCE}/git-receive-pack`, body: "" },
      { name: "ui_shell", method: "GET", suffix: "/ui/" },
      { name: "ui_script", method: "GET", suffix: "/ui/browser.mjs" },
      { name: "ui_account", method: "GET", suffix: "/ui/account" },
      { name: "ui_usage", method: "GET", suffix: "/ui/usage" },
      { name: "account_show", method: "GET", suffix: "/api/v1/account" },
      { name: "account_tokens", method: "GET", suffix: "/api/v1/account/tokens" },
      { name: "account_query", method: "GET", suffix: "/api/v1/account?x=1" },
      { name: "account_put", method: "PUT", suffix: "/api/v1/account" },
      { name: "account_nope", method: "GET", suffix: "/api/v1/account/nope" },
      { name: "account_usage", method: "GET", suffix: "/api/v1/account/usage" },
      { name: "plane_intent_post", method: "POST", suffix: "/api/v1/plane/intent", body: "" },
      { name: "plane_intent_get", method: "GET", suffix: "/api/v1/plane/intent" },
      { name: "lfs_batch_download", method: "POST", suffix: "/info/lfs/objects/batch", contentType: "application/vnd.git-lfs+json", body: lfsDlBatch },
      { name: "lfs_object_put", method: "PUT", suffix: `/info/lfs/objects/${lfsOid}`, body: "" },
      { name: "source_tree", method: "POST", suffix: "/api/v1/source/tree", contentType: "application/x-www-form-urlencoded", body: treeQuery },
      { name: "source_search_regex", method: "POST", suffix: "/api/v1/source/search-regex", contentType: "application/x-www-form-urlencoded", body: privRegexQuery },
      { name: "issues_list", method: "GET", suffix: "/api/v1/issues" },
      { name: "issues_search", method: "POST", suffix: "/api/v1/issues/search", contentType: "application/x-www-form-urlencoded", body: privIssueSearch },
      { name: "pulls_list", method: "GET", suffix: "/api/v1/pulls" },
      { name: "events_feed", method: "GET", suffix: "/api/v1/events" },
      { name: "outcomes_read", method: "POST", suffix: "/api/v1/outcomes", contentType: "application/x-www-form-urlencoded", body: "idempotency_key=probe" },
      { name: "releases_list", method: "GET", suffix: "/api/v1/releases" },
      { name: "visibility_read", method: "GET", suffix: "/api/v1/visibility" },
      { name: "collaborators_list", method: "GET", suffix: "/api/v1/collaborators" },
    ];

    let exactMatches = 0;
    for (const actor of [
      { role: "anonymous", bearer: null },
      { role: "stranger", bearer: pats.dave },
      // frankengit-nb52q: only the existing repository explained the format.
      { role: "badly formatted token", bearer: "not-a-token" },
    ]) {
      for (const s of surfaces) {
        const priv = await rawHttp({ port: srvPort, method: s.method, target: `${PRIV_ROUTE}${s.suffix}`, bearer: actor.bearer, contentType: s.contentType, body: s.body });
        const abs = await rawHttp({ port: srvPort, method: s.method, target: `${ABSENT_ROUTE}${s.suffix}`, bearer: actor.bearer, contentType: s.contentType, body: s.body });
        assert.equal(priv.status, 401, `${actor.role} on private ${s.name} expected 401`);
        assert.ok(priv.raw.equals(abs.raw), `existence oracle on ${actor.role} ${s.name}: private != absent`);
        assertNoCanary(priv, `${actor.role} ${s.name}`);
        exactMatches++;
        logProbe({
          sha: GIT_SHA,
          surface: s.name,
          repository_visibility: "private",
          actor_role: actor.role,
          http_status: priv.status,
          body_sha256: sha256Hex(priv.bodyBuf),
          bytes_out: priv.raw.length,
          outcome: "refused",
          refusal_cause: "private_matches_absent",
          elapsed_ms: priv.elapsedMs,
        });
      }
    }

    // 7. Stock `git clone` anonymous on public-showcase succeeds vs anonymous on private-vault fails!
    const clonePubDir = path.join(WORK, "clone-pub-anon");
    const tClonePub = Date.now();
    runCmd("git", ["clone", `http://127.0.0.1:${srvPort}${PUB_ROUTE}`, clonePubDir]);
    const clonedPubText = fs.readFileSync(path.join(clonePubDir, "readme.txt"), "utf8");
    assert.ok(clonedPubText.includes(PUB_MARKER));
    logProbe({
      sha: GIT_SHA,
      surface: "stock_git_clone",
      repository_visibility: "public",
      actor_role: "anonymous",
      http_status: 200,
      body_sha256: sha256Hex(Buffer.from(clonedPubText, "utf8")),
      bytes_out: clonedPubText.length,
      outcome: "allowed",
      refusal_cause: null,
      elapsed_ms: Date.now() - tClonePub,
    });

    const tClonePriv = Date.now();
    const privAnonGit = runCmd("git", ["ls-remote", `http://127.0.0.1:${srvPort}${PRIV_ROUTE}`], { allowFail: true });
    assert.notEqual(privAnonGit.status, 0, "anonymous stock git ls-remote on private repo must fail");
    assert.ok(!privAnonGit.stdout.includes("refs/heads/main"));
    logProbe({
      sha: GIT_SHA,
      surface: "stock_git_ls_remote",
      repository_visibility: "private",
      actor_role: "anonymous",
      http_status: 401,
      body_sha256: sha256Hex(Buffer.from(privAnonGit.stderr || "", "utf8")),
      bytes_out: (privAnonGit.stdout || "").length,
      outcome: "refused",
      refusal_cause: "unauthorized",
      elapsed_ms: Date.now() - tClonePriv,
    });

    // Public HTTP anonymous reads twin.
    const readmeHex = Buffer.from("readme.txt", "utf8").toString("hex");
    const vaultHex = Buffer.from("vault.txt", "utf8").toString("hex");
    for (const pubCheck of [
      { name: "ui_shell", method: "GET", suffix: "/ui/" },
      { name: "source_tree", method: "POST", suffix: "/api/v1/source/tree", contentType: "application/x-www-form-urlencoded", body: treeQuery, expectText: readmeHex },
      { name: "source_search_regex", method: "POST", suffix: "/api/v1/source/search-regex", contentType: "application/x-www-form-urlencoded", body: pubRegexQuery, expectText: pubMarkerHex },
      { name: "issues_list", method: "GET", suffix: "/api/v1/issues", expectText: PUB_MARKER },
      { name: "events_feed", method: "GET", suffix: "/api/v1/events" },
    ]) {
      const r = await rawHttp({ port: srvPort, method: pubCheck.method, target: `${PUB_ROUTE}${pubCheck.suffix}`, contentType: pubCheck.contentType, body: pubCheck.body });
      assert.equal(r.status, 200, `anonymous public ${pubCheck.name}: ${r.bodyText}`);
      if (pubCheck.expectText) assert.ok(r.bodyText.includes(pubCheck.expectText));
      logProbe({
        sha: GIT_SHA,
        surface: pubCheck.name,
        repository_visibility: "public",
        actor_role: "anonymous",
        http_status: r.status,
        body_sha256: sha256Hex(r.bodyBuf),
        bytes_out: r.raw.length,
        outcome: "allowed",
        refusal_cause: null,
        elapsed_ms: r.elapsedMs,
      });
    }

    // 8. AC3: Active collaborator Bob (Read) + Carol (Write), stock git clone, agent credentials,
    //    then REVOKE Bob live without restarting server!
    const cloneBobDir = path.join(WORK, "clone-priv-bob");
    runCmd("git", ["clone", `http://x-access-token:${pats.bob}@127.0.0.1:${srvPort}${PRIV_ROUTE}`, cloneBobDir]);
    assert.ok(fs.readFileSync(path.join(cloneBobDir, "vault.txt"), "utf8").includes(CANARY));

    const bobAgentBefore = await rawHttp({ port: srvPort, method: "GET", target: `${PRIV_ROUTE}/api/v1/issues`, bearer: bobAgent.token });
    assert.equal(bobAgentBefore.status, 200);
    assert.ok(bobAgentBefore.bodyText.includes(CANARY));

    // Bob (Read) agent refused on write (403).
    const bobAgentWriteDenied = await rawHttp({
      port: srvPort,
      method: "POST",
      target: `${PRIV_ROUTE}/api/v1/issues/2/open`,
      bearer: bobAgent.token,
      contentType: "application/x-www-form-urlencoded",
      extraHeaders: { "Idempotency-Key": "e2e-bob-read-write" },
      body: "expected_version=0&title=no&body=no",
    });
    assert.equal(bobAgentWriteDenied.status, 403);

    // Revoke Bob live via CLI (no server restart!).
    runFg([
      "account", "repo", "revoke-collaborator", idRoot, TENANT, ID_REPO,
      "--trusted-local", "--principal", ALICE,
      "--idempotency-key", "revoke-bob-live",
      "--repo-id", PRIV_REPO, "--account", "2",
    ]);

    // Immediately on the very next request: Bob (stock git, HTTP surfaces, agent credential, discovery)
    // is refused identically to absent, while Carol (current collaborator) succeeds on every surface!
    const bobGitRevoked = runCmd("git", ["ls-remote", `http://x-access-token:${pats.bob}@127.0.0.1:${srvPort}${PRIV_ROUTE}`], { allowFail: true });
    assert.notEqual(bobGitRevoked.status, 0, "revoked Bob git ls-remote must fail");
    const carolGitOk = runCmd("git", ["ls-remote", `http://x-access-token:${pats.carol}@127.0.0.1:${srvPort}${PRIV_ROUTE}`]);
    assert.ok(carolGitOk.stdout.includes("refs/heads/main"));

    for (const s of surfaces) {
      const bobR = await rawHttp({ port: srvPort, method: s.method, target: `${PRIV_ROUTE}${s.suffix}`, bearer: pats.bob, contentType: s.contentType, body: s.body });
      const absR = await rawHttp({ port: srvPort, method: s.method, target: `${ABSENT_ROUTE}${s.suffix}`, bearer: pats.bob, contentType: s.contentType, body: s.body });
      assert.equal(bobR.status, 401);
      assert.ok(bobR.raw.equals(absR.raw), `revoked Bob ${s.name} diverged from absent`);
      assertNoCanary(bobR, `revoked Bob ${s.name}`);
      exactMatches++;
      logProbe({
        sha: GIT_SHA,
        surface: s.name,
        repository_visibility: "private",
        actor_role: "revoked_collaborator",
        http_status: bobR.status,
        body_sha256: sha256Hex(bobR.bodyBuf),
        bytes_out: bobR.raw.length,
        outcome: "refused",
        refusal_cause: "revoked_collaborator_matches_absent",
        elapsed_ms: bobR.elapsedMs,
      });
    }

    const bobAgentAfter = await rawHttp({ port: srvPort, method: "GET", target: `${PRIV_ROUTE}/api/v1/issues`, bearer: bobAgent.token });
    const absAgentAfter = await rawHttp({ port: srvPort, method: "GET", target: `${ABSENT_ROUTE}/api/v1/issues`, bearer: bobAgent.token });
    assert.equal(bobAgentAfter.status, 401);
    assert.ok(bobAgentAfter.raw.equals(absAgentAfter.raw));
    logProbe({
      sha: GIT_SHA,
      surface: "agent_credential_issues_read",
      repository_visibility: "private",
      actor_role: "revoked_collaborator_agent",
      http_status: bobAgentAfter.status,
      body_sha256: sha256Hex(bobAgentAfter.bodyBuf),
      bytes_out: bobAgentAfter.raw.length,
      outcome: "refused",
      refusal_cause: "revoked_sponsor_matches_absent",
      elapsed_ms: bobAgentAfter.elapsedMs,
    });

    const carolAgentAfter = await rawHttp({ port: srvPort, method: "GET", target: `${PRIV_ROUTE}/api/v1/issues`, bearer: carolAgent.token });
    assert.equal(carolAgentAfter.status, 200);
    assert.ok(carolAgentAfter.bodyText.includes(CANARY));
    logProbe({
      sha: GIT_SHA,
      surface: "agent_credential_issues_read",
      repository_visibility: "private",
      actor_role: "collaborator_agent",
      http_status: carolAgentAfter.status,
      body_sha256: sha256Hex(carolAgentAfter.bodyBuf),
      bytes_out: carolAgentAfter.raw.length,
      outcome: "allowed",
      refusal_cause: null,
      elapsed_ms: carolAgentAfter.elapsedMs,
    });

    // Carol permitted across private UI, search, issues, events, discovery.
    for (const cCheck of [
      { name: "ui_shell", method: "GET", suffix: "/ui/" },
      { name: "source_tree", method: "POST", suffix: "/api/v1/source/tree", contentType: "application/x-www-form-urlencoded", body: treeQuery, expectText: vaultHex },
      { name: "source_search_regex", method: "POST", suffix: "/api/v1/source/search-regex", contentType: "application/x-www-form-urlencoded", body: privRegexQuery, expectText: canaryHex },
      { name: "issues_list", method: "GET", suffix: "/api/v1/issues", expectText: CANARY },
      { name: "events_feed", method: "GET", suffix: "/api/v1/events" },
    ]) {
      const r = await rawHttp({ port: srvPort, method: cCheck.method, target: `${PRIV_ROUTE}${cCheck.suffix}`, bearer: pats.carol, contentType: cCheck.contentType, body: cCheck.body });
      assert.equal(r.status, 200, `Carol ${cCheck.name}: ${r.bodyText}`);
      if (cCheck.expectText) assert.ok(r.bodyText.includes(cCheck.expectText));
      logProbe({
        sha: GIT_SHA,
        surface: cCheck.name,
        repository_visibility: "private",
        actor_role: "collaborator",
        http_status: r.status,
        body_sha256: sha256Hex(r.bodyBuf),
        bytes_out: r.raw.length,
        outcome: "allowed",
        refusal_cause: null,
        elapsed_ms: r.elapsedMs,
      });
    }

    // Discovery checks for stranger Dave, revoked Bob, and active Carol.
    const discDave = await rawHttp({ port: srvPort, method: "GET", target: "/api/v1/repositories", bearer: pats.dave });
    assert.equal(discDave.status, 200);
    assert.ok(discDave.bodyText.includes(PUB_ROUTE));
    assertNoCanary(discDave, "discovery Dave");

    const discBob = await rawHttp({ port: srvPort, method: "GET", target: "/api/v1/repositories", bearer: pats.bob });
    assert.equal(discBob.status, 200);
    assert.ok(discBob.bodyText.includes(PUB_ROUTE));
    assertNoCanary(discBob, "discovery revoked Bob");

    const discCarol = await rawHttp({ port: srvPort, method: "GET", target: "/api/v1/repositories", bearer: pats.carol });
    assert.equal(discCarol.status, 200);
    assert.ok(discCarol.bodyText.includes(PRIV_ROUTE));
    assert.ok(discCarol.bodyText.includes(PUB_ROUTE));

    // 9. AC4: Same-publication public -> private flip on /api/v1/visibility & /api/v1/repositories/public!
    const visBefore = await rawHttp({ port: srvPort, method: "GET", target: `${PUB_ROUTE}/api/v1/visibility`, bearer: pats.alice });
    assert.equal(visBefore.status, 200);
    assert.equal(JSON.parse(visBefore.bodyText).visibility, "public");

    const pubListBefore = await rawHttp({ port: srvPort, method: "GET", target: "/api/v1/repositories/public" });
    assert.equal(pubListBefore.status, 200);
    const listBeforeJson = JSON.parse(pubListBefore.bodyText);
    assert.equal(listBeforeJson.repositories.length, 1);
    assert.equal(listBeforeJson.repositories[0].path, PUB_ROUTE);
    assertNoCanary(pubListBefore, "public list before flip");

    const flipResp = await rawHttp({
      port: srvPort,
      method: "POST",
      target: `${PUB_ROUTE}/api/v1/visibility`,
      bearer: pats.alice,
      contentType: "application/json",
      extraHeaders: { "Idempotency-Key": "e2e-flip-pub-priv" },
      body: JSON.stringify({ visibility: "private" }),
    });
    assert.equal(flipResp.status, 200, flipResp.bodyText);

    const visAfter = await rawHttp({ port: srvPort, method: "GET", target: `${PUB_ROUTE}/api/v1/visibility`, bearer: pats.alice });
    assert.equal(visAfter.status, 200);
    assert.equal(JSON.parse(visAfter.bodyText).visibility, "private");

    const pubListAfter = await rawHttp({ port: srvPort, method: "GET", target: "/api/v1/repositories/public" });
    assert.equal(pubListAfter.status, 200);
    assert.equal(JSON.parse(pubListAfter.bodyText).repositories.length, 0);
    logProbe({
      sha: GIT_SHA,
      surface: "public_repository_list_after_flip",
      repository_visibility: "private",
      actor_role: "anonymous",
      http_status: pubListAfter.status,
      body_sha256: sha256Hex(pubListAfter.bodyBuf),
      bytes_out: pubListAfter.raw.length,
      outcome: "allowed",
      refusal_cause: null,
      elapsed_ms: pubListAfter.elapsedMs,
    });

    // Anonymous stock `git ls-remote` on the flipped repository now fails too!
    const pubNowPrivGit = runCmd("git", ["ls-remote", `http://127.0.0.1:${srvPort}${PUB_ROUTE}`], { allowFail: true });
    assert.notEqual(pubNowPrivGit.status, 0);

    // 10. Check /metrics discloses ZERO private canary bytes, repo routes, or repo IDs.
    const metricsResp = await rawHttp({ port: metricsPort, method: "GET", target: "/metrics" });
    assertNoCanary(metricsResp, "metrics endpoint");
    logProbe({
      sha: GIT_SHA,
      surface: "metrics",
      repository_visibility: "private",
      actor_role: "anonymous",
      http_status: metricsResp.status,
      body_sha256: sha256Hex(metricsResp.bodyBuf),
      bytes_out: metricsResp.raw.length,
      outcome: metricsResp.status === 200 ? "allowed" : "refused",
      refusal_cause: null,
      elapsed_ms: metricsResp.elapsedMs,
    });

    // 11. The identity store becomes unreadable while the server runs. A private repository must still
    //     answer like an absent one: otherwise every outage shows which names exist.
    fs.renameSync(idRoot, `${idRoot}.away`);
    let outageMatches = 0;
    for (const actor of [
      { role: "anonymous", bearer: null },
      { role: "stranger", bearer: pats.dave },
      { role: "badly formatted token", bearer: "not-a-token" },
    ]) {
      for (const s of surfaces) {
        const ask = (route) => rawHttp({ port: srvPort, method: s.method, target: `${route}${s.suffix}`, bearer: actor.bearer, contentType: s.contentType, body: s.body });
        const priv = await ask(PRIV_ROUTE);
        const abs = await ask(ABSENT_ROUTE);
        if (actor.bearer === null) assert.equal(priv.status, 503, `${s.name} during the outage`);
        assert.ok(priv.raw.equals(abs.raw), `outage shows that the private repository exists: ${actor.role} ${s.name}, ${priv.status} against ${abs.status}`);
        outageMatches++;
      }
    }
    fs.renameSync(`${idRoot}.away`, idRoot);
    const ownerAfterOutage = await rawHttp({ port: srvPort, method: "GET", target: `${PRIV_ROUTE}/api/v1/visibility`, bearer: pats.alice });
    assert.equal(ownerAfterOutage.status, 200, ownerAfterOutage.bodyText);

    const summary = {
      sha: GIT_SHA,
      outage_private_absent_matches: outageMatches,
      owner_status_after_outage: ownerAfterOutage.status,
      exact_private_absent_matches: exactMatches,
      probes_logged: probeRows.length,
      public_list_before_count: listBeforeJson.repositories.length,
      public_list_after_count: JSON.parse(pubListAfter.bodyText).repositories.length,
      visibility_before: JSON.parse(visBefore.bodyText).visibility,
      visibility_after: JSON.parse(visAfter.bodyText).visibility,
      bob_git_revoked_exit: bobGitRevoked.status,
      carol_git_active_exit: carolGitOk.status,
      pub_now_priv_git_exit: pubNowPrivGit.status,
    };
    fs.writeFileSync(SUMMARY_JSON, JSON.stringify(summary, null, 2) + "\n");
    console.log(JSON.stringify(summary));
  } finally {
    try {
      fs.writeFileSync(stopFile, "stop\n");
    } catch {}
    await new Promise((resolve) => {
      const killer = setTimeout(() => {
        try { srv.kill("SIGKILL"); } catch {}
        resolve();
      }, 5000);
      srv.once("exit", () => {
        clearTimeout(killer);
        resolve();
      });
    });
  }
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
JS
DRIVER_EXIT=$?
set -e

fge_phase assert
fge_assert_cmd PRS-010 "private_read_surfaces driver completed cleanly" \
  test "$DRIVER_EXIT" -eq 0
if [ "$DRIVER_EXIT" -ne 0 ]; then
  echo "--- driver.log ---" >&2
  cat "$DRIVER_LOG" >&2
fi
fge_assert_cmd PRS-011 "summary JSON was produced with measured outcomes" \
  test -s "$SUMMARY_JSON"
fge_assert_cmd PRS-012 "probes NDJSON carries every required zy8q.28 log field" \
  node -e '
const fs = require("node:fs");
const lines = fs.readFileSync(process.argv[1], "utf8").trim().split("\n");
if (lines.length < 50) process.exit(1);
const req = ["sha","surface","repository_visibility","actor_role","http_status","body_sha256","bytes_out","outcome","refusal_cause","elapsed_ms"];
for (const line of lines) {
  const obj = JSON.parse(line);
  for (const k of req) {
    if (!(k in obj)) { console.error("missing", k); process.exit(1); }
  }
}
' "$PROBES_NDJSON"
fge_assert_cmd PRS-013 "measured summary confirms exact private==absent matches, revocation, and same-publication flip" \
  node -e '
const fs = require("node:fs");
const s = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (!(s.exact_private_absent_matches >= 87)) process.exit(1);
if (!(s.outage_private_absent_matches >= 87 && s.owner_status_after_outage === 200)) process.exit(1);
if (!(s.public_list_before_count === 1 && s.public_list_after_count === 0)) process.exit(1);
if (!(s.visibility_before === "public" && s.visibility_after === "private")) process.exit(1);
if (!(s.bob_git_revoked_exit !== 0 && s.carol_git_active_exit === 0 && s.pub_now_priv_git_exit !== 0)) process.exit(1);
' "$SUMMARY_JSON"

if [ -s "$SUMMARY_JSON" ]; then
  fge_context summary "$(tr '\n' ' ' < "$SUMMARY_JSON")"
  cp "$SUMMARY_JSON" "$FGE_ARTIFACT_DIR/summary.json"
  fge_artifact "$FGE_ARTIFACT_DIR/summary.json" json
fi
if [ -s "$PROBES_NDJSON" ]; then
  cp "$PROBES_NDJSON" "$FGE_ARTIFACT_DIR/probes.ndjson"
  fge_artifact "$FGE_ARTIFACT_DIR/probes.ndjson" ndjson
fi
