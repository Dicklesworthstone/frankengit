#!/usr/bin/env bash
# e2e: live `fg`-backed cross-repository dependency & artifact impact query
# (`fg graph org-impact`) against live `fg serve-http`-served producer,
# consumer (SHA-1 & SHA-256), private secret-consumer, and unrelated
# repositories backed by canonical `fg` identity authority, `FG-031`
# persistent `GRAPH-001` generations, and `FG-060` releases/assets.
#
# Zero caller-asserted manifest/live/auth files, zero placeholder digests,
# and zero ambient host `git` invocations (source repos are built strictly
# through the pinned Bubblewrap oracle `scripts/e2e/oracle/oracle.sh`).
# Bead: frankengit-9zbb.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init org-impact-e2e
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-9zbb
fge_context crate fgit-node,fgit-cli,fgit-graph
fge_context evidence_class e2e_binary_cross_repo_org_impact
fge_context non_claim 'Single-node loopback multi-repository fg serve-http + fg graph org-impact over canonical SHA-1 and SHA-256 repositories with real FG-031 GRAPH-001 generations, FG-060 releases/assets, and canonical organisation/repository-access revocation; advisory-only fence never grants access, authorizes publication, or amends the release owner set.'

fge_phase setup

resolve_fg_bin() {
  if [[ -n "${FG_BIN:-}" && -x "$FG_BIN" ]]; then
    printf '%s\n' "$FG_BIN"
    return 0
  fi
  local host_triple
  host_triple="$(rustc -vV | sed -n 's/^host: //p')"
  local target_dir="${CARGO_TARGET_DIR:-/data/frankengit-targets/fgit_cli_org_impact}"
  if [[ -x "$target_dir/$host_triple/debug/fg" ]]; then
    printf '%s\n' "$target_dir/$host_triple/debug/fg"
    return 0
  fi
  CARGO_TARGET_DIR="$target_dir" cargo build --locked --target "$host_triple" -j 1 -p fgit-cli --bin fg >&2
  local built="$target_dir/$host_triple/debug/fg"
  if [[ -x "$built" ]]; then
    printf '%s\n' "$built"
    return 0
  fi
  local fallback="$target_dir/debug/fg"
  if [[ -x "$fallback" ]]; then
    printf '%s\n' "$fallback"
    return 0
  fi
  return 1
}

FG_BIN_RESOLVED="$(resolve_fg_bin)" || fge_die 'failed to locate or build fg binary'
fge_assert_cmd FG-9ZBB-E2E-001 'fg binary is executable' test -x "$FG_BIN_RESOLVED"
fge_assert_cmd FG-9ZBB-E2E-002 'node is available as HTTP/JSON verification driver' command -v node
fge_context binary_digest "$(fge_digest_file "$FG_BIN_RESOLVED")"
fge_context toolchain "$(rustc -V)"

ORACLE_SH="$REPO_ROOT/scripts/e2e/oracle/oracle.sh"
ORACLE_PIN="${FGIT_ORG_IMPACT_ORACLE_PIN:-git-2.54.0}"
if [[ ! -x "$ORACLE_SH" ]]; then
  echo "ORG_IMPACT_ORACLE_UNAVAILABLE: missing executable $ORACLE_SH" >&2
  exit 69
fi
if ! ORACLE_VERIFY_OUT="$("$ORACLE_SH" verify "$ORACLE_PIN" 2>&1)"; then
  printf 'ORG_IMPACT_ORACLE_UNAVAILABLE: pinned oracle %s not verified: %s\n' "$ORACLE_PIN" "$ORACLE_VERIFY_OUT" >&2
  exit 69
fi
fge_context oracle_pin "$ORACLE_PIN"

ORACLE_RUN_DIR="$("$ORACLE_SH" create-run "$ORACLE_PIN" fg-org-impact-9zbb)" || {
  echo "ORG_IMPACT_ORACLE_UNAVAILABLE: failed to create oracle run directory for $ORACLE_PIN" >&2
  exit 69
}
cleanup_oracle_run() {
  if [[ -n "${ORACLE_RUN_DIR:-}" && -d "$ORACLE_RUN_DIR" ]]; then
    rm -rf -- "$ORACLE_RUN_DIR" || true
  fi
}
fge_cleanup_register cleanup_oracle_run

PINNED_GIT_VERSION="$("$ORACLE_SH" run "$ORACLE_PIN" "$ORACLE_RUN_DIR" . -- version)" || {
  echo "ORG_IMPACT_ORACLE_UNAVAILABLE: pinned oracle $ORACLE_PIN failed version check" >&2
  exit 69
}
fge_context pinned_git_oracle "$PINNED_GIT_VERSION"

WORK="$(fge_tempdir org-impact-e2e)"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
FG_BIN="$FG_BIN_RESOLVED" \
  ORACLE_SH="$ORACLE_SH" \
  ORACLE_PIN="$ORACLE_PIN" \
  ORACLE_RUN_DIR="$ORACLE_RUN_DIR" \
  FGIT_ORACLE_ROOT="${FGIT_ORACLE_ROOT:-}" \
  HOME="${HOME:-$WORK}" \
  WORK_DIR="$WORK" \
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
const ORACLE_SH = process.env.ORACLE_SH;
const ORACLE_PIN = process.env.ORACLE_PIN;
const ORACLE_RUN_DIR = process.env.ORACLE_RUN_DIR;
const WORK = process.env.WORK_DIR;
const SUMMARY_JSON = process.env.SUMMARY_JSON;

const TENANT = "91919191919191919191919191919191";
const ID_REPO = "92929292929292929292929292929292";
const REPO_PROD = "93939393939393939393939393939393";
const REPO_OLD = "94949494949494949494949494949494";
const REPO_NEW = "95959595959595959595959595959595";
const REPO_SECRET = "96969696969696969696969696969696";
const REPO_UNREL = "97979797979797979797979797979797";

const OWNER = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const ANALYST = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2";
const PEER = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";

const ROUTE_PROD = "/acme/producer.git";
const ROUTE_OLD = "/acme/consumer-old.git";
const ROUTE_NEW = "/acme/consumer-new.git";
const ROUTE_SECRET = "/acme/secret-consumer.git";
const ROUTE_UNREL = "/acme/unrelated.git";

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sha256File(filePath) {
  return sha256Hex(fs.readFileSync(filePath));
}

function runCmd(bin, args, opts = {}) {
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0", ...(opts.env || {}) },
    ...opts,
  });
  if (!opts.allowFail && res.status !== 0) {
    throw new Error(
      `Command failed (exit=${res.status}): ${bin} ${args.join(" ")}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`
    );
  }
  return res;
}

function runFg(args, opts = {}) {
  return runCmd(FG_BIN, args, opts);
}

function runOracleGit(relWorkdir, gitArgs, envExtra = {}) {
  const oracleEnv = { HOME: process.env.HOME || WORK, ...envExtra };
  if (process.env.FGIT_ORACLE_ROOT) {
    oracleEnv.FGIT_ORACLE_ROOT = process.env.FGIT_ORACLE_ROOT;
  } else {
    delete oracleEnv.FGIT_ORACLE_ROOT;
  }
  const res = runCmd(
    ORACLE_SH,
    ["run", ORACLE_PIN, ORACLE_RUN_DIR, relWorkdir, "--", ...gitArgs],
    { env: oracleEnv }
  );
  return res.stdout.trim();
}

function parseJsonLine(stdout, label) {
  const lines = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("{"));
  assert.ok(lines.length > 0, `${label}: expected JSON output, got:\n${stdout}`);
  return JSON.parse(lines[lines.length - 1]);
}

function writePrivateFile(filePath, content) {
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  fs.chmodSync(filePath, 0o600);
}

function rawHttp({ port, method, target, bearer }) {
  return new Promise((resolve, reject) => {
    const lines = [
      `${method} ${target} HTTP/1.1`,
      `Host: 127.0.0.1:${port}`,
    ];
    if (bearer) {
      lines.push(`Authorization: Bearer ${bearer}`);
    }
    lines.push("Content-Length: 0");
    lines.push("Connection: close");
    const reqBuf = Buffer.from(lines.join("\r\n") + "\r\n\r\n", "utf8");

    const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
      sock.write(reqBuf);
    });
    const chunks = [];
    sock.setTimeout(15000);
    sock.on("data", (c) => chunks.push(c));
    sock.on("end", () => {
      const raw = Buffer.concat(chunks);
      const sep = raw.indexOf("\r\n\r\n");
      const headBuf = sep >= 0 ? raw.subarray(0, sep) : raw;
      const bodyBuf = sep >= 0 ? raw.subarray(sep + 4) : Buffer.alloc(0);
      const headText = headBuf.toString("utf8");
      const firstLine = headText.split("\r\n")[0] || "";
      const status = Number.parseInt(firstLine.split(" ")[1] || "0", 10) || 0;
      resolve({ status, headText, bodyText: bodyBuf.toString("utf8") });
    });
    sock.on("timeout", () => sock.destroy(new Error(`HTTP timeout on ${method} ${target}`)));
    sock.on("error", reject);
  });
}

function initOracleRepo(relDir, fmt) {
  const fullDir = path.join(ORACLE_RUN_DIR, "work", relDir);
  fs.mkdirSync(fullDir, { recursive: true });
  runOracleGit(relDir, ["init", "--quiet", `--object-format=${fmt}`, "-b", "main"]);
  runOracleGit(relDir, ["config", "user.name", "FrankenGit Oracle Fixture"]);
  runOracleGit(relDir, ["config", "user.email", "fixture@frankengit.invalid"]);
  return fullDir;
}

function commitOracleFile(relDir, relFile, content, msg, isoDate) {
  const fullFile = path.join(ORACLE_RUN_DIR, "work", relDir, relFile);
  fs.mkdirSync(path.dirname(fullFile), { recursive: true });
  fs.writeFileSync(fullFile, content, "utf8");
  runOracleGit(relDir, ["add", relFile]);
  runOracleGit(relDir, ["commit", "--quiet", "-m", msg], {
    GIT_AUTHOR_DATE: isoDate,
    GIT_COMMITTER_DATE: isoDate,
  });
  return runOracleGit(relDir, ["rev-parse", "HEAD"]);
}

function findGraphFiles(rootDir) {
  const found = [];
  function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(p);
      } else if (ent.isFile() && ent.name.endsWith(".fggraph1")) {
        found.push(p);
      }
    }
  }
  walk(rootDir);
  return found.sort();
}

async function main() {
  const summary = {
    checks: {},
    metrics: {},
  };

  // 1. Build real source Git repositories strictly inside pinned Bubblewrap oracle (git-2.54.0)
  const prodSrc = initOracleRepo("src-producer", "sha1");
  const prodV1 = commitOracleFile(
    "src-producer",
    "lib.rs",
    'pub const VERSION: &str = "1.0.0";\n',
    "producer release v1.0.0",
    "2026-12-11T00:00:00Z"
  );
  runOracleGit("src-producer", ["tag", "v1.0.0", prodV1]);

  const prodV2 = commitOracleFile(
    "src-producer",
    "lib.rs",
    'pub const VERSION: &str = "2.0.0";\n',
    "producer release v2.0.0",
    "2026-12-11T01:00:00Z"
  );
  runOracleGit("src-producer", ["tag", "v2.0.0", prodV2]);

  const artifactsDir = path.join(WORK, "artifacts");
  fs.mkdirSync(artifactsDir, { recursive: true });
  const artV1Path = path.join(artifactsDir, "libcore-v1.pkg");
  const artV2Path = path.join(artifactsDir, "libcore-v2.pkg");
  fs.writeFileSync(artV1Path, `libcore binary v1 built from ${prodV1}\n`, "utf8");
  fs.writeFileSync(artV2Path, `libcore binary v2 built from ${prodV2}\n`, "utf8");
  const artV1Sha = sha256File(artV1Path);
  const artV2Sha = sha256File(artV2Path);

  const oldSrc = initOracleRepo("src-consumer-old", "sha1");
  const oldHead = commitOracleFile(
    "src-consumer-old",
    ".frankengit/dependencies.json",
    JSON.stringify({
      schema_version: 1,
      package: "legacy-consumer",
      dependencies: [
        {
          kind: "artifact",
          upstream_repo: REPO_PROD,
          artifact_name: "libcore.pkg",
          artifact_sha256: artV1Sha,
        },
      ],
    }) + "\n",
    "consumer-old pins libcore v1",
    "2026-12-11T02:00:00Z"
  );

  const newSrc = initOracleRepo("src-consumer-new", "sha256");
  const newHead = commitOracleFile(
    "src-consumer-new",
    ".frankengit/dependencies.json",
    JSON.stringify({
      schema_version: 1,
      package: "modern-consumer",
      dependencies: [
        {
          kind: "artifact",
          upstream_repo: REPO_PROD,
          artifact_name: "libcore.pkg",
          artifact_sha256: artV2Sha,
        },
      ],
    }) + "\n",
    "consumer-new pins libcore v2",
    "2026-12-11T03:00:00Z"
  );

  const secSrc = initOracleRepo("src-secret-consumer", "sha1");
  const secHead = commitOracleFile(
    "src-secret-consumer",
    ".frankengit/dependencies.json",
    JSON.stringify({
      schema_version: 1,
      package: "classified-consumer",
      dependencies: [
        {
          kind: "artifact",
          upstream_repo: REPO_PROD,
          artifact_name: "libcore.pkg",
          artifact_sha256: artV2Sha,
        },
      ],
    }) + "\n",
    "secret-consumer pins libcore v2",
    "2026-12-11T04:00:00Z"
  );

  const unrelSrc = initOracleRepo("src-unrelated", "sha1");
  const unrelHead = commitOracleFile(
    "src-unrelated",
    "README.md",
    "independent service with zero upstream edges\n",
    "unrelated initial commit",
    "2026-12-11T05:00:00Z"
  );

  const rewindSrc = initOracleRepo("src-producer-rewind", "sha1");
  commitOracleFile(
    "src-producer-rewind",
    "lib.rs",
    'pub const VERSION: &str = "0.0.0-rewritten";\n',
    "non-fast-forward orphan force-push",
    "2026-12-11T06:00:00Z"
  );

  // 2. Initialize real canonical `fg` nodes (identity, clean-room control-identity, and 5 repos)
  const idRoot = path.join(WORK, "fg-identity");
  const ctrlIdRoot = path.join(WORK, "fg-control-identity");
  const prodRoot = path.join(WORK, "fg-producer");
  const oldRoot = path.join(WORK, "fg-consumer-old");
  const newRoot = path.join(WORK, "fg-consumer-new");
  const secRoot = path.join(WORK, "fg-secret-consumer");
  const unrelRoot = path.join(WORK, "fg-unrelated");

  runFg(["init", idRoot, TENANT, ID_REPO, "sha1"]);
  runFg(["init", ctrlIdRoot, TENANT, ID_REPO, "sha1"]);
  runFg(["init", prodRoot, TENANT, REPO_PROD, "sha1"]);
  runFg(["init", oldRoot, TENANT, REPO_OLD, "sha1"]);
  runFg(["init", newRoot, TENANT, REPO_NEW, "sha256"]);
  runFg(["init", secRoot, TENANT, REPO_SECRET, "sha1"]);
  runFg(["init", unrelRoot, TENANT, REPO_UNREL, "sha1"]);

  function readIncarnation(root, repo) {
    const out = runFg(["doctor", root, TENANT, repo]).stdout;
    const m = out.match(/repository_incarnation=([0-9a-f]{32})/);
    assert.ok(m, `missing repository_incarnation in fg doctor output: ${out}`);
    return m[1];
  }
  const incProd = readIncarnation(prodRoot, REPO_PROD);
  const incOld = readIncarnation(oldRoot, REPO_OLD);
  const incNew = readIncarnation(newRoot, REPO_NEW);
  const incSec = readIncarnation(secRoot, REPO_SECRET);
  const incUnrel = readIncarnation(unrelRoot, REPO_UNREL);

  // 3. Import source repos through real `fg import`, publish real FG-060 releases,
  //    and build real FG-031 GRAPH-001 persistent ancestry indexes.
  runFg(["import", prodRoot, TENANT, REPO_PROD, OWNER, "imp-prod-1", path.join(prodSrc, ".git")]);
  runFg(["import", oldRoot, TENANT, REPO_OLD, OWNER, "imp-old-1", path.join(oldSrc, ".git")]);
  runFg(["import", newRoot, TENANT, REPO_NEW, OWNER, "imp-new-1", path.join(newSrc, ".git")]);
  runFg(["import", secRoot, TENANT, REPO_SECRET, OWNER, "imp-sec-1", path.join(secSrc, ".git")]);
  runFg(["import", unrelRoot, TENANT, REPO_UNREL, OWNER, "imp-unrel-1", path.join(unrelSrc, ".git")]);

  // FG-060 Release #1 (v1.0.0) & Release #2 (v2.0.0 superseding libcore.pkg)
  runFg([
    "release", "create", prodRoot, TENANT, REPO_PROD,
    "--trusted-local", "--principal", OWNER,
    "--idempotency-key", "rel-v1",
    "--number", "1", "--tag", "refs/tags/v1.0.0", "--name", "Release v1.0.0",
  ]);
  runFg([
    "release", "attach-asset", prodRoot, TENANT, REPO_PROD,
    "--trusted-local", "--principal", OWNER,
    "--idempotency-key", "rel-v1-asset",
    "--number", "1", "--expected-version", "1",
    "--name", "libcore.pkg", "--file", artV1Path,
  ]);
  runFg([
    "release", "create", prodRoot, TENANT, REPO_PROD,
    "--trusted-local", "--principal", OWNER,
    "--idempotency-key", "rel-v2",
    "--number", "2", "--tag", "refs/tags/v2.0.0", "--name", "Release v2.0.0",
  ]);
  runFg([
    "release", "attach-asset", prodRoot, TENANT, REPO_PROD,
    "--trusted-local", "--principal", OWNER,
    "--idempotency-key", "rel-v2-asset",
    "--number", "2", "--expected-version", "1",
    "--name", "libcore.pkg", "--file", artV2Path,
  ]);

  // Build FG-031 GRAPH-001 persistent ancestry indexes on every code repository
  for (const [rRoot, rId, rFmt] of [
    [prodRoot, REPO_PROD, "sha1"],
    [oldRoot, REPO_OLD, "sha1"],
    [newRoot, REPO_NEW, "sha256"],
    [secRoot, REPO_SECRET, "sha1"],
    [unrelRoot, REPO_UNREL, "sha1"],
  ]) {
    runFg([
      "graph", "ancestry", "build", rRoot, TENANT, rId,
      "--trusted-local", "--object-format", rFmt,
    ]);
  }

  // 4. Provision canonical identity authority (full org + clean-room control org)
  function setupIdentity(root, includeSecret) {
    for (const [num, principal, handle] of [
      ["1", OWNER, "owner"],
      ["2", ANALYST, "analyst"],
      ["3", PEER, "peer"],
    ]) {
      runFg([
        "account", "create", root, TENANT, ID_REPO,
        "--trusted-local", "--principal", OWNER,
        "--idempotency-key", `acct-${num}`,
        "--number", num, "--account-principal", principal, "--handle", handle,
      ]);
    }
    runFg([
      "org", "create", root, TENANT, ID_REPO,
      "--trusted-local", "--principal", OWNER,
      "--idempotency-key", "org-1",
      "--number", "1", "--slug", "acme", "--display-name", "Acme Engineering",
      "--owner", OWNER,
    ]);
    runFg([
      "org", "add-member", root, TENANT, ID_REPO,
      "--trusted-local", "--principal", OWNER,
      "--idempotency-key", "org-1-analyst",
      "--number", "1", "--expected-version", "1",
      "--member", ANALYST, "--role", "member",
    ]);
    const publicRepos = [
      [REPO_PROD, ROUTE_PROD, "prod"],
      [REPO_OLD, ROUTE_OLD, "old"],
      [REPO_NEW, ROUTE_NEW, "new"],
      [REPO_UNREL, ROUTE_UNREL, "unrel"],
    ];
    for (const [rId, route, label] of publicRepos) {
      runFg([
        "account", "repo", "assign", root, TENANT, ID_REPO,
        "--trusted-local", "--principal", OWNER,
        "--idempotency-key", `assign-${label}`,
        "--account", "1", "--repo-id", rId, "--route", route,
      ]);
      runFg([
        "account", "repo", "set-visibility", root, TENANT, ID_REPO,
        "--trusted-local", "--principal", OWNER,
        "--idempotency-key", `pub-${label}`,
        "--repo-id", rId, "--visibility", "public",
      ]);
    }
    if (includeSecret) {
      runFg([
        "account", "repo", "assign", root, TENANT, ID_REPO,
        "--trusted-local", "--principal", OWNER,
        "--idempotency-key", "assign-secret",
        "--account", "1", "--repo-id", REPO_SECRET, "--route", ROUTE_SECRET,
      ]);
      runFg([
        "account", "repo", "grant-collaborator", root, TENANT, ID_REPO,
        "--trusted-local", "--principal", OWNER,
        "--idempotency-key", "grant-analyst-secret",
        "--repo-id", REPO_SECRET, "--account", "2", "--permission", "read",
      ]);
    }
  }

  setupIdentity(idRoot, true);
  setupIdentity(ctrlIdRoot, false);

  // Create canonical PAT for analyst so we verify live HTTP access before & after revocation
  const analystTokJson = parseJsonLine(
    runFg([
      "account", "token", "create", idRoot, TENANT, ID_REPO,
      "--trusted-local", "--principal", OWNER,
      "--idempotency-key", "pat-analyst-1",
      "--account", "2", "--scopes", "read,source-read", "--label", "analyst-pat",
    ]).stdout,
    "analyst token create"
  );
  assert.equal(analystTokJson.committed, true);
  const analystPat = analystTokJson.token;

  // 5. Launch live multi-repository `fg serve-http` serving all 5 repositories
  //    backed by the shared canonical identity authority (`idRoot`).
  const catalogEntries = [];
  for (const [label, route, root, rId, inc] of [
    ["prod", ROUTE_PROD, prodRoot, REPO_PROD, incProd],
    ["old", ROUTE_OLD, oldRoot, REPO_OLD, incOld],
    ["new", ROUTE_NEW, newRoot, REPO_NEW, incNew],
    ["sec", ROUTE_SECRET, secRoot, REPO_SECRET, incSec],
    ["unrel", ROUTE_UNREL, unrelRoot, REPO_UNREL, incUnrel],
  ]) {
    const credsPath = path.join(WORK, `${label}.creds`);
    writePrivateFile(credsPath, `frankengit-http-credentials-v4 ${TENANT} ${rId} ${inc}\n`);
    catalogEntries.push(`${route} ${root} ${TENANT} ${rId} ${inc} ${credsPath} source -`);
  }
  const catalogFile = path.join(WORK, "repositories.catalog");
  writePrivateFile(
    catalogFile,
    ["frankengit-http-repositories-v1", ...catalogEntries, ""].join("\n")
  );

  const stopFile = path.join(WORK, "serve-http.stop");
  const srv = spawn(
    FG_BIN,
    [
      "serve-http", "127.0.0.1:0",
      "--trusted-local",
      "--repositories-file", catalogFile,
      "--identity-storage-root", idRoot,
      "--identity-tenant", TENANT,
      "--identity-repository", ID_REPO,
      "--allow-source",
      "--continuous", "--stop-file", stopFile,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  let srvPort = 0;
  let srvOut = "";
  let srvErr = "";
  const srvExitPromise = new Promise((resolve) => {
    srv.on("exit", (code, signal) => resolve({ code, signal }));
  });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`fg serve-http startup timeout\nOUT:\n${srvOut}\nERR:\n${srvErr}`)),
      20000
    );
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
        } catch {}
      }
      if (srvPort > 0) {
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

  const fullRepoFlags = [
    "--repo", `${REPO_PROD}=${prodRoot}:sha1`,
    "--repo", `${REPO_OLD}=${oldRoot}:sha1`,
    "--repo", `${REPO_NEW}=${newRoot}:sha256`,
    "--repo", `${REPO_SECRET}=${secRoot}:sha1`,
    "--repo", `${REPO_UNREL}=${unrelRoot}:sha1`,
  ];
  const controlRepoFlags = [
    "--repo", `${REPO_PROD}=${prodRoot}:sha1`,
    "--repo", `${REPO_OLD}=${oldRoot}:sha1`,
    "--repo", `${REPO_NEW}=${newRoot}:sha256`,
    "--repo", `${REPO_UNREL}=${unrelRoot}:sha1`,
  ];

  function orgImpactArgs(identityDir, repoFlags, extra) {
    return [
      "graph", "org-impact", identityDir, TENANT, ID_REPO,
      "--trusted-local",
      "--org", "1",
      "--principal", ANALYST,
      ...repoFlags,
      ...extra,
    ];
  }

  let serverStopped = false;
  async function stopServer() {
    if (serverStopped) return 0;
    serverStopped = true;
    fs.writeFileSync(stopFile, "stop\n", "utf8");
    const res = await srvExitPromise;
    return res.code;
  }

  try {
    // Live HTTP pre-revocation checks against `fg serve-http`
    const preProdHttp = await rawHttp({
      port: srvPort,
      method: "GET",
      target: `${ROUTE_PROD}/info/refs?service=git-upload-pack`,
      bearer: analystPat,
    });
    const preSecretHttp = await rawHttp({
      port: srvPort,
      method: "GET",
      target: `${ROUTE_SECRET}/info/refs?service=git-upload-pack`,
      bearer: analystPat,
    });
    const preNewHttp = await rawHttp({
      port: srvPort,
      method: "GET",
      target: `${ROUTE_NEW}/info/refs?service=git-upload-pack`,
      bearer: analystPat,
    });
    summary.checks.http_pre_prod = preProdHttp.status;
    summary.checks.http_pre_secret = preSecretHttp.status;
    summary.checks.http_pre_new = preNewHttp.status;

    const seedProdV2 = `commit:${REPO_PROD}:sha1:${prodV2}`;
    const seedProdV1 = `commit:${REPO_PROD}:sha1:${prodV1}`;
    const seedSecret = `commit:${REPO_SECRET}:sha1:${secHead}`;

    // Q1: Pre-revocation `fg graph org-impact` on producer v2
    const q1Res = runFg(orgImpactArgs(idRoot, fullRepoFlags, ["--seed", seedProdV2]), {
      allowFail: true,
    });
    fs.writeFileSync(path.join(WORK, "q1_pre_v2.json"), q1Res.stdout, "utf8");
    const q1 = parseJsonLine(q1Res.stdout, "q1_pre_v2");
    summary.checks.q1_rc = q1Res.status;
    summary.checks.q1_fence = q1.advisory_fence;
    summary.checks.q1_bound_count = q1.bound_repositories.length;
    summary.checks.q1_all_retained = q1.bound_repositories.every((r) => r.retained_generation === true);
    const byId = Object.fromEntries(q1.bound_repositories.map((r) => [r.repository_id, r]));
    summary.checks.q1_real_incarnations =
      byId[REPO_PROD]?.incarnation_id === incProd &&
      byId[REPO_OLD]?.incarnation_id === incOld &&
      byId[REPO_NEW]?.incarnation_id === incNew &&
      byId[REPO_SECRET]?.incarnation_id === incSec &&
      byId[REPO_UNREL]?.incarnation_id === incUnrel;
    summary.checks.q1_mixed_hash_domains =
      byId[REPO_PROD]?.hash_algorithm === "sha1" &&
      byId[REPO_NEW]?.hash_algorithm === "sha256";
    summary.checks.q1_has_modern = q1Res.stdout.includes("modern-consumer");
    summary.checks.q1_has_classified = q1Res.stdout.includes("classified-consumer");
    summary.checks.q1_paths_exclude_unrel = !JSON.stringify(q1.paths).includes(REPO_UNREL);

    // Q2: Pre-revocation `fg graph org-impact` on producer v1 (superseded artifact v1 -> v2)
    const q2Res = runFg(orgImpactArgs(idRoot, fullRepoFlags, ["--seed", seedProdV1]), {
      allowFail: true,
    });
    fs.writeFileSync(path.join(WORK, "q2_pre_v1.json"), q2Res.stdout, "utf8");
    const q2 = parseJsonLine(q2Res.stdout, "q2_pre_v1");
    summary.checks.q2_rc = q2Res.status;
    summary.checks.q2_has_legacy = q2Res.stdout.includes("legacy-consumer");
    summary.checks.q2_flags_superseded_v2 = q2.paths.some((p) =>
      p.superseded_artifacts.some((s) => s.replaced_by === artV2Sha)
    );
    summary.checks.q2_paths_exclude_unrel = !JSON.stringify(q2.paths).includes(REPO_UNREL);

    // Q3: Cross-process checkpoint pause + clean resume
    const cp1Path = path.join(WORK, "cp1.bundle");
    const pauseRes = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, [
        "--seed", seedProdV2,
        "--max-edges-per-step", "1",
        "--checkpoint-out", cp1Path,
      ]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q3_pause.json"), pauseRes.stdout, "utf8");
    const pauseJson = parseJsonLine(pauseRes.stdout, "q3_pause");
    summary.checks.q3_pause_rc = pauseRes.status;
    summary.checks.q3_pause_status = pauseJson.status;

    const resumeRes = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, ["--checkpoint-in", cp1Path]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q3_resumed_v2.json"), resumeRes.stdout, "utf8");
    const q3 = parseJsonLine(resumeRes.stdout, "q3_resumed_v2");
    const q1Canonical = JSON.parse(q1Res.stdout);
    const q3Canonical = JSON.parse(resumeRes.stdout);
    const q1Steps = q1Canonical.counters?.steps_executed;
    const q3Steps = q3Canonical.counters?.steps_executed;
    delete q1Canonical.counters?.steps_executed;
    delete q3Canonical.counters?.steps_executed;
    summary.checks.q3_resume_rc = resumeRes.status;
    summary.checks.q3_resume_steps = `${q1Steps}->${q3Steps}`;
    summary.checks.q3_resume_sha_match =
      q1Steps === 1 &&
      q3Steps === 2 &&
      JSON.stringify(q1Canonical) === JSON.stringify(q3Canonical) &&
      q1.witness.result_root === q3.witness.result_root &&
      q1.witness.decision_path_root === q3.witness.decision_path_root;

    // Q4: Real `RetainedGenerationLost` invalidation by removing producer's `.fggraph1`
    const graphFiles = findGraphFiles(prodRoot);
    assert.ok(graphFiles.length > 0, "expected at least one .fggraph1 file in producer storage");
    const savedGraph = graphFiles.map((p) => [p, fs.readFileSync(p)]);
    for (const [p] of savedGraph) {
      fs.unlinkSync(p);
    }
    const lostGenRes = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, ["--checkpoint-in", cp1Path]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q4_lost_gen.json"), lostGenRes.stdout, "utf8");
    const lostGen = parseJsonLine(lostGenRes.stdout, "q4_lost_gen");
    summary.checks.q4_rc = lostGenRes.status;
    summary.checks.q4_kind = lostGen.invalidation?.kind || "";
    summary.checks.q4_repo = lostGen.invalidation?.repository_id || "";
    for (const [p, bytes] of savedGraph) {
      fs.writeFileSync(p, bytes);
    }

    // Q5: REAL REVOCATION on live canonical identity authority (no server restart!)
    runFg([
      "account", "repo", "revoke-collaborator", idRoot, TENANT, ID_REPO,
      "--trusted-local", "--principal", OWNER,
      "--idempotency-key", "revoke-analyst-secret-live",
      "--repo-id", REPO_SECRET, "--account", "2",
    ]);

    // Live HTTP immediately rejects analyst on secret-consumer (matching absent route)
    // while producer remains 200.
    const postSecretHttp = await rawHttp({
      port: srvPort,
      method: "GET",
      target: `${ROUTE_SECRET}/info/refs?service=git-upload-pack`,
      bearer: analystPat,
    });
    const postAbsentHttp = await rawHttp({
      port: srvPort,
      method: "GET",
      target: "/acme/absent-ghost.git/info/refs?service=git-upload-pack",
      bearer: analystPat,
    });
    const postProdHttp = await rawHttp({
      port: srvPort,
      method: "GET",
      target: `${ROUTE_PROD}/info/refs?service=git-upload-pack`,
      bearer: analystPat,
    });
    summary.checks.http_post_secret = postSecretHttp.status;
    summary.checks.http_post_secret_matches_absent =
      postSecretHttp.status === postAbsentHttp.status &&
      postSecretHttp.bodyText === postAbsentHttp.bodyText;
    summary.checks.http_post_prod = postProdHttp.status;

    // Resuming pre-revocation checkpoint fails closed with PolicySnapshotChanged
    const revokeCpRes = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, ["--checkpoint-in", cp1Path]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q5_revoke_cp.json"), revokeCpRes.stdout, "utf8");
    const revokeCp = parseJsonLine(revokeCpRes.stdout, "q5_revoke_cp");
    summary.checks.q5_revoke_cp_rc = revokeCpRes.status;
    summary.checks.q5_revoke_cp_kind = revokeCp.invalidation?.kind || "";

    // Post-revocation full org vs clean-room control org -> BYTE-FOR-BYTE IDENTICAL stdout JSON
    const postFullRes = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, ["--seed", seedProdV2]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q5_post_full.json"), postFullRes.stdout, "utf8");
    const postCtrlRes = runFg(
      orgImpactArgs(ctrlIdRoot, controlRepoFlags, ["--seed", seedProdV2]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q5_post_ctrl.json"), postCtrlRes.stdout, "utf8");
    summary.checks.q5_post_full_rc = postFullRes.status;
    summary.checks.q5_post_ctrl_rc = postCtrlRes.status;
    summary.checks.q5_post_zero_secret_leak =
      !postFullRes.stdout.includes(REPO_SECRET) &&
      !postFullRes.stdout.includes("classified-consumer");
    summary.checks.q5_post_sha_match =
      sha256File(path.join(WORK, "q5_post_full.json")) ===
      sha256File(path.join(WORK, "q5_post_ctrl.json"));

    // Direct query for revoked secret commit vs absent commit in clean-room control org
    const secSeedFullRes = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, ["--seed", seedSecret]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q5_sec_seed_full.json"), secSeedFullRes.stdout, "utf8");
    const secSeedCtrlRes = runFg(
      orgImpactArgs(ctrlIdRoot, controlRepoFlags, ["--seed", seedSecret]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q5_sec_seed_ctrl.json"), secSeedCtrlRes.stdout, "utf8");
    const secSeedFull = parseJsonLine(secSeedFullRes.stdout, "q5_sec_seed_full");
    summary.checks.q5_sec_seed_full_rc = secSeedFullRes.status;
    summary.checks.q5_sec_seed_ctrl_rc = secSeedCtrlRes.status;
    summary.checks.q5_sec_seed_not_disclosable =
      secSeedFull.seed_not_disclosable === true && secSeedFull.counters?.visited_edges === 0;
    summary.checks.q5_sec_seed_sha_match =
      sha256File(path.join(WORK, "q5_sec_seed_full.json")) ===
      sha256File(path.join(WORK, "q5_sec_seed_ctrl.json"));

    // Q6: Latency tails & resource counters (--repeat 25)
    const tailsRes = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, ["--seed", seedProdV1, "--repeat", "25"]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q6_latency_tails.json"), tailsRes.stdout, "utf8");
    const tails = parseJsonLine(tailsRes.stdout, "q6_latency_tails");
    summary.checks.q6_rc = tailsRes.status;
    summary.checks.q6_samples = tails.latency_us?.samples || 0;
    summary.checks.q6_has_p95_p99 =
      typeof tails.latency_us?.p95 === "number" && typeof tails.latency_us?.p99 === "number";
    summary.checks.q6_has_witness_bytes =
      typeof tails.counters?.witness_bytes === "number" && tails.counters.witness_bytes > 0;
    summary.metrics = {
      latency_samples: tails.latency_us?.samples ?? 0,
      min_us: tails.latency_us?.min ?? 0,
      p50_us: tails.latency_us?.p50 ?? 0,
      p95_us: tails.latency_us?.p95 ?? 0,
      p99_us: tails.latency_us?.p99 ?? 0,
      max_us: tails.latency_us?.max ?? 0,
      total_authorized_edges: tails.counters?.total_authorized_edges ?? 0,
      visited_edges: tails.counters?.visited_edges ?? 0,
      estimated_memory_bytes: tails.counters?.estimated_memory_bytes ?? 0,
      witness_bytes: tails.counters?.witness_bytes ?? 0,
      output_bytes: tails.counters?.output_bytes ?? 0,
    };

    // Stop live `fg serve-http` cleanly before mutating producer with force-push
    summary.checks.serve_http_clean_exit = await stopServer();

    // Q7: Real `ForcePushDetected` invalidation (non-fast-forward `fg import --map ... --force`)
    const cp2Path = path.join(WORK, "cp2.bundle");
    const pause2Res = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, [
        "--seed", seedProdV2,
        "--max-edges-per-step", "1",
        "--checkpoint-out", cp2Path,
      ]),
      { allowFail: true }
    );
    const pause2Json = parseJsonLine(pause2Res.stdout, "q7_pause2");
    assert.equal(pause2Res.status, 0);
    assert.equal(pause2Json.status, "paused");

    runFg([
      "import", prodRoot, TENANT, REPO_PROD, OWNER, "force-push-prod",
      path.join(rewindSrc, ".git"),
      "--map", "refs/heads/main", "refs/heads/main", prodV2,
      "--force",
    ]);

    const fpRes = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, ["--checkpoint-in", cp2Path]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q7_force_push.json"), fpRes.stdout, "utf8");
    const fpJson = parseJsonLine(fpRes.stdout, "q7_force_push");
    summary.checks.q7_rc = fpRes.status;
    summary.checks.q7_kind = fpJson.invalidation?.kind || "";
    summary.checks.q7_repo = fpJson.invalidation?.repository_id || "";

    // Q8: Real `MembershipChanged` invalidation (`fg org add-member` adding PEER)
    runFg([
      "org", "add-member", idRoot, TENANT, ID_REPO,
      "--trusted-local", "--principal", OWNER,
      "--idempotency-key", "org-1-add-peer",
      "--number", "1", "--expected-version", "2",
      "--member", PEER, "--role", "member",
    ]);

    const memRes = runFg(
      orgImpactArgs(idRoot, fullRepoFlags, ["--checkpoint-in", cp2Path]),
      { allowFail: true }
    );
    fs.writeFileSync(path.join(WORK, "q8_membership.json"), memRes.stdout, "utf8");
    const memJson = parseJsonLine(memRes.stdout, "q8_membership");
    summary.checks.q8_rc = memRes.status;
    summary.checks.q8_kind = memJson.invalidation?.kind || "";

    fs.writeFileSync(SUMMARY_JSON, JSON.stringify(summary, null, 2) + "\n", "utf8");
  } finally {
    await stopServer().catch(() => {});
  }
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
JS
DRIVER_RC=$?
set -e

fge_phase assert

fge_assert_exit FG-9ZBB-E2E-003 0 "$DRIVER_RC" 'live fg org-impact & serve-http scenario completed cleanly'
if [[ "$DRIVER_RC" -ne 0 ]]; then
  cat "$DRIVER_LOG" >&2 || true
  fge_die "org-impact live fg driver failed (exit=$DRIVER_RC)"
fi

get_field() {
  node -e '
    const fs = require("node:fs");
    const data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    let cur = data;
    for (const part of process.argv[2].split(".")) {
      cur = cur == null ? undefined : cur[part];
    }
    process.stdout.write(cur === undefined ? "" : String(cur));
  ' "$SUMMARY_JSON" "$1"
}

fge_assert_eq FG-9ZBB-E2E-004 200 "$(get_field checks.http_pre_prod)" 'live fg serve-http serves producer (SHA-1) to analyst before revocation'
fge_assert_eq FG-9ZBB-E2E-005 200 "$(get_field checks.http_pre_secret)" 'live fg serve-http serves private secret-consumer to analyst before revocation'
fge_assert_eq FG-9ZBB-E2E-006 200 "$(get_field checks.http_pre_new)" 'live fg serve-http serves consumer-new (SHA-256) to analyst'

fge_assert_eq FG-9ZBB-E2E-007 0 "$(get_field checks.q1_rc)" 'pre-revocation fg graph org-impact v2 query succeeds'
fge_assert_eq FG-9ZBB-E2E-008 advisory_only "$(get_field checks.q1_fence)" 'report carries advisory_only authority fence'
fge_assert_eq FG-9ZBB-E2E-009 5 "$(get_field checks.q1_bound_count)" 'binds all 5 authorized repositories from live fg storage'
fge_assert_eq FG-9ZBB-E2E-010 true "$(get_field checks.q1_all_retained)" 'all 5 repositories carry real retained FG-031 GRAPH-001 generations'
fge_assert_eq FG-9ZBB-E2E-011 true "$(get_field checks.q1_real_incarnations)" 'bound repository_incarnation_ids match fg doctor exactly'
fge_assert_eq FG-9ZBB-E2E-012 true "$(get_field checks.q1_mixed_hash_domains)" 'binds SHA-1 producer and SHA-256 consumer-new in one pinned org snapshot'
fge_assert_eq FG-9ZBB-E2E-013 true "$(get_field checks.q1_has_modern)" 'authorized v2 query exposes consumer-new path'
fge_assert_eq FG-9ZBB-E2E-014 true "$(get_field checks.q1_has_classified)" 'authorized v2 query exposes secret-consumer before revocation'
fge_assert_eq FG-9ZBB-E2E-015 true "$(get_field checks.q1_paths_exclude_unrel)" 'unrelated repository never appears in producer v2 impact paths'

fge_assert_eq FG-9ZBB-E2E-016 0 "$(get_field checks.q2_rc)" 'producer v1 query succeeds across FG-060 superseded release assets'
fge_assert_eq FG-9ZBB-E2E-017 true "$(get_field checks.q2_has_legacy)" 'consumer-old pinned on replaced libcore.pkg v1 is exposed'
fge_assert_eq FG-9ZBB-E2E-018 true "$(get_field checks.q2_flags_superseded_v2)" 'superseded v1 artifact explicitly cites v2 replacement sha256'
fge_assert_eq FG-9ZBB-E2E-019 true "$(get_field checks.q2_paths_exclude_unrel)" 'unrelated repository never appears in producer v1 impact paths'

fge_assert_eq FG-9ZBB-E2E-020 0 "$(get_field checks.q3_pause_rc)" 'bounded 1-edge step exits 0 with persisted checkpoint bundle'
fge_assert_eq FG-9ZBB-E2E-021 paused "$(get_field checks.q3_pause_status)" 'bounded 1-edge step reports status=paused'
fge_assert_eq FG-9ZBB-E2E-022 0 "$(get_field checks.q3_resume_rc)" 'cross-process checkpoint resume completes cleanly'
fge_assert_eq FG-9ZBB-E2E-023 true "$(get_field checks.q3_resume_sha_match)" 'interrupted (1->2 steps) and cross-process resumed report, witness, and counters are identical to uninterrupted run'

fge_assert_eq FG-9ZBB-E2E-024 3 "$(get_field checks.q4_rc)" 'deleting producer .fggraph1 invalidates checkpoint fail-closed'
fge_assert_eq FG-9ZBB-E2E-025 retained_generation_lost "$(get_field checks.q4_kind)" 'missing GRAPH-001 index reports retained_generation_lost'
fge_assert_eq FG-9ZBB-E2E-026 93939393939393939393939393939393 "$(get_field checks.q4_repo)" 'retained_generation_lost names producer repository'

fge_assert_eq FG-9ZBB-E2E-027 401 "$(get_field checks.http_post_secret)" 'live fg serve-http immediately rejects analyst on secret-consumer (401) after canonical revocation'
fge_assert_eq FG-9ZBB-E2E-028 true "$(get_field checks.http_post_secret_matches_absent)" 'revoked secret-consumer Smart HTTP denial matches absent-route status and body'
fge_assert_eq FG-9ZBB-E2E-029 200 "$(get_field checks.http_post_prod)" 'live fg serve-http continues serving producer (200) after secret-consumer revocation'
fge_assert_eq FG-9ZBB-E2E-030 3 "$(get_field checks.q5_revoke_cp_rc)" 'resuming pre-revocation checkpoint fails closed after canonical revocation'
fge_assert_eq FG-9ZBB-E2E-031 policy_snapshot_changed "$(get_field checks.q5_revoke_cp_kind)" 'revoked checkpoint reports policy_snapshot_changed (zero cached answers)'

fge_assert_eq FG-9ZBB-E2E-032 0 "$(get_field checks.q5_post_full_rc)" 'fresh post-revocation query on full org succeeds'
fge_assert_eq FG-9ZBB-E2E-033 0 "$(get_field checks.q5_post_ctrl_rc)" 'fresh query on clean-room control org succeeds'
fge_assert_eq FG-9ZBB-E2E-034 true "$(get_field checks.q5_post_zero_secret_leak)" 'post-revocation output contains zero secret-consumer identifiers or package names'
fge_assert_eq FG-9ZBB-E2E-035 true "$(get_field checks.q5_post_sha_match)" 'post-revocation full org stdout JSON is raw SHA-256 byte-identical to clean-room control org'

fge_assert_eq FG-9ZBB-E2E-036 0 "$(get_field checks.q5_sec_seed_full_rc)" 'direct post-revocation query for secret-consumer commit returns typed non-disclosable outcome'
fge_assert_eq FG-9ZBB-E2E-037 0 "$(get_field checks.q5_sec_seed_ctrl_rc)" 'direct query for absent commit in clean-room control org returns typed non-disclosable outcome'
fge_assert_eq FG-9ZBB-E2E-038 true "$(get_field checks.q5_sec_seed_not_disclosable)" 'denied seed reports seed_not_disclosable=true and visited_edges=0'
fge_assert_eq FG-9ZBB-E2E-039 true "$(get_field checks.q5_sec_seed_sha_match)" 'denial of unauthorized seed is raw SHA-256 byte-identical to absent seed in clean-room control org'

fge_assert_eq FG-9ZBB-E2E-040 0 "$(get_field checks.q6_rc)" 'repeated latency tail query (--repeat 25) succeeds'
fge_assert_eq FG-9ZBB-E2E-041 25 "$(get_field checks.q6_samples)" 'latency summary reports all 25 samples'
fge_assert_eq FG-9ZBB-E2E-042 true "$(get_field checks.q6_has_p95_p99)" 'latency summary reports p95/p99 microseconds'
fge_assert_eq FG-9ZBB-E2E-043 true "$(get_field checks.q6_has_witness_bytes)" 'resource counters report positive witness_bytes'
fge_assert_eq FG-9ZBB-E2E-044 0 "$(get_field checks.serve_http_clean_exit)" 'live fg serve-http drains and exits 0 via stop-file'

fge_assert_eq FG-9ZBB-E2E-045 3 "$(get_field checks.q7_rc)" 'real non-fast-forward fg import --force invalidates checkpoint fail-closed'
fge_assert_eq FG-9ZBB-E2E-046 force_push_detected "$(get_field checks.q7_kind)" 'force-push invalidation reports force_push_detected'
fge_assert_eq FG-9ZBB-E2E-047 93939393939393939393939393939393 "$(get_field checks.q7_repo)" 'force_push_detected names producer repository'

fge_assert_eq FG-9ZBB-E2E-048 3 "$(get_field checks.q8_rc)" 'real fg org add-member invalidates checkpoint fail-closed'
fge_assert_eq FG-9ZBB-E2E-049 membership_changed "$(get_field checks.q8_kind)" 'org membership mutation reports membership_changed'

METRICS_LINE="latency_samples=$(get_field metrics.latency_samples) min_us=$(get_field metrics.min_us) p50_us=$(get_field metrics.p50_us) p95_us=$(get_field metrics.p95_us) p99_us=$(get_field metrics.p99_us) max_us=$(get_field metrics.max_us) total_authorized_edges=$(get_field metrics.total_authorized_edges) visited_edges=$(get_field metrics.visited_edges) estimated_memory_bytes=$(get_field metrics.estimated_memory_bytes) witness_bytes=$(get_field metrics.witness_bytes) output_bytes=$(get_field metrics.output_bytes)"
fge_context query_metrics "$METRICS_LINE"

for artifact in "$WORK"/*.json; do
  [[ ! -f "$artifact" ]] || fge_artifact "$artifact" org_impact_output
done

fge_phase teardown
fge_note FG-9ZBB-E2E-050 "Verified live fg serve-http + fg graph org-impact across SHA-1/SHA-256 repos with pinned ${ORACLE_PIN}: ${METRICS_LINE}"
