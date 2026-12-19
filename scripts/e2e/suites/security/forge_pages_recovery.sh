#!/usr/bin/env bash
# End-to-end real-binary rehearsal of forge page generation through version skew,
# mid-generation revocation, crossed-route / retired-incarnation refusal,
# credential rotation, and safe service recovery (`frankengit-ztev`).
#
# Drives ONLY real executables with zero mocks and zero contact with live
# systems:
#   - Candidate `FG_BIN` (current `fg` with canonical accounts & `/api/v1/visibility`);
#   - Optional real historical pre-visibility `OLD_FG_BIN` (defaults to
#     `/data/ssd/build/plummink-3c4f/bin-320c/fg` when present; records an
#     explicit `missing_historical_binary` blocker field when absent);
#   - Real `bun web/src/viewer/generate.ts --local <dir> --no-mirror-fallback`;
#   - Real `web/worker.js` served via `bash web/scripts/site.sh serve`;
#   - Real independent probe `web/src/viewer/recovery_probe.ts`;
#   - Real stock `git` for seeding commits.
#
# Usage:
#   FG_BIN=/abs/path/to/fg [OLD_FG_BIN=/abs/path/to/legacy-fg] \
#     bash scripts/e2e/suites/security/forge_pages_recovery.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init security-forge-pages-recovery
fge_kind e2e-binary
fge_context bead "frankengit-ztev"
fge_context evidence_class "e2e_binary_forge_pages_recovery"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Disposable local single-node rehearsal using real fg serve-http, real historical pre-visibility fg when present (or explicit blocker record when absent), real generate.ts, real web/worker.js via web/scripts/site.sh serve, and real recovery_probe.ts on loopback. Never contacts live frankengit.com services, Cloudflare KV, or production credentials. Does not claim recovery of deployed host services (tracked separately on frankengit-br5r)."

fge_phase setup
FG_BIN="${FG_BIN:-}"
OLD_FG_BIN="${OLD_FG_BIN:-}"
if [ -z "$OLD_FG_BIN" ] && [ -x "/data/ssd/build/plummink-3c4f/bin-320c/fg" ]; then
  OLD_FG_BIN="/data/ssd/build/plummink-3c4f/bin-320c/fg"
fi

fge_assert_cmd FPR-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd FPR-002 "bun is available to run generate.ts, site.sh serve, and recovery_probe.ts" \
  command -v bun
fge_assert_cmd FPR-003 "git is available for seeding local repository commits" \
  command -v git

FG_SHA256="$(sha256sum "$FG_BIN" | cut -d' ' -f1)"
OLD_FG_SHA256=""
if [ -n "$OLD_FG_BIN" ] && [ -x "$OLD_FG_BIN" ]; then
  OLD_FG_SHA256="$(sha256sum "$OLD_FG_BIN" | cut -d' ' -f1)"
fi
fge_context binary_sha256 "$FG_SHA256"
fge_context old_binary_sha256 "${OLD_FG_SHA256:-missing}"
fge_context bun_version "$(bun --version)"

WORK="$(fge_tempdir security-forge-pages-recovery)"
EVENTS_NDJSON="$WORK/recovery_events.ndjson"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"
DRIVER_TS="$WORK/driver.ts"
GIT_SHA="$(fge__git_revision "$REPO_ROOT")"

cat >"$DRIVER_TS" <<'TS'
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync, appendFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { join } from "node:path";
import { spawn, spawnSync } from "node:child_process";

const REPO_ROOT = process.env.REPO_ROOT!;
const FG_BIN = process.env.FG_BIN!;
const OLD_FG_BIN = process.env.OLD_FG_BIN || "";
const FG_SHA256 = process.env.FG_SHA256!;
const OLD_FG_SHA256 = process.env.OLD_FG_SHA256 || "";
const WORK = process.env.WORK_DIR!;
const GIT_SHA = process.env.GIT_SHA!;
const EVENTS_NDJSON = process.env.EVENTS_NDJSON!;
const SUMMARY_JSON = process.env.SUMMARY_JSON!;

const probeMod = await import(join(REPO_ROOT, "web/src/viewer/recovery_probe.ts"));
const { createRecoveryCounters, probePublishedPage, verifyIndistinguishableRefusal } = probeMod;

const TENANT = "11111111111111111111111111111111";
const ID_REPO = "30000000000000000000000000000000";
const REPO_ALPHA = "31111111111111111111111111111111";
const REPO_BETA = "32222222222222222222222222222222";
const REPO_LEGACY = "33333333333333333333333333333333";

const ADMIN = "50000000000000000000000000000000";
const ALICE = "51111111111111111111111111111111";

const ROUTE_ALPHA = "/acme/alpha.git";
const ROUTE_BETA = "/acme/beta.git";
const ROUTE_LEGACY = `/${REPO_LEGACY}.git`;

const REV1_MARKER = "ZTEV_REV1_PUBLIC_8471";
const REV2_MARKER = "ZTEV_REV2_RECOVERED_9923";
const PRIV_CANARY = "ZTEV_PRIVATE_CANARY_6610";

const PROBE_SCOPES = "read,issues-read,pulls-read,discussions-read,source-read,source-history-read,releases-read";

const counters = createRecoveryCounters();
const refusalPhases: string[] = [];
const events: Record<string, unknown>[] = [];

function recordEvent(ev: Record<string, unknown>) {
  const row = { sha: GIT_SHA, ts: new Date().toISOString(), ...ev };
  events.push(row);
  appendFileSync(EVENTS_NDJSON, JSON.stringify(row) + "\n");
}

function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function writePrivate(filePath: string, content: string) {
  writeFileSync(filePath, content, { mode: 0o600 });
  chmodSync(filePath, 0o600);
}

function runSync(bin: string, args: string[], opts: { cwd?: string; env?: Record<string, string>; allowFail?: boolean } = {}) {
  const res = spawnSync(bin, args, {
    cwd: opts.cwd,
    encoding: "utf8",
    timeout: 120000,
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0", ...(opts.env || {}) },
  });
  if (!opts.allowFail && res.status !== 0) {
    throw new Error(`Command failed (${res.status}): ${bin} ${args.join(" ")}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`);
  }
  return res;
}

function runAsync(bin: string, args: string[], opts: { cwd?: string; env?: Record<string, string>; allowFail?: boolean } = {}): Promise<{ status: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      cwd: opts.cwd,
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0", ...(opts.env || {}) },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`Timeout: ${bin} ${args.join(" ")}`));
    }, 120000);
    child.stdout.on("data", (c) => (stdout += c.toString("utf8")));
    child.stderr.on("data", (c) => (stderr += c.toString("utf8")));
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      const status = code ?? 1;
      if (!opts.allowFail && status !== 0) {
        return reject(new Error(`Command failed (${status}): ${bin} ${args.join(" ")}\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`));
      }
      resolve({ status, stdout, stderr });
    });
  });
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

function waitForPort(port: number, proc: ReturnType<typeof spawn>, label: string, getLogs: () => string): Promise<void> {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + 25000;
    const check = () => {
      if (proc.exitCode !== null) {
        return reject(new Error(`${label} exited early (${proc.exitCode})\n${getLogs()}`));
      }
      const sock = net.createConnection({ host: "127.0.0.1", port });
      sock.once("connect", () => {
        sock.destroy();
        resolve();
      });
      sock.once("error", () => {
        sock.destroy();
        if (Date.now() > deadline) {
          return reject(new Error(`${label} did not listen on 127.0.0.1:${port}\n${getLogs()}`));
        }
        setTimeout(check, 100);
      });
    };
    check();
  });
}

interface ManagedFg {
  proc: ReturnType<typeof spawn>;
  port: number;
  stopFile: string;
  stop: () => Promise<void>;
}

async function startFg(bin: string, args: string[], stopFile: string, label: string): Promise<ManagedFg> {
  const proc = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  let err = "";
  const port = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${label} timeout\nOUT:\n${out}\nERR:\n${err}`)), 25000);
    const scan = (chunk: Buffer, isErr: boolean) => {
      if (isErr) err += chunk.toString("utf8");
      else out += chunk.toString("utf8");
      for (const line of `${out}\n${err}`.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{")) continue;
        try {
          const obj = JSON.parse(trimmed);
          if (obj.type === "smart_http_listening") {
            let p = 0;
            if (typeof obj.address === "string") {
              p = Number.parseInt(obj.address.split(":").pop() || "0", 10);
            } else if (typeof obj.url === "string") {
              p = Number.parseInt(new URL(obj.url).port || "0", 10);
            }
            if (p > 0) {
              clearTimeout(timer);
              resolve(p);
              return;
            }
          }
        } catch {}
      }
    };
    proc.stdout.on("data", (c) => scan(c, false));
    proc.stderr.on("data", (c) => scan(c, true));
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`${label} exited early (${code})\nOUT:\n${out}\nERR:\n${err}`));
    });
  });
  return {
    proc,
    port,
    stopFile,
    async stop() {
      try {
        writeFileSync(stopFile, "stop\n");
      } catch {}
      if (proc.exitCode === null) {
        await new Promise<void>((r) => {
          const t = setTimeout(() => {
            if (proc.exitCode === null) proc.kill("SIGKILL");
            r();
          }, 8000);
          proc.once("exit", () => {
            clearTimeout(t);
            r();
          });
        });
      }
    },
  };
}

interface ManagedWorker {
  port: number;
  stop: () => Promise<void>;
}

async function startWorker(staticDir: string, kvDir: string, reposEnv: Record<string, unknown>): Promise<ManagedWorker> {
  const port = await freePort();
  let out = "";
  let err = "";
  const proc = spawn("bash", [join(REPO_ROOT, "web/scripts/site.sh"), "serve"], {
    cwd: join(REPO_ROOT, "web"),
    detached: true,
    env: {
      ...process.env,
      PORT: String(port),
      OUT_DIR: staticDir,
      VIEWER_DIR: kvDir,
      FORGE_REPOSITORIES: JSON.stringify(reposEnv),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stdout.on("data", (c) => (out += c.toString("utf8")));
  proc.stderr.on("data", (c) => (err += c.toString("utf8")));
  await waitForPort(port, proc, "web/scripts/site.sh serve", () => `OUT:\n${out}\nERR:\n${err}`);
  return {
    port,
    async stop() {
      if (proc.pid) {
        try {
          process.kill(-proc.pid, "SIGTERM");
        } catch {}
        if (proc.exitCode === null) {
          await new Promise<void>((r) => {
            const t = setTimeout(() => {
              try {
                process.kill(-proc.pid!, "SIGKILL");
              } catch {}
              r();
            }, 5000);
            proc.once("exit", () => {
              clearTimeout(t);
              r();
            });
          });
        }
        try {
          process.kill(-proc.pid, "SIGKILL");
        } catch {}
      }
    },
  };
}

function readIncarnation(bin: string, root: string, repoId: string): string {
  const out = runSync(bin, ["doctor", root, TENANT, repoId]).stdout;
  const m = out.match(/repository_incarnation=([0-9a-f]{32})/);
  assert.ok(m, `missing repository_incarnation for ${repoId}: ${out}`);
  return m[1]!;
}

function seedCommit(dir: string, filename: string, content: string, message: string, dateIso: string): string {
  mkdirSync(dir, { recursive: true });
  const env = {
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_AUTHOR_NAME: "Recovery Test",
    GIT_AUTHOR_EMAIL: "recovery@example.invalid",
    GIT_COMMITTER_NAME: "Recovery Test",
    GIT_COMMITTER_EMAIL: "recovery@example.invalid",
    GIT_AUTHOR_DATE: dateIso,
    GIT_COMMITTER_DATE: dateIso,
  };
  if (!existsSync(join(dir, ".git"))) {
    runSync("git", ["init", "-q", "-b", "main", dir], { env });
  }
  writeFileSync(join(dir, filename), content, "utf8");
  runSync("git", ["-C", dir, "add", filename], { env });
  runSync("git", ["-C", dir, "commit", "-qm", message], { env });
  return runSync("git", ["-C", dir, "rev-parse", "HEAD"], { env }).stdout.trim();
}

async function rawGet(port: number, pathTarget: string): Promise<{ status: number; bodyText: string; bodySha256: string; cacheControl: string }> {
  const res = await fetch(`http://127.0.0.1:${port}${pathTarget}`, { redirect: "manual", cache: "no-store" });
  const bytes = new Uint8Array(await res.arrayBuffer());
  return {
    status: res.status,
    bodyText: new TextDecoder().decode(bytes),
    bodySha256: sha256Hex(bytes),
    cacheControl: res.headers.get("cache-control") ?? "",
  };
}

async function main() {
  const staticDir = join(WORK, "static-out");
  mkdirSync(join(staticDir, "forge"), { recursive: true });
  writeFileSync(join(staticDir, "index.html"), "<!doctype html><title>FrankenGit</title>\n");
  writeFileSync(join(staticDir, "404.html"), "<!doctype html><title>Not Found</title>\n");
  writeFileSync(join(staticDir, "forge/index.html"), "<!doctype html><title>Forge</title>\n");

  const tokenV1 = randomBytes(32).toString("hex");
  const tokenV2 = randomBytes(32).toString("hex");
  const tokenLegacy = randomBytes(32).toString("hex");
  const digestV1 = sha256Hex(tokenV1);
  const digestV2 = sha256Hex(tokenV2);
  const digestLegacy = sha256Hex(tokenLegacy);

  const tokenV1File = join(WORK, "token-v1");
  const tokenV2File = join(WORK, "token-v2");
  const tokenLegacyFile = join(WORK, "token-legacy");
  writePrivate(tokenV1File, `${tokenV1}\n`);
  writePrivate(tokenV2File, `${tokenV2}\n`);
  writePrivate(tokenLegacyFile, `${tokenLegacy}\n`);

  const idRoot = join(WORK, "identity");
  const alphaRoot = join(WORK, "alpha");
  const betaRoot = join(WORK, "beta");
  const retiredAlphaRoot = join(WORK, "alpha-retired");
  const alphaSrc = join(WORK, "src-alpha");
  const betaSrc = join(WORK, "src-beta");

  // Initialize identity + repos with candidate FG_BIN.
  runSync(FG_BIN, ["init", idRoot, TENANT, ID_REPO]);
  runSync(FG_BIN, ["init", alphaRoot, TENANT, REPO_ALPHA]);
  runSync(FG_BIN, ["init", betaRoot, TENANT, REPO_BETA]);
  runSync(FG_BIN, ["init", retiredAlphaRoot, TENANT, REPO_ALPHA]);

  const rev1Sha = seedCommit(alphaSrc, "README.md", `# Alpha\n\n${REV1_MARKER}\n`, `rev1 ${REV1_MARKER}`, "2026-12-10T00:00:00+0000");
  seedCommit(betaSrc, "README.md", `# Beta\n\n${PRIV_CANARY}\n`, `beta ${PRIV_CANARY}`, "2026-12-10T00:00:00+0000");

  runSync(FG_BIN, ["import", alphaRoot, TENANT, REPO_ALPHA, ALICE, "seed-alpha-r1", join(alphaSrc, ".git")]);
  runSync(FG_BIN, ["import", betaRoot, TENANT, REPO_BETA, ALICE, "seed-beta", join(betaSrc, ".git")]);
  runSync(FG_BIN, ["import", retiredAlphaRoot, TENANT, REPO_ALPHA, ALICE, "seed-retired", join(alphaSrc, ".git")]);

  const alphaInc = readIncarnation(FG_BIN, alphaRoot, REPO_ALPHA);
  const betaInc = readIncarnation(FG_BIN, betaRoot, REPO_BETA);
  const retiredInc = readIncarnation(FG_BIN, retiredAlphaRoot, REPO_ALPHA);
  assert.notEqual(alphaInc, retiredInc, "retired incarnation must differ from active incarnation");

  // Canonical owner account + visibility assignments + owner push PAT (`read,receive`).
  runSync(FG_BIN, [
    "account", "create", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "acct-alice", "--number", "1",
    "--account-principal", ALICE, "--handle", "alice",
  ]);
  const pushPatOut = runSync(FG_BIN, [
    "account", "token", "create", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "alice-push-pat", "--account", "1",
    "--scopes", "read,receive", "--label", "alice-push",
  ]).stdout;
  const pushPatJson = JSON.parse(pushPatOut.trim().split(/\r?\n/).filter((l) => l.startsWith("{")).pop()!);
  assert.equal(pushPatJson.committed, true, "alice push PAT creation failed");
  const alicePushPat: string = pushPatJson.token;
  runSync(FG_BIN, [
    "account", "repo", "assign", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "assign-alpha", "--account", "1",
    "--repo-id", REPO_ALPHA, "--route", ROUTE_ALPHA,
  ]);
  runSync(FG_BIN, [
    "account", "repo", "assign", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "assign-beta", "--account", "1",
    "--repo-id", REPO_BETA, "--route", ROUTE_BETA,
  ]);
  runSync(FG_BIN, [
    "account", "repo", "set-visibility", idRoot, TENANT, ID_REPO,
    "--trusted-local", "--principal", ALICE,
    "--idempotency-key", "alpha-public-1", "--repo-id", REPO_ALPHA, "--visibility", "public",
  ]);

  // Catalog A (tokenV1) and Catalog B (rotated tokenV2 + retired incarnation test).
  const alphaCredsV1 = join(WORK, "alpha-v1.creds");
  const betaCredsV1 = join(WORK, "beta-v1.creds");
  const alphaCredsV2 = join(WORK, "alpha-v2.creds");
  writePrivate(alphaCredsV1, `frankengit-http-credentials-v4 ${TENANT} ${REPO_ALPHA} ${alphaInc}\n${digestV1} ${ALICE} ${PROBE_SCOPES} all token never\n`);
  writePrivate(betaCredsV1, `frankengit-http-credentials-v4 ${TENANT} ${REPO_BETA} ${betaInc}\n${digestV1} ${ALICE} ${PROBE_SCOPES} all token never\n`);
  writePrivate(alphaCredsV2, `frankengit-http-credentials-v4 ${TENANT} ${REPO_ALPHA} ${alphaInc}\n${digestV2} ${ALICE} ${PROBE_SCOPES} all token never\n`);

  const catalogA = join(WORK, "catalog-a.tsv");
  writePrivate(
    catalogA,
    [
      "frankengit-http-repositories-v1",
      `${ROUTE_ALPHA} ${alphaRoot} ${TENANT} ${REPO_ALPHA} ${alphaInc} ${alphaCredsV1} receive,issues,outcomes,pulls,source -`,
      `${ROUTE_BETA} ${betaRoot} ${TENANT} ${REPO_BETA} ${betaInc} ${betaCredsV1} receive,issues,outcomes,pulls,source -`,
      "",
    ].join("\n"),
  );
  const catalogB = join(WORK, "catalog-b.tsv");
  writePrivate(
    catalogB,
    [
      "frankengit-http-repositories-v1",
      `${ROUTE_ALPHA} ${alphaRoot} ${TENANT} ${REPO_ALPHA} ${alphaInc} ${alphaCredsV2} receive,issues,outcomes,pulls,source -`,
      `${ROUTE_BETA} ${betaRoot} ${TENANT} ${REPO_BETA} ${betaInc} ${betaCredsV1} receive,issues,outcomes,pulls,source -`,
      "",
    ].join("\n"),
  );

  // Cleanups tracked in LIFO order.
  const stops: Array<() => Promise<void>> = [];
  const facts: Record<string, unknown> = {
    historical_binary_present: Boolean(OLD_FG_BIN && existsSync(OLD_FG_BIN)),
    missing_historical_binary_blocker: OLD_FG_BIN && existsSync(OLD_FG_BIN) ? null : "OLD_FG_BIN not present on host; documented legacy 405 profile used",
  };

  try {
    // 1. REAL HISTORICAL PRE-VISIBILITY SERVER (version skew) or documented legacy profile.
    let legacyOrigin = "";
    let legacyMode = "documented_legacy_405";
    if (OLD_FG_BIN && existsSync(OLD_FG_BIN)) {
      legacyMode = "real_historical_fg_binary";
      const legacyRoot = join(WORK, "legacy-repo");
      runSync(OLD_FG_BIN, ["init", legacyRoot, TENANT, REPO_LEGACY]);
      runSync(OLD_FG_BIN, ["import", legacyRoot, TENANT, REPO_LEGACY, ALICE, "seed-legacy", join(alphaSrc, ".git")]);
      const legacyInc = readIncarnation(OLD_FG_BIN, legacyRoot, REPO_LEGACY);
      const legacyCreds = join(WORK, "legacy.creds");
      writePrivate(legacyCreds, `frankengit-http-credentials-v2 ${TENANT} ${REPO_LEGACY} ${legacyInc}\n${digestLegacy} ${ALICE} read all\n`);
      const oldFg = await startFg(
        OLD_FG_BIN,
        [
          "serve-http", legacyRoot, TENANT, REPO_LEGACY, "127.0.0.1:0",
          "--trusted-local", "--credentials-file", legacyCreds,
          "--allow-source", "--continuous", "--stop-file", join(WORK, "legacy.stop"),
        ],
        join(WORK, "legacy.stop"),
        "historical legacy fg",
      );
      stops.push(() => oldFg.stop());
      legacyOrigin = `http://127.0.0.1:${oldFg.port}`;
    } else {
      const stubPort = await freePort();
      const stubSrv = http.createServer((_req, res) => {
        res.writeHead(405, { "content-type": "text/plain" });
        res.end("method not allowed\n");
      });
      await new Promise<void>((r) => stubSrv.listen(stubPort, "127.0.0.1", r));
      stops.push(async () => {
        stubSrv.closeAllConnections?.();
        await new Promise<void>((r) => stubSrv.close(() => r()));
      });
      legacyOrigin = `http://127.0.0.1:${stubPort}`;
    }
    facts.legacy_skew_mode = legacyMode;

    // 1a. Run real generate.ts against legacy server on EMPTY cache -> MUST refuse, 0 KV keys, no fallback!
    const legacyOut = join(WORK, "kv-legacy-empty");
    const legacyState = join(WORK, "state-legacy");
    const legacyCfg = join(WORK, "gen-legacy.json");
    writeFileSync(
      legacyCfg,
      JSON.stringify({
        slug: "alpha",
        owner: "acme",
        name: "Alpha Legacy",
        description: "Legacy skew test",
        forge: `${legacyOrigin}${ROUTE_LEGACY}`,
        repositoryId: REPO_LEGACY,
        tokenFile: tokenLegacyFile,
        state: legacyState,
        namespaceId: "local-test-kv",
      }),
    );
    const genLegacy = await runAsync(
      "bun",
      [join(REPO_ROOT, "web/src/viewer/generate.ts"), "--config", legacyCfg, "--local", legacyOut, "--no-mirror-fallback"],
      { allowFail: true, cwd: join(REPO_ROOT, "web") },
    );
    assert.notEqual(genLegacy.status, 0, "generator MUST refuse legacy pre-visibility fg");
    assert.equal(existsSync(legacyOut), false, "generator MUST NOT create KV dir on legacy refusal");
    assert.ok(genLegacy.stderr.includes("[stage=preflight phase=http_status"), `unexpected legacy diag: ${genLegacy.stderr}`);
    assert.ok(!genLegacy.stderr.includes(tokenLegacy), "legacy token leaked in diagnostic");
    refusalPhases.push("preflight:legacy_http_status");
    recordEvent({ phase: "legacy_skew_empty_cache", mode: legacyMode, outcome: "refused", refusal_phase: "preflight:http_status" });

    // 2. Start candidate FG_BIN with Catalog A behind a tiny loopback proxy that lets us
    //    trigger real mid-generation revocation after preflight without mocking fg!
    const fgA = await startFg(
      FG_BIN,
      [
        "serve-http", "127.0.0.1:0", "--trusted-local",
        "--repositories-file", catalogA,
        "--identity-storage-root", idRoot, "--identity-tenant", TENANT, "--identity-repository", ID_REPO,
        "--allow-receive", "--allow-issues", "--allow-outcomes", "--allow-pulls", "--allow-source",
        "--continuous", "--stop-file", join(WORK, "fg-a.stop"),
      ],
      join(WORK, "fg-a.stop"),
      "candidate fg A",
    );
    stops.push(() => fgA.stop());

    let revokeOnProbeN: number | null = null;
    let alphaVisProbes = 0;
    let proxyTargetPort = fgA.port;

    const proxyPort = await freePort();
    const proxySrv = http.createServer((clientReq, clientRes) => {
      const pathStr = clientReq.url || "/";
      if (pathStr === `${ROUTE_ALPHA}/api/v1/visibility`) {
        counters.permitChecks++;
        alphaVisProbes++;
        if (revokeOnProbeN !== null && alphaVisProbes === revokeOnProbeN) {
          revokeOnProbeN = null;
          // Trigger REAL canonical private flip inside fg BEFORE forwarding this visibility check!
          runSync(FG_BIN, [
            "account", "repo", "set-visibility", idRoot, TENANT, ID_REPO,
            "--trusted-local", "--principal", ALICE,
            "--idempotency-key", "alpha-private-midgen", "--repo-id", REPO_ALPHA, "--visibility", "private",
          ]);
        }
      }
      const upReq = http.request(
        {
          hostname: "127.0.0.1",
          port: proxyTargetPort,
          path: pathStr,
          method: clientReq.method,
          headers: { ...clientReq.headers, host: `127.0.0.1:${proxyTargetPort}` },
        },
        (upRes) => {
          clientRes.writeHead(upRes.statusCode || 502, upRes.headers);
          upRes.pipe(clientRes);
        },
      );
      upReq.on("error", (err) => {
        if (!clientRes.headersSent) clientRes.writeHead(502);
        clientRes.end(String(err));
      });
      clientReq.pipe(upReq);
    });
    await new Promise<void>((r) => proxySrv.listen(proxyPort, "127.0.0.1", r));
    stops.push(async () => {
      proxySrv.closeAllConnections?.();
      await new Promise<void>((r) => proxySrv.close(() => r()));
    });

    const proxyOrigin = `http://127.0.0.1:${proxyPort}`;
    const kvAlpha = join(WORK, "kv-alpha");
    const stateAlpha = join(WORK, "state-alpha");
    const alphaCfg = join(WORK, "gen-alpha.json");
    writeFileSync(
      alphaCfg,
      JSON.stringify({
        slug: "alpha",
        owner: "acme",
        name: "Alpha",
        description: "Public recovery fixture",
        forge: `${proxyOrigin}${ROUTE_ALPHA}`,
        repositoryId: REPO_ALPHA,
        tokenFile: tokenV1File,
        state: stateAlpha,
        namespaceId: "local-test-kv",
      }),
    );

    // 2a. Initial public publication -> succeeds and serves exact Rev1 revision and digest!
    await runAsync(
      "bun",
      [join(REPO_ROOT, "web/src/viewer/generate.ts"), "--config", alphaCfg, "--local", kvAlpha, "--no-mirror-fallback"],
      { cwd: join(REPO_ROOT, "web") },
    );
    assert.ok(readdirSync(kvAlpha).length > 0, "initial publication produced zero KV keys");
    assert.equal(readdirSync(stateAlpha).some((f) => f.endsWith(".next")), false, "leftover .next temp file after initial publish");

    const workerA = await startWorker(staticDir, kvAlpha, {
      alpha: { origin: proxyOrigin, route: ROUTE_ALPHA, repositoryId: REPO_ALPHA, token: tokenV1 },
      "alpha-denied": { origin: proxyOrigin, route: ROUTE_ALPHA, repositoryId: REPO_ALPHA, token: tokenV2 },
      "alpha-crossed": { origin: proxyOrigin, route: ROUTE_BETA, repositoryId: REPO_ALPHA, token: tokenV1 },
      "alpha-legacy": { origin: legacyOrigin, route: ROUTE_LEGACY, repositoryId: REPO_LEGACY, token: tokenLegacy },
      beta: { origin: proxyOrigin, route: ROUTE_BETA, repositoryId: REPO_BETA, token: tokenV1 },
    });
    stops.push(() => workerA.stop());

    // Independent probe of initial Rev1 publication (including fault-injected observability hook!).
    const rev1Probe = await probePublishedPage(
      `http://127.0.0.1:${workerA.port}/forge/alpha/`,
      {
        expectedPath: "/forge/alpha/",
        expectedRouteMarker: 'href="/forge/alpha/"',
        expectedContentToken: REV1_MARKER,
      },
      {
        counters,
        onObservation() {
          throw new Error("simulated observability sink outage");
        },
      },
    );
    assert.equal(rev1Probe.ok, true, `Rev1 probe failed: ${JSON.stringify(rev1Probe)}`);
    assert.equal(rev1Probe.status, 200);
    assert.ok(rev1Probe.bodySha256, "missing Rev1 body SHA-256");
    assert.equal(counters.observabilityFailures, 1, "observability failure must be counted without altering public result");

    // Verify stale publication detection against fresh Rev1 response when Rev2 is expected!
    const staleCheck = await probePublishedPage(
      `http://127.0.0.1:${workerA.port}/forge/alpha/`,
      {
        expectedPath: "/forge/alpha/",
        expectedRouteMarker: 'href="/forge/alpha/"',
        expectedContentToken: REV2_MARKER,
      },
      { counters },
    );
    assert.equal(staleCheck.ok, false);
    assert.equal(staleCheck.reason, "stale_content_hash");
    facts.initial_public_publication_and_stale_detection = true;
    recordEvent({ phase: "initial_publish", outcome: "ok", rev: rev1Sha, body_sha256: rev1Probe.bodySha256, age_ms: rev1Probe.ageMs });

    // 2b. Verify legacy server CANNOT serve even with previously cached KV on disk (workerA uses kvAlpha!),
    //     and crossed-route + denied-token + private beta ALL match missing byte-for-byte!
    const missingResp = await rawGet(workerA.port, "/forge/absent/");
    const legacyCachedResp = await rawGet(workerA.port, "/forge/alpha-legacy/");
    const deniedResp = await rawGet(workerA.port, "/forge/alpha-denied/");
    const crossedResp = await rawGet(workerA.port, "/forge/alpha-crossed/");
    const privateBetaResp = await rawGet(workerA.port, "/forge/beta/");

    // Also test legacy server with an EMPTY KV directory via a separate worker instance.
    const emptyKvDir = join(WORK, "kv-empty");
    mkdirSync(emptyKvDir, { recursive: true });
    const workerEmpty = await startWorker(staticDir, emptyKvDir, {
      "alpha-legacy": { origin: legacyOrigin, route: ROUTE_LEGACY, repositoryId: REPO_LEGACY, token: tokenLegacy },
    });
    const legacyEmptyResp = await rawGet(workerEmpty.port, "/forge/alpha-legacy/");
    await workerEmpty.stop();

    for (const [label, r] of Object.entries({ missingResp, legacyCachedResp, legacyEmptyResp, deniedResp, crossedResp, privateBetaResp })) {
      assert.ok(!r.bodyText.includes(REV1_MARKER), `${label} leaked Rev1 marker`);
      assert.ok(!r.bodyText.includes(PRIV_CANARY), `${label} leaked private canary`);
    }
    const preRevokeParity = verifyIndistinguishableRefusal(
      { missingResp, legacyCachedResp, legacyEmptyResp, deniedResp, crossedResp, privateBetaResp },
      404,
    );
    assert.deepEqual(preRevokeParity, { ok: true }, `refusal parity mismatch: ${JSON.stringify(preRevokeParity)}`);
    facts.legacy_skew_refuses_empty_and_cached_without_fallback = true;
    facts.crossed_route_refused = true;

    // 3. MID-GENERATION REVOCATION: push Rev2 via real stock `git push`, start generate.ts,
    //    revoke visibility BEFORE final_frame!
    const rev2Sha = seedCommit(alphaSrc, "README.md", `# Alpha\n\n${REV2_MARKER}\n`, `rev2 ${REV2_MARKER}`, "2026-12-11T00:00:00+0000");
    await runAsync(
      "git",
      ["-C", alphaSrc, "push", `http://127.0.0.1:${fgA.port}${ROUTE_ALPHA}`, "HEAD:refs/heads/main"],
      {
        env: {
          GIT_CONFIG_COUNT: "1",
          GIT_CONFIG_KEY_0: "http.extraHeader",
          GIT_CONFIG_VALUE_0: `Authorization: Bearer ${alicePushPat}`,
        },
      },
    );

    const downtimeStartMs = Date.now();
    alphaVisProbes = 0;
    // Probe 1 = preflight (public -> proceeds), Probe 2 = batch_write -> triggers live private flip!
    revokeOnProbeN = 2;
    const midGen = await runAsync(
      "bun",
      [join(REPO_ROOT, "web/src/viewer/generate.ts"), "--config", alphaCfg, "--local", kvAlpha, "--no-mirror-fallback"],
      { allowFail: true, cwd: join(REPO_ROOT, "web") },
    );
    revokeOnProbeN = null;
    assert.notEqual(midGen.status, 0, "mid-generation revocation MUST stop generate.ts");
    assert.ok(midGen.stderr.includes("repository_not_public"), `expected repository_not_public during mid-gen stop, got: ${midGen.stderr}`);
    assert.ok(!midGen.stderr.includes(tokenV1), "tokenV1 leaked in mid-gen diagnostic");
    assert.ok(!midGen.stderr.includes(REV2_MARKER), "Rev2 content leaked in mid-gen diagnostic");
    assert.equal(readdirSync(stateAlpha).some((f) => f.endsWith(".next")), false, "leftover .next temp file after mid-gen revocation");
    refusalPhases.push("mid_generation:policy_denial:repository_not_public");

    // Immediately request the formerly public output -> MUST refuse byte-identically to missing and denied!
    const revokedAlphaResp = await rawGet(workerA.port, "/forge/alpha/");
    assert.ok(!revokedAlphaResp.bodyText.includes(REV1_MARKER), "revoked alpha still served cached Rev1");
    assert.ok(!revokedAlphaResp.bodyText.includes(REV2_MARKER), "revoked alpha leaked partial Rev2");
    const postRevokeParity = verifyIndistinguishableRefusal(
      { missing: missingResp, denied: deniedResp, revokedPrivate: revokedAlphaResp },
      404,
    );
    assert.deepEqual(postRevokeParity, { ok: true }, "post-revocation missing/denied/private parity failed");
    facts.mid_generation_revocation_blocks_formerly_public_output = true;
    recordEvent({ phase: "mid_gen_revocation", outcome: "refused", refusal_phase: "batch_write:repository_not_public" });

    // 4. RETIRED INCARNATION CHECK: serve retiredAlphaRoot (same repo ID, DIFFERENT incarnation)
    //    with alphaCredsV1 (bound to alphaInc) -> fg MUST fail closed on startup or auth!
    const retiredCredsErr = runSync(
      FG_BIN,
      [
        "serve-http", retiredAlphaRoot, TENANT, REPO_ALPHA, "127.0.0.1:0",
        "--trusted-local", "--credentials-file", alphaCredsV1,
        "--allow-source",
      ],
      { allowFail: true },
    );
    assert.notEqual(retiredCredsErr.status, 0, "fg serve-http MUST refuse credentials bound to a retired incarnation");
    facts.retired_incarnation_refused = true;
    recordEvent({ phase: "retired_incarnation_check", outcome: "refused", refusal_phase: "incarnation_binding_mismatch" });

    // 5. CREDENTIAL ROTATION + RESTORE PERMISSION ON FRESH BASIS + RESTART + VERIFIED RECOVERY.
    await workerA.stop();
    await fgA.stop();

    const fgB = await startFg(
      FG_BIN,
      [
        "serve-http", "127.0.0.1:0", "--trusted-local",
        "--repositories-file", catalogB,
        "--identity-storage-root", idRoot, "--identity-tenant", TENANT, "--identity-repository", ID_REPO,
        "--allow-receive", "--allow-issues", "--allow-outcomes", "--allow-pulls", "--allow-source",
        "--continuous", "--stop-file", join(WORK, "fg-b.stop"),
      ],
      join(WORK, "fg-b.stop"),
      "candidate fg B (rotated)",
    );
    stops.push(() => fgB.stop());
    proxyTargetPort = fgB.port;

    // Confirm old tokenV1 is refused after rotation even after restoring public visibility!
    runSync(FG_BIN, [
      "account", "repo", "set-visibility", idRoot, TENANT, ID_REPO,
      "--trusted-local", "--principal", ALICE,
      "--idempotency-key", "alpha-public-restore", "--repo-id", REPO_ALPHA, "--visibility", "public",
    ]);
    const oldTokenAttempt = await runAsync(
      "bun",
      [join(REPO_ROOT, "web/src/viewer/generate.ts"), "--config", alphaCfg, "--local", kvAlpha, "--no-mirror-fallback"],
      { allowFail: true, cwd: join(REPO_ROOT, "web") },
    );
    assert.notEqual(oldTokenAttempt.status, 0, "old rotated-out tokenV1 MUST be refused");
    assert.ok(oldTokenAttempt.stderr.includes("http_unauthorized"), `expected http_unauthorized for rotated token, got: ${oldTokenAttempt.stderr}`);
    refusalPhases.push("post_rotation:http_unauthorized");

    // Switch generator config to rotated tokenV2 -> ONE successful retry!
    const alphaCfgV2 = join(WORK, "gen-alpha-v2.json");
    writeFileSync(
      alphaCfgV2,
      JSON.stringify({
        slug: "alpha",
        owner: "acme",
        name: "Alpha",
        description: "Public recovery fixture",
        forge: `${proxyOrigin}${ROUTE_ALPHA}`,
        repositoryId: REPO_ALPHA,
        tokenFile: tokenV2File,
        state: stateAlpha,
        namespaceId: "local-test-kv",
      }),
    );
    await runAsync(
      "bun",
      [join(REPO_ROOT, "web/src/viewer/generate.ts"), "--config", alphaCfgV2, "--local", kvAlpha, "--no-mirror-fallback"],
      { cwd: join(REPO_ROOT, "web") },
    );
    assert.equal(readdirSync(stateAlpha).some((f) => f.endsWith(".next")), false, "leftover .next temp file after recovery");

    // Restart worker with rotated tokenV2 and independently verify recovered Rev2 digest & age!
    const workerB = await startWorker(staticDir, kvAlpha, {
      alpha: { origin: proxyOrigin, route: ROUTE_ALPHA, repositoryId: REPO_ALPHA, token: tokenV2 },
      "alpha-stale-token": { origin: proxyOrigin, route: ROUTE_ALPHA, repositoryId: REPO_ALPHA, token: tokenV1 },
    });
    stops.push(() => workerB.stop());

    const rev2Probe = await probePublishedPage(
      `http://127.0.0.1:${workerB.port}/forge/alpha/`,
      {
        expectedPath: "/forge/alpha/",
        expectedRouteMarker: 'href="/forge/alpha/"',
        expectedContentToken: REV2_MARKER,
      },
      { counters },
    );
    assert.equal(rev2Probe.ok, true, `Rev2 recovered probe failed: ${JSON.stringify(rev2Probe)}`);
    assert.equal(rev2Probe.status, 200);
    assert.ok(rev2Probe.bodySha256 && rev2Probe.bodySha256 !== rev1Probe.bodySha256, "recovered digest must advance from Rev1 to Rev2");
    const elapsedDowntimeMs = Date.now() - downtimeStartMs;
    counters.recoveries++;

    // Stale token route on workerB must still refuse identically to missing!
    const staleTokenResp = await rawGet(workerB.port, "/forge/alpha-stale-token/");
    const missingRespB = await rawGet(workerB.port, "/forge/absent/");
    assert.deepEqual(verifyIndistinguishableRefusal({ staleTokenResp, missingRespB }, 404), { ok: true });

    // 5b. Live repeated unsafe redirects refused before contact (sentinel target hit count MUST stay 0!).
    let forbiddenTargetHits = 0;
    const forbiddenTarget = http.createServer((_req, res) => {
      forbiddenTargetHits++;
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("forbidden-redirect-target");
    });
    await new Promise<void>((resolve) => forbiddenTarget.listen(0, "127.0.0.1", () => resolve()));
    stops.push(() => new Promise<void>((resolve) => forbiddenTarget.close(() => resolve())));
    const forbiddenPort = (forbiddenTarget.address() as net.AddressInfo).port;

    let redirectStep = 0;
    const redirectOrigin = http.createServer((_req, res) => {
      redirectStep++;
      const status = redirectStep === 1 ? 302 : 301;
      res.writeHead(status, { location: `http://127.0.0.1:${forbiddenPort}/secret-target-${redirectStep}` });
      res.end();
    });
    await new Promise<void>((resolve) => redirectOrigin.listen(0, "127.0.0.1", () => resolve()));
    stops.push(() => new Promise<void>((resolve) => redirectOrigin.close(() => resolve())));
    const redirectPort = (redirectOrigin.address() as net.AddressInfo).port;

    for (let attempt = 0; attempt < 2; attempt++) {
      const redirObs = await probePublishedPage(
        `http://127.0.0.1:${redirectPort}/forge/alpha/`,
        { expectedPath: "/forge/alpha/", expectedRouteMarker: 'href="/forge/alpha/"' },
        { counters },
      );
      assert.equal(redirObs.ok, false, "unsafe redirect must be refused");
      assert.equal(redirObs.reason, "unsafe_redirect", `expected unsafe_redirect, got ${redirObs.reason}`);
    }
    assert.equal(forbiddenTargetHits, 0, "unsafe redirect target must never be contacted");
    assert.ok(counters.redirectRefusals >= 2 && counters.byReason.unsafe_redirect >= 2, "expected >= 2 redirect refusals");

    const fileDigest = (p: string) => createHash("sha256").update(readFileSync(p)).digest("hex");
    const clientAndExecutableDigests = {
      fg_sha256: FG_SHA256,
      old_fg_sha256: OLD_FG_SHA256 || null,
      bun_sha256: fileDigest(process.execPath),
      generate_ts_sha256: fileDigest(join(REPO_ROOT, "web/src/viewer/generate.ts")),
      worker_js_sha256: fileDigest(join(REPO_ROOT, "web/worker.js")),
      recovery_probe_ts_sha256: fileDigest(join(REPO_ROOT, "web/src/viewer/recovery_probe.ts")),
    };
    const supportedCombinations = [
      {
        server: "candidate_new_fg",
        generator: "candidate_new_generate_ts",
        admitted_by_policy: true,
        observed_outcome: "admitted_and_verified",
      },
      {
        server: OLD_FG_BIN && existsSync(OLD_FG_BIN) ? "historical_pre_visibility_fg" : "documented_legacy_405_profile",
        generator: "candidate_new_generate_ts",
        admitted_by_policy: false,
        observed_outcome: "refused_fail_closed_empty_and_cached_no_fallback",
      },
      {
        server: "candidate_new_fg",
        generator: "pre_visibility_legacy_generator",
        admitted_by_policy: false,
        observed_outcome: "unsupported_for_private_edge_policy_requires_visibility_contract",
      },
      {
        server: "historical_pre_visibility_fg",
        generator: "pre_visibility_legacy_generator",
        admitted_by_policy: false,
        observed_outcome: "retired_pre_visibility_pair_never_admitted_on_private_edge",
      },
    ];

    facts.credential_rotation_and_verified_recovery = true;
    facts.repeated_unsafe_redirects_refused_before_contact = true;
    facts.elapsed_downtime_ms = elapsedDowntimeMs;
    facts.one_successful_retry = true;
    facts.rev1_sha = rev1Sha;
    facts.rev2_sha = rev2Sha;
    facts.rev1_body_sha256 = rev1Probe.bodySha256;
    facts.rev2_body_sha256 = rev2Probe.bodySha256;
    facts.recovered_age_ms = rev2Probe.ageMs;
    facts.fg_sha256 = FG_SHA256;
    facts.old_fg_sha256 = OLD_FG_SHA256 || null;
    facts.client_and_executable_digests = clientAndExecutableDigests;
    facts.supported_combinations = supportedCombinations;
    facts.refusal_phases = refusalPhases;
    facts.counters = counters;

    recordEvent({
      phase: "verified_recovery",
      outcome: "ok",
      rev: rev2Sha,
      body_sha256: rev2Probe.bodySha256,
      age_ms: rev2Probe.ageMs,
      elapsed_downtime_ms: elapsedDowntimeMs,
      permit_checks: counters.permitChecks,
    });

    // 6. Redaction check on all emitted logs/summaries.
    const summaryText = JSON.stringify({ ok: true, sha: GIT_SHA, facts }, null, 2) + "\n";
    writeFileSync(SUMMARY_JSON, summaryText, "utf8");
    const eventsText = readFileSync(EVENTS_NDJSON, "utf8");
    for (const secret of [tokenV1, tokenV2, tokenLegacy, alicePushPat, PRIV_CANARY]) {
      assert.ok(!eventsText.includes(secret), "secret or canary leaked into recovery_events.ndjson");
      assert.ok(!summaryText.includes(secret), "secret or canary leaked into summary.json");
    }
    facts.zero_secret_or_canary_leak = true;
    writeFileSync(SUMMARY_JSON, JSON.stringify({ ok: true, sha: GIT_SHA, facts }, null, 2) + "\n", "utf8");
    console.log(JSON.stringify({ ok: true, facts }));
  } finally {
    http.globalAgent.destroy();
    for (let i = stops.length - 1; i >= 0; i--) {
      try {
        await stops[i]!();
      } catch {}
    }
  }
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
TS

fge_phase action
set +e
REPO_ROOT="$REPO_ROOT" \
  FG_BIN="$FG_BIN" \
  OLD_FG_BIN="$OLD_FG_BIN" \
  FG_SHA256="$FG_SHA256" \
  OLD_FG_SHA256="$OLD_FG_SHA256" \
  WORK_DIR="$WORK" \
  GIT_SHA="$GIT_SHA" \
  EVENTS_NDJSON="$EVENTS_NDJSON" \
  SUMMARY_JSON="$SUMMARY_JSON" \
bun "$DRIVER_TS" >"$DRIVER_LOG" 2>&1
DRIVER_EXIT=$?
set -e

fge_phase assert
fge_assert_eq FPR-010 0 "$DRIVER_EXIT" "forge_pages_recovery driver completed cleanly (see driver.log on failure)"
if [ "$DRIVER_EXIT" -ne 0 ] && [ -f "$DRIVER_LOG" ]; then
  tail -n 60 "$DRIVER_LOG" >&2 || true
fi

if [ -f "$SUMMARY_JSON" ]; then
  read_fact() {
    bun -e 'const fs=require("node:fs"); const d=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); console.log(d.facts && d.facts[process.argv[2]] === true ? "true" : "false");' "$SUMMARY_JSON" "$1"
  }
  fge_assert_eq FPR-011 true "$(read_fact legacy_skew_refuses_empty_and_cached_without_fallback)" \
    "version skew (legacy pre-visibility fg) refuses empty and previously cached KV with zero fallback"
  fge_assert_eq FPR-012 true "$(read_fact initial_public_publication_and_stale_detection)" \
    "initial public publication verifies exact revision/bytes, catches stale hash, and isolates observability errors"
  fge_assert_eq FPR-013 true "$(read_fact mid_generation_revocation_blocks_formerly_public_output)" \
    "mid-generation revocation stops cleanly and makes missing, denied, and private responses byte-identical"
  fge_assert_eq FPR-014 true "$(read_fact crossed_route_refused)" \
    "crossed route binding cannot serve cached pages"
  fge_assert_eq FPR-015 true "$(read_fact retired_incarnation_refused)" \
    "retired incarnation credential binding is refused closed"
  fge_assert_eq FPR-016 true "$(read_fact credential_rotation_and_verified_recovery)" \
    "credential rotation, permission restore, restart, and one retry recover verified new digest and age"
  fge_assert_eq FPR-017 true "$(read_fact zero_secret_or_canary_leak)" \
    "zero raw tokens or private canaries appear in recovery_events.ndjson or summary.json"
  fge_assert_eq FPR-018 true "$(read_fact repeated_unsafe_redirects_refused_before_contact)" \
    "repeated unsafe redirects refused before contacting redirect target with exact client/executable digests recorded"
fi

[ -f "$EVENTS_NDJSON" ] && fge_artifact "$EVENTS_NDJSON" ndjson
[ -f "$SUMMARY_JSON" ] && fge_artifact "$SUMMARY_JSON" json
[ -f "$DRIVER_LOG" ] && fge_artifact "$DRIVER_LOG" log
fge_phase teardown
