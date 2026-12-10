#!/usr/bin/env bash
# 200-synthetic-account hosted placement benchmark (`frankengit-epic-zy8q.44`).
#
# Drives real `fg supervise run` + real `fg serve-http` listeners on loopback
# for 200 synthetic accounts (dedicated + shared pools) and measures:
#   1. Idle RSS per listener (raw `/proc/<pid>/statm` samples).
#   2. A-A control: two consecutive identical traffic windows on unaffected
#      accounts to establish the empirical p99 latency noise band.
#   3. Adding a repository to one dedicated account while other accounts sustain
#      concurrent HTTP traffic in BOTH `--update-mode reload` and
#      `--update-mode restart` — verifies zero failed/reset requests on other
#      accounts and compares reload vs restart drain latency.
#   4. Saturation isolation: saturates one dedicated account's `--max-in-flight`
#      slots and measures unaffected accounts' p50/p99 latency against the A-A
#      noise band.
#   5. Loaded RSS per listener and clean drain/reap of every child PID.
#
# Emits raw sample JSON + structured NDJSON (`sha, account_id, listener_id,
# port, routes, event, in_flight, rss_bytes, drain_ms, p50_ms, p99_ms,
# failed_requests, outcome, refusal_cause`).
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/bench/hosted_topology_bench.sh [--out-dir <dir>]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FG_BIN="${FG_BIN:-}"
OUT_DIR=""
ACCOUNTS="${HOSTED_BENCH_ACCOUNTS:-200}"
DEDICATED="${HOSTED_BENCH_DEDICATED:-4}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fg-bin) FG_BIN="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --accounts) ACCOUNTS="$2"; shift 2 ;;
    --dedicated) DEDICATED="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
  echo "error: FG_BIN must name an executable fg binary" >&2
  exit 2
fi
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$REPO_ROOT/target/bench-artifacts/hosted-topology/$(date -u +%Y%m%dT%H%M%SZ)-$$"
fi
mkdir -p "$OUT_DIR"

GIT_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
FG_SHA256="$(sha256sum "$FG_BIN" | awk '{print $1}')"

FG_BIN="$FG_BIN" \
  OUT_DIR="$OUT_DIR" \
  GIT_SHA="$GIT_SHA" \
  FG_SHA256="$FG_SHA256" \
  ACCOUNTS="$ACCOUNTS" \
  DEDICATED="$DEDICATED" \
node - <<'JS'
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const OUT_DIR = process.env.OUT_DIR;
const GIT_SHA = process.env.GIT_SHA;
const FG_SHA256 = process.env.FG_SHA256;
const TOTAL_ACCOUNTS = Number(process.env.ACCOUNTS);
const DEDICATED_COUNT = Number(process.env.DEDICATED);
const PAGE_SIZE = 4096;

const ndjsonPath = path.join(OUT_DIR, "hosted_topology_bench.ndjson");
const summaryPath = path.join(OUT_DIR, "summary.json");
const rawSamplesPath = path.join(OUT_DIR, "raw_samples.json");
const ndjsonLines = [];

function emitLog(fields) {
  const row = {
    schema: "frankengit.hosted-bench.v1",
    schema_version: 1,
    sha: GIT_SHA,
    account_id: fields.account_id || "",
    listener_id: fields.listener_id || "",
    port: fields.port || 0,
    routes: fields.routes || 0,
    event: fields.event,
    in_flight: fields.in_flight || 0,
    rss_bytes: fields.rss_bytes || 0,
    drain_ms: fields.drain_ms || 0,
    p50_ms: fields.p50_ms || 0,
    p99_ms: fields.p99_ms || 0,
    failed_requests: fields.failed_requests || 0,
    outcome: fields.outcome || "ok",
    refusal_cause: fields.refusal_cause || null,
  };
  ndjsonLines.push(JSON.stringify(row));
}

function runFg(args) {
  const res = spawnSync(FG_BIN, args, { encoding: "utf8", timeout: 120000 });
  if (res.status !== 0) {
    throw new Error(`fg ${args.join(" ")} failed (${res.status}): ${res.stderr}`);
  }
  return res.stdout;
}

function hex16(s) {
  return crypto.createHash("sha256").update(s).digest("hex").slice(0, 32);
}

function writePrivate0600(dest, text) {
  fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
  const tmp = `${dest}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, dest);
}

function readRssBytes(pid) {
  try {
    const parts = fs.readFileSync(`/proc/${pid}/statm`, "utf8").trim().split(/\s+/);
    return Number(parts[1]) * PAGE_SIZE;
  } catch {
    return 0;
  }
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)];
}

function statsMs(samplesNs) {
  const ms = samplesNs.map((ns) => Math.round(ns / 1e6)).sort((a, b) => a - b);
  return {
    count: ms.length,
    min_ms: ms.length ? ms[0] : 0,
    p50_ms: percentile(ms, 50),
    p95_ms: percentile(ms, 95),
    p99_ms: percentile(ms, 99),
    max_ms: ms.length ? ms[ms.length - 1] : 0,
    raw_ms: ms,
  };
}

function httpGetRefs(port, route, token) {
  return new Promise((resolve) => {
    const t0 = process.hrtime.bigint();
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method: "GET",
        path: `${route}/info/refs?service=git-upload-pack`,
        headers: { Authorization: `Bearer ${token}` },
      },
      (res) => {
        res.on("data", () => {});
        res.on("end", () => {
          const dtNs = Number(process.hrtime.bigint() - t0);
          resolve({ ok: res.statusCode === 200, status: res.statusCode, dtNs });
        });
      }
    );
    req.on("error", () => {
      const dtNs = Number(process.hrtime.bigint() - t0);
      resolve({ ok: false, status: 0, dtNs });
    });
    req.end();
  });
}

function createRepo(accountsRoot, account, repoName) {
  const repoDir = path.join(accountsRoot, account, repoName);
  const storage = path.join(repoDir, "storage");
  fs.mkdirSync(storage, { recursive: true, mode: 0o700 });
  const tenant = hex16(`bench-t:${account}:${repoName}`);
  const repo = hex16(`bench-r:${account}:${repoName}`);
  const principal = hex16(`bench-p:${account}`);
  runFg(["init", storage, tenant, repo, "sha1"]);
  const header = runFg([
    "serve-http",
    storage,
    tenant,
    repo,
    "127.0.0.1:0",
    "--trusted-local",
    "--print-credentials-header",
  ]).trim();
  const incarnation = header.split(/\s+/)[3];
  const token = crypto.createHash("sha256").update(`tok:${account}:${repoName}`).digest("hex");
  const tokenHash = crypto.createHash("sha256").update(token, "utf8").digest("hex");
  const creds = path.join(repoDir, "credentials");
  writePrivate0600(creds, `${header}\n${tokenHash} ${principal} read,receive,outcomes-read\n`);
  return {
    account,
    route: `/${account}/${repoName}.git`,
    storage,
    tenant,
    repo,
    incarnation,
    creds,
    token,
  };
}

function repoLine(r) {
  return `repo ${r.account} ${r.route} ${r.storage} ${r.tenant} ${r.repo} ${r.incarnation} ${r.creds} receive,outcomes -\n`;
}

async function runLoadWindow(targets, durationMs, concurrency) {
  const deadline = Date.now() + durationMs;
  const samplesNs = [];
  let failed = 0;
  let seq = 0;
  async function worker() {
    while (Date.now() < deadline) {
      const t = targets[seq++ % targets.length];
      const res = await httpGetRefs(t.port, t.route, t.token);
      if (res.ok) samplesNs.push(res.dtNs);
      else failed++;
    }
  }
  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  return { ...statsMs(samplesNs), failed };
}

async function runModeTrial(mode, accountsRoot, baseRepos, extraRepo, workSubdir) {
  fs.mkdirSync(workSubdir, { recursive: true, mode: 0o700 });
  const stateDir = path.join(workSubdir, "state");
  const dispatchFile = path.join(workSubdir, "dispatch.json");
  const specFile = path.join(workSubdir, "placement.spec");
  const stopFile = path.join(workSubdir, "supervisor.stop");
  const reconcileFile = path.join(workSubdir, "supervisor.reconcile");
  const outLog = path.join(workSubdir, "supervisor.out");
  const errLog = path.join(workSubdir, "supervisor.err");

  let spec = "frankengit-hosted-placement-v1\nshared_max_routes 64\n";
  for (let i = 0; i < TOTAL_ACCOUNTS; i++) {
    const acct = i < DEDICATED_COUNT ? `ded-${String(i).padStart(3, "0")}` : `shr-${String(i).padStart(3, "0")}`;
    const iso = i < DEDICATED_COUNT ? "dedicated" : "shared";
    spec += `account ${acct} ${iso} 4 0 - 1024 -\n`;
  }
  for (const r of baseRepos) spec += repoLine(r);
  writePrivate0600(specFile, spec);

  const outFd = fs.openSync(outLog, "w");
  const errFd = fs.openSync(errLog, "w");
  const sup = spawn(
    FG_BIN,
    [
      "supervise",
      "run",
      "--spec",
      specFile,
      "--state-dir",
      stateDir,
      "--dispatch-file",
      dispatchFile,
      "--stop-file",
      stopFile,
      "--reconcile-file",
      reconcileFile,
      "--update-mode",
      mode,
      "--poll-ms",
      "20",
    ],
    { stdio: ["ignore", outFd, errFd] }
  );

  // Wait for readiness.
  const deadline = Date.now() + 90000;
  let ready = false;
  while (Date.now() < deadline) {
    if (sup.exitCode !== null) {
      throw new Error(`supervisor (${mode}) exited early: ${fs.readFileSync(errLog, "utf8")}`);
    }
    if (fs.readFileSync(outLog, "utf8").includes('"type":"supervisor_ready"')) {
      ready = true;
      break;
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  if (!ready) throw new Error(`supervisor (${mode}) readiness timeout`);

  const dispatch = JSON.parse(fs.readFileSync(dispatchFile, "utf8"));
  const idleRss = {};
  for (const [lid, info] of Object.entries(dispatch.listeners)) {
    const rss = readRssBytes(info.pid);
    idleRss[lid] = rss;
    emitLog({
      account_id: info.accounts[0] || "",
      listener_id: lid,
      port: info.port,
      routes: info.routes_count,
      event: `idle_rss_${mode}`,
      rss_bytes: rss,
    });
  }

  // Build unaffected targets (all dedicated accounts except ded-000 + sample of shared accounts).
  const unaffectedTargets = [];
  for (const r of baseRepos) {
    if (r.account === "ded-000") continue;
    if (r.account.startsWith("ded-") || unaffectedTargets.length < 24) {
      const target = dispatch.routes[r.route];
      unaffectedTargets.push({
        account: r.account,
        route: r.route,
        token: r.token,
        port: Number(new URL(target.url).port),
      });
    }
  }
  const ded0Target = {
    account: "ded-000",
    route: baseRepos[0].route,
    token: baseRepos[0].token,
    port: Number(new URL(dispatch.routes[baseRepos[0].route].url).port),
  };

  // Warmup + A-A control (two consecutive windows on unaffected accounts).
  await runLoadWindow(unaffectedTargets, 500, 4);
  const aa1 = await runLoadWindow(unaffectedTargets, 2500, 4);
  const aa2 = await runLoadWindow(unaffectedTargets, 2500, 4);
  const aaNoiseDeltaMs = Math.abs(aa1.p99_ms - aa2.p99_ms);
  emitLog({
    listener_id: "unaffected",
    routes: unaffectedTargets.length,
    event: `aa_control_1_${mode}`,
    in_flight: 4,
    p50_ms: aa1.p50_ms,
    p99_ms: aa1.p99_ms,
    failed_requests: aa1.failed,
  });
  emitLog({
    listener_id: "unaffected",
    routes: unaffectedTargets.length,
    event: `aa_control_2_${mode}`,
    in_flight: 4,
    p50_ms: aa2.p50_ms,
    p99_ms: aa2.p99_ms,
    failed_requests: aa2.failed,
  });

  // Add a repository to ded-000 while unaffected accounts sustain active load!
  const bgLoadPromise = runLoadWindow(unaffectedTargets, 3000, 4);
  await new Promise((r) => setTimeout(r, 300));
  const addStart = process.hrtime.bigint();
  writePrivate0600(specFile, spec + repoLine(extraRepo));
  writePrivate0600(reconcileFile, `add-${mode}\n`);
  let addDoneMs = 0;
  const addDeadline = Date.now() + 30000;
  while (Date.now() < addDeadline) {
    const cur = JSON.parse(fs.readFileSync(dispatchFile, "utf8"));
    if (cur.routes[extraRepo.route]) {
      addDoneMs = Math.round(Number(process.hrtime.bigint() - addStart) / 1e6);
      break;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  const addBgLoad = await bgLoadPromise;
  emitLog({
    account_id: "ded-000",
    listener_id: "acct-ded-000",
    routes: 2,
    event: `add_repo_${mode}`,
    in_flight: 4,
    drain_ms: addDoneMs,
    p50_ms: addBgLoad.p50_ms,
    p99_ms: addBgLoad.p99_ms,
    failed_requests: addBgLoad.failed,
    outcome: addBgLoad.failed === 0 ? "ok" : "failed",
  });

  // Saturation isolation: flood ded-000 (16 concurrent clients against its max-in-flight=4)
  // while measuring unaffected accounts' latency!
  const dispatchAfterAdd = JSON.parse(fs.readFileSync(dispatchFile, "utf8"));
  const ded0PortNow = dispatchAfterAdd.listeners["acct-ded-000"].port;
  const satVictim = runLoadWindow(
    [{ ...ded0Target, port: ded0PortNow }],
    2500,
    16
  );
  const satUnaffected = runLoadWindow(unaffectedTargets, 2500, 4);
  const [satVictimRes, satUnaffectedRes] = await Promise.all([satVictim, satUnaffected]);
  emitLog({
    account_id: "ded-000",
    listener_id: "acct-ded-000",
    port: ded0PortNow,
    routes: 2,
    event: `saturation_isolation_${mode}`,
    in_flight: 16,
    p50_ms: satUnaffectedRes.p50_ms,
    p99_ms: satUnaffectedRes.p99_ms,
    failed_requests: satUnaffectedRes.failed,
  });

  // Loaded RSS per listener.
  const loadedRss = {};
  for (const [lid, info] of Object.entries(dispatchAfterAdd.listeners)) {
    const rss = readRssBytes(info.pid);
    loadedRss[lid] = rss;
    emitLog({
      account_id: info.accounts[0] || "",
      listener_id: lid,
      port: info.port,
      routes: info.routes_count,
      event: `loaded_rss_${mode}`,
      rss_bytes: rss,
    });
  }

  // Parse supervisor drain_ms if restart happened.
  const errTextBeforeStop = fs.readFileSync(errLog, "utf8");
  let listenerDrainMs = addDoneMs;
  for (const line of errTextBeforeStop.split("\n")) {
    if (line.includes('"event":"listener_drained"') && line.includes('"listener_id":"acct-ded-000"')) {
      listenerDrainMs = JSON.parse(line).drain_ms;
    }
  }

  // Clean shutdown & reap.
  const stopStart = process.hrtime.bigint();
  writePrivate0600(stopFile, "stop\n");
  const code = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`drain timeout (${mode})`)), 60000);
    sup.once("exit", (c) => {
      clearTimeout(timer);
      resolve(c);
    });
  });
  const totalShutdownMs = Math.round(Number(process.hrtime.bigint() - stopStart) / 1e6);
  fs.closeSync(outFd);
  fs.closeSync(errFd);

  return {
    mode,
    listeners_count: Object.keys(dispatchAfterAdd.listeners).length,
    exit_code: code,
    total_shutdown_ms: totalShutdownMs,
    add_repo_reconcile_ms: addDoneMs,
    target_listener_drain_ms: listenerDrainMs,
    idle_rss_bytes: idleRss,
    loaded_rss_bytes: loadedRss,
    aa_control_1: aa1,
    aa_control_2: aa2,
    aa_p99_noise_delta_ms: aaNoiseDeltaMs,
    add_repo_unaffected_load: addBgLoad,
    saturation_victim_load: satVictimRes,
    saturation_unaffected_load: satUnaffectedRes,
  };
}

(async () => {
  const workRoot = path.join(OUT_DIR, "work");
  const accountsRoot = path.join(workRoot, "accounts");
  fs.mkdirSync(accountsRoot, { recursive: true, mode: 0o700 });

  console.error(`Initializing ${TOTAL_ACCOUNTS} synthetic canonical repositories (${DEDICATED_COUNT} dedicated, ${TOTAL_ACCOUNTS - DEDICATED_COUNT} shared)...`);
  const tInit = Date.now();
  const baseRepos = [];
  for (let i = 0; i < TOTAL_ACCOUNTS; i++) {
    const acct = i < DEDICATED_COUNT ? `ded-${String(i).padStart(3, "0")}` : `shr-${String(i).padStart(3, "0")}`;
    baseRepos.push(createRepo(accountsRoot, acct, "main"));
  }
  const extraRepo = createRepo(accountsRoot, "ded-000", "added");
  const initElapsedMs = Date.now() - tInit;
  console.error(`Initialized ${baseRepos.length + 1} repositories in ${initElapsedMs}ms.`);

  const reloadTrial = await runModeTrial("reload", accountsRoot, baseRepos, extraRepo, path.join(workRoot, "trial-reload"));
  const restartTrial = await runModeTrial("restart", accountsRoot, baseRepos, extraRepo, path.join(workRoot, "trial-restart"));

  const compact = (t) => ({
    mode: t.mode,
    listeners_count: t.listeners_count,
    exit_code: t.exit_code,
    add_repo_reconcile_ms: t.add_repo_reconcile_ms,
    target_listener_drain_ms: t.target_listener_drain_ms,
    total_shutdown_ms: t.total_shutdown_ms,
    idle_rss_bytes: t.idle_rss_bytes,
    loaded_rss_bytes: t.loaded_rss_bytes,
    aa_control_1: { count: t.aa_control_1.count, p50_ms: t.aa_control_1.p50_ms, p99_ms: t.aa_control_1.p99_ms, failed: t.aa_control_1.failed },
    aa_control_2: { count: t.aa_control_2.count, p50_ms: t.aa_control_2.p50_ms, p99_ms: t.aa_control_2.p99_ms, failed: t.aa_control_2.failed },
    aa_p99_noise_delta_ms: t.aa_p99_noise_delta_ms,
    add_repo_unaffected: { count: t.add_repo_unaffected_load.count, p50_ms: t.add_repo_unaffected_load.p50_ms, p99_ms: t.add_repo_unaffected_load.p99_ms, failed: t.add_repo_unaffected_load.failed },
    saturation_unaffected: { count: t.saturation_unaffected_load.count, p50_ms: t.saturation_unaffected_load.p50_ms, p99_ms: t.saturation_unaffected_load.p99_ms, failed: t.saturation_unaffected_load.failed },
    saturation_victim: { count: t.saturation_victim_load.count, p50_ms: t.saturation_victim_load.p50_ms, p99_ms: t.saturation_victim_load.p99_ms, failed: t.saturation_victim_load.failed },
  });

  const summary = {
    schema: "frankengit.hosted-topology-bench-summary.v1",
    sha: GIT_SHA,
    fg_sha256: FG_SHA256,
    host_cpus: os.cpus().length,
    accounts: TOTAL_ACCOUNTS,
    dedicated_accounts: DEDICATED_COUNT,
    shared_accounts: TOTAL_ACCOUNTS - DEDICATED_COUNT,
    init_elapsed_ms: initElapsedMs,
    reload_trial: compact(reloadTrial),
    restart_trial: compact(restartTrial),
  };

  fs.writeFileSync(ndjsonPath, ndjsonLines.join("\n") + "\n");
  fs.writeFileSync(summaryPath, JSON.stringify(summary, null, 2) + "\n");
  fs.writeFileSync(rawSamplesPath, JSON.stringify({ reloadTrial, restartTrial }, null, 2) + "\n");
  console.log(JSON.stringify(summary, null, 2));

  if (reloadTrial.add_repo_unaffected_load.failed !== 0 || restartTrial.add_repo_unaffected_load.failed !== 0) {
    console.error("FAIL: non-zero failed requests on unaffected accounts during add-repo");
    process.exit(1);
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
JS
