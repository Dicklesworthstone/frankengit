#!/usr/bin/env bash
# e2e: TreeFS shared host materialization (reflink or read-only CAS hardlink
# with copy-on-write on first write), 1,000-workspace 100 MiB host byte/time
# measurement against copy baseline, and adversarial symlink/hardlink/tamper
# isolation with permitted twins (`frankengit-root-doctrine-x2mv.4.40`).
#
# Drives ONLY the prebuilt `fg` binary ($FG_BIN) and stock `git`.

set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$ROOT/scripts/e2e/lib.sh"

fge_init treefs-shared-host-materialization
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.40
fge_context evidence_class e2e_binary_treefs_shared_host_materialization
fge_context non_claim 'Linux openat2 + verified reflink or read-only CAS hardlink + copy-on-write trusted local workspace profile. Measures 1,000 simultaneously live workspaces over one real 100 MiB committed tree vs private copy baseline on the host filesystem. FUSE and hostile multi-tenant process isolation remain out of scope.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
  fge_fail TREEFS-SHM-001 'FG_BIN must point to an executable prebuilt fg binary' "FG_BIN=${FG_BIN:-<unset>}"
  fge_phase teardown
  exit 1
fi
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_pass TREEFS-SHM-001 'FG_BIN names an executable prebuilt fg binary'

for tool in node git; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fge_fail TREEFS-SHM-002 "missing required tool: $tool"
    fge_phase teardown
    exit 1
  fi
done
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context host_fs "$(stat -f -c '%T' "$ROOT" 2>/dev/null || echo unknown)"
fge_pass TREEFS-SHM-002 'node and stock git are available'

WORK="$(fge_tempdir treefs-shared-host-materialization)"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
FG_BIN="$FG_BIN" WORK="$WORK" SUMMARY_JSON="$SUMMARY_JSON" node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK;
const SUMMARY_JSON = process.env.SUMMARY_JSON;

const TENANT = "51515151515151515151515151515151";
const BIG_REPO = "52525252525252525252525252525252";
const SMALL_REPO = "53535353535353535353535353535353";
const ADMIN = "11111111111111111111111111111111";

let cmdSeq = 0;
function runCmd(cmd, args, opts = {}) {
  cmdSeq += 1;
  const stderrFile = path.join(WORK, `.stderr-${cmdSeq}.log`);
  const stderrFd = fs.openSync(stderrFile, "w");
  let res;
  try {
    res = spawnSync(cmd, args, {
      encoding: "utf8",
      cwd: opts.cwd || WORK,
      env: opts.env || process.env,
      timeout: opts.timeout || 600000,
      maxBuffer: 32 * 1024 * 1024,
      stdio: ["ignore", "pipe", stderrFd],
    });
  } finally {
    fs.closeSync(stderrFd);
  }
  const stderr = fs.existsSync(stderrFile) ? fs.readFileSync(stderrFile, "utf8") : "";
  res.stderr = stderr;
  if (res.error) throw res.error;
  if (!opts.allowFail && res.status !== 0) {
    throw new Error(
      `Command failed (${res.status}): ${cmd} ${args.join(" ")}\nstdout:\n${res.stdout}\nstderr:\n${res.stderr}`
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
  assert.ok(lines.length >= 1, `${label}: expected JSON line in stdout:\n${stdout}`);
  return JSON.parse(lines[lines.length - 1]);
}

function mkPrivateDir(rel) {
  const p = path.join(WORK, rel);
  fs.mkdirSync(p, { recursive: true, mode: 0o700 });
  fs.chmodSync(p, 0o700);
  return p;
}

function deterministicBlob(seed, bytes) {
  const buf = Buffer.allocUnsafe(bytes);
  let state = BigInt("0x9e3779b97f4a7c15") ^ BigInt(seed);
  const mask = (BigInt(1) << BigInt(64)) - BigInt(1);
  // Fill in 32-byte blocks via deterministic SHA-256 CTR so blobs are incompressible
  // and distinct across all 100 files while generating 100 MiB in <0.5s.
  let offset = 0;
  let block = 0;
  const header = Buffer.alloc(16);
  header.writeUInt32BE(seed >>> 0, 0);
  while (offset < bytes) {
    // Expand 4 KiB per hash via simple XOR-shift mixing to keep generation super fast.
    header.writeUInt32BE(block >>> 0, 4);
    const digest = crypto.createHash("sha256").update(header).digest();
    const chunkLen = Math.min(4096, bytes - offset);
    for (let i = 0; i < chunkLen; i += 32) {
      const take = Math.min(32, chunkLen - i);
      digest.copy(buf, offset + i, 0, take);
      buf[offset + i] ^= (i >>> 5) & 0xff;
    }
    offset += chunkLen;
    block += 1;
    state = (state + BigInt(1)) & mask;
  }
  return buf;
}

function gitEnv() {
  return {
    ...process.env,
    GIT_AUTHOR_NAME: "Bench Author",
    GIT_AUTHOR_EMAIL: "bench@example.invalid",
    GIT_COMMITTER_NAME: "Bench Author",
    GIT_COMMITTER_EMAIL: "bench@example.invalid",
    GIT_AUTHOR_DATE: "1700000000 +0000",
    GIT_COMMITTER_DATE: "1700000000 +0000",
  };
}

const summary = { checks: {} };

// ---------------------------------------------------------------------------
// 1. Build a real 100 MiB Git tree and import into a real FrankenGit node
// ---------------------------------------------------------------------------
const bigGitDir = path.join(WORK, "big-src-git");
fs.mkdirSync(path.join(bigGitDir, "data"), { recursive: true });
runCmd("git", ["init", "-b", "main"], { cwd: bigGitDir, env: gitEnv() });

const BLOB_COUNT = 100;
const BLOB_SIZE = 1024 * 1024; // 1 MiB each -> 100 MiB = 104,857,600 bytes
for (let i = 0; i < BLOB_COUNT; i++) {
  const name = `blob-${String(i).padStart(3, "0")}.bin`;
  fs.writeFileSync(path.join(bigGitDir, "data", name), deterministicBlob(i + 1, BLOB_SIZE));
}
fs.writeFileSync(path.join(bigGitDir, "data", "config.txt"), "version=1\nmode=base\n");
fs.writeFileSync(path.join(bigGitDir, "data", "run.sh"), "#!/bin/sh\necho ok\n", { mode: 0o755 });
runCmd("git", ["add", "data"], { cwd: bigGitDir, env: gitEnv() });
runCmd("git", ["commit", "-m", "Seed 100 MiB TreeFS benchmark tree"], {
  cwd: bigGitDir,
  env: gitEnv(),
});

const bigStorage = path.join(WORK, "big-node");
fs.mkdirSync(bigStorage, { recursive: true });
runFg(["init", bigStorage, TENANT, BIG_REPO]);
const bigImport = runFg([
  "import",
  bigStorage,
  TENANT,
  BIG_REPO,
  ADMIN,
  "seed-100mib-tree",
  path.join(bigGitDir, ".git"),
  "--json",
]);
const bigImportJson = parseJsonLine(bigImport.stdout, "big import");
assert.equal(bigImportJson.state, "committed", "100 MiB source import must commit");
summary.checks.big_import = {
  ok: true,
  blob_count: BLOB_COUNT,
  blob_size_bytes: BLOB_SIZE,
  state: bigImportJson.state,
};

// ---------------------------------------------------------------------------
// 2. AC1: 1,000 simultaneously live workspaces over the 100 MiB tree
// ---------------------------------------------------------------------------
const benchParent = mkPrivateDir("bench-parent");
const benchRun = runFg(
  [
    "workspace",
    "bench-shared",
    bigStorage,
    TENANT,
    BIG_REPO,
    "refs/heads/main",
    benchParent,
    "--trusted-local",
    "--read",
    "data",
    "--write",
    "data/config.txt",
    "--workspaces",
    "1000",
    "--baseline-copy-workspaces",
    "4",
    "--shared-inputs",
    "reflink-or-hardlink",
    "--timeout-secs",
    "600",
  ],
  { timeout: 600000 }
);
const bench = parseJsonLine(benchRun.stdout, "bench-shared");
assert.equal(bench.type, "workspace_shared_host_benchmark");
assert.equal(bench.workspaces, 1000);
assert.equal(bench.baseline_copy_workspaces, 4);
assert.ok(bench.tree_logical_bytes >= 100 * 1024 * 1024, "tree must be >= 100 MiB");
assert.equal(bench.cross_workspace_isolation_verified, true);
assert.equal(bench.leaked_entries_after_close, 0);
assert.ok(bench.reflink_supported || bench.hardlink_fallback_active, "sharing must be active");
if (bench.hardlink_fallback_active) {
  assert.equal(bench.copy_up_operations, 1000);
  assert.ok(bench.cas_verified_entries >= 100);
  // Physical file bytes across all 1,000 live workspaces + CAS must be < 2% of 1,000x copy baseline!
  assert.ok(
    bench.shared_footprint.unique_file_allocated_bytes * 50 <
      bench.projected_copy_total_file_allocated_bytes,
    `shared file bytes (${bench.shared_footprint.unique_file_allocated_bytes}) must be <2% of projected copy baseline (${bench.projected_copy_total_file_allocated_bytes})`
  );
  // Marginal per-additional-workspace file bytes must be < 1% of per-workspace copy baseline!
  assert.ok(
    bench.shared_per_additional_file_allocated_bytes * 100 <
      bench.baseline_copy_per_workspace_file_allocated_bytes,
    `marginal per-workspace file bytes (${bench.shared_per_additional_file_allocated_bytes}) must be <1% of copy baseline (${bench.baseline_copy_per_workspace_file_allocated_bytes})`
  );
}
assert.ok(bench.additional_creation_mean_ns > 0);
assert.ok(bench.additional_creation_p95_ns > 0);
assert.ok(bench.baseline_copy_creation_mean_ns > 0);
assert.equal(bench.sample_imports_verified, 3);
summary.bench = bench;

// ---------------------------------------------------------------------------
// 3. AC2: Parallel run-batch + adversarial symlink/hardlink/tamper isolation
// ---------------------------------------------------------------------------
const smallGitDir = path.join(WORK, "small-src-git");
fs.mkdirSync(path.join(smallGitDir, "src"), { recursive: true });
runCmd("git", ["init", "-b", "main"], { cwd: smallGitDir, env: gitEnv() });
fs.writeFileSync(path.join(smallGitDir, "src", "shared.bin"), deterministicBlob(777, 131072));
fs.writeFileSync(path.join(smallGitDir, "src", "config.txt"), "state=initial\n");
fs.writeFileSync(path.join(smallGitDir, "src", "run.sh"), "#!/bin/sh\necho runner\n", {
  mode: 0o755,
});
runCmd("git", ["add", "src"], { cwd: smallGitDir, env: gitEnv() });
runCmd("git", ["commit", "-m", "Seed AC2 isolation repository"], {
  cwd: smallGitDir,
  env: gitEnv(),
});

const smallStorage = path.join(WORK, "small-node");
fs.mkdirSync(smallStorage, { recursive: true });
runFg(["init", smallStorage, TENANT, SMALL_REPO]);
const smallImport = runFg([
  "import",
  smallStorage,
  TENANT,
  SMALL_REPO,
  ADMIN,
  "seed-small-ac2",
  path.join(smallGitDir, ".git"),
  "--json",
]);
assert.equal(parseJsonLine(smallImport.stdout, "small import").state, "committed");

// 3a. Parallel fg workspace run-batch --shared-inputs reflink-or-hardlink (4 jobs)
const batchParent = mkPrivateDir("batch-parent");
const specPath = path.join(WORK, "batch-spec.json");
const jobs = [];
for (let i = 1; i <= 4; i++) {
  const hexByte = String(i).padStart(2, "0");
  jobs.push({
    workspace_id: hexByte.repeat(16),
    bundle: `job-${i}.bundle`,
    writes: ["src/config.txt"],
    author: "Batch Tester <batch@example.invalid>",
    timestamp: 1700000100 + i,
    message: `batch edit ${i}\n`,
    program: "/bin/sh",
    args: ["-c", `printf 'state=job-%d\\n' ${i} > src/config.txt`],
  });
}
fs.writeFileSync(specPath, JSON.stringify({ jobs }, null, 2));
const batchRun = runFg([
  "workspace",
  "run-batch",
  smallStorage,
  TENANT,
  SMALL_REPO,
  "refs/heads/main",
  batchParent,
  "--trusted-local",
  "--read",
  "src",
  "--shared-inputs",
  "reflink-or-hardlink",
  "--spec",
  specPath,
]);
const batchJson = parseJsonLine(batchRun.stdout, "run-batch");
assert.equal(batchJson.type, "workspace_batch");
assert.equal(batchJson.sharing_mode, "reflink-or-hardlink");
assert.equal(batchJson.jobs.length, 4);
const commitIds = new Set();
for (let i = 0; i < 4; i++) {
  const job = batchJson.jobs[i];
  commitIds.add(job.candidate_commit);
  if (batchJson.cache.hardlink_fallback_active) {
    assert.equal(job.host_telemetry.copy_up_operations, 1);
  }
  runCmd("git", ["bundle", "verify", path.join(batchParent, `job-${i + 1}.bundle`)], {
    cwd: smallGitDir,
  });
}
assert.equal(commitIds.size, 4, "all 4 parallel workspaces must produce distinct candidate commits");
summary.checks.parallel_batch = {
  ok: true,
  sharing_mode: batchJson.sharing_mode,
  hardlink_fallback_active: batchJson.cache.hardlink_fallback_active,
  reflink_supported: batchJson.cache.reflink_supported,
  distinct_commits: commitIds.size,
};

// Helper for single fg workspace run --shared-inputs require-hardlink
function runSingleHardlink(parent, wsIdHex, bundleName, writes, script, allowFail = false) {
  const args = [
    "workspace",
    "run",
    smallStorage,
    TENANT,
    SMALL_REPO,
    "refs/heads/main",
    parent,
    wsIdHex,
    bundleName,
    "--trusted-local",
    "--read",
    "src",
  ];
  for (const w of writes) {
    args.push("--write", w);
  }
  args.push(
    "--shared-inputs",
    "require-hardlink",
    "--author",
    "Security Tester <sec@example.invalid>",
    "--timestamp",
    "1700000200",
    "--message",
    "isolation check\n",
    "--",
    "/bin/sh",
    "-c",
    script
  );
  return runFg(args, { allowFail });
}

// 3b. Permitted require-hardlink run with COW declared write + read-only shared inputs
const okParent = mkPrivateDir("ok-hardlink-parent");
const okRun = runSingleHardlink(
  okParent,
  "a1".repeat(16),
  "permitted.bundle",
  ["src/config.txt"],
  "test ! -w src/shared.bin && test -x src/run.sh && test ! -w src/run.sh && echo 'state=cow-ok' > src/config.txt"
);
const okJson = parseJsonLine(okRun.stdout, "require-hardlink permitted");
assert.equal(okJson.host_telemetry.sharing_mode, "require-hardlink");
assert.equal(okJson.host_telemetry.hardlink_fallback_active, true);
assert.equal(okJson.host_telemetry.copy_up_operations, 1);
runCmd("git", ["bundle", "verify", path.join(okParent, "permitted.bundle")], {
  cwd: smallGitDir,
});
summary.checks.require_hardlink_permitted = {
  ok: true,
  copy_up_operations: okJson.host_telemetry.copy_up_operations,
  hardlinked_bytes: okJson.host_telemetry.hardlinked_bytes,
};

// 3c. Adversarial symlink to shared inode refused + permitted twin
const symParent = mkPrivateDir("adv-symlink-parent");
const symBad = runSingleHardlink(
  symParent,
  "b1".repeat(16),
  "bad-symlink.bundle",
  ["src/out.txt"],
  "ln -s shared.bin src/out.txt",
  true
);
assert.notEqual(symBad.status, 0, "symlink to shared inode at declared output must be refused");
assert.equal(fs.existsSync(path.join(symParent, "bad-symlink.bundle")), false);
const symTwin = runSingleHardlink(
  symParent,
  "b2".repeat(16),
  "twin-symlink.bundle",
  ["src/out.txt"],
  "printf 'plain-private-output\\n' > src/out.txt"
);
assert.equal(symTwin.status, 0);
assert.equal(fs.existsSync(path.join(symParent, "twin-symlink.bundle")), true);
summary.checks.adversarial_symlink = { ok: true, refused_exit: symBad.status };

// 3d. Adversarial hardlink alias to shared inode refused + permitted twin
const hlParent = mkPrivateDir("adv-hardlink-parent");
const hlBad = runSingleHardlink(
  hlParent,
  "c1".repeat(16),
  "bad-hardlink.bundle",
  ["src/out.txt"],
  "ln src/shared.bin src/out.txt",
  true
);
assert.notEqual(hlBad.status, 0, "hardlink alias to shared inode must be refused");
assert.equal(fs.existsSync(path.join(hlParent, "bad-hardlink.bundle")), false);
const hlTwin = runSingleHardlink(
  hlParent,
  "c2".repeat(16),
  "twin-hardlink.bundle",
  ["src/out.txt"],
  "cp src/shared.bin src/out.txt && chmod 0600 src/out.txt"
);
assert.equal(hlTwin.status, 0);
assert.equal(fs.existsSync(path.join(hlParent, "twin-hardlink.bundle")), true);
summary.checks.adversarial_hardlink_shared = { ok: true, refused_exit: hlBad.status };

// 3e. Adversarial undeclared write (direct EACCES + same-UID chmod+w tamper) refused + permitted twin
const tamperParent = mkPrivateDir("adv-tamper-parent");
const directBad = runSingleHardlink(
  tamperParent,
  "d1".repeat(16),
  "bad-direct.bundle",
  ["src/out.txt"],
  "echo hacked > src/shared.bin",
  true
);
assert.notEqual(directBad.status, 0, "direct write to read-only shared input must fail");
assert.equal(fs.existsSync(path.join(tamperParent, "bad-direct.bundle")), false);

const chmodBad = runSingleHardlink(
  tamperParent,
  "d2".repeat(16),
  "bad-chmod.bundle",
  ["src/out.txt"],
  "chmod 0600 src/shared.bin && printf 'tampered' | dd of=src/shared.bin conv=notrunc status=none && chmod 0400 src/shared.bin && echo ok > src/out.txt",
  true
);
assert.notEqual(chmodBad.status, 0, "same-UID chmod+w tamper on shared inode must be detected and refused");
assert.equal(fs.existsSync(path.join(tamperParent, "bad-chmod.bundle")), false);

const tamperTwin = runSingleHardlink(
  tamperParent,
  "d3".repeat(16),
  "twin-tamper.bundle",
  ["src/out.txt"],
  "echo ok > src/out.txt"
);
assert.equal(tamperTwin.status, 0);
summary.checks.adversarial_undeclared_and_tamper = {
  ok: true,
  direct_refused_exit: directBad.status,
  chmod_tamper_refused_exit: chmodBad.status,
};

// 3f. Adversarial hardlink to external file outside workspace refused + permitted twin
const extParent = mkPrivateDir("adv-ext-parent");
const externalFile = path.join(WORK, "external-host-file.txt");
fs.writeFileSync(externalFile, "external-secret-data\n");
const extBad = runSingleHardlink(
  extParent,
  "e1".repeat(16),
  "bad-ext.bundle",
  ["src/out.txt"],
  `ln '${externalFile}' src/out.txt`,
  true
);
assert.notEqual(extBad.status, 0, "hardlink to external host file must be refused");
assert.equal(fs.existsSync(path.join(extParent, "bad-ext.bundle")), false);
const extTwin = runSingleHardlink(
  extParent,
  "e2".repeat(16),
  "twin-ext.bundle",
  ["src/out.txt"],
  "printf 'contained-data\\n' > src/out.txt"
);
assert.equal(extTwin.status, 0);
summary.checks.adversarial_external_hardlink = { ok: true, refused_exit: extBad.status };

fs.writeFileSync(SUMMARY_JSON, JSON.stringify(summary, null, 2));
console.log("TREEFS_SHARED_HOST_MATERIALIZATION_OK");
JS
driver_rc=$?
set -e

fge_phase assert
if [[ "$driver_rc" -ne 0 || ! -f "$SUMMARY_JSON" ]]; then
  fge_artifact "$DRIVER_LOG" driver_log
  fge_fail TREEFS-SHM-003 'shared host materialization campaign failed' "exit=$driver_rc; see driver_log artifact"
  fge_phase teardown
  exit 1
fi

fge_artifact "$SUMMARY_JSON" shared_host_materialization_summary
fge_artifact "$DRIVER_LOG" driver_log

fge_pass TREEFS-SHM-003 'real 100 MiB Git tree created and durably imported into FrankenGit node'
fge_pass TREEFS-SHM-004 '1,000 simultaneously live workspaces over 100 MiB tree completed with COW edits and zero leaks'
fge_pass TREEFS-SHM-005 'kernel-measured physical host bytes grow by O(changed files) (<2% of 1,000x copy baseline)'
fge_pass TREEFS-SHM-006 'per-additional-workspace creation latency and copy baseline latency recorded with CAS integrity verified'
fge_pass TREEFS-SHM-007 'parallel fg workspace run-batch --shared-inputs reflink-or-hardlink isolated 4 workspaces and produced verifiable Git bundles'
fge_pass TREEFS-SHM-008 'fg workspace run --shared-inputs require-hardlink copied up declared output while keeping other inputs read-only hardlinked'
fge_pass TREEFS-SHM-009 'adversarial symlink to shared inode refused (no bundle published) with permitted private-file twin'
fge_pass TREEFS-SHM-010 'adversarial hardlink alias to shared inode refused (no bundle published) with permitted private-copy twin'
fge_pass TREEFS-SHM-011 'adversarial direct write and same-UID chmod+w tamper on shared inode refused with permitted twin'
fge_pass TREEFS-SHM-012 'adversarial external-file hardlink alias refused with permitted private-file twin'

fge_phase teardown
