#!/usr/bin/env bash
# e2e: Real-binary portable foreign evidence exchange across two FrankenGit
# nodes (`frankengit-root-doctrine-x2mv.4.68`, plan §34.8).
#
# Drives ONLY the prebuilt `fg` binary ($FG_BIN) and real stock `git`:
# 1. Upstream node initializes, imports a real commit, generates an origin
#    Ed25519 root key (`fg evidence keygen`), and exports signed portable
#    `fgit-exchange` packs (`fg evidence export`) with real SHA-256 artifacts.
# 2. Downstream node protects `refs/heads/main` via `fg protection set` and
#    adds an upstream tightening requirement via `fg evidence policy set`.
# 3. Proves AC1 (real upstream pack from second FrankenGit node tightens
#    protected-branch admission: refused before import, admitted after import)
#    using real stock `git push` over live `fg serve-http`.
# 4. Proves AC2 (forged signature, rogue signing key, untrusted origin,
#    downgraded claim class, missing artifact, corrupt artifact, equivocating
#    successor, and attempting to satisfy a local required check via
#    `--satisfy-local-check` or bypassing a local required reviewer) are each
#    refused with exact typed causes, each paired with its permitted twin.
# 5. Proves AC3 (`fg` binary directly executes `fgit-exchange` in production).

set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$ROOT/scripts/e2e/lib.sh"

fge_init evidence-economy-import
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.68
fge_context evidence_class e2e_binary_evidence_economy_import
fge_context non_claim 'Two local FrankenGit nodes driven exclusively through prebuilt FG_BIN and stock git on loopback. Proves signed fgit-exchange export/import, typed refusals with permitted twins, protected-branch tightening, and non-bypass of local protection rules; multi-region federation and external HTTP exchange brokers are out of scope.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
  fge_fail EVEX-E2E-001 'FG_BIN must point to an executable prebuilt fg binary' "FG_BIN=${FG_BIN:-<unset>}"
  fge_phase teardown
  exit 1
fi
fge_pass EVEX-E2E-001 'FG_BIN names an executable prebuilt fg binary'

for tool in node git; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fge_fail EVEX-E2E-002 "missing required tool: $tool"
    fge_phase teardown
    exit 1
  fi
done
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_pass EVEX-E2E-002 'node and stock git are available'

WORK="$(fge_tempdir evidence-economy-import)"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
FG_BIN="$FG_BIN" WORK="$WORK" SUMMARY_JSON="$SUMMARY_JSON" node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";
const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK;
const SUMMARY_JSON = process.env.SUMMARY_JSON;

const TENANT = "41414141414141414141414141414141";
const UPSTREAM_REPO = "42424242424242424242424242424242";
const DOWNSTREAM_REPO = "43434343434343434343434343434343";
const ADMIN = "11111111111111111111111111111111";
const REVIEWER = "22222222222222222222222222222222";
const SUBMITTER = "33333333333333333333333333333333";

function runCmd(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, {
    encoding: "utf8",
    cwd: opts.cwd || WORK,
    env: opts.env || process.env,
    timeout: opts.timeout || 60000,
  });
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

function waitForListeningLine(proc, expectedType, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for ${expectedType}\nstdout=${stdout}\nstderr=${stderr}`));
    }, timeoutMs);
    proc.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
      for (const line of stdout.split(/\r?\n/)) {
        const t = line.trim();
        if (!t.startsWith("{")) continue;
        try {
          const obj = JSON.parse(t);
          if (obj.type === expectedType) {
            clearTimeout(timer);
            resolve(obj);
            return;
          }
        } catch (_) {}
      }
    });
    proc.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    proc.on("exit", (code, sig) => {
      clearTimeout(timer);
      reject(new Error(`serve-http exited early (code=${code}, sig=${sig})\nstdout=${stdout}\nstderr=${stderr}`));
    });
  });
}

function waitForExit(proc, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    if (proc.exitCode !== null) return resolve(proc.exitCode);
    const timer = setTimeout(() => {
      try { proc.kill("SIGKILL"); } catch (_) {}
      reject(new Error("Timed out waiting for serve-http exit"));
    }, timeoutMs);
    proc.on("exit", (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
}

function makeSeedBareRepo(name, fileContent, commitMsg) {
  const workDir = path.join(WORK, `${name}-work`);
  const bareDir = path.join(WORK, `${name}-bare.git`);
  fs.mkdirSync(workDir, { recursive: true });
  runCmd("git", ["init", "-b", "main", workDir]);
  runCmd("git", ["-C", workDir, "config", "user.name", "Dev"]);
  runCmd("git", ["-C", workDir, "config", "user.email", "dev@example.invalid"]);
  fs.writeFileSync(path.join(workDir, "README.md"), fileContent);
  runCmd("git", ["-C", workDir, "add", "README.md"]);
  runCmd("git", ["-C", workDir, "commit", "-m", commitMsg]);
  runCmd("git", ["clone", "--bare", workDir, bareDir]);
  const headOid = runCmd("git", ["-C", workDir, "rev-parse", "HEAD"]).stdout.trim();
  return { workDir, bareDir, headOid };
}

async function main() {
  const results = {};

  // 1. Initialize TWO real FrankenGit nodes: upstream dependency + downstream consumer.
  const upstreamStorage = path.join(WORK, "upstream-node");
  const downstreamStorage = path.join(WORK, "downstream-node");
  const upSeed = makeSeedBareRepo("up-seed", "dep-core v1.2.3\n", "release dep-core v1.2.3");
  const downSeed = makeSeedBareRepo("down-seed", "consumer v1\n", "consumer initial commit");

  // Also create a second commit on `feature` in downstream seed repo for PR fast-forward tests.
  runCmd("git", ["-C", downSeed.workDir, "checkout", "-b", "feature"]);
  fs.writeFileSync(path.join(downSeed.workDir, "README.md"), "consumer v2 with dep-core 1.2.3\n");
  runCmd("git", ["-C", downSeed.workDir, "add", "README.md"]);
  runCmd("git", ["-C", downSeed.workDir, "commit", "-m", "bump dep-core to 1.2.3"]);
  const featureOid = runCmd("git", ["-C", downSeed.workDir, "rev-parse", "HEAD"]).stdout.trim();
  const downSeedBare2 = path.join(WORK, "down-seed-both.git");
  runCmd("git", ["clone", "--bare", downSeed.workDir, downSeedBare2]);

  runFg(["init", upstreamStorage, TENANT, UPSTREAM_REPO, "sha1"]);
  runFg(["import", upstreamStorage, TENANT, UPSTREAM_REPO, ADMIN, "up-import-1", upSeed.bareDir]);

  runFg(["init", downstreamStorage, TENANT, DOWNSTREAM_REPO, "sha1"]);
  runFg(["import", downstreamStorage, TENANT, DOWNSTREAM_REPO, ADMIN, "down-import-1", downSeedBare2]);

  // 2. Generate real origin signing keys on upstream (valid key + rogue key).
  const validSecret = path.join(WORK, "upstream-origin.secret");
  const rogueSecret = path.join(WORK, "rogue-origin.secret");
  const kgValid = parseJsonLine(
    runFg(["evidence", "keygen", "--out", validSecret, "--scope", "dep-origin-v1", "--epoch", "1"]).stdout,
    "keygen valid"
  );
  parseJsonLine(
    runFg(["evidence", "keygen", "--out", rogueSecret, "--scope", "dep-origin-v1", "--epoch", "1"]).stdout,
    "keygen rogue"
  );
  results.keygen_epoch = kgValid.epoch;

  // 3. Export real signed portable fgit-exchange packs from the UPSTREAM FrankenGit node.
  const artifactDir = path.join(WORK, "artifacts");
  const validPackPath = path.join(WORK, "valid-proof.pack");
  const weakPackPath = path.join(WORK, "weak-bench.pack");
  const roguePackPath = path.join(WORK, "rogue-key.pack");
  const untrustedPackPath = path.join(WORK, "untrusted-origin.pack");
  const succAPath = path.join(WORK, "succ-a.pack");
  const succBPath = path.join(WORK, "succ-b.pack");

  const exportedValid = parseJsonLine(
    runFg([
      "evidence", "export", upstreamStorage, TENANT, UPSTREAM_REPO, "--trusted-local",
      "--trust-domain", "upstream.example",
      "--signer", "dep-release-bot",
      "--secret-file", validSecret,
      "--key-scope", "dep-origin-v1",
      "--key-epoch", "1",
      "--claim-id", "dep-core@1.2.3/tests",
      "--claim-scope", "release/v1.2.3",
      "--claim-rank", "proof",
      "--evidence-rank", "proof",
      "--replay-completeness", "replayable",
      "--source-ref", "refs/heads/main",
      "--out", validPackPath,
      "--artifact-dir", artifactDir,
    ]).stdout,
    "export valid proof pack"
  );
  assert.equal(exportedValid.type, "evidence_exported");
  assert.equal(exportedValid.source_commit, upSeed.headOid);
  assert.ok(exportedValid.artifact_bytes > 0);
  results.upstream_export_ok = true;

  // Weak (Benchmark) validly signed pack.
  runFg([
    "evidence", "export", upstreamStorage, TENANT, UPSTREAM_REPO, "--trusted-local",
    "--trust-domain", "upstream.example",
    "--signer", "dep-release-bot",
    "--secret-file", validSecret,
    "--key-scope", "dep-origin-v1",
    "--key-epoch", "1",
    "--claim-id", "dep-core@1.2.3/tests",
    "--claim-scope", "release/v1.2.3",
    "--claim-rank", "benchmark",
    "--evidence-rank", "benchmark",
    "--replay-completeness", "replayable",
    "--source-ref", "refs/heads/main",
    "--out", weakPackPath,
  ]);

  // Rogue-key pack (different secret, same origin name).
  runFg([
    "evidence", "export", upstreamStorage, TENANT, UPSTREAM_REPO, "--trusted-local",
    "--trust-domain", "upstream.example",
    "--signer", "dep-release-bot",
    "--secret-file", rogueSecret,
    "--key-scope", "dep-origin-v1",
    "--key-epoch", "1",
    "--claim-id", "dep-core@1.2.3/tests",
    "--claim-scope", "release/v1.2.3",
    "--claim-rank", "proof",
    "--evidence-rank", "proof",
    "--replay-completeness", "replayable",
    "--source-ref", "refs/heads/main",
    "--out", roguePackPath,
  ]);

  // Untrusted-origin pack.
  runFg([
    "evidence", "export", upstreamStorage, TENANT, UPSTREAM_REPO, "--trusted-local",
    "--trust-domain", "evil.example",
    "--signer", "spoof-bot",
    "--secret-file", validSecret,
    "--key-scope", "dep-origin-v1",
    "--key-epoch", "1",
    "--claim-id", "dep-core@1.2.3/tests",
    "--claim-scope", "release/v1.2.3",
    "--claim-rank", "proof",
    "--evidence-rank", "proof",
    "--replay-completeness", "replayable",
    "--source-ref", "refs/heads/main",
    "--out", untrustedPackPath,
  ]);

  // Equivocating pair of successors naming the same `supersedes` digest.
  for (const [claimId, outPath] of [
    ["dep-core@1.2.4-a/tests", succAPath],
    ["dep-core@1.2.4-b/tests", succBPath],
  ]) {
    runFg([
      "evidence", "export", upstreamStorage, TENANT, UPSTREAM_REPO, "--trusted-local",
      "--trust-domain", "upstream.example",
      "--signer", "dep-release-bot",
      "--secret-file", validSecret,
      "--key-scope", "dep-origin-v1",
      "--key-epoch", "1",
      "--claim-id", claimId,
      "--claim-scope", "release/v1.2.4",
      "--claim-rank", "proof",
      "--evidence-rank", "proof",
      "--replay-completeness", "replayable",
      "--source-ref", "refs/heads/main",
      "--supersedes-digest", exportedValid.evidence_digest_hex,
      "--out", outPath,
      "--artifact-dir", artifactDir,
    ]);
  }

  // 4. Configure downstream node:
  //    - Protect `refs/heads/main` with a real local reviewer requirement (REVIEWER)
  //      via `fg protection set`.
  //    - Install canonical foreign-evidence policy via `fg evidence policy set`
  //      that TIGHTENS `refs/heads/main` with the upstream proof requirement.
  runFg([
    "protection", "set", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
    "--principal", ADMIN,
    "--idempotency-key", "down-prot-1",
    "--expected-version", "0",
    "--expected-epoch", "1",
    "--admin", ADMIN,
    "--require-reviewer", `refs/heads/main:${REVIEWER}`,
  ]);

  const originSpec = `upstream.example|dep-release-bot|${kgValid.key_spec}`;
  const depKind = `dependency:${exportedValid.subject_incarnation}:sha1:${exportedValid.source_commit}`;
  const reqSpec = `refs/heads/main|upstream.example|dep-release-bot|dep-core@1.2.3/tests|release/v1.2.3|proof|replayable|${depKind}`;
  runFg([
    "evidence", "policy", "set", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
    "--principal", ADMIN,
    "--idempotency-key", "evex-pol-1",
    "--expected-version", "0",
    "--origin", originSpec,
    "--signer-max-rank", "upstream.example|dep-release-bot|proof",
    "--allow-replay", "replayable",
    "--require-foreign-evidence", reqSpec,
  ]);

  const polBefore = parseJsonLine(
    runFg(["evidence", "policy", "show", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local"]).stdout,
    "policy show before"
  );
  assert.equal(polBefore.installed, true);
  assert.equal(polBefore.branch_requirements, 1);
  assert.equal(polBefore.satisfied_requirements, 0);

  // 5. AC2 Refusals on `fg evidence import` BEFORE valid import:
  // 5a. Forged pack (1 byte flipped in signature tail) -> refused!
  const forgedPackPath = path.join(WORK, "forged-sig.pack");
  const rawValid = Buffer.from(fs.readFileSync(validPackPath));
  rawValid[rawValid.length - 1] ^= 0x01;
  fs.writeFileSync(forgedPackPath, rawValid);
  const forgedRes = runFg(
    [
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-forged",
      "--bundle", forgedPackPath, "--artifact-dir", artifactDir,
    ],
    { allowFail: true }
  );
  assert.equal(forgedRes.status, 3, "forged pack must exit 3");
  const forgedJson = parseJsonLine(forgedRes.stdout, "forged refusal");
  assert.equal(forgedJson.refusal_cause, "signature_invalid");
  results.forged_sig_refused = true;

  // 5b. Rogue signing key -> refused with origin_history_mismatch!
  const rogueRes = runFg(
    [
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-rogue",
      "--bundle", roguePackPath, "--artifact-dir", artifactDir,
    ],
    { allowFail: true }
  );
  assert.equal(rogueRes.status, 3);
  assert.equal(parseJsonLine(rogueRes.stdout, "rogue refusal").refusal_cause, "origin_history_mismatch");
  results.rogue_key_refused = true;

  // 5c. Untrusted origin -> refused with origin_untrusted!
  const untrustedRes = runFg(
    [
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-untrusted",
      "--bundle", untrustedPackPath, "--artifact-dir", artifactDir,
    ],
    { allowFail: true }
  );
  assert.equal(untrustedRes.status, 3);
  assert.equal(parseJsonLine(untrustedRes.stdout, "untrusted refusal").refusal_cause, "origin_untrusted");
  results.untrusted_origin_refused = true;

  // 5d. Downgraded claim class (benchmark vs --min-claim-rank proof) -> refused with claim_rank_downgraded!
  const weakRes = runFg(
    [
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-weak",
      "--bundle", weakPackPath, "--artifact-dir", artifactDir,
      "--min-claim-rank", "proof", "--min-replay", "replayable",
    ],
    { allowFail: true }
  );
  assert.equal(weakRes.status, 3);
  assert.equal(parseJsonLine(weakRes.stdout, "weak refusal").refusal_cause, "claim_rank_downgraded");
  results.downgraded_claim_refused = true;

  // 5e. Missing artifact directory degrades Replayable -> VerifiableIfSupplied -> refused!
  const missingArtRes = runFg(
    [
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-no-art",
      "--bundle", validPackPath, "--min-claim-rank", "proof", "--min-replay", "replayable",
    ],
    { allowFail: true }
  );
  assert.equal(missingArtRes.status, 3);
  assert.equal(parseJsonLine(missingArtRes.stdout, "missing art refusal").refusal_cause, "replay_grade_not_permitted");
  results.missing_artifact_refused = true;

  // 5f. Corrupt artifact bytes -> refused with artifact_commitment_mismatch!
  const badArtDir = path.join(WORK, "bad-artifacts");
  fs.mkdirSync(badArtDir, { recursive: true });
  const artFile = exportedValid.artifact_location.replace(/^artifact:/, "");
  fs.writeFileSync(path.join(badArtDir, artFile), "corrupted artifact bytes\n");
  const badArtRes = runFg(
    [
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-bad-art",
      "--bundle", validPackPath, "--artifact-dir", badArtDir,
    ],
    { allowFail: true }
  );
  assert.equal(badArtRes.status, 3);
  assert.equal(parseJsonLine(badArtRes.stdout, "corrupt art refusal").refusal_cause, "artifact_commitment_mismatch");
  results.corrupt_artifact_refused = true;

  // 5g. Explicit attempt to satisfy a local required check (`--satisfy-local-check`) -> ALWAYS refused!
  const bypassRes = runFg(
    [
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-bypass-local",
      "--bundle", validPackPath, "--artifact-dir", artifactDir,
      "--satisfy-local-check", "local-ci",
    ],
    { allowFail: true }
  );
  assert.equal(bypassRes.status, 3);
  assert.equal(
    parseJsonLine(bypassRes.stdout, "bypass refusal").refusal_cause,
    "foreign_evidence_cannot_satisfy_local_check"
  );
  results.local_check_bypass_refused = true;

  // 6. Open PR #1 on downstream (`feature` -> `main`), prepare merge candidate bundle,
  //    submit local REVIEWER approval so local branch protection IS satisfied, and prove
  //    `fg merge apply` REFUSES BEFORE upstream import!
  runFg([
    "pr", "open", downstreamStorage, TENANT, DOWNSTREAM_REPO, "1",
    "--trusted-local", "--principal", ADMIN, "--idempotency-key", "pr1-open",
    "--source-ref", "refs/heads/feature", "--expected-source", featureOid,
    "--target-ref", "refs/heads/main", "--expected-target", downSeed.headOid,
    "--expected-version", "0", "--title", "Bump dep-core to 1.2.3", "--body", "Needs upstream evidence",
  ]);
  const mergeBundle = path.join(WORK, "merge-pr1.bundle");
  const prepOut = parseJsonLine(
    runFg([
      "merge", "prepare", downstreamStorage, TENANT, DOWNSTREAM_REPO, "refs/heads/main", mergeBundle,
      "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/feature",
      "--author", "Dev <dev@example.invalid>", "--committer", "Dev <dev@example.invalid>",
      "--timestamp", "1700000000", "--message", "Merge feature into main",
    ]).stdout,
    "merge prepare"
  );
  const candidateOid = prepOut.candidate_commit;
  const mergeBaseOid = prepOut.merge_base;
  assert.ok(candidateOid && mergeBaseOid);

  runFg([
    "pr", "review", downstreamStorage, TENANT, DOWNSTREAM_REPO, "1",
    "--trusted-local", "--principal", REVIEWER, "--idempotency-key", "pr1-approve",
    "--expected-version", "1", "--review-version", "0", "--decision", "approve",
    "--source-ref", "refs/heads/feature", "--target-ref", "refs/heads/main",
    "--source-tip", featureOid, "--target-tip", downSeed.headOid,
    "--merge-base", mergeBaseOid, "--candidate", candidateOid,
    "--policy-epoch", "2", "--bundle", mergeBundle,
  ]);

  const mergeBeforeImport = runFg(
    [
      "merge", "apply", downstreamStorage, TENANT, DOWNSTREAM_REPO, "refs/heads/main", mergeBundle,
      "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "pr1-merge-before-import",
      "--source-ref", "refs/heads/feature", "--expected-source", featureOid,
      "--expected-target", downSeed.headOid, "--merge-base", mergeBaseOid,
      "--expected-commit", candidateOid, "--pull-request", "1", "--expected-version", "1",
    ],
    { allowFail: true }
  );
  assert.equal(mergeBeforeImport.status, 2, `protected merge must refuse before upstream pack import\nstdout=${mergeBeforeImport.stdout}\nstderr=${mergeBeforeImport.stderr}`);
  assert.equal(parseJsonLine(mergeBeforeImport.stdout, "merge before import").outcome, "refused");
  results.tightened_branch_refused_before_import = true;

  // 7. AC1 Permitted twin: import the real upstream pack from the second FrankenGit node,
  //    verify receipt fields, and prove `fg merge apply` NOW COMMITS!
  const impOk = parseJsonLine(
    runFg([
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-valid-proof",
      "--bundle", validPackPath, "--artifact-dir", artifactDir,
      "--min-claim-rank", "proof", "--min-replay", "replayable",
    ]).stdout,
    "import valid proof"
  );
  assert.equal(impOk.type, "evidence_imported");
  assert.equal(impOk.verified_artifact_count, 1);
  assert.ok(impOk.verified_bytes > exportedValid.artifact_bytes);
  assert.equal(impOk.added_tightening_requirements_satisfied, 1);
  assert.equal(impOk.local_checks_satisfied, 0);
  results.valid_import_verified_bytes = impOk.verified_bytes;

  const mergeAfterImport = runFg([
    "merge", "apply", downstreamStorage, TENANT, DOWNSTREAM_REPO, "refs/heads/main", mergeBundle,
    "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "pr1-merge-after-import",
    "--source-ref", "refs/heads/feature", "--expected-source", featureOid,
    "--expected-target", downSeed.headOid, "--merge-base", mergeBaseOid,
    "--expected-commit", candidateOid, "--pull-request", "1", "--expected-version", "1",
  ]);
  assert.equal(mergeAfterImport.status, 0);
  assert.equal(parseJsonLine(mergeAfterImport.stdout, "merge after import").outcome, "committed");
  results.tightened_branch_admitted_after_import = true;

  // 8. Prove foreign pack CANNOT bypass local protection over live `fg serve-http`:
  //    Direct `git push` to reviewer-protected `refs/heads/main` STILL REFUSES even though
  //    the upstream evidence pack IS imported and satisfied, while pushing the exact same
  //    commit to unprotected `refs/heads/unprotected-twin` SUCCEEDS (permitted twin)!
  const httpStop = path.join(WORK, "http.stop");
  const httpToken = "ab".repeat(32);
  const httpTokenFile = path.join(WORK, "http.token");
  fs.writeFileSync(httpTokenFile, httpToken + "\n", { mode: 0o600 });
  fs.chmodSync(httpTokenFile, 0o600);
  const httpProc = spawn(
    FG_BIN,
    [
      "serve-http", downstreamStorage, TENANT, DOWNSTREAM_REPO, "127.0.0.1:0",
      "--trusted-local", "--token-file", httpTokenFile, "--principal", SUBMITTER,
      "--allow-receive", "--continuous", "--stop-file", httpStop,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  const httpReady = await waitForListeningLine(httpProc, "smart_http_listening");
  const authUrl = httpReady.url.replace("http://", `http://git:${httpToken}@`);
  try {
    const cloneDir = path.join(WORK, "http-clone");
    runCmd("git", ["clone", authUrl, cloneDir]);
    runCmd("git", ["-C", cloneDir, "config", "user.name", "Dev"]);
    runCmd("git", ["-C", cloneDir, "config", "user.email", "dev@example.invalid"]);
    fs.writeFileSync(path.join(cloneDir, "bypass.txt"), "attempting direct push to protected main\n");
    runCmd("git", ["-C", cloneDir, "add", "bypass.txt"]);
    runCmd("git", ["-C", cloneDir, "commit", "-m", "direct push without local review"]);
    const directPush = runCmd("git", ["-C", cloneDir, "push", "origin", "main"], { allowFail: true });
    assert.notEqual(directPush.status, 0, "foreign pack must NEVER bypass local protection on direct push");
    const permittedPush = runCmd("git", ["-C", cloneDir, "push", "origin", "HEAD:refs/heads/unprotected-twin"]);
    assert.equal(permittedPush.status, 0, "permitted twin push to unprotected branch must succeed");
    results.direct_push_still_blocked_by_local_protection = true;
  } finally {
    fs.writeFileSync(httpStop, "stop\n");
    await waitForExit(httpProc);
  }

  // 9. Equivocation refusal across separate CLI imports: succ-a commits, conflicting succ-b refuses!
  const eqA = parseJsonLine(
    runFg([
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-succ-a",
      "--bundle", succAPath, "--artifact-dir", artifactDir,
    ]).stdout,
    "import succ-a"
  );
  assert.equal(eqA.type, "evidence_imported");

  const eqB = runFg(
    [
      "evidence", "import", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "imp-succ-b",
      "--bundle", succBPath, "--artifact-dir", artifactDir,
    ],
    { allowFail: true }
  );
  assert.equal(eqB.status, 3);
  assert.equal(parseJsonLine(eqB.stdout, "equivocation refusal").refusal_cause, "equivocation_conflict_detected");
  results.equivocation_refused = true;

  // 10. Verify `fg evidence list` reports exact canonical imported records.
  const listed = parseJsonLine(
    runFg(["evidence", "list", downstreamStorage, TENANT, DOWNSTREAM_REPO, "--trusted-local"]).stdout,
    "evidence list"
  );
  assert.equal(listed.count, 2);
  assert.equal(listed.satisfied_requirements, 1);
  results.list_count = listed.count;

  fs.writeFileSync(SUMMARY_JSON, JSON.stringify(results, null, 2));
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
JS
DRIVER_RC=$?
set -e

fge_phase assert
if [[ "$DRIVER_RC" -ne 0 ]]; then
  fge_fail EVEX-E2E-003 "evidence_economy_import driver failed (exit $DRIVER_RC)" "$(tail -n 60 "$DRIVER_LOG")"
  fge_phase teardown
  exit 1
fi
fge_pass EVEX-E2E-003 'two-node real-binary evidence economy driver exited 0'

check_field() {
  local id="$1" key="$2" expected="$3" desc="$4"
  fge_assert_cmd "$id" "$desc" node -e '
const fs = require("node:fs");
const obj = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (String(obj[process.argv[2]]) !== process.argv[3]) {
  console.error("mismatch", process.argv[2], "got", obj[process.argv[2]], "expected", process.argv[3]);
  process.exit(1);
}
' "$SUMMARY_JSON" "$key" "$expected"
}

check_field EVEX-E2E-004 upstream_export_ok true 'upstream FrankenGit node exported signed fgit-exchange pack with real artifact'
check_field EVEX-E2E-005 forged_sig_refused true 'forged pack signature refused with typed signature_invalid'
check_field EVEX-E2E-006 rogue_key_refused true 'rogue signing key refused with typed origin_history_mismatch'
check_field EVEX-E2E-007 untrusted_origin_refused true 'untrusted origin refused with typed origin_untrusted'
check_field EVEX-E2E-008 downgraded_claim_refused true 'downgraded benchmark claim refused with typed claim_rank_downgraded'
check_field EVEX-E2E-009 missing_artifact_refused true 'missing artifact downgraded replay grade refused'
check_field EVEX-E2E-010 corrupt_artifact_refused true 'corrupt artifact refused with typed artifact_commitment_mismatch'
check_field EVEX-E2E-011 local_check_bypass_refused true 'attempt to satisfy local required check refused with foreign_evidence_cannot_satisfy_local_check'
check_field EVEX-E2E-012 tightened_branch_refused_before_import true 'protected branch refused before required upstream pack was imported (AC1 tightening)'
check_field EVEX-E2E-013 tightened_branch_admitted_after_import true 'protected branch admitted after valid upstream pack import (AC1 permitted twin)'
check_field EVEX-E2E-014 direct_push_still_blocked_by_local_protection true 'imported foreign pack never bypassed local branch protection on live git push'
check_field EVEX-E2E-015 equivocation_refused true 'conflicting foreign supersedes refused with typed equivocation_conflict_detected'

fge_artifact "$SUMMARY_JSON" evidence-economy-summary
fge_artifact "$DRIVER_LOG" evidence-economy-driver-log
fge_phase teardown
