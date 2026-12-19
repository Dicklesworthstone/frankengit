#!/usr/bin/env bash
# e2e: EXIT TEST Phase 7 — reproducible, authority-safe context, reviewer, and
# impact decisions on THIS repository (/data/projects/frankengit) using ONLY
# the real prebuilt `fg` binary (CLI + Smart HTTP), zero mocks, zero cargo-test
# wrappers (`frankengit-root-doctrine-x2mv.4.64`).
#
# Dogs-food REAL Rust source files copied directly from this checkout
# (`crates/fgit-graph/src/{lib,generation,algorithms,architecture,refinement,temporal,lexical}.rs`
# + `crates/fgit-graph/src/algorithms/wave_two.rs`) plus an independent control
# file (`src/isolated_util.rs`) into a real multi-commit Git corpus imported into
# a private FrankenGit repository with a canonical identity authority.
#
# Proves end-to-end:
#   1. Context packet (`fg search --context` + HTTP `POST /api/v1/source/context-initial`)
#      assembled from ONE immutable `RepositoryAuthorityHead` generation vector
#      over real canonical lexical (`fg index`) & Rust symbol (`fg symbol-index`) indexes.
#   2. Impact set (`GRAPH-004`, `fg graph view --view graph-004` + HTTP
#      `GET /api/v1/graph/views/graph-004?changed_path=...`) + `GRAPH-003` lineage
#      + `GRAPH-001` (`fg graph ancestry build`/`verify`) computing exact
#      transitive blast radius on real `crates/fgit-graph/src/` files while
#      excluding `src/isolated_util.rs`.
#   3. Reviewer suggestion (`GRAPH-005`, `fg graph view --view graph-005` + HTTP
#      `GET /api/v1/graph/views/graph-005?changed_path=...`) over real canonical
#      `fg protection set --require-path-review`, `fg pr open`, `fg merge prepare`,
#      `fg pr review`, and `fg principal deprovision` (deprovisioned principal
#      excluded; active top reviewer ranked with explicit reasons).
#   4. Exact determinism: all three decisions run TWICE at the same head ->
#      byte-identical JSON outputs and identical cryptographic decision witnesses.
#   5. Generation-mismatch refusal: advancing the head and querying with the old
#      `expected_head` refuses cleanly on BOTH CLI and HTTP (`409` / exit 3),
#      never silently mixing generations.
#   6. Pre-disclosure authorization & authority safety: private repository denies
#      outsider AND top-ranked reviewer (who lacks read access!) BEFORE
#      disclosure (`exit 3` / HTTP `403`, zero leaked text/symbol/path bytes);
#      every decision leaves `authority_head` unchanged, sets
#      `authority_grant_forbidden: true`, and refuses HTTP `POST`/`PUT`/`DELETE`
#      with `405`.
#   7. Latency and work budgets are measured and archived as a structured artifact.
#
# Bead: frankengit-root-doctrine-x2mv.4.64.
# Not a cargo-test wrapper.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init phase7-exit-test
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.64
fge_context evidence_class "e2e_binary_phase7_exit_dogfood"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim "Single-node real-binary dogfood Phase 7 exit campaign over real Rust source files from this repository (crates/fgit-graph/src/) proving reproducible, generation-pinned, authority-safe context packet (fg search --context + HTTP context-initial), impact set (GRAPH-004 + GRAPH-003 + GRAPH-001), and reviewer suggestion (GRAPH-005) decisions with pre-disclosure authorization, deprovisioning exclusion, stale-head refusal, and HTTP non-mutation. Hidden-ref policy filtering with planted RefVisibility rules is covered by crates/fgit-node/tests/phase7_exit.rs. Does not claim multi-region replication or external runner sandboxing."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd P7-E2E-001 'FG_BIN names a prebuilt fg executable' test -x "$FG_BIN"
fge_assert_cmd P7-E2E-002 'node and git are available' bash -c \
  'command -v node >/dev/null && command -v git >/dev/null'
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir phase7-exit)"
SUMMARY="$WORK/phase7_decisions.json"
DRIVER="$WORK/driver.mjs"

cat >"$DRIVER" <<'EOF'
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

const FG_BIN = process.env.FG_BIN;
const REPO_ROOT = process.env.REPO_ROOT;
const WORK = process.env.WORK;
const SUMMARY = process.env.SUMMARY;

const TENANT = "71717171717171717171717171717171";
const CODE_REPO = "72727272727272727272727272727272";
const ID_REPO = "73737373737373737373737373737373";

const OWNER_ALICE = "11111111111111111111111111111111";
const REVIEWER_BOB = "22222222222222222222222222222222";
const DEPROV_CAROL = "33333333333333333333333333333333";
const OUTSIDER = "44444444444444444444444444444444";

const TOKEN_ALICE = "a".repeat(64);
const TOKEN_BOB = "b".repeat(64);
const TOKEN_OUTSIDER = "c".repeat(64);

function runCmd(bin, args, opts = {}) {
  const t0 = Date.now();
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    timeout: opts.timeout ?? 60000,
    env: opts.env ?? process.env,
    cwd: opts.cwd,
    input: opts.input,
  });
  const duration_ms = Date.now() - t0;
  if (!opts.allowFail && res.status !== 0) {
    throw new Error(
      `${bin} ${args.join(" ")} failed (exit=${res.status}):\nstdout=${res.stdout}\nstderr=${res.stderr}`
    );
  }
  return { ...res, duration_ms };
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

function sha256Hex(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

function toHex(str) {
  return Buffer.from(str, "utf8").toString("hex");
}

function copyDogfoodSourceFiles(dstDir) {
  const files = [
    "crates/fgit-graph/src/lib.rs",
    "crates/fgit-graph/src/generation.rs",
    "crates/fgit-graph/src/algorithms.rs",
    "crates/fgit-graph/src/algorithms/wave_two.rs",
    "crates/fgit-graph/src/architecture.rs",
    "crates/fgit-graph/src/refinement.rs",
    "crates/fgit-graph/src/temporal.rs",
    "crates/fgit-graph/src/lexical.rs",
  ];
  for (const rel of files) {
    const src = path.join(REPO_ROOT, rel);
    const dst = path.join(dstDir, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  }
  // Independent control file with zero dependency on fgit-graph modules.
  const isolated = path.join(dstDir, "src/isolated_util.rs");
  fs.mkdirSync(path.dirname(isolated), { recursive: true });
  fs.writeFileSync(
    isolated,
    "pub struct IsolatedControlMarker;\npub fn isolated_control_value() -> u64 { 12345 }\n"
  );
  return files;
}

function buildDogfoodGitRepo(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const envAlice = {
    ...process.env,
    GIT_AUTHOR_NAME: "Alice Maintainer",
    GIT_AUTHOR_EMAIL: "alice@frankengit.invalid",
    GIT_COMMITTER_NAME: "Alice Maintainer",
    GIT_COMMITTER_EMAIL: "alice@frankengit.invalid",
    GIT_AUTHOR_DATE: "2026-12-14T12:00:00Z",
    GIT_COMMITTER_DATE: "2026-12-14T12:00:00Z",
  };
  const envCarol = {
    ...process.env,
    GIT_AUTHOR_NAME: "Carol Offboarded",
    GIT_AUTHOR_EMAIL: "carol@frankengit.invalid",
    GIT_COMMITTER_NAME: "Carol Offboarded",
    GIT_COMMITTER_EMAIL: "carol@frankengit.invalid",
    GIT_AUTHOR_DATE: "2026-12-14T12:05:00Z",
    GIT_COMMITTER_DATE: "2026-12-14T12:05:00Z",
  };

  runCmd("git", ["init", "-b", "main"], { cwd: dir, env: envAlice });
  const copied = copyDogfoodSourceFiles(dir);
  runCmd("git", ["add", "."], { cwd: dir, env: envAlice });
  runCmd("git", ["commit", "-m", "import real fgit-graph dogfood snapshot"], {
    cwd: dir,
    env: envAlice,
  });
  const mainTip = runCmd("git", ["rev-parse", "refs/heads/main"], { cwd: dir }).stdout.trim();

  // Create feature branch touching crates/fgit-graph/src/generation.rs for a real PR & candidate review.
  runCmd("git", ["checkout", "-b", "feature-generation-doc"], { cwd: dir, env: envCarol });
  const genFile = path.join(dir, "crates/fgit-graph/src/generation.rs");
  fs.appendFileSync(
    genFile,
    "\n// Phase 7 dogfood marker: GraphGenerationId witness update\n"
  );
  runCmd("git", ["add", "crates/fgit-graph/src/generation.rs"], { cwd: dir, env: envCarol });
  runCmd("git", ["commit", "-m", "annotate generation witness for Phase 7 PR"], {
    cwd: dir,
    env: envCarol,
  });
  const featTip = runCmd("git", ["rev-parse", "refs/heads/feature-generation-doc"], {
    cwd: dir,
  }).stdout.trim();

  runCmd("git", ["checkout", "main"], { cwd: dir, env: envAlice });
  return { gitDir: path.join(dir, ".git"), mainTip, featTip, copiedCount: copied.length };
}

function waitForHttpReady(child, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for smart_http_listening JSON:\n${buf}`));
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
      reject(new Error(`fg serve-http exited early (code=${code}):\n${buf}`));
    });
  });
}

function httpRequest(port, method, reqPath, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const hdrs = { ...headers };
    if (body !== null) {
      hdrs["Content-Length"] = Buffer.byteLength(body);
    }
    const req = http.request(
      { host: "127.0.0.1", port, method, path: reqPath, headers: hdrs },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString("utf8"),
            duration_ms: Date.now() - t0,
          });
        });
      }
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

async function main() {
  const codeStore = path.join(WORK, "code-store");
  const idStore = path.join(WORK, "id-store");
  const { gitDir, mainTip, featTip, copiedCount } = buildDogfoodGitRepo(path.join(WORK, "dogfood-src"));

  // 1. Initialize identity authority (Alice owner, Bob reviewer, Carol deprovisioned)
  //    and private repository owned by Alice.
  runFg(["init", idStore, TENANT, ID_REPO, "sha1"]);
  for (const [num, principal, email, key] of [
    ["1", OWNER_ALICE, "alice@frankengit.invalid", "p7-acct-alice"],
    ["2", REVIEWER_BOB, "bob@frankengit.invalid", "p7-acct-bob"],
    ["3", DEPROV_CAROL, "carol@frankengit.invalid", "p7-acct-carol"],
  ]) {
    const res = parseJsonLine(
      runFg([
        "account", "create", idStore, TENANT, ID_REPO,
        "--trusted-local", "--principal", OWNER_ALICE, "--idempotency-key", key,
        "--number", num, "--account-principal", principal, "--kind", "human", "--email", email,
      ]).stdout,
      key
    );
    assert.equal(res.committed, true);
  }
  const assignRes = parseJsonLine(
    runFg([
      "account", "repo", "assign", idStore, TENANT, ID_REPO,
      "--trusted-local", "--principal", OWNER_ALICE, "--idempotency-key", "p7-own-code",
      "--account", "1", "--repo-id", CODE_REPO, "--route", "/alice/frankengit-dogfood.git",
    ]).stdout,
    "account repo assign"
  );
  assert.equal(assignRes.committed, true);

  // Deprovision Carol on canonical identity authority!
  const deprovRes = parseJsonLine(
    runFg([
      "principal", "deprovision", idStore, TENANT, ID_REPO, DEPROV_CAROL,
      "--trusted-local", "--principal", OWNER_ALICE, "--idempotency-key", "p7-deprov-carol",
      "--reason", "offboarded prior to Phase 7 exit test", "--json",
    ]).stdout,
    "deprovision carol"
  );
  assert.equal(deprovRes.type, "principal_deprovision_receipt");
  assert.equal(deprovRes.complete, true);

  // 2. Initialize code repository, import dogfood Git snapshot, build lexical + symbol + GRAPH-001 indexes.
  runFg(["init", codeStore, TENANT, CODE_REPO, "sha1"]);
  const impDoc = parseJsonLine(
    runFg([
      "import", codeStore, TENANT, CODE_REPO, OWNER_ALICE, "p7-dogfood-import", gitDir, "--json",
    ]).stdout,
    "import dogfood"
  );
  const incarnation = impDoc.repository_incarnation_id;
  assert.match(incarnation, /^[0-9a-f]{32}$/);

  // 3. Configure canonical path-review protection on crates/fgit-graph/src/generation.rs
  //    (naming Bob + deprovisioned Carol), open PR #1, prepare candidate bundle, and record Bob's approval.
  const targetPath = "crates/fgit-graph/src/generation.rs";
  const targetPathHex = toHex(targetPath);
  runFg([
    "protection", "set", codeStore, TENANT, CODE_REPO, "--trusted-local",
    "--principal", OWNER_ALICE, "--idempotency-key", "p7-prot-v1",
    "--expected-version", "0", "--expected-epoch", "1",
    "--admin", OWNER_ALICE,
    "--require-reviewer", `refs/heads/main:${OWNER_ALICE}`,
    "--require-reviewer", `refs/heads/main:${REVIEWER_BOB}`,
    "--require-reviewer", `refs/heads/main:${DEPROV_CAROL}`,
    "--require-approvals", "refs/heads/main:1",
    "--require-path-review", `refs/heads/main:exact:${targetPathHex}:1:${REVIEWER_BOB},${DEPROV_CAROL}`,
  ]);
  runFg([
    "pr", "open", codeStore, TENANT, CODE_REPO, "1",
    "--trusted-local", "--principal", OWNER_ALICE, "--idempotency-key", "p7-pr-1-open",
    "--source-ref", "refs/heads/feature-generation-doc", "--expected-source", featTip,
    "--target-ref", "refs/heads/main", "--expected-target", mainTip,
    "--expected-version", "0",
    "--title", "Phase 7 dogfood generation witness update",
    "--body", "Dogfood PR for GRAPH-005 reviewer ownership verification.",
  ]);
  const bundlePath = path.join(WORK, "pr1-candidate.bundle");
  const prepOut = runFg([
    "merge", "prepare", codeStore, TENANT, CODE_REPO, "refs/heads/main", bundlePath,
    "--trusted-local", "--profile", "path-v1",
    "--source-ref", "refs/heads/feature-generation-doc",
    "--author", "Alice Maintainer <alice@frankengit.invalid>",
    "--timestamp", "1734177900",
    "--message", "Merge feature-generation-doc into main",
  ]).stdout;
  const prepDoc = parseJsonLine(prepOut, "merge prepare");
  const mergeBase = prepDoc.merge_base;
  const candidateOid = prepDoc.candidate_commit;
  assert.ok(mergeBase && candidateOid, `merge prepare missing base/candidate: ${prepOut}`);

  runFg([
    "pr", "review", codeStore, TENANT, CODE_REPO, "1",
    "--trusted-local", "--principal", REVIEWER_BOB, "--idempotency-key", "p7-pr-1-rev-bob",
    "--expected-version", "1", "--review-version", "0", "--decision", "approve",
    "--source-ref", "refs/heads/feature-generation-doc", "--target-ref", "refs/heads/main",
    "--source-tip", featTip, "--target-tip", mainTip,
    "--merge-base", mergeBase, "--candidate", candidateOid,
    "--policy-epoch", "2", "--bundle", bundlePath,
    "--reason", "Verified generation witness update",
  ]);

  // Build lexical, symbol, and GRAPH-001 ancestry indexes at this EXACT final
  // RepositoryAuthorityHead so every Phase 7 decision shares ONE immutable generation vector!
  const idxLex = runFg(["index", codeStore, TENANT, CODE_REPO, "sha1", "refs/heads/main", "build", "genesis"]);
  const idxSym = runFg(["symbol-index", codeStore, TENANT, CODE_REPO, "sha1", "refs/heads/main", "build", "genesis"]);
  const idxAnc = runFg(["graph", "ancestry", "build", codeStore, TENANT, CODE_REPO, "--trusted-local"]);
  const verAnc = runFg(["graph", "ancestry", "verify", codeStore, TENANT, CODE_REPO, "--trusted-local"]);

  const idFlags = [
    "--identity-storage-root", idStore,
    "--identity-tenant", TENANT,
    "--identity-repository", ID_REPO,
  ];

  // 4. DECISION 1: Context Packet (`fg search --context`, repeated twice -> byte-identical).
  const ctxArgs = [
    "search", "--context", codeStore, TENANT, CODE_REPO, "--trusted-local",
    "--object-format", "sha1",
    "ref=refs/heads/main",
    `term_hex=${toHex("GraphGenerationId")}`,
    `symbol_name_hex=${toHex("GraphGenerationId")}`,
    "symbol_match=prefix",
    "symbol_policy=required",
    "context_selection=context-weighted-rrf-q16-v1",
  ];
  // Prove finite work budget enforcement on real repository source (tight max_work=32 refuses!).
  const tightBudget = runFg([...ctxArgs, "max_work=32"], { allowFail: true });
  assert.notEqual(tightBudget.status, 0, "tight max_work=32 must refuse cleanly");
  assert.match(tightBudget.stderr, /resource_limit/);
  const ctxRun1 = runFg(ctxArgs);
  const ctxRun2 = runFg(ctxArgs);
  assert.equal(ctxRun1.stdout, ctxRun2.stdout, "Context packet must be byte-identical across repeated runs");
  const ctxDoc = parseJsonLine(ctxRun1.stdout, "context packet");
  assert.equal(ctxDoc.type, "source_context_initial");
  assert.equal(ctxDoc.read_only, true);
  assert.equal(ctxDoc.source_material_untrusted, true);
  assert.ok(Array.isArray(ctxDoc.files) && ctxDoc.files.length >= 1, "context packet must include matching files");
  const ctxSnapshot = ctxDoc.retrieval.snapshot_token;
  assert.ok(ctxSnapshot && ctxSnapshot.length > 40, "context packet must bind snapshot_token");
  const ctxPaths = ctxDoc.files.map((f) => Buffer.from(f.path_hex, "hex").toString("utf8"));
  assert.ok(
    ctxPaths.includes(targetPath),
    `context packet must include ${targetPath}, got ${JSON.stringify(ctxPaths)}`
  );

  // 5. DECISION 2: Impact Set (`GRAPH-004` + `GRAPH-003` lineage, pinned to `ctxSnapshot`, repeated twice -> byte-identical).
  const g3Args = [
    "graph", "view", codeStore, TENANT, CODE_REPO, "--trusted-local",
    "--view", "graph-003", "--principal", OWNER_ALICE,
    "--expected-head", ctxSnapshot, ...idFlags,
  ];
  const g3Run1 = runFg(g3Args);
  const g3Run2 = runFg(g3Args);
  assert.equal(g3Run1.stdout, g3Run2.stdout, "GRAPH-003 must be byte-identical");
  const g3Doc = parseJsonLine(g3Run1.stdout, "graph-003");
  assert.equal(g3Doc.registry_id, "GRAPH-003");
  assert.equal(g3Doc.authority_class, "canonical_exact");
  assert.equal(g3Doc.advisory_only, false);
  assert.equal(g3Doc.authority_grant_forbidden, true);
  assert.equal(g3Doc.analysis.acyclic, true);
  assert.ok(g3Doc.analysis.batches >= 4);
  const pinnedHead = g3Doc.authority_head;

  const g4Args = [
    "graph", "view", codeStore, TENANT, CODE_REPO, "--trusted-local",
    "--view", "graph-004", "--principal", OWNER_ALICE,
    "--expected-head", ctxSnapshot,
    "--changed-path", targetPath, ...idFlags,
  ];
  const g4Run1 = runFg(g4Args);
  const g4Run2 = runFg(g4Args);
  assert.equal(g4Run1.stdout, g4Run2.stdout, "GRAPH-004 impact set must be byte-identical");
  const g4Doc = parseJsonLine(g4Run1.stdout, "graph-004");
  assert.equal(g4Doc.registry_id, "GRAPH-004");
  assert.equal(g4Doc.authority_class, "deterministic_derived");
  assert.equal(g4Doc.advisory_only, true);
  assert.equal(g4Doc.authority_grant_forbidden, true);
  assert.equal(g4Doc.authority_head, pinnedHead, "GRAPH-004 must bind same immutable authority head");
  assert.ok(g4Doc.analysis.files_scanned >= copiedCount);
  assert.ok(g4Doc.analysis.symbols_extracted >= 20);
  const impactPaths = new Map(g4Doc.analysis.impact_set.map((e) => [e.path, e.distance]));
  assert.equal(impactPaths.get(targetPath), 0, "changed target file must be at distance 0");
  assert.ok(
    impactPaths.size >= 2,
    `real fgit-graph downstream consumers must be impacted, got ${JSON.stringify([...impactPaths])}`
  );
  assert.ok(
    !impactPaths.has("src/isolated_util.rs"),
    "independent control file src/isolated_util.rs must NOT appear in blast-radius impact set"
  );

  // 6. DECISION 3: Reviewer Suggestion (`GRAPH-005`, pinned to `ctxSnapshot`, repeated twice -> byte-identical).
  const g5Args = [
    "graph", "view", codeStore, TENANT, CODE_REPO, "--trusted-local",
    "--view", "graph-005", "--principal", OWNER_ALICE,
    "--expected-head", ctxSnapshot,
    "--changed-path", targetPath, ...idFlags,
  ];
  const g5Run1 = runFg(g5Args);
  const g5Run2 = runFg(g5Args);
  assert.equal(g5Run1.stdout, g5Run2.stdout, "GRAPH-005 reviewer suggestions must be byte-identical");
  const g5Doc = parseJsonLine(g5Run1.stdout, "graph-005");
  assert.equal(g5Doc.registry_id, "GRAPH-005");
  assert.equal(g5Doc.authority_class, "deterministic_derived");
  assert.equal(g5Doc.advisory_only, true);
  assert.equal(g5Doc.authority_grant_forbidden, true);
  assert.equal(g5Doc.authority_head, pinnedHead, "GRAPH-005 must bind same immutable authority head");
  assert.equal(g5Doc.analysis.deterministic_fallback, false);
  assert.ok(
    !g5Run1.stdout.includes(DEPROV_CAROL),
    "deprovisioned principal Carol must NEVER appear in GRAPH-005 recommendations"
  );
  assert.ok(g5Doc.analysis.reviewer_candidates.length >= 2);
  assert.equal(
    g5Doc.analysis.reviewer_candidates[0].principal,
    REVIEWER_BOB,
    "Bob (path review rule + PR review + branch reviewer) must rank #1"
  );
  assert.ok(
    g5Doc.analysis.reviewer_candidates[0].reasons.includes(`path_review_rule:${targetPath}`) &&
      g5Doc.analysis.reviewer_candidates[0].reasons.includes("reviewed_pr:1"),
    "Top reviewer must carry explicit explainable reasons"
  );

  // 7. Pre-disclosure authorization & authority safety on CLI:
  //    Outsider AND top-ranked Reviewer Bob (not granted read access on Alice's private repo!)
  //    MUST be refused with exit 3 and ZERO leaked text/symbol/path bytes!
  for (const [label, principal] of [
    ["outsider", OUTSIDER],
    ["top_ranked_bob_unauthorized", REVIEWER_BOB],
    ["deprovisioned_carol", DEPROV_CAROL],
  ]) {
    for (const view of ["graph-003", "graph-004", "graph-005"]) {
      const denied = runFg(
        [
          "graph", "view", codeStore, TENANT, CODE_REPO, "--trusted-local",
          "--view", view, "--principal", principal, "--changed-path", targetPath, ...idFlags,
        ],
        { allowFail: true }
      );
      assert.equal(denied.status, 3, `${label} must be refused exit 3 on ${view}`);
      assert.match(denied.stderr, /unauthorized/);
      assert.equal(denied.stdout.trim(), "", `${label} refusal must emit ZERO stdout disclosure`);
      assert.ok(
        !denied.stderr.includes("GraphGenerationId") && !denied.stderr.includes("isolated_util"),
        `${label} refusal stderr must never leak repo symbols or paths`
      );
    }
  }

  // 8. Live Smart HTTP verification: context-initial + graph-003/004/005 + 403 for Bob/Outsider + 405 on POST/PUT/DELETE.
  const credsFile = path.join(WORK, "http.creds");
  const lines = [
    `frankengit-http-credentials-v1 ${TENANT} ${CODE_REPO} ${incarnation}`,
    `${sha256Hex(TOKEN_ALICE)} ${OWNER_ALICE} read`,
    `${sha256Hex(TOKEN_BOB)} ${REVIEWER_BOB} read`,
    `${sha256Hex(TOKEN_OUTSIDER)} ${OUTSIDER} read`,
  ];
  fs.writeFileSync(credsFile, lines.join("\n") + "\n", { mode: 0o600 });
  const stopFile = path.join(WORK, "http.stop");
  const httpProc = spawn(
    FG_BIN,
    [
      "serve-http", codeStore, TENANT, CODE_REPO, "127.0.0.1:0",
      "--trusted-local", "--credentials-file", credsFile,
      "--allow-source", "--continuous", "--stop-file", stopFile,
      ...idFlags,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  let httpContextMs = 0;
  let httpImpactMs = 0;
  let httpReviewerMs = 0;
  let staleHeadRefusalsVerified = 0;
  try {
    const { port, route } = await waitForHttpReady(httpProc);
    const hdrAlice = { Authorization: `Bearer ${TOKEN_ALICE}` };
    const hdrBob = { Authorization: `Bearer ${TOKEN_BOB}` };
    const hdrOutsider = { Authorization: `Bearer ${TOKEN_OUTSIDER}` };

    // HTTP Context packet pinned to ctxSnapshot (twice -> byte-identical).
    const ctxForm = new URLSearchParams({
      object_format: "sha1",
      ref: "refs/heads/main",
      term_hex: toHex("GraphGenerationId"),
      symbol_name_hex: toHex("GraphGenerationId"),
      symbol_match: "prefix",
      symbol_policy: "required",
      expected_head: ctxSnapshot,
    }).toString();
    const hCtx1 = await httpRequest(
      port,
      "POST",
      `${route}/api/v1/source/context-initial`,
      { ...hdrAlice, "Content-Type": "application/x-www-form-urlencoded" },
      ctxForm
    );
    const hCtx2 = await httpRequest(
      port,
      "POST",
      `${route}/api/v1/source/context-initial`,
      { ...hdrAlice, "Content-Type": "application/x-www-form-urlencoded" },
      ctxForm
    );
    assert.equal(hCtx1.status, 200, `HTTP context-initial failed: ${hCtx1.body}`);
    assert.equal(hCtx1.body, hCtx2.body, "HTTP context-initial must be byte-identical");
    httpContextMs = hCtx1.duration_ms;

    // HTTP Impact Set (GRAPH-004) & Reviewer Suggestion (GRAPH-005), pinned to ctxSnapshot.
    const encodedPath = encodeURIComponent(targetPath);
    const hG4a = await httpRequest(
      port,
      "GET",
      `${route}/api/v1/graph/views/graph-004?expected_head=${encodeURIComponent(ctxSnapshot)}&changed_path=${encodedPath}`,
      hdrAlice
    );
    const hG4b = await httpRequest(
      port,
      "GET",
      `${route}/api/v1/graph/views/graph-004?expected_head=${encodeURIComponent(ctxSnapshot)}&changed_path=${encodedPath}`,
      hdrAlice
    );
    assert.equal(hG4a.status, 200);
    assert.equal(hG4a.body, hG4b.body, "HTTP GRAPH-004 must be byte-identical");
    assert.equal(hG4a.body.trim(), g4Run1.stdout.trim(), "HTTP GRAPH-004 must match CLI GRAPH-004 byte-for-byte");
    httpImpactMs = hG4a.duration_ms;

    const hG5a = await httpRequest(
      port,
      "GET",
      `${route}/api/v1/graph/views/graph-005?expected_head=${encodeURIComponent(ctxSnapshot)}&changed_path=${encodedPath}`,
      hdrAlice
    );
    const hG5b = await httpRequest(
      port,
      "GET",
      `${route}/api/v1/graph/views/graph-005?expected_head=${encodeURIComponent(ctxSnapshot)}&changed_path=${encodedPath}`,
      hdrAlice
    );
    assert.equal(hG5a.status, 200);
    assert.equal(hG5a.body, hG5b.body, "HTTP GRAPH-005 must be byte-identical");
    assert.equal(hG5a.body.trim(), g5Run1.stdout.trim(), "HTTP GRAPH-005 must match CLI GRAPH-005 byte-for-byte");
    httpReviewerMs = hG5a.duration_ms;

    // HTTP Pre-disclosure refusal for top-ranked Bob AND Outsider (401/403, zero leaked text/symbols).
    for (const [who, hdr] of [
      ["bob", hdrBob],
      ["outsider", hdrOutsider],
    ]) {
      const r4 = await httpRequest(port, "GET", `${route}/api/v1/graph/views/graph-004`, hdr);
      const r5 = await httpRequest(port, "GET", `${route}/api/v1/graph/views/graph-005`, hdr);
      assert.ok(r4.status === 401 || r4.status === 403, `${who} must be refused (401/403) on graph-004, got ${r4.status}`);
      assert.ok(r5.status === 401 || r5.status === 403, `${who} must be refused (401/403) on graph-005, got ${r5.status}`);
      assert.ok(!r4.body.includes("GraphGenerationId") && !r5.body.includes("path_review_rule"));
    }

    // HTTP Non-mutation pin: POST/PUT/DELETE to graph views MUST return 405!
    for (const method of ["POST", "PUT", "DELETE"]) {
      const mut = await httpRequest(port, method, `${route}/api/v1/graph/views/graph-005`, hdrAlice);
      assert.equal(mut.status, 405, `${method} to graph view must refuse with 405`);
    }

    // 9. Advance repository authority head and verify typed STALE GENERATION MISMATCH REFUSAL
    //    across BOTH CLI and live HTTP for context-packet, GRAPH-004, and GRAPH-005!
    runFg([
      "issue", "open", codeStore, TENANT, CODE_REPO, "1",
      "--trusted-local", "--principal", OWNER_ALICE, "--idempotency-key", "p7-advance-head-issue",
      "--expected-version", "0",
      "--title", "Advance authority head for stale generation test",
      "--body", "Moves RepositoryAuthorityHead strictly past ctxSnapshot.",
    ]);

    // CLI stale refusals:
    const staleCtxCli = runFg([...ctxArgs, `expected_head=${ctxSnapshot}`], { allowFail: true });
    assert.notEqual(staleCtxCli.status, 0, "CLI context packet must refuse stale expected_head");
    staleHeadRefusalsVerified += 1;

    for (const view of ["graph-003", "graph-004", "graph-005"]) {
      const staleG = runFg(
        [
          "graph", "view", codeStore, TENANT, CODE_REPO, "--trusted-local",
          "--view", view, "--principal", OWNER_ALICE, "--expected-head", ctxSnapshot, ...idFlags,
        ],
        { allowFail: true }
      );
      assert.equal(staleG.status, 3, `CLI ${view} must refuse stale expected_head with exit 3`);
      assert.match(staleG.stderr, /source_snapshot_moved/);
      staleHeadRefusalsVerified += 1;
    }

    // HTTP stale refusals (409):
    const staleHttpCtx = await httpRequest(
      port,
      "POST",
      `${route}/api/v1/source/context-initial`,
      { ...hdrAlice, "Content-Type": "application/x-www-form-urlencoded" },
      ctxForm
    );
    assert.equal(staleHttpCtx.status, 409, `HTTP stale context-initial must return 409, got ${staleHttpCtx.status}`);
    staleHeadRefusalsVerified += 1;

    for (const view of ["graph-004", "graph-005"]) {
      const staleHttpG = await httpRequest(
        port,
        "GET",
        `${route}/api/v1/graph/views/${view}?expected_head=${encodeURIComponent(ctxSnapshot)}`,
        hdrAlice
      );
      assert.equal(staleHttpG.status, 409, `HTTP stale ${view} must return 409`);
      staleHeadRefusalsVerified += 1;
    }
  } finally {
    fs.writeFileSync(stopFile, "stop\n");
    await new Promise((resolve) => {
      const killer = setTimeout(() => {
        httpProc.kill("SIGTERM");
        resolve();
      }, 4000);
      httpProc.on("exit", () => {
        clearTimeout(killer);
        resolve();
      });
    });
  }

  // Verify authority head was NOT mutated by any graph/context query after the explicit advance commit!
  const finalG3 = parseJsonLine(
    runFg([
      "graph", "view", codeStore, TENANT, CODE_REPO, "--trusted-local",
      "--view", "graph-003", "--principal", OWNER_ALICE, ...idFlags,
    ]).stdout,
    "final graph-003"
  );
  assert.notEqual(finalG3.authority_head, pinnedHead, "explicit issue commit advanced head");
  const finalG3Repeat = parseJsonLine(
    runFg([
      "graph", "view", codeStore, TENANT, CODE_REPO, "--trusted-local",
      "--view", "graph-003", "--principal", OWNER_ALICE, ...idFlags,
    ]).stdout,
    "final graph-003 repeat"
  );
  assert.equal(finalG3.authority_head, finalG3Repeat.authority_head, "read queries never mutate head");

  const summary = {
    bead: "frankengit-root-doctrine-x2mv.4.64",
    dogfood_files_copied: copiedCount,
    pinned_authority_head: pinnedHead,
    pinned_snapshot_token: ctxSnapshot,
    decisions: {
      context_packet: {
        cli_duration_ms: ctxRun1.duration_ms,
        http_duration_ms: httpContextMs,
        matched_files: ctxPaths,
        byte_identical_repeat: true,
        receipt_sha256: sha256Hex(ctxRun1.stdout),
      },
      decision_lineage_graph_003: {
        cli_duration_ms: g3Run1.duration_ms,
        batches: g3Doc.analysis.batches,
        decisions: g3Doc.analysis.decisions,
        committed_rcrs: g3Doc.analysis.committed_rcrs,
        witness_count: g3Doc.witnesses.length,
        receipt_sha256: sha256Hex(g3Run1.stdout),
      },
      impact_set_graph_004: {
        cli_duration_ms: g4Run1.duration_ms,
        http_duration_ms: httpImpactMs,
        files_scanned: g4Doc.analysis.files_scanned,
        symbols_extracted: g4Doc.analysis.symbols_extracted,
        impact_set_count: g4Doc.analysis.impact_set.length,
        impact_paths: [...impactPaths.entries()],
        isolated_control_excluded: true,
        witnesses: g4Doc.witnesses.map((w) => ({
          algorithm: w.algorithm,
          observed_operations: w.observed_operations,
          decision_path_root: w.decision_path_root,
          result_root: w.result_root,
        })),
        cli_http_byte_identical: true,
        receipt_sha256: sha256Hex(g4Run1.stdout),
      },
      reviewer_suggestion_graph_005: {
        cli_duration_ms: g5Run1.duration_ms,
        http_duration_ms: httpReviewerMs,
        top_reviewer: g5Doc.analysis.reviewer_candidates[0].principal,
        top_reasons: g5Doc.analysis.reviewer_candidates[0].reasons,
        deprovisioned_carol_excluded: true,
        witnesses: g5Doc.witnesses.map((w) => ({
          algorithm: w.algorithm,
          observed_operations: w.observed_operations,
          decision_path_root: w.decision_path_root,
          result_root: w.result_root,
        })),
        cli_http_byte_identical: true,
        receipt_sha256: sha256Hex(g5Run1.stdout),
      },
    },
    ancestry_graph_001_verified: idxAnc.status === 0 && verAnc.status === 0,
    index_build_ms: { lexical: idxLex.duration_ms, symbol: idxSym.duration_ms },
    stale_head_refusals_verified: staleHeadRefusalsVerified,
    authority_safety_verified: true,
  };
  fs.writeFileSync(SUMMARY, JSON.stringify(summary, null, 2) + "\n");
  console.log(JSON.stringify(summary));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
EOF

fge_phase action
fge_assert_cmd P7-E2E-003 'Phase 7 dogfood exit campaign passes across context packet, impact set, reviewer suggestion, determinism, stale refusal, and authority safety' \
  env FG_BIN="$FG_BIN" REPO_ROOT="$REPO_ROOT" WORK="$WORK" SUMMARY="$SUMMARY" node "$DRIVER"

fge_phase assert
fge_assert_cmd P7-E2E-004 'Phase 7 decision receipt artifact exists and is non-empty JSON' test -s "$SUMMARY"
fge_artifact "$SUMMARY" json
fge_assert_contains P7-E2E-005 "$(cat "$SUMMARY")" '"authority_safety_verified": true' \
  'Authority safety invariants verified across all Phase 7 decisions'
fge_assert_contains P7-E2E-006 "$(cat "$SUMMARY")" '"deprovisioned_carol_excluded": true' \
  'Deprovisioned principal excluded from GRAPH-005 reviewer suggestions'
fge_assert_contains P7-E2E-007 "$(cat "$SUMMARY")" '"isolated_control_excluded": true' \
  'Unrelated control file excluded from GRAPH-004 blast-radius impact set'
fge_assert_contains P7-E2E-008 "$(cat "$SUMMARY")" '"ancestry_graph_001_verified": true' \
  'GRAPH-001 commit ancestry graph built and verified against canonical truth'
