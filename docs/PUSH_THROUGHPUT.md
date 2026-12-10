# Loopback Multi-Agent Push Throughput Baseline (`frankengit-epic-zy8q.54`)

- **Bead:** `frankengit-epic-zy8q.54`
- **Source revision:** `d0ce79d2cbff06ffa37f2fd283a2af3a950cd28a` (clean `HEAD`; `fg` built `--profile release-perf` at `5217b7195`, `sha256:53d513a3f826d384f0fdacb4ff4a58fb950ea489088fe26cee000499affddb17`; Rust `nightly-2026-08-31`; Linux x86_64)
- **Git client:** pinned oracle `git 2.54.0` (`scripts/e2e/oracle/pins.tsv`)
- **Primary evidence artifact (`frankengit.benchmark.evidence.v1`):** [`docs/evidence/push-throughput-2026-12-10.ndjson`](evidence/push-throughput-2026-12-10.ndjson) (2,677 NDJSON lines: `begin`, 2,665 per-attempt `sample` records across baseline + A-A control, 10 `step_summary` records, and `terminal`)
- **Harness:** [`scripts/bench/push_workload.py`](../scripts/bench/push_workload.py) (reusable against external targets via `--mode external --target-url <url> [--stop-on-throttle]` for `frankengit-epic-zy8q.55` and `frankengit-epic-zy8q.72`), unit/integration suite [`scripts/bench/test_push_workload.py`](../scripts/bench/test_push_workload.py), and E2E benchmark suite [`scripts/e2e/suites/benchmark/push_bench.sh`](../scripts/e2e/suites/benchmark/push_bench.sh).

## 1. Workload and Oracle

Sixteen concurrent agent clones (`--agents 16`) push against one loopback `fg serve-http` listener (`--max-in-flight 16 --session-timeout-secs 120 --allow-receive --continuous`). On every scheduled attempt, each agent edits its own small source file (`src/agent_XX.rs`) and appends one JSONL row to a shared tracked ledger (`data/ledger.jsonl`, seeded at 1,200 rows to match `.beads/issues.jsonl`'s dominant byte shape). Seventy-five percent of pushes target the agent's own branch (`refs/heads/agent/XX`) and 25% (`--main-every 4`) contend on `refs/heads/main`, executing a real `git fetch origin main` + `git rebase origin/main` (union-append resolution on `data/ledger.jsonl`) + retry up to 3 times after a non-fast-forward rejection.

Every pass (`baseline` and an independent fresh-instance `aa_control` repeat) finishes with a mandatory correctness oracle (`git ls-remote` tip equality across all 18 refs + `git clone --mirror` + `git fsck --full --strict`) and clean `--stop-file` drain (`smart_http_drained`).

## 2. Measured Loopback Throughput (Per-Agent Principals, 60 s Holds, A-A Control)

Each of the 16 agents authenticates with its own `PrincipalId` in `frankengit-http-credentials-v1` (`--principal-mode per-agent`), exercising the single-repository write path without hitting the per-principal `PushQuota::default()` ceiling (see §3).

| Step | Offered/min | Baseline Accepted/min | A-A Accepted/min | Baseline p50 / p95 / p99 (ms) | A-A p50 / p95 / p99 (ms) | Baseline NFF / Retries | A-A NFF / Retries | Non-NFF Refusals / 429s |
|---:|---:|---:|---:|---|---|---:|---:|---:|
| 1 | 60 | 60.00 | 60.00 | 90.0 / 108.7 / 125.1 | 99.3 / 119.6 / 137.9 | 0 / 0 | 0 / 0 | 0 |
| 2 | 120 | 120.00 | 120.00 | 195.9 / 253.9 / 302.2 | 201.4 / 259.2 / 287.7 | 0 / 0 | 0 / 0 | 0 |
| 3 | 240 | 232.12 | 239.00 | 212.7 / 1,468.6 / 2,153.8 | 196.9 / 905.0 / 1,235.9 | 63 / 92 | 27 / 38 | 0 |
| 4 | 480 | **262.43** | **281.18** | 1,224.1 / 3,430.1 / 7,039.3 | 1,099.1 / 3,454.9 / 5,929.0 | 168 / 250 | 176 / 243 | 0 |
| 5 | 720 | 233.43 | 222.80 | 1,671.0 / 3,669.3 / 5,616.0 | 1,660.8 / 4,716.4 / 7,673.7 | 192 / 277 | 174 / 254 | 0 |

### Headline Summary

- **Sustained accepted push ceiling (16 agents, 1 repo, per-agent principals):** **262.43 pushes/min** (baseline) vs **281.18 pushes/min** (A-A control) — an A-A reproducibility spread of **18.75 pushes/min (6.67%)** and aggregate `p95` A-A noise of **100.7 ms** (3.0%).
- **Low-latency operating band (`p99 <= 305 ms`, zero NFF contention):** **120.00 pushes/min** in both passes (`p50 = 196–201 ms`, `p99 = 288–302 ms`).
- **Refusal / throttle onset (per-agent principals):** **none (`null`)** up to 720/min offered; zero HTTP 429/5xx/transport errors across all 2,665 push attempts (`925` accepted baseline + `940` accepted A-A = `1,865` accepted pushes).
- **Correctness oracle:** both `baseline` (`fsck-strict-ok:refs=18:sha256=4d6f6ecb83f665a3`) and `aa_control` (`fsck-strict-ok:refs=18:sha256=52a60903ed1ad4ff`) passed `git ls-remote` tip matching, `git fsck --full --strict`, and clean `smart_http_drained` shutdown.

## 3. Observed Negative Results (`NEG-051`, `NEG-052`)

Both observed negative behaviors are recorded in [`docs/NEGATIVE_EVIDENCE_LEDGER.md`](NEGATIVE_EVIDENCE_LEDGER.md) and [`registries/negative_evidence.tsv`](../registries/negative_evidence.tsv):

1. **`NEG-051` — Saturation throughput regression and absence of early backpressure shedding above ~262–281 pushes/min:** Pushing offered rate from 480 to 720 pushes/min across 16 agents causes accepted throughput to *fall* in both passes (`262.43 -> 233.43/min`, `-11.0%` baseline; `281.18 -> 222.80/min`, `-20.8%` A-A) as `main`-branch NFF retries (`168–192` per minute) and serialized single-writer `WriterGate` queuing inflate `p50` to `1.66–1.67 s` and `p99` to `5.62–7.67 s` without firing any typed backpressure refusal (`refusal_onset = null`).
2. **`NEG-052` — Shared-principal `PushQuota::default()` 120/min cap and burst sawtooth:** In the companion 16-agent `--principal-mode shared` probe (`release-perf` `fg`, steps `30,60,120,240,480,960` at 20 s holds), sharing one `PrincipalId` hits `PushQuota::default()` (`crates/fgit-node/src/lib.rs:5761`, 120 events per 60 s window per principal) with clean **HTTP 429 Too Many Requests** starting at 240/min offered (`21/80` throttled at 240/min, `140/161` at 480/min, `280/327` at 960/min), capping sustained rate at **120.0 pushes/min** (< 50% of engine capacity) with window-boundary sawtooth drops (`177 -> 60 -> 120/min`). Multi-agent swarms must issue distinct per-agent `PrincipalId` credentials to use full single-writer capacity.

## 4. Replay Commands and Non-Claims

```bash
# Exact replay of the committed 60 s-hold A-A baseline artifact:
TMPDIR=/tmp \
GIT_EXEC_PATH=/data/ssd/tmp/frankengit-followthrough-artifacts-20261126/oracle/installs/git-2.54.0/libexec/git-core \
python3 scripts/bench/push_workload.py \
  --mode loopback --principal-mode per-agent \
  --fg /path/to/release-perf/fg \
  --git /path/to/git-2.54.0/bin/git \
  --agents 16 --steps 60,120,240,480,720 --step-seconds 60 \
  --max-in-flight 16 --ledger-lines 1200 --build-profile release-perf \
  --aa-control --out docs/evidence/push-throughput-2026-12-10.ndjson

# Default 10-minute (600 s) steady-state hold replay:
python3 scripts/bench/push_workload.py \
  --mode loopback --principal-mode per-agent \
  --fg /path/to/release-perf/fg --agents 16 \
  --steps 60,120,240,480,720 --step-seconds 600 --aa-control \
  --out /tmp/push-throughput-600s.ndjson

# E2E benchmark suite (short default smoke ramp):
FG_BIN=/path/to/fg bash scripts/e2e/suites/benchmark/push_bench.sh
```

- **Non-claims:** These measurements cover a single loopback `fg serve-http` process on one local Linux host with synthetic agent commits (plus a 1,200-row JSONL ledger) and 60 s step holds (matching the 60 s `PushQuota` window, shorter than the CLI's 600 s default hold). They do not measure TLS/proxy hop overhead or multi-account isolation (`frankengit-epic-zy8q.55`), GitHub comparison (`frankengit-epic-zy8q.72`), or multi-GB pack push workloads.
- **Licensing:** FrankenGit is licensed under `LicenseRef-MIT-OpenAI-Anthropic-Rider` ([`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md)); these terms are not OSI-approved.
