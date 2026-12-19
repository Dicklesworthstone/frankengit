# FrankenGit Dogfood Forge Deployment Slots (`ops/forge/`)

This directory defines the repository-owned immutable deployment-slot layout
and switchover operator (`deploy-slot.sh`, `slot_canary.py`, `forge.sh`, and
`systemd/` templates) that decouple live dogfood services from any mutable
development checkout.

## Why Version-Coupled Slots Exist

Running `frankengit-forge-pages.service` out of a mutable swarm checkout while
`frankengit-forge.service` and `frankengit-forge-asupersync.service` run older
pinned `fg` binaries causes silent version skew (e.g. HTTP 404/405 failures on
newly added APIs such as `GET /api/v1/visibility`).

Every release slot under `<deploy-root>/releases/<slot-id>/` binds:
- `bin/fg` (mode `0500`, SHA-256 committed in `slot-manifest.json`);
- `bin/forge.sh` (mode `0500`, defaulting `FG=<deploy-root>/current/bin/fg`);
- `web/` extracted strictly via `git archive <sha> web/` (immutable snapshot,
  deterministic `web_tree_sha256`);
- `slot-manifest.json` + `slot-manifest.sha256` with the compiled Policy
  Delivery Loss Matrix and signed anytime-valid `e_fdr` shadow-canary card.

## Standard Operator Workflow

1. **Stage an immutable slot** (checks `MIN_FREE_MIB >= 2048`, sets `0500` on
   `fg`, archives `web/` from `<sha>`, prunes inactive slots past `5` without
   touching `current` or `previous`):
   ```bash
   ops/forge/deploy-slot.sh stage \
     --deploy-root /data/frankengit-forge \
     --repo-root /data/projects/frankengit \
     --git-sha <commit-sha> \
     --fg-bin /path/to/verified/fg
   ```
2. **Run pre-switchover compatibility & shadow-canary probe** (launches a
   disposable loopback `fg serve-http` using the staged slot's own `fg` and
   `web/`, verifies `GET /api/v1/visibility` HTTP 200 canonical v1 JSON, runs
   `bun web/src/viewer/generate.ts --local --no-mirror-fallback`, runs
   `web/src/viewer/recovery_probe.ts`, verifies clean stop-file drain with
   `in_flight == 0`, and evaluates the integer-only E-Process + Policy Delivery
   Loss Matrix):
   ```bash
   ops/forge/deploy-slot.sh probe \
     --slot /data/frankengit-forge/releases/<slot-id> \
     --update-manifest
   ```
   Pass `--qualify-script scripts/dogfood_qualify.sh` once `frankengit-znx5`
   lands to chain live host qualification into the preflight gate.
3. **Activate atomically** (re-runs probe, stops `frankengit-forge-pages.timer`,
   gracefully drains both `frankengit-forge.service` and
   `frankengit-forge-asupersync.service`, atomically updates `previous` and
   `current` symlinks via `ln -sfn` + `mv -Tf`, restarts daemons, and
   automatically rolls back if post-switchover health fails):
   ```bash
   ops/forge/deploy-slot.sh activate \
     --deploy-root /data/frankengit-forge \
     --slot /data/frankengit-forge/releases/<slot-id>
   ```
4. **Explicit manual rollback** (verifies `previous` manifest integrity,
   drains cleanly, swaps `current` back to `previous`, and restarts):
   ```bash
   ops/forge/deploy-slot.sh rollback --deploy-root /data/frankengit-forge
   ```

## Installing Unit Templates

Copy the repository-owned templates under `ops/forge/systemd/` into
`~/.config/systemd/user/` and run `systemctl --user daemon-reload`. Remove any
legacy `frankengit-forge-asupersync.service.d/binary.conf` drop-in pinning an
older binary so both daemons and the pages timer share `<deploy-root>/current/`.

## Non-Claims

- Automated tests (`scripts/e2e/suites/operator/deploy_slot_switchover.sh`) run
  hermetically in temporary directories on loopback ports and never mutate live
  `/data/frankengit-forge`, host systemd units, or Cloudflare KV.
- The E-Process + Policy Delivery Loss Matrix card is an advisory promotion
  gate only (`AGENTS.md §8`); it never grants repository access, mutates refs,
  or bypasses canonical visibility checks.
