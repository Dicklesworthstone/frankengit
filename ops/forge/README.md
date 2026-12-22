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
   drains cleanly, swaps `current` back to `previous`, and restarts). It changes
   the program, not the stored data; read the next section first:
   ```bash
   ops/forge/deploy-slot.sh rollback --deploy-root /data/frankengit-forge
   ```

## Before You Move a Forge to a Newer Build

Three things went wrong, or nearly, when the public frankengit forge moved from
a December 8 build to `0aa6090db` on December 22, 2026. Check them on a copy first.

**A symlink swap is not always a rollback.** One push of 64 or more objects
through a build that contains `2c0be8244` stores them in a form that older
builds cannot read. They then fail every clone with `MissingCanonicalObject`
(`frankengit-rollback-after-bulk-push-015yy`). `deploy-slot.sh rollback` and the
automatic rollback of `activate` change only the program. For such a move:

- stop the sync timer, let a running sync finish, stop the server, and only then
  finish a copy of `storage/`;
- to go back, set the newer `storage/` aside, restore the copy, set `index/`
  aside as well (its ownership marker does not survive copying, and the server
  builds a new one), start the old program, and let the sync job push again;
- keep other writes closed until you accept the new build. What was written only
  on the forge after the copy is lost by going back.

**A forge from before repository ownership has no owner.** It answers
`"visibility":"uncontrolled"`, and the page generator and the Worker refuse it.
Record an owner once, with the server running:

```bash
FG=/data/frankengit-forge/current/bin/fg
AT=("$STORAGE" "$TENANT" "$REPO" --trusted-local --principal "$OWNER_PRINCIPAL")
"$FG" account create "${AT[@]}" --idempotency-key forge-owner-1 --number 1 \
  --account-principal "$OWNER_PRINCIPAL" --kind human --handle <owner>
"$FG" account create "${AT[@]}" --idempotency-key forge-sync-1 --number 2 \
  --account-principal "$SYNC_PRINCIPAL" --kind human --handle github-sync
"$FG" account repo assign "${AT[@]}" --idempotency-key forge-owner-assign-1 \
  --account 1 --repo-id "$REPO" --route "/$REPO.git"
"$FG" account repo set-visibility "${AT[@]}" --idempotency-key forge-public-1 \
  --repo-id "$REPO" --visibility public
"$FG" account repo grant-collaborator "${AT[@]}" --idempotency-key forge-sync-grant-1 \
  --repo-id "$REPO" --account 2 --permission write
```

Between `assign` and `set-visibility` the repository is private, for about two
seconds. **Without the last command the sync job gets HTTP 403 from then on**, and
the forge silently stops following its upstream. Its token stays limited to the
refs in the credentials file.

**The first start is slow.** The server prepares its view of the repository before
it can answer Git. That took 17 s for 89,212 objects with files in the system cache
and 67 s without. A client that arrives earlier can get HTTP 503. Later starts took
under 2 s.

To move one forge and leave the other alone, pass `--service-hook`. The default
hook restarts both.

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
