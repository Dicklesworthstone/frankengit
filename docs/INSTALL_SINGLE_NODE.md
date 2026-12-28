# Installing FrankenGit (Single-Node Profile)

This guide takes a fresh Linux VM (`x86_64` or `aarch64`) from a verified
single-node release-candidate artifact to a first `git push` from a second
machine, with hardened systemd units, `fg doctor --installation` checks, and a
whole-installation backup and restore runbook.

## Profile Scope, Licence, and Non-Claims

- **Release profile**: Single-node, single-tenant (`frankengit-epic-zy8q.2`).
- **Licence**: `LicenseRef-MIT-OpenAI-Anthropic-Rider` (MIT licence plus the
  OpenAI/Anthropic rider; see [LICENSING_DECISION.md](LICENSING_DECISION.md)).
  Because the rider withholds rights from named parties, these terms are **not**
  OSI-approved open source.
- **Explicit non-claims** (excluded from the single-node release profile):
  - Distributed / multi-region operation (`FG-036b`)
  - Networked ATP-Git transfer (`x2mv.4.88`)
  - Git LFS object transfer (`FG-053`)
  - Hostile / untrusted multi-tenant workflow runners (`FG-071`)
  - Native outbound TLS client inside `fg` (`TlsTransportNotAdmitted`)
- **Release-candidate signing notice**: Release-candidate builds produced via
  `ops/dsr/build-single-node-rc.sh` are signed through the canonical
  `fgit-release` `SignedReleaseManifest` boundary using a clearly labeled test
  release key (`"release_channel": "release_candidate_test_key"` in
  `release-candidate.json`) until the offline production release key is
  published under FG-035 / CG5.

---

## 1. Host Directory Layout and System User

FrankenGit separates executable binaries, repository data, configuration,
runtime state, and backups onto distinct paths (and separate volumes for data
and backups):

| Path | Mode | Owner | Purpose |
| --- | --- | --- | --- |
| `/usr/local/bin/fg` | `0755` | `root:root` | Verified single-node `fg` binary |
| `/usr/local/bin/frankengit` | symlink (`fg`) | `root:root` | Shell-safe second name pointing at `/usr/local/bin/fg` |
| `/usr/local/bin/frankengit-http-stop.sh` | `0755` | `root:root` | Graceful stop-file drain helper (`ExecStop`) |
| `/usr/local/bin/frankengit-backup.sh` | `0755` | `root:root` | Whole-installation backup runner |
| `/var/lib/frankengit` | `0700` | `frankengit:frankengit` | Dedicated data volume for canonical repository storage |
| `/etc/frankengit` | `0750` | `frankengit:frankengit` | `installation.conf`, `frankengit.env`, `repositories.table`, `credentials/` (`0600`), signed release manifest |
| `/run/frankengit` | `0750` | `frankengit:frankengit` | Ephemeral stop/reload control files (`RuntimeDirectory=frankengit`) |
| `/var/backups/frankengit` | `0700` | `frankengit:frankengit` | Dedicated second volume for repository archives, metadata bundles, and `latest-receipt.json` |

Create the unprivileged system user and directories:

```bash
sudo groupadd --system frankengit
sudo useradd --system --gid frankengit --home-dir /var/lib/frankengit \
  --shell /usr/sbin/nologin frankengit

sudo install -d -o frankengit -g frankengit -m 0700 /var/lib/frankengit
sudo install -d -o frankengit -g frankengit -m 0700 /var/backups/frankengit
sudo install -d -o frankengit -g frankengit -m 0750 /etc/frankengit
sudo install -d -o frankengit -g frankengit -m 0750 /etc/frankengit/release
sudo install -d -o frankengit -g frankengit -m 0700 /etc/frankengit/credentials
sudo install -d -o frankengit -g frankengit -m 0750 /run/frankengit
```

Mount your dedicated data volume at `/var/lib/frankengit` and your separate
backup volume at `/var/backups/frankengit` before initializing storage.

---

## 2. Verify Checksums and Signed Release Manifest

Place the downloaded release-candidate bundle directory at `/tmp/fg-rc` (or
produce one locally with `ops/dsr/build-single-node-rc.sh`). Never install an
unverified binary.

First verify `SHA256SUMS` and inspect `release-candidate.json` (confirming the
exact commit SHA, target triple, and linkage / minimum glibc version):

```bash
cd /tmp/fg-rc
sha256sum -c SHA256SUMS
cat release-candidate.json
```

Next verify the Ed25519 `fgit-release` `SignedReleaseManifest` against the
independently obtained verifying key (`release-key.pub`):

```bash
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)  FG_ASSET="fg-linux-amd64" ;;
  aarch64) FG_ASSET="fg-linux-arm64" ;;
  *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

"/tmp/fg-rc/${FG_ASSET}" release rc-manifest verify \
  --manifest /tmp/fg-rc/manifest.signed \
  --pubkey-file /tmp/fg-rc/release-key.pub \
  --asset "${FG_ASSET}=/tmp/fg-rc/${FG_ASSET}" \
  --asset "release-candidate.json=/tmp/fg-rc/release-candidate.json" \
  --asset "SHA256SUMS=/tmp/fg-rc/SHA256SUMS" \
  --asset "packaging/frankengit-http.service=/tmp/fg-rc/packaging/frankengit-http.service" \
  --asset "packaging/frankengit-http-stop.sh=/tmp/fg-rc/packaging/frankengit-http-stop.sh" \
  --asset "packaging/frankengit-backup.service=/tmp/fg-rc/packaging/frankengit-backup.service" \
  --asset "packaging/frankengit-backup.timer=/tmp/fg-rc/packaging/frankengit-backup.timer" \
  --asset "packaging/frankengit-backup.sh=/tmp/fg-rc/packaging/frankengit-backup.sh" \
  --asset "packaging/installation.conf.example=/tmp/fg-rc/packaging/installation.conf.example" \
  --asset "packaging/frankengit.env.example=/tmp/fg-rc/packaging/frankengit.env.example" \
  --asset "packaging/repositories.table.example=/tmp/fg-rc/packaging/repositories.table.example"
```

If any asset or signature byte has been tampered with, `fg release rc-manifest verify`
exits `3` with a typed `refusal_cause` (`artifact_checksum_mismatch` or
`artifact_manifest_signature_invalid`).

Install the verified binary, helper scripts, and signed manifest:

```bash
sudo install -o root -g root -m 0755 "/tmp/fg-rc/${FG_ASSET}" /usr/local/bin/fg
sudo ln -sfn fg /usr/local/bin/frankengit
sudo install -o root -g root -m 0755 /tmp/fg-rc/packaging/frankengit-http-stop.sh /usr/local/bin/frankengit-http-stop.sh
sudo install -o root -g root -m 0755 /tmp/fg-rc/packaging/frankengit-backup.sh /usr/local/bin/frankengit-backup.sh
sudo install -o frankengit -g frankengit -m 0644 /tmp/fg-rc/manifest.signed /etc/frankengit/release/manifest.signed
sudo install -o frankengit -g frankengit -m 0644 /tmp/fg-rc/release-key.pub /etc/frankengit/release/release-key.pub
```

---

## 3. First-Run Initialization and One-Time Setup Token Claim

Initialize the storage root, first canonical repository, catalog, `0600`
credential header, environment file, `installation.conf`, and one-time
`fg_setup_<64hex>` setup token:

```bash
sudo -u frankengit /usr/local/bin/fg setup init \
  /var/lib/frankengit /etc/frankengit \
  --route /default/initial.git \
  --listen 127.0.0.1:8080 \
  --stop-file /run/frankengit/stop \
  --backup-receipt-file /var/backups/frankengit/latest-receipt.json \
  --artifact-manifest /etc/frankengit/release/manifest.signed \
  --artifact-pubkey /etc/frankengit/release/release-key.pub \
  --binary-path /usr/local/bin/fg
```

Copy the one-time `setup_token` (`fg_setup_...`) from the JSON receipt and
claim it immediately to create the first operator principal and its canonical
`fg_pat_<64hex>` bearer token (atomically revoking the setup token):

```bash
sudo -u frankengit /usr/local/bin/fg setup claim /etc/frankengit \
  --token "<fg_setup_...>" \
  --idempotency-key "initial-operator-bootstrap-1" \
  --label "initial-operator"
```

Store the returned `operator_token` (`fg_pat_...`) securely in your password
manager — it is printed once, and only its SHA-256 digest is committed to
canonical repository state. Any reuse, expiry, or tampering of the setup token
is refused with exit code `3` and a typed `refusal_cause`.

---

## 4. Install and Start systemd Units

Install the hardened service and backup timer units, validate them with
`systemd-analyze verify`, enable them, and start the continuous HTTP service:

```bash
sudo install -o root -g root -m 0644 /tmp/fg-rc/packaging/frankengit-http.service /etc/systemd/system/frankengit-http.service
sudo install -o root -g root -m 0644 /tmp/fg-rc/packaging/frankengit-backup.service /etc/systemd/system/frankengit-backup.service
sudo install -o root -g root -m 0644 /tmp/fg-rc/packaging/frankengit-backup.timer /etc/systemd/system/frankengit-backup.timer

sudo systemd-analyze verify \
  /etc/systemd/system/frankengit-http.service \
  /etc/systemd/system/frankengit-backup.service \
  /etc/systemd/system/frankengit-backup.timer

sudo systemctl daemon-reload
sudo systemctl enable --now frankengit-http.service
sudo systemctl enable --now frankengit-backup.timer
```

Run an immediate initial backup so the second volume has a verified snapshot
and `latest-receipt.json` before running installation health checks:

```bash
sudo systemctl start frankengit-backup.service
```

Verify the full installation with `fg doctor --installation`:

```bash
sudo -u frankengit /usr/local/bin/fg doctor --installation /etc/frankengit --json
```

All seven operational checks (`binary_manifest_checksum`,
`storage_root_permissions`, `credential_file_modes`, `catalog_validity`,
`listener_bind_profile`, `data_volume_free_space`, `latest_backup_receipt_age`)
must report `"status":"pass"` and exit `0`. The `installation_entitlement` check
is display-only and never blocks operation or changes behaviour.

To confirm graceful drain and crash recovery:

```bash
sudo systemctl stop frankengit-http.service
sudo journalctl -u frankengit-http.service -n 20 --no-pager | grep smart_http_drained
sudo systemctl start frankengit-http.service
```

---

## 5. Reaching FrankenGit from a Second Machine

`fg serve-http` binds strictly to loopback (`127.0.0.1:8080`) by default
because `fg` does not link a native TLS library. Expose it to a second machine
using one of three ratified paths (see [SERVING_PROFILES.md](SERVING_PROFILES.md)
and [SECURITY_OVERVIEW_SINGLE_NODE.md](SECURITY_OVERVIEW_SINGLE_NODE.md)):

### Option A: On-Host TLS Reverse Proxy (HTTPS)

Terminate HTTPS on the same VM (for example with Caddy or nginx) and proxy
strictly to `http://127.0.0.1:8080`:

```caddyfile
git.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### Option B: Cloud Session Manager or SSH Port Forwarding (No Public Port)

Keep port 443 closed and forward loopback `8080` from your workstation:

```bash
# SSH tunnel:
ssh -N -L 8080:127.0.0.1:8080 admin@<vm-host>

# Or AWS Systems Manager Session Manager:
# aws ssm start-session --target <instance-id> \
#   --document-name AWS-StartPortForwardingSession \
#   --parameters '{"portNumber":["8080"],"localPortNumber":["8080"]}'

# Or Google Cloud IAP:
# gcloud compute start-iap-tunnel <instance-name> 8080 --local-host-port=localhost:8080
```

### Option C: Pure-Rust Git SSH (`fg serve-ssh`)

`fg serve-ssh` provides pure-Rust Ed25519 SSH transport encryption directly on
a non-loopback address and authenticates canonical deploy keys live from the
repository head (`fg deploy-key create|rotate|revoke` + `--canonical-deploy-keys`).
Configure the authority that owns the installed accounts; when it is the same
repository, repeat its storage root and IDs. Add `--identity-object-format sha256`
if that authority uses SHA-256. The identity settings also enforce owner lifecycle
for file-backed and inline keys:

```bash
sudo -u frankengit /usr/local/bin/fg serve-ssh \
  /var/lib/frankengit/<tenant>-<repo> <tenant> <repo> 0.0.0.0:2222 \
  --host-key-file /etc/frankengit/ssh_host_ed25519_key \
  --identity-storage-root /var/lib/frankengit/<identity-tenant>-<identity-repo> \
  --identity-tenant <identity-tenant> --identity-repository <identity-repo> \
  --canonical-deploy-keys --allow-receive --continuous --stop-file /run/frankengit/ssh-stop
```

---

## 6. First `git push` and `git clone` from a Second Machine

From your workstation (using either `https://git.example.com/default/initial.git`
for Option A or `http://127.0.0.1:8080/default/initial.git` for Option B):

```bash
export FG_URL="http://127.0.0.1:8080/default/initial.git"
export FG_TOKEN="<fg_pat_...>"

mkdir -p ~/fg-smoke && cd ~/fg-smoke
git init -b main
printf 'hello frankengit\n' > README.md
git config user.name "Operator"
git config user.email "operator@example.com"
git add README.md
git commit -m "Initial commit"

git -c "http.extraHeader=Authorization: Bearer ${FG_TOKEN}" \
  push "$FG_URL" main:refs/heads/main

git -c "http.extraHeader=Authorization: Bearer ${FG_TOKEN}" \
  clone "$FG_URL" ~/fg-smoke-clone
```

Rotate or revoke the operator token at any time without restarting `fg`:

```bash
sudo -u frankengit /usr/local/bin/fg token rotate \
  /var/lib/frankengit/<tenant>-<repo> <tenant> <repo> \
  --trusted-local --principal <operator-principal-id> \
  --idempotency-key rotate-1 --number 1 --expected-version 1
```

---

## 7. Whole-Installation Backup and Restore Runbook

Single-repository `fg backup export` captures one repository's complete
canonical authority state and admitted Git object closure (plus optional paired
LFS custody via `--lfs-root`/`--lfs-output`), and explicitly excludes external
host keys, routing tables, credentials, forge custody payloads (`forge-custody`),
workflow artifact custody, and installation configuration
(`crates/fgit-node/src/source_retrieval/backup/repository/mod.rs:104-108`).

### What a Whole-Installation Backup Contains

`frankengit-backup.timer` invokes `frankengit-backup.service`
(`/usr/local/bin/frankengit-backup.sh`) daily. Every run stages into a private
temporary directory on the dedicated backup volume
(`/var/backups/frankengit/runs/.staging-<UTC-timestamp>.<pid>/`) before
promoting to `/var/backups/frankengit/runs/<UTC-timestamp>/`, so interrupting
a run at any stage leaves the previous `latest-receipt.json` and earlier run
archives intact.

For every repository declared in `/etc/frankengit/repositories.table`, the
script captures in strict order (repository archive first, custody payloads
second, verified against the captured authority head):

1. **Read-only store inventory and derived limits** via
   `fg backup inventory <root> <tenant> <repo> --trusted-local`, detecting the
   repository's native object format (`sha1` or `sha256`) and computing
   `--max-archive-bytes`, `--max-blob-bytes`, and `--max-objects` from the
   store's own inventory plus margin up to the documented ceilings (so
   repositories above 1 GiB or blobs above 32 MiB back up without editing the
   script).
2. **Repository source archive (`.fgsrc`) and LFS custody companion (`.fglf`)**
   via `fg backup export --trusted-local` using the derived limits and, whenever
   the catalog row configures an `lfs_root` (not `-`), paired
   `--lfs-root`/`--lfs-output`. Both SHA-256 checksums and payload counts/bytes
   are recorded.
3. **Release assets, issue/PR attachments, and configured workflow artifacts**
   via `fg backup export-custody <root> <archive.fgsrc> <custody-dir> --trusted-local --expected-archive-sha256 <archive_sha256>`
   (adding `--workflow-artifact-root <dir>` when `FG_WORKFLOW_ARTIFACT_ROOT` is
   configured). It enumerates ONLY the payloads referenced by the captured
   `.fgsrc` authority head from `<storage-root>/forge-custody` (and the
   workflow artifact root when configured), verifies every SHA-256 digest while
   copying, refuses on unreadable/missing/modified payloads, and records
   payload count, total bytes, and `custody_manifest_sha256`. Payloads uploaded
   after the `.fgsrc` capture are allowed as unreferenced extras; a payload
   referenced by the captured head that is missing or altered fails closed.
4. **Whole-installation metadata bundle** (`installation-metadata.tar.gz`, mode
   `0600`) containing `/etc/frankengit` (`installation.conf`, `frankengit.env`,
   `repositories.table`, `credentials/`, `setup-token.json`, `release/`), plus
   optional `account-state.tar.gz` (`FG_ACCOUNT_STATE_DIR`) and
   `ssh-host-keys.tar.gz` (`FG_SSH_HOST_KEY_DIR`). A configured directory that
   does not exist makes the backup incomplete.
5. **Files outside these directories** (`installation-files.tar.gz`, mode
   `0600`, only when there are any). The installation may name files anywhere:
   the catalog (`FG_REPOSITORIES_FILE`), a credential table in a catalog row,
   the files in `installation.conf` (`catalog_file`, `env_file`,
   `setup_token_file`, `artifact_manifest_file`, `artifact_manifest_pubkey`,
   `entitlement_file`, `ssh_host_key_file`), the trusted proxy profile and its
   secret, and `--entitlement-file` in `FG_ALLOW_FLAGS`. A symbolic link is
   followed, and each link on the way is archived too. The names in the archive
   are relative to `/`. If `/etc/frankengit` itself is a link, the content of
   the directory behind it is archived under the name `frankengit`.
6. **Check of an unpacked copy.** The script unpacks these archives into its
   private staging directory and looks up every named file in the copy. Only an
   item that is there with the same content is listed in
   `"single_repo_backup_exclusions_covered"`. A file that is missing,
   unreadable, or different is listed in `"omitted"`. When a file changes while
   the archives are written, the script writes them again, up to three times.
7. **Rotation restore drill**: each run selects one repository archive in
   rotation (preferring never-proven or oldest-proven repositories; verifying
   the previously written retained archive when still present on disk so
   post-write corruption is caught), checks available scratch space first
   (recording `skipped_scratch_space` without failing the backup when space is
   insufficient), restores into a private scratch directory, verifies the
   restored authority head generation, Git object count, LFS companion, and
   custody payloads, and removes only that scratch directory.
8. **Atomic completeness receipt** (`/var/backups/frankengit/latest-receipt.json`,
   `schema_version: 2`): published after every file of the run has been written
   to the disk (`fsync`), always atomically, with `"complete": true|false`,
   an `"omitted"` list naming every omitted item and exact reason,
   `"last_complete_created_at_unix"` (preserving the previous complete backup's
   timestamp when a run is incomplete), and per-repository
   `"last_proven_restore_unix"` / `"last_restore_drill_status"`. When
   `"complete"` is `false`, the script publishes the receipt and exits non-zero.
   Legacy v1 receipts lacking `"complete"` are reported as `"completeness unknown"`
   and never treated as complete.

These things are not part of the backup, so keep a copy of them elsewhere:

- the systemd units and your changes to them,
- the configuration of the reverse proxy and its TLS certificates,
- the receipts in `--import-receipts-dir`,
- a directory outside `/etc/frankengit` that a symbolic link in
  `/etc/frankengit` leads to, if no setting names a file in it. The backup is
  then incomplete, and the receipt names the link.

Two settings in `FG_ALLOW_FLAGS` are only checked: the repository of
`--identity-storage-root` must be in the catalog, and `--capacity-state-dir`
must lie in one of the archived directories. Otherwise the backup is incomplete.

Verify backup completeness, freshness, and restore-drill status at any time with:

```bash
sudo -u frankengit /usr/local/bin/fg doctor --installation /etc/frankengit --json
```

### Space for backups

Every run is a full copy: all repositories, LFS objects, release assets,
attachments and artifacts. The script never removes an old run. At the end it
prints a warning when the backup volume has less room left than this run took
plus a quarter. The next run would then probably fail.

A run that is killed (out of memory, power cut) cannot clean up. It can leave
folders named `.staging-*` and `.state-*` in `/var/backups/frankengit/runs/`
and `drill-*` in `/var/backups/frankengit/.restore-drill-scratch/`. No later
run uses or removes them. They take space, and `.state-*` can hold unpacked
credentials. Remove them by hand while no backup is running.

Look at the sizes, and decide how many runs you want to keep:

```bash
sudo du -sh /var/backups/frankengit/runs/*
df -h /var/backups/frankengit
```

Before you remove a run, look into `latest-receipt.json`:

- Keep the run that `"run_id"` names.
- If `"complete"` is `false`, also keep the newest complete run. Its time is in
  `"last_complete_created_at_unix"`; the directories in `runs/` are named by
  the UTC time.
- The restore drill reads the archive of the previous run. Without it the drill
  checks the archive of the current run instead.

### Destroy-and-Restore Procedure

To restore an entire single-node installation onto a replacement VM from a
complete backup run directory `/var/backups/frankengit/runs/<RUN_ID>`:

1. Install the verified `fg` binary and system user (Sections 1–2).
2. Confirm `"complete": true` in `latest-receipt.json` and verify every
   recorded SHA-256 (`archive_sha256` for each `.fgsrc`, `lfs_archive_sha256`
   for each `.fglf` companion, `custody_manifest_sha256` for each
   `custody-manifest.json`, `metadata_sha256` for
   `installation-metadata.tar.gz`, and `files_sha256`, `account_state_sha256`
   and `ssh_host_keys_sha256` when the receipt has them).
3. Restore `/etc/frankengit` from `installation-metadata.tar.gz` preserving mode
   `0600` on every private file (and, if configured, extract optional
   `account-state.tar.gz` and `ssh-host-keys.tar.gz` to their parent directories):
   ```bash
   sudo tar -xzpf /var/backups/frankengit/runs/<RUN_ID>/installation-metadata.tar.gz -C /etc
   ```
   When the run has an `installation-files.tar.gz`, restore the files outside
   `/etc/frankengit` to their old places:
   ```bash
   sudo tar -xzpf /var/backups/frankengit/runs/<RUN_ID>/installation-files.tar.gz -C /
   ```
   `tar` restores the owner and the mode of these files. It creates missing
   directories on the way as `root` with mode `0755`; give them the mode they
   had before.
4. For each repository entry in `latest-receipt.json`, restore its verified
   canonical state (and optional LFS companion) into an empty new root
   `/var/lib/frankengit/<tenant>-<repo>` using `fg backup restore` with the
   receipt's `derived_limits` (preserving the exact tenant, repository, and
   incarnation identities pinned in `/etc/frankengit/repositories.table`, and
   choosing a `--destination-instance` distinct from the source node's instance
   ID, e.g. `2` when restoring an initial instance-`1` installation):
   ```bash
   sudo -u frankengit /usr/local/bin/fg backup restore \
     /var/backups/frankengit/runs/<RUN_ID>/repo-<tenant>-<repo>.fgsrc \
     /var/lib/frankengit/<tenant>-<repo> \
     --expected-sha256 <archive_sha256> \
     --destination-instance 2 \
     --max-archive-bytes <derived_max_archive_bytes> \
     --max-blob-bytes <derived_max_blob_bytes> \
     --max-objects <derived_max_objects> \
     --trusted-local
   ```
   When the repository has an LFS companion (`lfs_archive_path`), pass
   `--lfs-archive <lfs_archive_path> --expected-lfs-sha256 <lfs_archive_sha256>`
   to the same `fg backup restore` command (which installs verified LFS custody
   under `<storage-root>/lfs`; if the catalog row names a separate `lfs_root`,
   point the catalog row at `<storage-root>/lfs` or copy the verified custody
   directory into `lfs_root` with mode `0700`).
5. Restore release assets, issue/PR attachments, and (if configured) workflow
   artifacts into the restored storage root using the payload-only custody
   restore command (verified against the restored canonical authority head,
   without replaying canonical events):
   ```bash
   sudo -u frankengit /usr/local/bin/fg backup restore-custody \
     /var/lib/frankengit/<tenant>-<repo> \
     /var/backups/frankengit/runs/<RUN_ID>/custody-<tenant>-<repo> \
     <tenant> <repo> \
     --expected-manifest-sha256 <custody_manifest_sha256> \
     --object-format <sha1|sha256> \
     --trusted-local
   ```
   Add `--workflow-artifact-root <restored-workflow-artifact-root>` when
   `workflow_artifacts_configured` is `true`.
6. Confirm `fg doctor --installation /etc/frankengit --json` reports all seven
   operational checks passing (`exit 0`).
7. Start `frankengit-http.service` and verify stock `git clone`, LFS download,
   release asset download, and attachment download against every restored route.
