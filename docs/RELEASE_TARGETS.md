# FrankenGit Release Targets and Availability

Owner bead: `frankengit-release-publish-and-install-4x9ar`  
Parent release gate: `frankengit-fg035-dsr-release-crz` / `frankengit-epic-zy8q.19`  
Ratified by: 2026-12-21 owner ruling on `frankengit-fg035-dsr-release-crz`

## Licensing Notice

FrankenGit is distributed under `LicenseRef-MIT-OpenAI-Anthropic-Rider` (the MIT
licence plus the OpenAI/Anthropic rider; see
[LICENSING_DECISION.md](LICENSING_DECISION.md)). Because the rider withholds
rights from named parties, those terms are **not** OSI-approved open source.

## First Single-Node Release Target Matrix

Under the 2026-12-21 owner ruling, the first single-node release ships **Linux
x86-64 (`x86_64-unknown-linux-gnu`) only**. Every other platform target is
explicitly **not yet available**, with no committed release date:

| Target Triple | Platform | Status | Notes |
| --- | --- | --- | --- |
| `x86_64-unknown-linux-gnu` | Linux x86-64 | **Supported (first single-node release)** | Built, gate-verified, SBOM/provenance attested, and offline-signed via DSR |
| `aarch64-unknown-linux-gnu` | Linux arm64 | **not yet available** | No release date |
| `x86_64-unknown-linux-musl` | Linux x86-64 static | **not yet available** | No release date |
| `aarch64-unknown-linux-musl` | Linux arm64 static | **not yet available** | No release date |
| `x86_64-apple-darwin` | macOS Intel | **not yet available** | No release date |
| `aarch64-apple-darwin` | macOS Apple Silicon | **not yet available** | No release date |
| `x86_64-pc-windows-msvc` | Windows x86-64 | **not yet available** | No release date |
| `aarch64-pc-windows-msvc` | Windows arm64 | **not yet available** | No release date |

Any release request asking for an unavailable target fails closed (`exit 3`) and
withholds the signed manifest. See
[SINGLE_NODE_RELEASE_PROFILE.md](SINGLE_NODE_RELEASE_PROFILE.md) for the exact
single-node profile scope and published non-claims.

## Release Channels and Build-Time Identity

The channel (`rehearsal` or `release`) is an input of the **build**
(`FG_RELEASE_CHANNEL=rehearsal` or `FG_RELEASE_CHANNEL=release`), never an
after-the-fact flag of signing:

- A **`rehearsal`** build embeds `NOT A RELEASE` in `fg --version`, its staged
  binary filename (`fg-<version>-rehearsal-NOT-A-RELEASE-x86_64-unknown-linux-gnu`),
  its SBOM/provenance metadata, and its release notes.
- A **`release`** build has distinct binary bytes and must pass the single-node
  release gate on its own bytes; a rehearsal gate receipt never counts for a
  release build.
- Rehearsal bundles are signed ONLY with a throwaway/rehearsal test key;
  production release bundles are signed ONLY with the owner's offline production
  release key. Cross-channel signing (rehearsal build with release key, or
  release build offered with a test key) is refused unconditionally.

## Split Offline Owner Signing Procedure

The repository owner holds the production signing key offline. No build worker
or coding agent creates, reads, or handles the production key.

1. **Prepare exact canonical bytes to sign (on the build host):**

   ```bash
   frankengit release prepare-sign \
     --channel release \
     --source-commit "<40-or-64-hex-commit>" \
     --target x86_64-unknown-linux-gnu \
     --bundle-dir /path/to/staged-bundle \
     --output-body /path/to/staged-bundle/manifest.body.bin
   ```

   Inspect the printed `body_sha256`, asset list, SBOM digest, provenance
   digest, and generated `RELEASE_NOTES.md`, then copy `manifest.body.bin` to
   the offline signing machine.

2. **Sign exact bytes offline (on the owner's machine — test with a throwaway key first):**

   ```bash
   frankengit release offline-sign \
     --key-file /secure/offline/frankengit-release.key \
     --key-role release \
     --body /path/to/manifest.body.bin \
     --output-signature /path/to/manifest.sig.bin \
     --pubkey-output /path/to/release-key.pub
   ```

   For a rehearsal or throwaway-key drill, pass `--key-role rehearsal` with a
   throwaway `FGIT_RELEASE_KEY_V1` key file (mode `0600`).

3. **Assemble and verify the signed root manifest (back on the publishing host):**

   ```bash
   frankengit release assemble-signed \
     --channel release \
     --key-role release \
     --body /path/to/staged-bundle/manifest.body.bin \
     --signature /path/to/manifest.sig.bin \
     --pubkey-file /path/to/release-key.pub \
     --bundle-dir /path/to/staged-bundle \
     --output-manifest /path/to/staged-bundle/manifest.signed
   ```

4. **Publish root-last and reconcile every downloaded asset:**

   ```bash
   frankengit release publish-bundle \
     --channel release \
     --key-role release \
     --manifest /path/to/staged-bundle/manifest.signed \
     --pubkey-file /path/to/release-key.pub \
     --bundle-dir /path/to/staged-bundle \
     --gate-receipt /path/to/single-node-gate-receipt.json \
     --notes-meta /path/to/staged-bundle/release-notes.meta.json \
     --issues-jsonl .beads/issues.jsonl \
     --destination /path/to/publish-mirror
   ```

   `publish-bundle` refuses if any new P0/P1 bug opened in `.beads/issues.jsonl`
   after `RELEASE_NOTES.md` was generated, uploads every declared asset before
   writing `manifest.signed` last (resuming cleanly if interrupted on any file),
   and re-downloads and compares every published file against the signed
   manifest before reporting success.

See [INSTALL_SINGLE_NODE.md](INSTALL_SINGLE_NODE.md) and
[LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md](LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md)
for host installation and local DSR verification details.
