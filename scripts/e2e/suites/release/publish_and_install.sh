#!/usr/bin/env bash
# End-to-end release publish, split offline signing, verified install, and
# first-clone smoke suite (`frankengit-release-publish-and-install-4x9ar`).
#
# Drives the real prebuilt `fg` binary (`FG_BIN`), real `ops/packaging/single-node/install.sh`,
# and real `scripts/e2e/suites/node/first_clone.sh` against the freshly installed binary.
# Emits frankengit.e2e.v1 NDJSON + per-step structured NDJSON records with sha,
# fg_digest, object_format, input, expected, actual, exit_code, elapsed_ms and
# zero secrets or repository IDs.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"
export GIT_TERMINAL_PROMPT=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$REPO_ROOT/scripts/e2e/lib.sh}"

fge_init release-publish-and-install
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-release-publish-and-install-4x9ar
fge_context evidence_class e2e_binary_release_publish_install
fge_context non_claim 'Exercises local rehearsal split offline signing, root-last mirror publication, AC 2/7 refusal twins, verified install into an isolated prefix, and first_clone on the installed binary. Two-host reproducibility and offline production-key signing by the repository owner are run manually per docs/RELEASE_TARGETS.md.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd PUB-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd PUB-002 'ops/packaging/single-node/install.sh is executable' test -x "$REPO_ROOT/ops/packaging/single-node/install.sh"
fge_assert_cmd PUB-003 'docs/RELEASE_TARGETS.md and ops/dsr/frankengit-single-node.yaml exist' \
  test -f "$REPO_ROOT/docs/RELEASE_TARGETS.md" -a -f "$REPO_ROOT/ops/dsr/frankengit-single-node.yaml"

HEAD_SHA="$(fge__git_revision "$REPO_ROOT")"
FG_SHA256="$(fge_digest_file "$FG_BIN")"
fge_context fg_digest "$FG_SHA256"

WORK="$(fge_tempdir release-publish-and-install)"
STEP_NDJSON="${FGE_ARTIFACT_DIR}/publish_and_install_steps.ndjson"
: >"$STEP_NDJSON"

record_step() {
  local step_input="$1" expected="$2" actual="$3" rc="$4" elapsed_ms="$5"
  printf '{"schema":"frankengit.publish_install_step.v1","sha":"%s","fg_digest":"%s","object_format":"sha1+sha256","input":"%s","expected":"%s","actual":"%s","exit_code":%s,"elapsed_ms":%s}\n' \
    "$HEAD_SHA" "$FG_SHA256" "$step_input" "$expected" "$actual" "$rc" "$elapsed_ms" >>"$STEP_NDJSON"
}

STAGE="$WORK/staged"
MIRROR="$WORK/mirror"
PREFIX="$WORK/install-prefix"
mkdir -p "$STAGE" "$MIRROR" "$PREFIX"

# 1. Generate throwaway rehearsal key (0600) and a second wrong key (0600).
REH_KEY="$WORK/rehearsal.key"
WRONG_KEY="$WORK/wrong.key"
SECRET_HEX="11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
WRONG_HEX="ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211"
printf 'FGIT_RELEASE_KEY_V1\npurpose=package-release\nepoch=1\nroot-secret=%s\n' "$SECRET_HEX" >"$REH_KEY"
printf 'FGIT_RELEASE_KEY_V1\npurpose=package-release\nepoch=1\nroot-secret=%s\n' "$WRONG_HEX" >"$WRONG_KEY"
chmod 0600 "$REH_KEY" "$WRONG_KEY"

BIN_NAME="fg-0.0.1-rehearsal-NOT-A-RELEASE-x86_64-unknown-linux-gnu"
cp "$FG_BIN" "${STAGE}/${BIN_NAME}"
chmod 0755 "${STAGE}/${BIN_NAME}"

fge_phase action

# 2. Check fg --version works and discloses channel.
t0="$(date +%s%3N)"
VER_OUT="$("$FG_BIN" --version 2>&1)"
t1="$(date +%s%3N)"
record_step "fg_version" "exit 0 with licence" "exit 0" 0 "$((t1 - t0))"
fge_assert_contains PUB-004 "$VER_OUT" 'LicenseRef-MIT-OpenAI-Anthropic-Rider' 'fg --version names D14 licence'

# 3. Generate SBOM from Cargo.lock and release notes from .beads/issues.jsonl.
t0="$(date +%s%3N)"
"$FG_BIN" release sbom \
  --cargo-lock "$REPO_ROOT/Cargo.lock" \
  --source-commit "$HEAD_SHA" \
  --channel rehearsal \
  --version 0.0.1 \
  --output "${STAGE}/sbom.cdx.json" >"$WORK/sbom.out"
t1="$(date +%s%3N)"
record_step "generate_sbom" "exit 0" "exit 0" 0 "$((t1 - t0))"
fge_assert_contains PUB-005 "$(cat "$WORK/sbom.out")" '"type":"release_sbom_generated"' 'SBOM generated from Cargo.lock'

# Copy issues.jsonl into scratch so we can also test AC 7 (new P1 bug opened after notes).
ISSUES_COPY="$WORK/issues.jsonl"
cp "$REPO_ROOT/.beads/issues.jsonl" "$ISSUES_COPY"

t0="$(date +%s%3N)"
"$FG_BIN" release notes \
  --issues-jsonl "$ISSUES_COPY" \
  --source-commit "$HEAD_SHA" \
  --channel rehearsal \
  --version 0.0.1 \
  --output "${STAGE}/RELEASE_NOTES.md" \
  --meta-output "${STAGE}/release-notes.meta.json" >"$WORK/notes.out"
t1="$(date +%s%3N)"
record_step "generate_notes" "exit 0" "exit 0" 0 "$((t1 - t0))"
fge_assert_contains PUB-006 "$(cat "${STAGE}/RELEASE_NOTES.md")" '## Known limits' 'Release notes carry Known limits section'

# 4. Generate SLSA provenance covering the staged subjects.
t0="$(date +%s%3N)"
"$FG_BIN" release provenance \
  --source-commit "$HEAD_SHA" \
  --channel rehearsal \
  --version 0.0.1 \
  --target x86_64-unknown-linux-gnu \
  --output "${STAGE}/provenance.slsa.json" \
  --asset "${BIN_NAME}=${STAGE}/${BIN_NAME}" \
  --asset "sbom.cdx.json=${STAGE}/sbom.cdx.json" \
  --asset "RELEASE_NOTES.md=${STAGE}/RELEASE_NOTES.md" \
  --asset "release-notes.meta.json=${STAGE}/release-notes.meta.json" >"$WORK/prov.out"
t1="$(date +%s%3N)"
record_step "generate_provenance" "exit 0" "exit 0" 0 "$((t1 - t0))"
fge_assert_contains PUB-007 "$(cat "$WORK/prov.out")" '"type":"release_provenance_generated"' 'Provenance generated'

# Write SHA256SUMS for staged bundle assets.
(cd "$STAGE" && sha256sum "$BIN_NAME" sbom.cdx.json provenance.slsa.json RELEASE_NOTES.md release-notes.meta.json > SHA256SUMS)

ASSET_ARGS=(
  --asset "${BIN_NAME}=${STAGE}/${BIN_NAME}"
  --asset "sbom.cdx.json=${STAGE}/sbom.cdx.json"
  --asset "provenance.slsa.json=${STAGE}/provenance.slsa.json"
  --asset "RELEASE_NOTES.md=${STAGE}/RELEASE_NOTES.md"
  --asset "release-notes.meta.json=${STAGE}/release-notes.meta.json"
  --asset "SHA256SUMS=${STAGE}/SHA256SUMS"
)

# 5. Split offline signing: prepare-sign -> offline-sign -> assemble-signed.
t0="$(date +%s%3N)"
"$FG_BIN" release prepare-sign \
  --channel rehearsal \
  --source-commit "$HEAD_SHA" \
  --target x86_64-unknown-linux-gnu \
  --output-body "$WORK/manifest.body.bin" \
  "${ASSET_ARGS[@]}" >"$WORK/prepare.out"

"$FG_BIN" release offline-sign \
  --key-file "$REH_KEY" \
  --body "$WORK/manifest.body.bin" \
  --output-signature "$WORK/manifest.sig.bin" \
  --pubkey-output "$WORK/rehearsal.pub" >"$WORK/offline-sign.out"

"$FG_BIN" release offline-sign \
  --key-file "$WRONG_KEY" \
  --body "$WORK/manifest.body.bin" \
  --output-signature "$WORK/wrong.sig.bin" \
  --pubkey-output "$WORK/wrong.pub" >"$WORK/wrong-sign.out"

"$FG_BIN" release assemble-signed \
  --channel rehearsal \
  --key-role rehearsal \
  --source-commit "$HEAD_SHA" \
  --target x86_64-unknown-linux-gnu \
  --signature "$WORK/manifest.sig.bin" \
  --pubkey-file "$WORK/rehearsal.pub" \
  --output "$WORK/manifest.signed" \
  "${ASSET_ARGS[@]}" >"$WORK/assemble.out"
t1="$(date +%s%3N)"
record_step "split_offline_sign" "exit 0" "exit 0" 0 "$((t1 - t0))"
fge_assert_contains PUB-008 "$(cat "$WORK/assemble.out")" '"outcome":"assembled"' 'Split offline signing assembled and verified'

# AC 2 cross-channel refusal: rehearsal bundle assembled with release key role -> exit 3.
CROSS_RC=0
"$FG_BIN" release assemble-signed \
  --channel rehearsal \
  --key-role release \
  --source-commit "$HEAD_SHA" \
  --target x86_64-unknown-linux-gnu \
  --signature "$WORK/manifest.sig.bin" \
  --pubkey-file "$WORK/rehearsal.pub" \
  --output "$WORK/cross.signed" \
  "${ASSET_ARGS[@]}" >"$WORK/cross.out" || CROSS_RC=$?
record_step "refuse_rehearsal_with_release_key" "exit 3" "exit ${CROSS_RC}" "$CROSS_RC" 0
fge_assert_eq PUB-009 3 "$CROSS_RC" 'Rehearsal bundle with release key role refused'

# 6. Prepare green gate receipt + AC 7 stale-notes refusal check.
GREEN_GATE="$WORK/gate-green.json"
RED_GATE="$WORK/gate-red.json"
cat >"$GREEN_GATE" <<EOF
{"source_commit":"${HEAD_SHA}","channel":"rehearsal","passed":true,"required_suites":83,"passed_suites":83,"failed_suites":0,"skipped_suites":0,"unsupported_suites":0}
EOF
cat >"$RED_GATE" <<EOF
{"source_commit":"${HEAD_SHA}","channel":"rehearsal","passed":false,"required_suites":83,"passed_suites":82,"failed_suites":1,"skipped_suites":0,"unsupported_suites":0}
EOF

# AC 2: red gate receipt refused.
RED_RC=0
"$FG_BIN" release publish-bundle \
  --channel rehearsal \
  --key-role rehearsal \
  --manifest "$WORK/manifest.signed" \
  --pubkey-file "$WORK/rehearsal.pub" \
  --gate-receipt "$RED_GATE" \
  --notes-meta "${STAGE}/release-notes.meta.json" \
  --issues-jsonl "$ISSUES_COPY" \
  --destination "$WORK/mirror-red" \
  "${ASSET_ARGS[@]}" >"$WORK/pub-red.out" || RED_RC=$?
record_step "refuse_red_gate" "exit 3" "exit ${RED_RC}" "$RED_RC" 0
fge_assert_eq PUB-010 3 "$RED_RC" 'Red gate receipt refused'

# AC 7: newly opened P1 bug stops publication until notes are regenerated.
ISSUES_STALE="$WORK/issues-stale.jsonl"
cp "$ISSUES_COPY" "$ISSUES_STALE"
printf '{"id":"frankengit-4x9ar-planted-new-p1","status":"open","issue_type":"bug","priority":1,"title":"Planted P1 regression opened after notes"}\n' >>"$ISSUES_STALE"
STALE_RC=0
"$FG_BIN" release publish-bundle \
  --channel rehearsal \
  --key-role rehearsal \
  --manifest "$WORK/manifest.signed" \
  --pubkey-file "$WORK/rehearsal.pub" \
  --gate-receipt "$GREEN_GATE" \
  --notes-meta "${STAGE}/release-notes.meta.json" \
  --issues-jsonl "$ISSUES_STALE" \
  --destination "$WORK/mirror-stale" \
  "${ASSET_ARGS[@]}" >"$WORK/pub-stale.out" || STALE_RC=$?
record_step "refuse_new_p1_bug_stale_notes" "exit 3" "exit ${STALE_RC}" "$STALE_RC" 0
fge_assert_eq PUB-011 3 "$STALE_RC" 'Newly opened P1 bug stops publication (AC 7)'

# Permitted twin: clean rehearsal publish succeeds root-last and reconciles mirror.
t0="$(date +%s%3N)"
"$FG_BIN" release publish-bundle \
  --channel rehearsal \
  --key-role rehearsal \
  --manifest "$WORK/manifest.signed" \
  --pubkey-file "$WORK/rehearsal.pub" \
  --gate-receipt "$GREEN_GATE" \
  --notes-meta "${STAGE}/release-notes.meta.json" \
  --issues-jsonl "$ISSUES_COPY" \
  --destination "$MIRROR" \
  "${ASSET_ARGS[@]}" >"$WORK/pub-ok.out"
t1="$(date +%s%3N)"
record_step "publish_clean_rehearsal" "exit 0" "exit 0" 0 "$((t1 - t0))"
fge_assert_contains PUB-012 "$(cat "$WORK/pub-ok.out")" '"outcome":"published"' 'Clean rehearsal bundle published root-last'

# 7. Installer checks:
# 7a. Rehearsal without --allow-rehearsal refused, prefix untouched.
REH_REFUSE_RC=0
"$REPO_ROOT/ops/packaging/single-node/install.sh" \
  --source-dir "$MIRROR" \
  --pubkey-file "$WORK/rehearsal.pub" \
  --prefix "$PREFIX" \
  --verifier-fg "$FG_BIN" >"$WORK/inst-refuse-reh.out" 2>&1 || REH_REFUSE_RC=$?
record_step "install_refuse_rehearsal_without_flag" "exit 3" "exit ${REH_REFUSE_RC}" "$REH_REFUSE_RC" 0
fge_assert_eq PUB-013 3 "$REH_REFUSE_RC" 'Installer refuses rehearsal build without --allow-rehearsal'
fge_assert_cmd PUB-014 'Refused install leaves target prefix untouched' test ! -e "$PREFIX/bin/fg"

# 7b. Wrong verifying key refused, prefix untouched.
WRONG_KEY_RC=0
"$REPO_ROOT/ops/packaging/single-node/install.sh" \
  --source-dir "$MIRROR" \
  --pubkey-file "$WORK/wrong.pub" \
  --prefix "$PREFIX" \
  --verifier-fg "$FG_BIN" \
  --allow-rehearsal "$BIN_NAME" >"$WORK/inst-wrong-key.out" 2>&1 || WRONG_KEY_RC=$?
record_step "install_refuse_wrong_key" "exit 3" "exit ${WRONG_KEY_RC}" "$WRONG_KEY_RC" 0
fge_assert_eq PUB-015 3 "$WRONG_KEY_RC" 'Installer refuses wrong verifying key'
fge_assert_cmd PUB-016 'Wrong-key install leaves target prefix untouched' test ! -e "$PREFIX/bin/fg"

# 7c. Tampered published asset refused, prefix untouched.
TAMPER_MIRROR="$WORK/mirror-tamper"
cp -R "$MIRROR" "$TAMPER_MIRROR"
printf 'X' >>"${TAMPER_MIRROR}/RELEASE_NOTES.md"
TAMPER_RC=0
"$REPO_ROOT/ops/packaging/single-node/install.sh" \
  --source-dir "$TAMPER_MIRROR" \
  --pubkey-file "$WORK/rehearsal.pub" \
  --prefix "$PREFIX" \
  --verifier-fg "$FG_BIN" \
  --allow-rehearsal "$BIN_NAME" >"$WORK/inst-tamper.out" 2>&1 || TAMPER_RC=$?
record_step "install_refuse_tampered_asset" "exit 3" "exit ${TAMPER_RC}" "$TAMPER_RC" 0
fge_assert_eq PUB-017 3 "$TAMPER_RC" 'Installer refuses tampered asset'
fge_assert_cmd PUB-018 'Tampered install leaves target prefix untouched' test ! -e "$PREFIX/bin/fg"

# 7d. Permitted twin: explicit --allow-rehearsal installs cleanly.
t0="$(date +%s%3N)"
"$REPO_ROOT/ops/packaging/single-node/install.sh" \
  --source-dir "$MIRROR" \
  --pubkey-file "$WORK/rehearsal.pub" \
  --prefix "$PREFIX" \
  --verifier-fg "$FG_BIN" \
  --allow-rehearsal "$BIN_NAME" >"$WORK/inst-ok.out"
t1="$(date +%s%3N)"
record_step "install_rehearsal_explicit_ok" "exit 0" "exit 0" 0 "$((t1 - t0))"
fge_assert_contains PUB-019 "$(cat "$WORK/inst-ok.out")" '"verified":true' 'Verified installer installs rehearsal binary cleanly'
fge_assert_cmd PUB-020 'Installed fg binary is executable' test -x "$PREFIX/bin/fg"

# 8. Run first_clone.sh against the freshly installed fg binary (AC 1).
t0="$(date +%s%3N)"
FC_RC=0
FG_BIN="$PREFIX/bin/fg" FGIT_ORACLE_ROOT="${FGIT_ORACLE_ROOT:-}" \
  "$REPO_ROOT/scripts/e2e/suites/node/first_clone.sh" >"$WORK/first-clone.out" 2>&1 || FC_RC=$?
t1="$(date +%s%3N)"
record_step "installed_first_clone_smoke" "exit 0" "exit ${FC_RC}" "$FC_RC" "$((t1 - t0))"
fge_assert_eq PUB-021 0 "$FC_RC" 'first_clone.sh passes against freshly installed fg binary'

# 9. Verify NDJSON log hygiene: no secret hex appears in step NDJSON.
fge_assert_cmd PUB-022 'Step NDJSON contains zero secret material' \
  bash -c '! grep -Fq "$1" "$3" && ! grep -Fq "$2" "$3"' _ "$SECRET_HEX" "$WRONG_HEX" "$STEP_NDJSON"

fge_artifact "publish_and_install_steps.ndjson" publish-and-install-steps
fge_phase teardown
