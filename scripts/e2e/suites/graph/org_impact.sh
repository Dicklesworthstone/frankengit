#!/usr/bin/env bash
# e2e: real fg-org-impact binary cross-repository dependency & artifact impact
# over real on-disk SHA-1 and SHA-256 Git repositories (producer, consumer-old
# pinned on replaced artifact-v1, consumer-new on artifact-v2, secret-consumer
# before/after revocation, and unrelated project) with frankengit.e2e.v1 evidence.
# Bead: frankengit-9zbb.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init org-impact-e2e
fge_kind e2e-binary
fge_context bead frankengit-9zbb
fge_context crate fgit-graph
fge_context evidence_class e2e_binary_cross_repo_org_impact
fge_context non_claim 'Read-only cross-repository impact explanation over real on-disk SHA-1 and SHA-256 producer/consumer/unrelated repositories; advisory-only fence never grants access, authorizes publication, or amends the release owner set.'

fge_phase setup

resolve_org_impact_bin() {
  if [[ -n "${FG_ORG_IMPACT_BIN:-}" && -x "$FG_ORG_IMPACT_BIN" ]]; then
    printf '%s\n' "$FG_ORG_IMPACT_BIN"
    return 0
  fi
  if [[ -n "${FG_BIN:-}" ]]; then
    local sibling
    sibling="$(dirname "$FG_BIN")/fg-org-impact"
    if [[ -x "$sibling" ]]; then
      printf '%s\n' "$sibling"
      return 0
    fi
  fi
  local target_dir="${CARGO_TARGET_DIR:-/data/frankengit-targets/fgit_graph_org_impact}"
  local host_triple
  host_triple="$(rustc -vV | awk '/^host:/{print $2}')"
  CARGO_TARGET_DIR="$target_dir" cargo build --locked --target "$host_triple" -j 2 -p fgit-graph --bin fg-org-impact >&2
  local built="$target_dir/$host_triple/debug/fg-org-impact"
  if [[ -x "$built" ]]; then
    printf '%s\n' "$built"
    return 0
  fi
  local fallback="$target_dir/debug/fg-org-impact"
  if [[ -x "$fallback" ]]; then
    printf '%s\n' "$fallback"
    return 0
  fi
  return 1
}

ORG_BIN="$(resolve_org_impact_bin)" || fge_die 'failed to locate or build fg-org-impact binary'
fge_assert_cmd FG-9ZBB-E2E-001 'fg-org-impact binary is executable' test -x "$ORG_BIN"
fge_context binary_digest "$(fge_digest_file "$ORG_BIN")"
fge_context toolchain "$(rustc -V)"
fge_context git_oracle_version "$(git --version)"

WORK="$(fge_tempdir org-impact-e2e)"
REPOS_DIR="$WORK/repos"
ARTIFACTS_DIR="$WORK/artifacts"
mkdir -p "$REPOS_DIR" "$ARTIFACTS_DIR"

# Create REAL on-disk Git repositories in BOTH native hash domains (SHA-1 and SHA-256)
# using pinned sandboxed git ONLY for non-production fixture construction.
create_git_repo() {
  local dir="$1"
  local fmt="$2"
  local file_name="$3"
  local content="$4"
  mkdir -p "$dir"
  git -C "$dir" init --quiet --object-format="$fmt" -b main
  git -C "$dir" config user.name "FrankenGit Fixture"
  git -C "$dir" config user.email "fixture@frankengit.invalid"
  printf '%s\n' "$content" > "$dir/$file_name"
  git -C "$dir" add "$file_name"
  GIT_AUTHOR_DATE="2026-12-11T00:00:00Z" GIT_COMMITTER_DATE="2026-12-11T00:00:00Z" \
    git -C "$dir" commit --quiet -m "initial $file_name"
  git -C "$dir" rev-parse HEAD
}

# 1. Producer repo (SHA-256): commit v1 builds artifact-v1.tar, commit v2 replaces it with artifact-v2.tar
PROD_DIR="$REPOS_DIR/producer"
PROD_C1="$(create_git_repo "$PROD_DIR" sha256 "lib.rs" "pub const VERSION: &str = \"1.0.0\";")"
printf 'artifact-payload-v1 commit=%s\n' "$PROD_C1" > "$ARTIFACTS_DIR/core-1.0.tar"
ART_V1_SHA="$(sha256sum "$ARTIFACTS_DIR/core-1.0.tar" | awk '{print $1}')"

printf 'pub const VERSION: &str = "2.0.0";\n' > "$PROD_DIR/lib.rs"
git -C "$PROD_DIR" add lib.rs
GIT_AUTHOR_DATE="2026-12-11T01:00:00Z" GIT_COMMITTER_DATE="2026-12-11T01:00:00Z" \
  git -C "$PROD_DIR" commit --quiet -m "release v2.0.0"
PROD_C2="$(git -C "$PROD_DIR" rev-parse HEAD)"
printf 'artifact-payload-v2 commit=%s replaces=%s\n' "$PROD_C2" "$ART_V1_SHA" > "$ARTIFACTS_DIR/core-2.0.tar"
ART_V2_SHA="$(sha256sum "$ARTIFACTS_DIR/core-2.0.tar" | awk '{print $1}')"

# 2. Consumer-old (SHA-1): stays pinned to superseded artifact-v1
CONS_OLD_DIR="$REPOS_DIR/consumer-old"
CONS_OLD_HEAD="$(create_git_repo "$CONS_OLD_DIR" sha1 "deps.lock" "core=$ART_V1_SHA")"

# 3. Consumer-new (SHA-256): upgrades to artifact-v2
CONS_NEW_DIR="$REPOS_DIR/consumer-new"
CONS_NEW_HEAD="$(create_git_repo "$CONS_NEW_DIR" sha256 "deps.lock" "core=$ART_V2_SHA")"

# 4. Secret-consumer (SHA-256): restricted project consuming artifact-v2 (revoked mid-scenario)
SECRET_DIR="$REPOS_DIR/secret-consumer"
SECRET_HEAD="$(create_git_repo "$SECRET_DIR" sha256 "deps.lock" "core=$ART_V2_SHA")"

# 5. Unrelated project (SHA-1): independent component, zero dependency edges to producer
UNREL_DIR="$REPOS_DIR/unrelated"
UNREL_HEAD="$(create_git_repo "$UNREL_DIR" sha1 "README.md" "independent project")"

# Deterministic opaque IDs and canonical digests for fixture manifests
ORG_ID="11111111111111111111111111111111"
PRINCIPAL_ID="22222222222222222222222222222222"
POLICY_SNAP_1="a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
POLICY_SNAP_2="a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"

REPO_PROD="00000000000000000000000000000001"
REPO_OLD="00000000000000000000000000000002"
REPO_NEW="00000000000000000000000000000003"
REPO_SECRET="00000000000000000000000000000004"
REPO_UNREL="00000000000000000000000000000005"

INC_PROD="10000000000000000000000000000001"
INC_OLD="10000000000000000000000000000002"
INC_NEW="10000000000000000000000000000003"
INC_SECRET="10000000000000000000000000000004"
INC_UNREL="10000000000000000000000000000005"

GEN_PROD="b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
GEN_OLD="b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
GEN_NEW="b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3"
GEN_SECRET="b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4"
GEN_UNREL="b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5"
GEN_STALE="b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9"

RCR_PROD="c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
RCR_OLD="c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2"
RCR_NEW="c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
RCR_SECRET="c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"
RCR_UNREL="c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5"

HEAD_PROD="d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"
HEAD_OLD="d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2"
HEAD_NEW="d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3"
HEAD_SECRET="d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"
HEAD_UNREL="d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5"

PROV_1="e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"
PROV_2="e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2"
PROV_3="e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3"
PROV_4="e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4"
PROV_5="e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5"
PROV_6="e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6"
PROV_7="e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7"

NODE_PROD_C1="commit:${REPO_PROD}:sha256:${PROD_C1}"
NODE_PROD_C2="commit:${REPO_PROD}:sha256:${PROD_C2}"
NODE_ART_V1="artifact:${REPO_PROD}:${ART_V1_SHA}:core-1.0.tar"
NODE_ART_V2="artifact:${REPO_PROD}:${ART_V2_SHA}:core-2.0.tar"
NODE_OLD_PKG="package:${REPO_OLD}:legacy-consumer:${ART_V1_SHA}"
NODE_OLD_COMMIT="commit:${REPO_OLD}:sha1:${CONS_OLD_HEAD}"
NODE_NEW_PKG="package:${REPO_NEW}:modern-consumer:${ART_V2_SHA}"
NODE_NEW_COMMIT="commit:${REPO_NEW}:sha256:${CONS_NEW_HEAD}"
NODE_SEC_PKG="package:${REPO_SECRET}:classified-consumer:${ART_V2_SHA}"
NODE_SEC_COMMIT="commit:${REPO_SECRET}:sha256:${SECRET_HEAD}"
NODE_UNREL_COMMIT="commit:${REPO_UNREL}:sha1:${UNREL_HEAD}"

write_org_manifest() {
  local out_file="$1"
  local include_secret="$2"
  local psnap="$3"
  local pepoch="$4"
  cat > "$out_file" <<EOF
org $ORG_ID
policy_snapshot $psnap
policy_epoch $pepoch
membership_epoch 1
repo $REPO_PROD $INC_PROD sha256 $PROD_C2 $HEAD_PROD $RCR_PROD $GEN_PROD exact org-impact-e2e 1 true
repo $REPO_OLD $INC_OLD sha1 $CONS_OLD_HEAD $HEAD_OLD $RCR_OLD $GEN_OLD exact org-impact-e2e 1 true
repo $REPO_NEW $INC_NEW sha256 $CONS_NEW_HEAD $HEAD_NEW $RCR_NEW $GEN_NEW exact org-impact-e2e 1 true
repo $REPO_UNREL $INC_UNREL sha1 $UNREL_HEAD $HEAD_UNREL $RCR_UNREL $GEN_UNREL exact org-impact-e2e 1 true
node $NODE_PROD_C1
node $NODE_PROD_C2
node $NODE_UNREL_COMMIT
edge $NODE_PROD_C1 $NODE_ART_V1 builds_artifact E1 $PROV_1 $GEN_PROD $GEN_PROD
edge $NODE_PROD_C2 $NODE_ART_V2 builds_artifact E1 $PROV_2 $GEN_PROD $GEN_PROD
edge $NODE_ART_V1 $NODE_ART_V2 supersedes_artifact E4 $PROV_3 $GEN_PROD $GEN_PROD
edge $NODE_ART_V1 $NODE_OLD_PKG consumes_artifact E4 $PROV_4 $GEN_PROD $GEN_OLD
edge $NODE_OLD_PKG $NODE_OLD_COMMIT depends_on_commit E1 $PROV_5 $GEN_OLD $GEN_OLD
edge $NODE_ART_V2 $NODE_NEW_PKG consumes_artifact E4 $PROV_6 $GEN_PROD $GEN_NEW
edge $NODE_NEW_PKG $NODE_NEW_COMMIT depends_on_commit E1 $PROV_7 $GEN_NEW $GEN_NEW
EOF
  if [[ "$include_secret" == "true" ]]; then
    cat >> "$out_file" <<EOF
repo $REPO_SECRET $INC_SECRET sha256 $SECRET_HEAD $HEAD_SECRET $RCR_SECRET $GEN_SECRET exact org-impact-e2e 1 true
node $NODE_SEC_COMMIT
edge $NODE_ART_V2 $NODE_SEC_PKG consumes_artifact E4 $PROV_6 $GEN_PROD $GEN_SECRET
edge $NODE_SEC_PKG $NODE_SEC_COMMIT depends_on_commit E1 $PROV_7 $GEN_SECRET $GEN_SECRET
EOF
  fi
}

write_live_state() {
  local out_file="$1"
  local include_secret="$2"
  local psnap="$3"
  local pepoch="$4"
  local mepoch="$5"
  local prod_fp="$6"
  local old_retained="$7"
  cat > "$out_file" <<EOF
org $ORG_ID
policy_snapshot $psnap
policy_epoch $pepoch
membership_epoch $mepoch
live_repo $REPO_PROD $INC_PROD $RCR_PROD $GEN_PROD $prod_fp true true
live_repo $REPO_OLD $INC_OLD $RCR_OLD $GEN_OLD 1 $old_retained true
live_repo $REPO_NEW $INC_NEW $RCR_NEW $GEN_NEW 1 true true
live_repo $REPO_UNREL $INC_UNREL $RCR_UNREL $GEN_UNREL 1 true true
EOF
  if [[ "$include_secret" == "true" ]]; then
    printf 'live_repo %s %s %s %s 1 true true\n' \
      "$REPO_SECRET" "$INC_SECRET" "$RCR_SECRET" "$GEN_SECRET" >> "$out_file"
  fi
}

write_auth_view() {
  local out_file="$1"
  local allow_secret="$2"
  local psnap="$3"
  local pepoch="$4"
  cat > "$out_file" <<EOF
principal $PRINCIPAL_ID
policy_snapshot $psnap
policy_epoch $pepoch
allow_repo $REPO_PROD
allow_repo $REPO_OLD
allow_repo $REPO_NEW
allow_repo $REPO_UNREL
EOF
  if [[ "$allow_secret" == "true" ]]; then
    printf 'allow_repo %s\n' "$REPO_SECRET" >> "$out_file"
  fi
}

write_org_manifest "$WORK/full_v1.manifest" true "$POLICY_SNAP_1" 1
write_org_manifest "$WORK/control_v1.manifest" false "$POLICY_SNAP_1" 1
write_org_manifest "$WORK/full_v2.manifest" true "$POLICY_SNAP_2" 2
write_org_manifest "$WORK/control_v2.manifest" false "$POLICY_SNAP_2" 2

write_live_state "$WORK/full_v1.live" true "$POLICY_SNAP_1" 1 1 1 true
write_live_state "$WORK/control_v1.live" false "$POLICY_SNAP_1" 1 1 1 true
write_live_state "$WORK/full_v2.live" true "$POLICY_SNAP_2" 2 1 1 true
write_live_state "$WORK/control_v2.live" false "$POLICY_SNAP_2" 2 1 1 true
write_live_state "$WORK/force_push.live" true "$POLICY_SNAP_1" 1 1 2 true
write_live_state "$WORK/lost_gen.live" true "$POLICY_SNAP_1" 1 1 1 false
write_live_state "$WORK/membership_changed.live" true "$POLICY_SNAP_1" 1 2 1 true

write_auth_view "$WORK/auth_full_v1.auth" true "$POLICY_SNAP_1" 1
write_auth_view "$WORK/auth_restricted_v1.auth" false "$POLICY_SNAP_1" 1
write_auth_view "$WORK/auth_revoked_v2.auth" false "$POLICY_SNAP_2" 2

# Mixed-generation manifest (one edge claims stale generation)
sed "s/${GEN_OLD}/${GEN_STALE}/g" "$WORK/full_v1.manifest" > "$WORK/mixed_gen.manifest"
# Keep repo binding on GEN_OLD while edge carries GEN_STALE
sed -i "s/^repo ${REPO_OLD} ${INC_OLD} sha1 ${CONS_OLD_HEAD} ${HEAD_OLD} ${RCR_OLD} ${GEN_STALE}/repo ${REPO_OLD} ${INC_OLD} sha1 ${CONS_OLD_HEAD} ${HEAD_OLD} ${RCR_OLD} ${GEN_OLD}/" "$WORK/mixed_gen.manifest"

fge_context full_manifest_sha256 "$(fge_digest_file "$WORK/full_v1.manifest")"
fge_context control_manifest_sha256 "$(fge_digest_file "$WORK/control_v1.manifest")"
fge_context art_v1_sha256 "$ART_V1_SHA"
fge_context art_v2_sha256 "$ART_V2_SHA"

fge_phase action

# 1. Authorized full view on producer v2 (sees consumer-new + secret-consumer, NOT unrelated)
fge_capture auth-v2-query "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/full_v1.live" \
  --auth "$WORK/auth_full_v1.auth" --seed "$NODE_PROD_C2" || true
AUTH_V2_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/auth_v2.out"
AUTH_V2_OUT="$(cat "$WORK/auth_v2.out")"

# 2. Old artifact after replacement: producer v1 impacts consumer-old via superseded artifact-v1
fge_capture old-artifact-v1-query "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/full_v1.live" \
  --auth "$WORK/auth_full_v1.auth" --seed "$NODE_PROD_C1" || true
OLD_V1_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/old_v1.out"
OLD_V1_OUT="$(cat "$WORK/old_v1.out")"

# 3. Restricted view on FULL org vs CLEAN-ROOM CONTROL org (zero-leak byte-identity proof)
fge_capture restricted-full-v1 "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/full_v1.live" \
  --auth "$WORK/auth_restricted_v1.auth" --seed "$NODE_PROD_C2" || true
RESTR_FULL_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/restricted_full_v1.out"

fge_capture restricted-control-v1 "$ORG_BIN" query \
  --manifest "$WORK/control_v1.manifest" --live "$WORK/control_v1.live" \
  --auth "$WORK/auth_restricted_v1.auth" --seed "$NODE_PROD_C2" || true
RESTR_CTRL_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/restricted_control_v1.out"

# 4. Direct query for secret-consumer commit under restricted view vs nonexistent in control org
fge_capture secret-seed-full "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/full_v1.live" \
  --auth "$WORK/auth_restricted_v1.auth" --seed "$NODE_SEC_COMMIT" || true
SEC_FULL_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/secret_seed_full.out"

fge_capture secret-seed-control "$ORG_BIN" query \
  --manifest "$WORK/control_v1.manifest" --live "$WORK/control_v1.live" \
  --auth "$WORK/auth_restricted_v1.auth" --seed "$NODE_SEC_COMMIT" || true
SEC_CTRL_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/secret_seed_control.out"

# 5. Cross-process interrupt and resume (step 1 edge -> write checkpoint -> resume in fresh process)
fge_capture suspend-step "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/full_v1.live" \
  --auth "$WORK/auth_full_v1.auth" --seed "$NODE_PROD_C2" \
  --max-edges-per-step 1 --checkpoint-out "$WORK/query.cp" || true
SUSPEND_RC=$FGE_LAST_EXIT

fge_capture resume-step "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/full_v1.live" \
  --auth "$WORK/auth_full_v1.auth" --seed "$NODE_PROD_C2" \
  --checkpoint-in "$WORK/query.cp" || true
RESUME_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/resumed_v2.out"

# 6. Revocation: resuming pre-revocation checkpoint fails closed (zero cached answers),
#    fresh post-revocation query matches clean-room epoch-2 control byte-for-byte
fge_capture resume-after-revocation "$ORG_BIN" query \
  --manifest "$WORK/full_v2.manifest" --live "$WORK/full_v2.live" \
  --auth "$WORK/auth_revoked_v2.auth" --seed "$NODE_PROD_C2" \
  --checkpoint-in "$WORK/query.cp" || true
REVOKE_CP_RC=$FGE_LAST_EXIT
REVOKE_CP_OUT="$(cat "$FGE_LAST_STDOUT_FILE")"

fge_capture post-revocation-full "$ORG_BIN" query \
  --manifest "$WORK/full_v2.manifest" --live "$WORK/full_v2.live" \
  --auth "$WORK/auth_revoked_v2.auth" --seed "$NODE_PROD_C2" || true
POST_REV_FULL_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/post_rev_full.out"

fge_capture post-revocation-control "$ORG_BIN" query \
  --manifest "$WORK/control_v2.manifest" --live "$WORK/control_v2.live" \
  --auth "$WORK/auth_revoked_v2.auth" --seed "$NODE_PROD_C2" || true
POST_REV_CTRL_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/post_rev_control.out"

# 7. Refusals: mixed generation, force-push, retained-generation loss, membership change
fge_capture refuse-mixed-gen "$ORG_BIN" query \
  --manifest "$WORK/mixed_gen.manifest" --live "$WORK/full_v1.live" \
  --auth "$WORK/auth_full_v1.auth" --seed "$NODE_PROD_C1" || true
MIXED_RC=$FGE_LAST_EXIT
MIXED_OUT="$(cat "$FGE_LAST_STDOUT_FILE")"

fge_capture refuse-force-push "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/force_push.live" \
  --auth "$WORK/auth_full_v1.auth" --seed "$NODE_PROD_C2" || true
FP_RC=$FGE_LAST_EXIT
FP_OUT="$(cat "$FGE_LAST_STDOUT_FILE")"

fge_capture refuse-lost-gen "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/lost_gen.live" \
  --auth "$WORK/auth_full_v1.auth" --seed "$NODE_PROD_C2" || true
LOST_RC=$FGE_LAST_EXIT
LOST_OUT="$(cat "$FGE_LAST_STDOUT_FILE")"

fge_capture refuse-membership "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/membership_changed.live" \
  --auth "$WORK/auth_full_v1.auth" --seed "$NODE_PROD_C2" || true
MEM_RC=$FGE_LAST_EXIT
MEM_OUT="$(cat "$FGE_LAST_STDOUT_FILE")"

# 8. Latency tails & resource counters (--repeat 25)
fge_capture latency-tails "$ORG_BIN" query \
  --manifest "$WORK/full_v1.manifest" --live "$WORK/full_v1.live" \
  --auth "$WORK/auth_full_v1.auth" --seed "$NODE_PROD_C1" --repeat 25 || true
TAILS_RC=$FGE_LAST_EXIT
cp "$FGE_LAST_STDOUT_FILE" "$WORK/latency_tails.out"
TAILS_OUT="$(cat "$WORK/latency_tails.out")"

fge_phase assert

fge_assert_exit FG-9ZBB-E2E-002 0 "$AUTH_V2_RC" 'authorized full-org v2 query succeeds'
fge_assert_contains FG-9ZBB-E2E-003 "$AUTH_V2_OUT" 'authority_fence=AdvisoryOnly' \
  'authorized report carries AdvisoryOnly authority fence'
fge_assert_contains FG-9ZBB-E2E-004 "$AUTH_V2_OUT" 'modern-consumer' \
  'authorized v2 query exposes consumer-new path'
fge_assert_contains FG-9ZBB-E2E-005 "$AUTH_V2_OUT" 'classified-consumer' \
  'authorized v2 query exposes secret-consumer before revocation'
fge_assert_not_contains FG-9ZBB-E2E-006 "$AUTH_V2_OUT" "$REPO_UNREL" \
  'unrelated project never appears in producer impact paths'

fge_assert_exit FG-9ZBB-E2E-007 0 "$OLD_V1_RC" 'producer v1 query succeeds across SHA-256 and SHA-1 domains'
fge_assert_contains FG-9ZBB-E2E-008 "$OLD_V1_OUT" 'legacy-consumer' \
  'consumer-old pinned on replaced artifact-v1 is exposed'
fge_assert_contains FG-9ZBB-E2E-009 "$OLD_V1_OUT" "=>${ART_V2_SHA}" \
  'replaced artifact-v1 is explicitly flagged as superseded by artifact-v2'
fge_assert_not_contains FG-9ZBB-E2E-010 "$OLD_V1_OUT" "$REPO_UNREL" \
  'unrelated project never appears in v1 impact paths'

fge_assert_exit FG-9ZBB-E2E-011 0 "$RESTR_FULL_RC" 'restricted view on full org succeeds'
fge_assert_exit FG-9ZBB-E2E-012 0 "$RESTR_CTRL_RC" 'restricted view on clean-room control org succeeds'
fge_assert_eq FG-9ZBB-E2E-013 \
  "$(fge_digest_file "$WORK/restricted_control_v1.out")" \
  "$(fge_digest_file "$WORK/restricted_full_v1.out")" \
  'restricted view on full org is byte-identical to clean-room control (zero extra paths/bytes/counts)'

fge_assert_exit FG-9ZBB-E2E-014 0 "$SEC_FULL_RC" 'direct restricted query for unauthorized secret commit returns typed non-disclosable outcome'
fge_assert_exit FG-9ZBB-E2E-015 0 "$SEC_CTRL_RC" 'direct query for absent commit in control org returns typed non-disclosable outcome'
fge_assert_eq FG-9ZBB-E2E-016 \
  "$(fge_digest_file "$WORK/secret_seed_control.out")" \
  "$(fge_digest_file "$WORK/secret_seed_full.out")" \
  'denial of unauthorized seed is byte-identical to absent non-disclosable seed'

fge_assert_exit FG-9ZBB-E2E-017 10 "$SUSPEND_RC" 'bounded 1-edge step suspends cleanly with checkpoint'
fge_assert_exit FG-9ZBB-E2E-018 0 "$RESUME_RC" 'cross-process checkpoint resume completes cleanly'
fge_assert_eq FG-9ZBB-E2E-019 \
  "$(fge_digest_file "$WORK/auth_v2.out")" \
  "$(fge_digest_file "$WORK/resumed_v2.out")" \
  'interrupted and cross-process resumed query is byte-identical to uninterrupted run'

fge_assert_exit FG-9ZBB-E2E-020 20 "$REVOKE_CP_RC" 'resuming pre-revocation checkpoint fails closed after revocation'
fge_assert_contains FG-9ZBB-E2E-021 "$REVOKE_CP_OUT" 'refusal_kind=invalidated_policy_snapshot_changed' \
  'revoked checkpoint reports PolicySnapshotChanged (zero cached answers)'

fge_assert_exit FG-9ZBB-E2E-022 0 "$POST_REV_FULL_RC" 'fresh post-revocation query succeeds'
fge_assert_exit FG-9ZBB-E2E-023 0 "$POST_REV_CTRL_RC" 'clean-room epoch-2 control query succeeds'
fge_assert_eq FG-9ZBB-E2E-024 \
  "$(fge_digest_file "$WORK/post_rev_control.out")" \
  "$(fge_digest_file "$WORK/post_rev_full.out")" \
  'post-revocation view is byte-identical to clean-room control (zero residual paths/bytes/counts)'

fge_assert_exit FG-9ZBB-E2E-025 20 "$MIXED_RC" 'mixed graph generations are refused fail-closed'
fge_assert_contains FG-9ZBB-E2E-026 "$MIXED_OUT" 'refusal_kind=mixed_generation' \
  'mixed generation refusal reports mixed_generation'

fge_assert_exit FG-9ZBB-E2E-027 20 "$FP_RC" 'force-push invalidation fails closed'
fge_assert_contains FG-9ZBB-E2E-028 "$FP_OUT" 'refusal_kind=invalidated_force_push' \
  'force-push refusal reports invalidated_force_push'

fge_assert_exit FG-9ZBB-E2E-029 20 "$LOST_RC" 'retained-generation loss invalidation fails closed'
fge_assert_contains FG-9ZBB-E2E-030 "$LOST_OUT" 'refusal_kind=invalidated_retained_generation_lost' \
  'retained-generation loss reports invalidated_retained_generation_lost'

fge_assert_exit FG-9ZBB-E2E-031 20 "$MEM_RC" 'membership change invalidation fails closed'
fge_assert_contains FG-9ZBB-E2E-032 "$MEM_OUT" 'refusal_kind=invalidated_membership_changed' \
  'membership change reports invalidated_membership_changed'

fge_assert_exit FG-9ZBB-E2E-033 0 "$TAILS_RC" 'repeated query latency tail measurement succeeds'
fge_assert_contains FG-9ZBB-E2E-034 "$TAILS_OUT" 'latency_samples=25' \
  'latency tail summary reports all 25 samples'
fge_assert_contains FG-9ZBB-E2E-035 "$TAILS_OUT" 'p95_us=' \
  'latency tail summary reports p95/p99 microseconds'
fge_assert_contains FG-9ZBB-E2E-036 "$TAILS_OUT" 'witness_bytes=' \
  'resource summary reports witness_bytes, memory, and edge counts'

TAILS_LINE="$(printf '%s\n' "$TAILS_OUT" | grep '^latency_samples=' || true)"
EDGES_LINE="$(printf '%s\n' "$TAILS_OUT" | grep -E '^(total_authorized_edges|visited_edges|estimated_memory_bytes|witness_bytes|output_bytes)=' | tr '\n' ' ' || true)"
fge_context query_metrics "${TAILS_LINE} ${EDGES_LINE}"

for artifact in "$WORK"/*.out; do
  [[ ! -f "$artifact" ]] || fge_artifact "$artifact" org_impact_output
done

fge_phase teardown
fge_note FG-9ZBB-E2E-037 "Verified cross-repository org impact over SHA-1/SHA-256 repos: ${TAILS_LINE} ${EDGES_LINE}"
