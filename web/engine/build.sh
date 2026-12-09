#!/usr/bin/env bash
# Builds the site's in-browser engine: FrankenGit's own crates compiled to one WASI preview1
# command (fgit-web), into engine/dist/fgit-web.wasm, where src/build.ts content-hashes it.
#
# The engine is a workspace of its own, outside the product workspace and its gates. It builds
# from the repository's Cargo.lock, so every dependency resolves to the version the product
# pins; cargo only drops the packages the engine doesn't use. Cargo reads a lockfile beside the
# workspace manifest, and the repository may hold exactly one Cargo.lock (the constitution lane
# fails on a nested one, ignored or not), so the build runs in a staged copy under the target
# directory: this manifest with its crate paths made absolute, these sources, the local-build
# rch config, and the repository's Cargo.lock. Nothing is written into the source tree but dist/.
#
# It builds on this machine: the rch workers carry no wasm32-wasip1 standard library, and
# .rch/config.toml next to this script says so (it applies to this directory only).
#
#   TARGET_DIR=<dir>   cargo's target directory (default /data/frankengit-targets/site-engine)
#   DIST=<dir>         where fgit-web.wasm goes (default engine/dist)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
toolchain="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$repo/rust-toolchain.toml")"
target="${TARGET_DIR:-/data/frankengit-targets/site-engine}"
dist="${DIST:-$here/dist}"
rustup target list --installed --toolchain "$toolchain" | grep -qx wasm32-wasip1 ||
  rustup target add wasm32-wasip1 --toolchain "$toolchain"
stage="$target/stage"
mkdir -p "$stage/src" "$stage/.rch"
sed "s#path = \"\.\./\.\./crates/#path = \"$repo/crates/#" "$here/Cargo.toml" >"$stage/Cargo.toml"
grep -q '\.\./' "$stage/Cargo.toml" && { echo "build.sh: a relative path is left in the staged manifest" >&2; exit 1; }
cp -R "$here/src/." "$stage/src/"
cp "$here/.rch/config.toml" "$stage/.rch/config.toml"
cp "$repo/Cargo.lock" "$stage/Cargo.lock"
(cd "$stage" && RUSTUP_TOOLCHAIN="$toolchain" CARGO_TARGET_DIR="$target" \
  nice cargo build --release --target wasm32-wasip1 --bin fgit-web -j "${JOBS:-16}")
mkdir -p "$dist"
built="$target/wasm32-wasip1/release/fgit-web.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
    --enable-mutable-globals "$built" -o "$dist/fgit-web.wasm"
else
  cp "$built" "$dist/fgit-web.wasm"
fi
printf 'fgit-web %8d bytes (%s)\n' "$(wc -c <"$dist/fgit-web.wasm")" "$dist/fgit-web.wasm"
