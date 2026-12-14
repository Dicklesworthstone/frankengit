#!/usr/bin/env bash
# Builds, previews and deploys frankengit.com without putting node_modules or the
# built site inside the repository checkout.
#
# Why: `fgit-registry-check docs` link-checks every Markdown file in the checkout and
# the artifact lane refuses stray Python files, so an ordinary `bun install` in web/
# (whose packages ship README.md and .py files) would turn the shared verification
# lanes red for every contributor. The checker skips symlinks, so node_modules and out
# are symlinks into a private directory outside the tree.
#
# Usage: web/scripts/site.sh setup|engine|build|serve|dev|smoke|share|test|test-auth|deploy
#   engine       compiles the in-page engine (web/engine/build.sh); build does this when it is missing
#   smoke [url]  browser checks against a running copy (default http://127.0.0.1:8788)
#   share        renders the link-preview images in media/share/ (--replace to update them)
#   test         typechecks src/, tests the viewer, and runs the hosted-account contracts
#   test-auth    runs hosted-account contracts with Node 24+ (no website build required)
#   FRANKENGIT_WEB_HOME  where dependencies and output live (default ~/.cache/frankengit-web)
#   PORT                 preview port for serve/dev (default 8788)
set -euo pipefail

web="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
home="${FRANKENGIT_WEB_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/frankengit-web}"
cmd="${1:-build}"

fail() {
  printf 'site: %s\n' "$1" >&2
  exit "${2:-3}"
}

link() {
  # $1: name inside web/, $2: target outside the checkout.
  local here="$web/$1"
  if [ -e "$here" ] && [ ! -L "$here" ]; then
    fail "web/$1 is a real directory inside the checkout. Move it out of the tree (it breaks verify.sh docs), then rerun setup."
  fi
  ln -sfn "$2" "$here"
}

setup() {
  command -v bun >/dev/null || fail "bun is required (https://bun.sh)" 2
  mkdir -p "$home/deps" "$home/builds"
  cp "$web/package.json" "$home/deps/package.json"
  if [ -f "$web/bun.lock" ]; then
    cp "$web/bun.lock" "$home/deps/bun.lock"
    (cd "$home/deps" && bun install --frozen-lockfile)
  else
    (cd "$home/deps" && bun install)
    cp "$home/deps/bun.lock" "$web/bun.lock"
  fi
  link node_modules "$home/deps/node_modules"
}

ensure() {
  [ -L "$web/node_modules" ] || setup
  if ! cmp -s "$web/package.json" "$home/deps/package.json"; then setup; fi
}

# Every build writes a new directory and then points web/out at it, so a build never
# deletes or overwrites an earlier one. Old builds can be removed from $home/builds.
build() {
  ensure
  [ -f "$web/engine/dist/fgit-web.wasm" ] || bash "$web/engine/build.sh"
  local dir
  dir="$home/builds/$(date -u +%Y%m%dT%H%M%SZ)-$$"
  OUT_DIR="$dir" bun src/build.ts
  OUT_DIR="$dir" bun src/check.ts
  link out "$dir"
  printf 'site: web/out -> %s\n' "$dir"
}

cd "$web"
case "$cmd" in
  setup) setup ;;
  engine) bash "$web/engine/build.sh" ;;
  build) build ;;
  serve) ensure && bun src/serve.ts ;;
  dev) build && bun src/serve.ts ;;
  smoke) ensure && bun src/smoke.ts "${@:2}" ;;
  share) ensure && bun src/share.ts "${@:2}" ;;
  test) ensure && ./node_modules/.bin/tsc && bun test src/viewer && node --test src/auth/*.test.ts ;;
  test-auth) node --test src/auth/*.test.ts ;;
  deploy) bash "$web/engine/build.sh" && build && ./node_modules/.bin/wrangler deploy ;;
  *) fail "unknown command '$cmd' (setup|engine|build|serve|dev|smoke|share|test|test-auth|deploy)" 2 ;;
esac
