#!/bin/bash
# Makes the browser page and puts it where the server takes it from: ../server/src/web/page.
# Those files are committed, because the server is compiled elsewhere from `server/` alone
# (doc 63 §3.12). README.md has the rest.
#
#   build.sh           build and replace them
#   build.sh --check   build again and compare byte by byte (needs the compiler in the manifest)
#   build.sh --quick   only compare hashes: were the files made from the sources as they are now?
set -euo pipefail
cd "$(dirname "$0")"
export LC_ALL=C
OUT=../server/src/web/page
BINDGEN=0.2.130

sha() { shasum -a 256 "$@" | cut -d' ' -f1; }

# One hash over everything the result depends on, by name and content.
sources() {
  find Cargo.toml Cargo.lock build.sh crates page ../client/libs/hbb_common/protos/message.proto \
    ../client/src/server/qrd_valve.rs \
    -type f ! -name '.*' ! -path '*/tests/*' | sort | while read -r f; do
    printf '%s %s\n' "$(sha "$f")" "$f"
  done | shasum -a 256 | cut -d' ' -f1
}

field() { sed -n "s/^  \"$1\": \"\(.*\)\",\$/\1/p" "$OUT/manifest.json"; }

if [ "${1:-}" = --quick ]; then
  [ "$(field sources)" = "$(sources)" ] || { echo "web: $OUT is older than its sources, run web/build.sh" >&2; exit 1; }
  sed -n 's/^    "\(.*\)": "\(.*\)",*$/\2  \1/p' "$OUT/manifest.json" | (cd "$OUT" && shasum -a 256 -c --quiet)
  echo "web: the page matches its sources"
  exit
fi

[ "$(wasm-bindgen --version)" = "wasm-bindgen $BINDGEN" ] || { echo "web: needs wasm-bindgen $BINDGEN" >&2; exit 1; }
RUSTC=$(rustc --version)
if [ "${1:-}" = --check ] && [ "$(field rustc)" != "$RUSTC" ]; then
  echo "web: made with $(field rustc), this is $RUSTC" >&2
  exit 1
fi

# No path of this computer in the result, and the same bytes wherever it is built.
HERE=$(pwd -P)
CARGO=$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
export RUSTFLAGS="--remap-path-prefix=$HERE=/web --remap-path-prefix=$CARGO=/cargo"
T=wasm32-unknown-unknown
cargo build --locked --release --target $T -p qrd-web

NEW=out/page
rm -rf "$NEW"
mkdir -p "$NEW"
wasm-bindgen --target web --no-typescript --remove-name-section --remove-producers-section \
  --out-dir "$NEW" target/$T/release/qrd_web.wasm
cp page/* "$NEW/"
if grep -aq -e "$HOME" -e "$(id -un)" "$NEW"/*; then
  echo "web: a path or the name of this computer's user is in the result" >&2
  exit 1
fi
{
  printf '{\n  "sources": "%s",\n  "rustc": "%s",\n  "wasm_bindgen": "%s",\n  "files": {\n' "$(sources)" "$RUSTC" "$BINDGEN"
  (cd "$NEW" && ls | grep -v manifest.json) | while read -r f; do
    printf '    "%s": "%s"\n' "$f" "$(sha "$NEW/$f")"
  done | sed '$!s/$/,/'
  printf '  }\n}\n'
} > out/manifest.json
mv out/manifest.json "$NEW/"

if [ "${1:-}" = --check ]; then
  diff -r "$NEW" "$OUT"
  echo "web: rebuilt, the same bytes"
else
  mkdir -p "$OUT"
  rm -f "$OUT"/*
  cp "$NEW"/* "$OUT/"
  echo "web: $(cat "$OUT"/* | wc -c | tr -d ' ') bytes in $OUT"
fi
