#!/bin/bash
# All checks of web/ that need no browser; with --browser also those that do.
#   web/test.sh [--browser] [--rebuild]
# --rebuild: build the page again and compare it byte by byte with the committed one.
# --browser: needs Chrome, ffmpeg, openssl and node; starts the real server from server/target.
set -euo pipefail
cd "$(dirname "$0")"
BROWSER=0 REBUILD=0
for a in "$@"; do
  case "$a" in
    --browser) BROWSER=1 ;;
    --rebuild) REBUILD=1 ;;
    *) echo "unknown argument $a" >&2; exit 2 ;;
  esac
done

./build.sh --quick
node --no-warnings test/words.mjs
cargo test --locked

# The same vectors in both forms, by the same code.
NATIVE=$(cargo test -q --locked -p qrd-e2e fixed_vectors -- --nocapture 2>/dev/null | sed -n 's/^.*vectors \([0-9a-f]\{64\}\).*$/\1/p')
[ -n "$NATIVE" ] || { echo "no digest from the native run" >&2; exit 1; }
cargo build --locked --release --target wasm32-unknown-unknown -p qrd-web --features vectors --target-dir target/vectors
wasm-bindgen --target web --no-typescript --out-dir out/vectors target/vectors/wasm32-unknown-unknown/release/qrd_web.wasm
node --no-warnings test/unit.mjs out/vectors "$NATIVE"

# Against the product's own encryption and key tables.
(cd native && cargo run --locked --bin interop)

if [ $REBUILD = 1 ]; then ./build.sh --check; fi
if [ $BROWSER = 1 ]; then
  (cd ../server && cargo build --locked --bins)
  (cd native && cargo build --locked --bin testhost)
  test/samples.sh out/samples 2> out/samples.log || { cat out/samples.log >&2; exit 1; }
  node test/page.mjs out/samples
  node test/phone.mjs out/samples
  node test/files.mjs out/samples
  node test/own.mjs out/samples
fi
echo "web: ok"
