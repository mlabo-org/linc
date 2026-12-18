#!/usr/bin/env bash
set -euo pipefail

OUT_APP="${1:-/private/tmp/LincCockpit.app}"
case "$OUT_APP" in
  /*) ;;
  *) OUT_APP="$PWD/$OUT_APP" ;;
esac

ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
APP_DIR="examples/apps/linc_cockpit"
BUILD_DIR="$APP_DIR/build"

cd "$ROOT_DIR"

cleanup() {
  rm -rf "$BUILD_DIR"
}
trap cleanup EXIT

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

for mod in wave_harmonic wave_pulse wave_chaos; do
  ./bin/linc build "$APP_DIR/plugins/${mod}.linc" \
    -o "$BUILD_DIR/lib${mod}.dylib" \
    --dylib --release \
    --install-name "@rpath/lib${mod}.dylib"
done

./bin/linc bundle "$APP_DIR" --release -o "$OUT_APP"
