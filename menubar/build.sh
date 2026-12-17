#!/bin/bash
# Build Shakti.app (menu bar) into ~/Applications and launch it.
#   ./menubar/build.sh            build + open
#   ./menubar/build.sh --no-open  build only
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="${SHAKTI_APP_DIR:-$HOME/Applications}/Shakti.app"

echo "Building Shakti menu bar app..."
cd "$SCRIPT_DIR"
swift build -c release --product ShaktiBar
BIN="$(swift build -c release --show-bin-path)/ShaktiBar"

pkill -x ShaktiBar 2>/dev/null || true
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cp "$SCRIPT_DIR/Info.plist" "$APP_DIR/Contents/"
cp "$BIN" "$APP_DIR/Contents/MacOS/ShaktiBar"
# Ad-hoc sign so notifications and "Open at login" accept the bundle.
codesign --force --sign - "$APP_DIR" >/dev/null 2>&1 || true

echo "Built: $APP_DIR"
if [[ "${1:-}" != "--no-open" ]]; then
    open "$APP_DIR"
    echo "Look for the shield in your menu bar."
fi
