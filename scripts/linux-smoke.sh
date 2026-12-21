#!/usr/bin/env bash
# Exercise the desktop binary on a private X server, even on Wayland hosts.
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in Xvfb xvfb-run xauth import timeout; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
done

cargo build --locked --target-dir target -p citadel-browser --bin citadel-browser

xvfb-run -a -s '-screen 0 1280x900x24 -nolisten tcp' bash -s <<'SMOKE'
set -euo pipefail
unset WAYLAND_DISPLAY WAYLAND_SOCKET
log=$(mktemp)
RUST_LOG=citadel_browser::app=info target/debug/citadel-browser >"$log" 2>&1 &
pid=$!
trap '
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    rm -f "$log"
' EXIT

deadline=$((SECONDS + 30))
while (( SECONDS < deadline )); do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "Browser exited during startup" >&2
        exit 1
    fi
    # Wait for the UI to handle EngineInitialized, then reject a blank display.
    if grep -Fq 'Engine initialized successfully' "$log"; then
        colors=$(timeout 5 import -window root -format '%k' info:)
        if [[ $colors =~ ^[0-9]+$ ]] && (( colors > 16 )) && kill -0 "$pid"; then
            echo "Linux X11 startup passed ($colors display colors)"
            exit 0
        fi
    fi
    sleep 0.5
done
echo "Timed out waiting for engine initialization and a painted display" >&2
exit 1
SMOKE
