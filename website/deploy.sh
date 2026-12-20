#!/usr/bin/env bash
# Build a static-only artifact for cf 1.0.0-beta.26 without a JS bundler.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
root="$work/.cloudflare/output/v0"
worker="$root/workers/default"
mkdir -p "$worker/assets"
echo '{"buildContext":{"isPreview":false}}' > "$root/config.json"
node --input-type=module -e '
  import config from "./cloudflare.config.ts";
  process.stdout.write(JSON.stringify(config.worker));
' > "$worker/worker.config.json"
cp public/index.html "$worker/assets/"
cd "$work"
cf deploy --prebuilt --dry-run
if [[ ${1:-} == --publish ]]; then
    cf deploy --prebuilt
fi
