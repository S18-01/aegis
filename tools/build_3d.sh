#!/usr/bin/env bash
# Bundle the 3D scenes (site/v3d.src.js) with three.js into public/v3d.js.
# Needs: npm i three@0.170.0 esbuild@0.24.0 in $WEB3D (default ../web3d).
set -euo pipefail
cd "$(dirname "$0")/.."
WEB3D="${WEB3D:-$(cd .. && pwd)/web3d}"
NODE_PATH="$WEB3D/node_modules" "$WEB3D/node_modules/.bin/esbuild" site/v3d.src.js --bundle --minify --format=esm --target=es2020 --legal-comments=none --outfile=public/v3d.js
