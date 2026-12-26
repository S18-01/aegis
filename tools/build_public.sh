#!/usr/bin/env bash
# Build the overview and the in-browser lab into public/ (served as-is by Cloudflare Pages).
set -euo pipefail
cd "$(dirname "$0")/.."
python3 tools/build_site.py
python3 tools/build_lab.py
mkdir -p public
cp site/index.html site/lab.html site/glx.js site/og.jpg public/
cat > public/_headers <<'H'
/*
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  X-Frame-Options: SAMEORIGIN
H
echo "public/ ready: $(du -sh public | cut -f1)"
