#!/usr/bin/env bash
# Rebuild every result the site shows, from source, in order. Usage: tools/regenerate.sh <dev.key> <dev.pub>
set -euo pipefail
KEY=${1:-dev.key}; PUB=${2:-dev.pub}
export PYTHONPATH=.
PY=(/usr/local/lib/python3.13/site-packages /root/.local/lib/python3.13/site-packages)
[ -f "$KEY" ] || python -m aegis pack keygen --key "$KEY" --pub "$PUB"
for d in examples/fleet/*/; do python -m aegis.sbom "$d" --out "$d/sbom.cdx.json" > /dev/null; done
python -m aegis eval --corpus "${PY[@]}" --out results/baseline.json > /dev/null
python -m aegis metamorphic results/baseline.json --out results/metamorphic.json > /dev/null
python -m aegis triage --out results/triage-deterministic.json > /dev/null
python -m aegis release --corpus "${PY[@]}" --eval results/baseline.json --out results/pack.json
python -m aegis pack sign results/pack.json --key "$KEY" > /dev/null
python -m aegis codeql results/pack.json --out codeql > /dev/null
python -m aegis fleet examples/fleet examples/advisories/*.json --vex results/fleet.vex.json --out results/fleet.json > /dev/null
python -m aegis scan examples/fleet --pack results/pack.json --pub "$PUB" --sarif results/fleet-scan.sarif > /dev/null
python -m aegis.autofix examples/fleet --pack results/pack.json --sarif results/fleet-scan.sarif --out results/autofix.json > /dev/null
python -m aegis.authz examples/fleet --sarif examples/scanner-output/aegis-authz.sarif > /dev/null
python -m aegis.authz --eval bench/authz --out results/authz-bench.json > /dev/null
python tools/sample_scanner_sarif.py > /dev/null
python -m aegis.ingest examples/fleet examples/scanner-output/*.sarif --labels examples/scanner-output/labels.json \
  --autofix results/autofix.json --out results/ingest.json > /dev/null
python -m aegis.origin examples/fleet --out results/origin.json > /dev/null
VER="ed25519:$(sha256sum "$PUB" | cut -c1-16)"
rm -f results/att-*.json
rm -f results/prov-*.json results/provv-*.json
for d in examples/fleet/*/; do s=$(basename "$d")
  python -m aegis.provenance build --hermetic --origin results/origin.json --service "$d" --dist "${AEGIS_DIST:-/tmp/aegis-dist}" --key "$KEY" --out "results/prov-$s.json" > /dev/null
  art=$(ls "${AEGIS_DIST:-/tmp/aegis-dist}/$s".* | head -1)
  python -m aegis.provenance verify "results/prov-$s.json" --artifact "$art" --pub "$PUB" --sbom "$d/sbom.cdx.json" \
    --out "results/provv-$s.json" > /dev/null || true
  python -m aegis attest create --service "$s" --subject-dir "$d" --pack results/pack.json --pack-verification "$VER" \
    --sarif results/fleet-scan.sarif --fleet results/fleet.json --ingest results/ingest.json --origin results/origin.json --provenance "results/provv-$s.json" --key "$KEY" --out "results/att-$s.json" > /dev/null
done
python tools/demo_artifacts.py "$PUB" > /dev/null
python tools/remediation_demo.py > /dev/null
python -m aegis.github sarif results/ingest.json --out results/aegis-triaged.sarif > /dev/null
python -m aegis.github check results/ingest.json --out results/check-run.json > /dev/null
python -m aegis.github review results/ingest.json --out results/pr-review.json > /dev/null
echo "== fleet exposure (needs a github/advisory-database clone in \$ADB)"
if [ -n "${ADB:-}" ]; then python -m aegis.exposure sweep --adb "$ADB" --out results/exposure-sweep.json > /dev/null; fi
echo "== real-advisory benchmark (needs mined cases in bench/real-mined; see tools/mine_fixes_git.py)"
if ls bench/real-mined/GHSA*.json > /dev/null 2>&1; then
  for l in go java python; do python -m aegis.realbench --dir bench/real-mined --lang $l --out /tmp/aegis-rb-$l.json > /dev/null; done
  python -m aegis.realbench --merge /tmp/aegis-rb-go.json /tmp/aegis-rb-java.json /tmp/aegis-rb-python.json --out results/realbench.json > /dev/null
fi
echo "== scale benchmark"
PYTHONPATH=. python3 -m aegis.scale --pack results/pack.json --roots ${SCALE_ROOTS:-/usr/local/lib/python3.13 /usr/local/go/src} --out results/scale.json
python tools/build_site.py
