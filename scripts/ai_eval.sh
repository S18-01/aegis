#!/usr/bin/env bash
# Every LLM-driven part of Variantry, run with a real model on your own machine (Ollama), then
# zipped so the results can be added to the site and README.
#
#   ./scripts/ai_eval.sh                    # quick: ~1-2 h on a laptop, qwen2.5-coder:7b
#   MODE=full ./scripts/ai_eval.sh          # all 1,713 real fix files (many hours)
#   MODEL=llama3.1:8b ./scripts/ai_eval.sh  # any Ollama model
#   VARIANTRY_LLM_URL=https://api.openai.com/v1 VARIANTRY_LLM_KEY=sk-... MODEL=gpt-4.1-mini ./scripts/ai_eval.sh
#
# Steps (each writes results/<step>-<model>.json; the deterministic baseline runs on the same inputs):
#   1. rule writer       curated benchmark: held-out recall, FPs, injection, stability (eval harness)
#   2. agentic triage    the agent investigates findings with tools; the validator checks every verdict
#   3. vulnerable APIs   the model narrows symbols derived from real fix commits, then reachability
#   4. real advisories   the model proposes rules (incl. missing-guard rules for logic bugs) on real fixes
# Needs: python3 >= 3.10, git, Ollama (https://ollama.com/download). Go and a JDK are optional (Go/Java cases).
set -euo pipefail
cd "$(dirname "$0")/.."
MODEL="${MODEL:-qwen2.5-coder:7b}"
MODE="${MODE:-quick}"
NAME="$(echo "$MODEL" | tr ':/' '--')"
export VARIANTRY_LLM_URL="${VARIANTRY_LLM_URL:-http://localhost:11434/v1}" VARIANTRY_LLM_MODEL="$MODEL"
say() { printf '\n== %s\n' "$*"; }

say "checking tools"
python3 -c 'import sys; assert sys.version_info >= (3, 10), "python >= 3.10 needed"'
command -v git >/dev/null || { echo "git is required"; exit 1; }
if [ "$VARIANTRY_LLM_URL" = "http://localhost:11434/v1" ]; then
  command -v ollama >/dev/null || { echo "install Ollama first: https://ollama.com/download"; exit 1; }
  curl -sf http://localhost:11434/api/tags >/dev/null || { echo "start Ollama in another terminal: ollama serve"; exit 1; }
  ollama pull "$MODEL"
fi
python3 -m pip install --quiet -e . 2>/dev/null || python3 -m pip install --quiet --user -e .
mkdir -p results
PY="$(python3 -c 'import sys; print(sys.executable)')"
START=$(date +%s)

say "1/4 rule writer on the curated benchmark (baseline, then $MODEL)"
if [ ! -d corpus ]; then
  "$PY" -m pip install --quiet --no-compile --target corpus -r bench/corpus-requirements.txt
fi
[ -f results/baseline-laptop.json ] || "$PY" -m variantry eval --corpus corpus --out results/baseline-laptop.json
"$PY" -m variantry eval --model --corpus corpus --audit "results/audit-$NAME.jsonl" --out "results/$NAME.json"
"$PY" -m variantry eval --compare results/baseline-laptop.json "results/$NAME.json" || true

say "2/4 agentic triage (deterministic, then $MODEL with the verdict validator)"
"$PY" -m variantry triage --out results/triage-deterministic.json
"$PY" -m variantry triage --model --out "results/triage-$NAME.json"

say "3/4 vulnerable functions from real fix commits"
if [ ! -d adb ]; then
  git clone -q --depth 1 --filter=blob:none --sparse https://github.com/github/advisory-database adb
  (cd adb && git sparse-checkout set advisories/github-reviewed)
fi
"$PY" -m variantry.exposure sweep --adb adb --out results/exposure-sweep.json > /dev/null
"$PY" -m variantry.symbols --adb adb --out results/symbols.json
"$PY" -m variantry.symbols --adb adb --model --out "results/symbols-$NAME.json"
cp results/symbols.json results/symbols-baseline.json
cp "results/symbols-$NAME.json" results/symbols.json
"$PY" -m variantry.exposure sweep --adb adb --out "results/exposure-sweep-$NAME.json"
cp results/symbols-baseline.json results/symbols.json

say "4/4 rule writer on real advisories ($MODE)"
[ -f bench/real-mined/_mined.json ] && ls bench/real-mined/GHSA* >/dev/null 2>&1 || \
  "$PY" tools/mine_fixes_git.py --adb adb --per-eco 400 --seed 7 --out bench/real-mined
if [ "$MODE" = full ]; then LANGS="python go java"; LIMIT=""; else LANGS="python"; LIMIT="--limit 150"; fi
MERGE_B=""; MERGE_M=""
for l in $LANGS; do
  if [ "$l" != python ] && ! command -v "$([ $l = go ] && echo go || echo javac)" >/dev/null; then echo "skipping $l (toolchain not installed)"; continue; fi
  "$PY" -m variantry.realbench --dir bench/real-mined --lang "$l" $LIMIT --out "results/rb-$l-baseline.json" > /dev/null
  "$PY" -m variantry.realbench --dir bench/real-mined --lang "$l" $LIMIT --model --out "results/rb-$l-$NAME.json" > /dev/null
  MERGE_B="$MERGE_B results/rb-$l-baseline.json"; MERGE_M="$MERGE_M results/rb-$l-$NAME.json"
done
"$PY" -m variantry.realbench --merge $MERGE_B --out "results/realbench-$MODE-baseline.json" > /dev/null
"$PY" -m variantry.realbench --merge $MERGE_M --out "results/realbench-$MODE-$NAME.json" > /dev/null

say "packing results"
cat > "results/ai-run-$NAME.json" <<EOF
{"model": "$MODEL", "endpoint": "$VARIANTRY_LLM_URL", "mode": "$MODE", "seconds": $(( $(date +%s) - START )),
 "host": "$(uname -sm)", "python": "$("$PY" -V 2>&1)", "date": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"}
EOF
OUT="variantry-ai-results-$NAME.zip"
rm -f "$OUT"
"$PY" - "$OUT" <<'EOF'
import glob, sys, zipfile
keep = [f for f in glob.glob("results/*") if any(k in f for k in ("baseline-laptop", "triage-", "symbols", "exposure-sweep",
        "realbench-", "rb-", "ai-run-", "audit-"))] + glob.glob("results/*-*.json")
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(set(keep)):
        z.write(f)
print(f"wrote {sys.argv[1]} ({len(set(keep))} files)")
EOF
echo "Send $OUT back (attach it in the chat). Nothing in it is a secret: API keys are never written."
