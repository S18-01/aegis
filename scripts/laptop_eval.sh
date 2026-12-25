#!/usr/bin/env bash
# Run the model evaluation on your own machine with Ollama.
#   ./scripts/laptop_eval.sh                       # qwen2.5-coder:7b
#   MODEL=llama3.1:8b ./scripts/laptop_eval.sh
# Writes results/<model>.json and prints the comparison against the baseline.
set -euo pipefail
MODEL="${MODEL:-qwen2.5-coder:7b}"
NAME="$(echo "$MODEL" | tr ':/' '--')"
cd "$(dirname "$0")/.."
command -v ollama >/dev/null || { echo "install Ollama first: https://ollama.com/download"; exit 1; }
curl -sf http://localhost:11434/api/tags >/dev/null || { echo "start it: ollama serve"; exit 1; }
ollama pull "$MODEL"
if [ ! -d corpus ]; then
  echo "installing the noise corpus (source only, never imported)…"
  python3 -m pip install --quiet --no-compile --target corpus -r bench/corpus-requirements.txt
  python3 -m pip freeze --path corpus > results/corpus-freeze.txt 2>/dev/null || true
fi
mkdir -p results
# baseline on the same corpus, so the comparison is like for like
[ -f results/baseline-laptop.json ] || python3 -m variantry eval --corpus corpus --out results/baseline-laptop.json
VARIANTRY_LLM_URL=http://localhost:11434/v1 VARIANTRY_LLM_MODEL="$MODEL" \
  python3 -m variantry eval --model --corpus corpus --audit "results/audit-$NAME.jsonl" --out "results/$NAME.json"
python3 -m variantry eval --compare results/baseline-laptop.json "results/$NAME.json"
python3 -m variantry eval --gate "results/$NAME.json" results/baseline-laptop.json || true
echo "audit log: results/audit-$NAME.jsonl"
