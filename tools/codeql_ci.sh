#!/usr/bin/env bash
# CI: compile Variantry rules to CodeQL, run them on the benchmark, diff against Variantry.
# Expects: codeql on PATH, pack.json in cwd, Python/Go/Java toolchains.
set -uo pipefail
mkdir -p build results
python tools/materialize_bench.py --out build/bench-src
python -m variantry.codeql pack.json --out build/ql

# 1. compile every query on its own; a query that doesn't compile is reported, not dropped silently
echo "{" > build/codeql-compiled.json
first=1
for lang in python go java; do
  [ -d build/ql/$lang ] || continue
  (cd build/ql/$lang && codeql pack install >/dev/null 2>&1)
  for q in build/ql/$lang/*.ql; do
    id=$(basename "$q" .ql)
    if out=$(codeql query compile --threads=0 "$q" 2>&1); then val=true; echo "compiled $id"
    else val=$(python -c 'import json,sys;print(json.dumps(sys.stdin.read()[-400:]))' <<<"$out"); echo "FAILED  $id"; rm "$q"; fi
    [ $first = 1 ] || echo "," >> build/codeql-compiled.json; first=0
    echo "\"$id\": $val" >> build/codeql-compiled.json
  done
done
echo "}" >> build/codeql-compiled.json

# 2. databases (Java buildless; Go builds the module; Python needs no build)
codeql database create build/db-python --language=python --source-root build/bench-src/python --overwrite
codeql database create build/db-java --language=java --build-mode=none --source-root build/bench-src/java --overwrite
(cd build/bench-src/go && go mod tidy)
codeql database create build/db-go --language=go --source-root build/bench-src/go --overwrite \
  --command='go build -o /dev/null ./...' || \
codeql database create build/db-go --language=go --source-root build/bench-src/go --overwrite

# 3. analyze with the compiled queries
for lang in python go java; do
  qs=$(ls build/ql/$lang/*.ql 2>/dev/null)
  [ -n "$qs" ] && codeql database analyze build/db-$lang $qs --format=sarif-latest \
      --output build/codeql-$lang.sarif --threads=0 || echo "analyze $lang failed"
done

# 4. differential report
python tools/codeql_diff.py --pack pack.json --src build/bench-src --compiled build/codeql-compiled.json \
  --sarif build/codeql-python.sarif build/codeql-go.sarif build/codeql-java.sarif --out results/codeql-diff.json
