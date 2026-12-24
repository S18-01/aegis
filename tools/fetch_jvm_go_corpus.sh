#!/usr/bin/env bash
# Fetch real third-party Go and Java source for the gate's noise corpus (CI).
set -uo pipefail
GO_OUT=${1:-corpus-go}; JAVA_OUT=${2:-corpus-java}
mkdir -p "$GO_OUT" "$JAVA_OUT"
export GOPATH=$(mktemp -d) GOFLAGS=-mod=mod
grep -v '^#' bench/corpus-go.txt | while read -r m; do
  [ -n "$m" ] && go mod download -x "$m" >/dev/null 2>&1 || echo "skip $m"
done
cp -r "$GOPATH/pkg/mod/"* "$GO_OUT/" 2>/dev/null; chmod -R u+w "$GO_OUT"
rm -rf "$GO_OUT/cache"
# JDK source
if [ -f "$JAVA_HOME/lib/src.zip" ]; then unzip -q -o "$JAVA_HOME/lib/src.zip" 'java.base/*' 'java.sql/*' 'java.xml/*' 'java.net.http/*' 'java.naming/*' -d "$JAVA_OUT/jdk" || true; fi
grep -v '^#' bench/corpus-java.txt | while read -r gav; do
  [ -z "$gav" ] && continue
  IFS=: read -r g a v <<<"$gav"
  url="https://repo1.maven.org/maven2/${g//.//}/$a/$v/$a-$v-sources.jar"
  curl -sfL "$url" -o /tmp/src.jar && mkdir -p "$JAVA_OUT/$a" && unzip -q -o /tmp/src.jar '*.java' -d "$JAVA_OUT/$a" || echo "skip $gav"
done
