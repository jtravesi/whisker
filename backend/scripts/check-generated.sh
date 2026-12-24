#!/bin/sh
# Fails if generated code (oapi-codegen, sqlc, the rule and taxonomy tables)
# is out of date with docs/api/openapi.yaml, the SQL queries, the
# migrations, rules/ or taxonomy/.
# Regenerates into a temporary copy, so the working tree is never modified.
set -eu

repo=/src
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/docs"
cp -R "$repo/docs/api" "$tmp/docs/api"
cp -R "$repo/backend" "$tmp/backend"
cp -R "$repo/rules" "$tmp/rules"
cp -R "$repo/taxonomy" "$tmp/taxonomy"

cd "$tmp/backend"
go generate ./...

status=0
for f in internal/httpapi/api.gen.go internal/db/sqlc \
  internal/opengrep/rules.gen.json internal/taxonomy/owasp-top10-2025.gen.json \
  internal/taxonomy/cwe-capec.gen.json \
  internal/trivy/secrets.gen.json internal/zap/rules.gen.json; do
  if ! diff -r "$repo/backend/$f" "$tmp/backend/$f" >/dev/null; then
    echo "out of date: backend/$f (run 'make gen' and commit the result)" >&2
    status=1
  fi
done
exit "$status"
