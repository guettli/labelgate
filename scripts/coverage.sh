#!/usr/bin/env bash
# Runs unit and integration tests with coverage over all production packages
# and fails if the total is below the minimum given as $1 (percent).
set -euo pipefail
min=${1:?usage: coverage.sh MIN_PERCENT}
cd "$(dirname "$0")/.."

# Test helpers are not production code.
pkgs=$(go list ./... | grep -vE '/internal/test(oidc|certs)$|/integration$' | paste -sd, -)
go test -race -tags integration -count=1 -coverpkg="$pkgs" -coverprofile=coverage.out ./...

total=$(go tool cover -func=coverage.out | awk '/^total:/ {sub("%", "", $3); print $3}')
echo "total coverage: ${total}% (minimum ${min}%)"
if awk -v t="$total" -v m="$min" 'BEGIN { exit !(t < m) }'; then
  echo "coverage ${total}% is below ${min}%" >&2
  exit 1
fi
