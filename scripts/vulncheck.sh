#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
scanner=${GOVULNCHECK:-govulncheck}
if ! command -v "$scanner" >/dev/null 2>&1; then
  echo 'Install the scanner: go install golang.org/x/vuln/cmd/govulncheck@v1.10.0' >&2
  exit 1
fi
if [[ ! -f "$root/dist/go.mod" || ! -x "$root/dist/otelcol-mtls" ]]; then
  echo 'Run make build first; scan the actual distribution dependency graph.' >&2
  exit 1
fi
# Source analysis covers both local components in the selected Collector graph.
# Binary analysis checks the toolchain/dependencies compiled into the artifact.
"$scanner" -C "$root/dist" ./...
"$scanner" -mode=binary "$root/dist/otelcol-mtls"
