#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# Each target gets a bounded campaign; seeds also run during ordinary go test.
for target in FuzzCertificateFields FuzzCertificateDER FuzzPolicyScalar; do
  go -C "$root/mtlsauthextension" test -run='^$' -fuzz="^${target}$" -fuzztime="${FUZZTIME:-30s}" -parallel="${FUZZ_WORKERS:-2}" -timeout=5m
done
go -C "$root/mtlsresourceprocessor" test -run='^$' -fuzz='^FuzzResourceAttributes$' -fuzztime="${FUZZTIME:-30s}" -parallel="${FUZZ_WORKERS:-2}" -timeout=5m
