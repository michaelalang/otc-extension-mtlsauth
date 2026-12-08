#!/usr/bin/env bash
# Copyright The mtlsauth Authors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
output=${1:-"$root/tmp/demo-certs"}
command -v openssl >/dev/null || { echo "OpenSSL is required" >&2; exit 1; }
if [[ -e "$output" ]]; then
  echo "Refusing to overwrite $output; choose a new output directory." >&2
  exit 1
fi
mkdir -p -- "$output"

# Short-lived certificates for the localhost example. Never overwrite the
# user's server certificates in tmp/ or any existing demo CA.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -days 2 -subj '/CN=mtlsauth demo CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$output/ca.key" -out "$output/ca.crt"

issue() {
  local name=$1 subject=$2 usage=$3 sans=$4
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "$subject" -keyout "$output/$name.key" -out "$output/$name.csr"
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature' \
    "extendedKeyUsage=$usage" \
    "subjectAltName=$sans" > "$output/$name.ext"
  openssl x509 -req -days 2 -in "$output/$name.csr" \
    -CA "$output/ca.crt" -CAkey "$output/ca.key" -CAcreateserial \
    -extfile "$output/$name.ext" -out "$output/$name.crt"
}

issue server '/CN=localhost' serverAuth 'DNS:localhost,IP:127.0.0.1'
issue client '/CN=demo-agent' clientAuth 'DNS:agent.example.test,URI:spiffe://example.org/collector-agent'
echo "Demo certificates created in $output (valid for two days)."
