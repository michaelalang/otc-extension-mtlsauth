#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
if [[ ! -f dist/go.mod ]]; then
  echo "Run make build first" >&2
  exit 1
fi
# Tests belong to the distribution's module so their Collector dependencies do
# not raise the extension's minimum supported version.
targets=()
cleanup() {
  for target in "${targets[@]}"; do rm -f -- "$target"; done
}
trap cleanup EXIT
for source in "$root"/integration/*_test.go; do
  target="$root/dist/mtlsauth_$(basename "$source")"
  if [[ -e "$target" ]]; then
    echo "Refusing to overwrite $target" >&2
    exit 1
  fi
  targets+=("$target")
  cp "$source" "$target"
done
cd dist
go test -mod=readonly -count=1 -timeout=90s .
go test -mod=readonly github.com/michaelalang/otc-extension-mtlsauth/mtlsauthextension
go test -mod=readonly github.com/michaelalang/otc-extension-mtlsauth/mtlsresourceprocessor
config="$root/config.yaml"
version=$(./otelcol-mtls --version)
if [[ "$version" =~ version\ 0\.([0-9]+)\. ]] && (( 10#${BASH_REMATCH[1]} < 147 )); then
  config="$root/config-grpc.yaml"
fi
./otelcol-mtls validate --config="$config"
