#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

# Keep the manifest as the default version's source of truth.
version=${COLLECTOR_VERSION:-$(awk '$1 == "version:" { print $2; exit }' builder-config.yaml)}
version=${version#v}
if [[ ! "$version" =~ ^0\.([0-9]+)\.([0-9]+)$ ]] || (( 10#${BASH_REMATCH[1]} < 118 )); then
  echo "COLLECTOR_VERSION must be a release such as 0.166.0 (minimum 0.118.0)" >&2
  exit 1
fi
minor=$((10#${BASH_REMATCH[1]}))
# Collector stable modules are released alongside beta modules, with a 94-minor
# offset in the supported range. Patch releases may need an explicit override.
provider_version=${PROVIDER_VERSION:-1.$((minor - 94)).0}
provider_version=${provider_version#v}
if [[ ! "$provider_version" =~ ^1\.[0-9]+\.[0-9]+$ ]]; then
  echo "PROVIDER_VERSION must be a stable release such as 1.72.0" >&2
  exit 1
fi

manifest=$(mktemp "$root/.builder-config.XXXXXX.yaml")
trap 'rm -f -- "$manifest"' EXIT
awk -v version="$version" -v provider="$provider_version" '
  $1 == "version:" { sub(/version: .*/, "version: " version) }
  /gomod: go.opentelemetry.io\/collector\// {
    if ($0 ~ /\/confmap\/provider\//) {
      sub(/v[0-9]+\.[0-9]+\.[0-9]+$/, "v" provider)
    } else {
      sub(/v[0-9]+\.[0-9]+\.[0-9]+$/, "v" version)
    }
  }
  { print }
' builder-config.yaml > "$manifest"

# Versioned tools live in this project; do not silently reuse a different OCB
# from PATH. OCB and Collector components must use the same release.
tool_dir="$root/.tools/ocb-$version"
builder="$tool_dir/builder"
if [[ ! -x "$builder" ]]; then
  mkdir -p "$tool_dir"
  GOBIN="$tool_dir" go install "go.opentelemetry.io/collector/cmd/builder@v$version"
fi

"$builder" --config="$manifest" "$@"
