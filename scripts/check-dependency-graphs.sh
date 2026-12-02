#!/usr/bin/env bash
set -euo pipefail

work="${1:?usage: check-dependency-graphs.sh WORK ARTIFACTS_DIR}"
artifacts_dir="${2:?missing ARTIFACTS_DIR}"

case "$artifacts_dir" in "$work"/*) echo "ARTIFACTS_DIR must be outside source" >&2; exit 2;; esac
mkdir -p "$artifacts_dir/dependency-graphs"

check_graph() {
  local label="$1"
  shift
  local output="$artifacts_dir/dependency-graphs/$label.txt"
  cargo tree --manifest-path "$work/Cargo.toml" --workspace --locked \
    --edges normal,build "$@" >"$output"

  if grep -Eiq 'aws-lc-rs|aws-lc-sys' "$output"; then
    echo "forbidden AWS-LC dependency in $label" >&2
    grep -Ein 'aws-lc-rs|aws-lc-sys' "$output" >&2
    exit 1
  fi

  # Tunnel Star has no S3/presign surface, so Smithy has no justified place in
  # either graph. This fails closed if a W dependency enables it accidentally.
  if grep -Eiq 'aws-smithy-' "$output"; then
    echo "unproven Smithy dependency in $label" >&2
    grep -Ein 'aws-smithy-' "$output" >&2
    exit 1
  fi

  grep -Fq 'w-crypto v0.1.1' "$output"
  grep -Fq 'w-http v0.2.1' "$output"
  grep -Fq 'w-id-sdk v1.3.86' "$output"
  grep -Fq 'w-id-sdk-core v1.3.86' "$output"
  grep -Fq 'w-web-kit v0.1.10' "$output"

  if grep -Eq 'w-(crypto|http|id-sdk|id-sdk-core|web-kit) v(0\.1\.0|0\.2\.0|1\.3\.(16|17|18|19|20)|0\.1\.9)([^0-9]|$)' "$output"; then
    echo "stale W dependency version in $label" >&2
    grep -En 'w-(crypto|http|id-sdk|id-sdk-core|web-kit) v' "$output" >&2
    exit 1
  fi
}

check_graph source-default
check_graph source-all --all-features

# Every workspace package is private (publish=false), so no registry package
# graph exists for this binary product. The two source graphs are authoritative.
echo "dependency graphs OK: exact W matrix, zero AWS-LC, zero unproven Smithy"
