#!/usr/bin/env bash
# Build from a digest and the signed Alpine repositories of that exact version.
set -euo pipefail
cd "$(dirname "$0")"
name=$1
digest=$2
packages=$(awk -v n="$name" '$1==n {$1=""; print substr($0,2)}' os-updates.lock)
[[ -n $packages ]]
id=$(printf '%s\n' "$digest" "$packages" | sha256sum | cut -c1-24)
tag="halocta-preview/$name:patched-$id"
docker build --network "${HALOCTA_BUILD_NETWORK:-default}" --build-arg https_proxy --build-arg http_proxy \
    --build-arg "BASE=docker.io/library/$name@$digest" --build-arg "PACKAGES=$packages" \
    -t "$tag" - <upgrade-alpine.Dockerfile >&2
printf '%s\n' "$tag"
