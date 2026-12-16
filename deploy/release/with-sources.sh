#!/usr/bin/env bash
# Put the verified originals and distribution patches alongside the binaries.
set -euo pipefail
dest=$1/source
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$dest/halocta-build"
while read -r sum file url; do
    if [[ -n ${HALOCTA_SOURCE_CACHE:-} && -f "$HALOCTA_SOURCE_CACHE/$file" ]]; then
        cp "$HALOCTA_SOURCE_CACHE/$file" "$dest/$file"
    else
        curl --retry 2 --fail --location --proto '=https' --proto-redir '=https' -o "$dest/$file" "$url"
    fi
    (cd "$dest" && printf '%s  %s\n' "$sum" "$file" | sha256sum -c -)
done < "$here/sources.lock"
cp "$here"/{sources,os-updates}.lock "$dest/"
(
    cd "$here/../.."
    cp --parents deploy/distributed/site-node/{Dockerfile,winbind-member.sh} \
        deploy/distributed/site-node/native/{build-freeradius.sh,upgrade-freeradius.sh,build-runtime.sh,runtime-files.py,refresh-runtime.py,kea-packages.py,kea-debs.lock} \
        deploy/release/os-updates.lock internal/adminapi/assets/install-native-node.sh "$dest/halocta-build/"
)
