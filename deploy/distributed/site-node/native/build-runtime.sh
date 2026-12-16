#!/usr/bin/env bash
# Convert a trusted Halocta Auth site release image into a portable systemd RootDirectory.
# Build hosts use Docker. Site hosts receive the resulting binaries and libraries.
set -euo pipefail
if [[ $# != 2 ]]; then echo "Usage: $0 SITE_IMAGE OUTPUT.tar.gz" >&2; exit 2; fi
image=$1
output=$2
[[ $(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image") == linux/amd64 ]]
# Apply the signed distribution fixes before exporting the runtime. Only the
# finished filesystem goes into the bundle. The input image remains immutable.
lock="$(dirname "$0")/../../../release/os-updates.lock"
read -ra packages <<<"$(awk '$1=="site" {$1=""; print}' "$lock")"
(( ${#packages[@]} > 0 ))
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
debs=${HALOCTA_RADIUS_DEBS:-"$work/packages"}
if [[ -z ${HALOCTA_RADIUS_DEBS:-} ]]; then
    mkdir "$debs"
    docker run --rm -e http_proxy -e https_proxy --network "${HALOCTA_BUILD_NETWORK:-bridge}" \
      -v "$here/build-freeradius.sh:/make-radius:ro" -v "$debs:/packages" \
      ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb \
      bash -ec 'bash /make-radius && cp /build/*.deb /packages/'
fi
container=$(docker create --network "${HALOCTA_BUILD_NETWORK:-bridge}" -e http_proxy -e https_proxy \
  --tmpfs /var/lib/apt/lists --tmpfs /var/cache/apt/archives --entrypoint /bin/sh "$image" \
  -ec 'apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=2 update >&2
       DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade --no-install-recommends "$@" >&2
       bash /tmp/upgrade-freeradius.sh >&2
       python3 /tmp/kea-packages.py install >&2
       for spec do
         test "$(dpkg-query -W -f="\${Version}" "${spec%%=*}")" = "${spec#*=}"
       done' sh "${packages[@]}")
tmp=$(mktemp "${output}.XXXXXXXX")
trap 'docker rm -v "$container" >/dev/null; rm -f -- "$tmp"; rm -rf -- "$work"' EXIT
docker cp "$(dirname "$0")/kea-packages.py" "$container:/tmp/kea-packages.py"
docker cp "$(dirname "$0")/kea-debs.lock" "$container:/tmp/kea-debs.lock"
docker cp "$here/upgrade-freeradius.sh" "$container:/tmp/"
docker cp "$debs" "$container:/tmp/halocta-radius"
docker start -a "$container"
[[ $(docker inspect --format '{{.State.ExitCode}}' "$container") == 0 ]]
docker export "$container" | python3 "$(dirname "$0")/runtime-files.py" | gzip -1 > "$tmp"
gzip -t "$tmp"
chmod 644 "$tmp"
mv "$tmp" "$output"
