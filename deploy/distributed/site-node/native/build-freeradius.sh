#!/bin/bash
# Build upstream's Jammy packages so that libwbclient and Kea stay on the same ABI.
# Run inside a disposable Ubuntu 22.04 build stage.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export DEB_BUILD_MAINT_OPTIONS=hardening=+all
source_url=https://codeload.github.com/FreeRADIUS/freeradius-server/tar.gz/6f62142bc4bada1fcfe189d8a54855594f4ad68f
digest=6fb0f4df5d89b221eeeb9f0b3e34e858855bf4bdf3dbed2053b59de8e7b6f556
mkdir -p /build/freeradius
cd /build/freeradius
apt-get -o APT::Update::Error-Mode=any update
apt-get install -y --no-install-recommends ca-certificates curl make dpkg-dev build-essential git lsb-release quilt
curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' "$source_url" -o /build/source.tar.gz
echo "$digest  /build/source.tar.gz" | sha256sum -c -
tar xzf /build/source.tar.gz --strip-components=1
touch -t 202001010000 debian/control
debian/rules debian/control
apt-get build-dep --no-install-recommends -y ./
dpkg-buildpackage --jobs=6 -b -uc -us
