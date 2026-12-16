#!/usr/bin/env bash
# Build the site node image (docs/design-distributed.md, section 17).
#
#   deploy/distributed/site-node/build.sh                # halocta/site-node:<version>
#   REGISTRY=registry.example.com deploy/distributed/site-node/build.sh
#                                                       # tagged for that registry, and pushed
#   SAVE=1 deploy/distributed/site-node/build.sh         # also a tarball, for a site with no registry
#
# The version is the working copy's latest tag (or commit); VERSION=...
# overrides it, IMAGE=... names the image outright.
#
# Modules are fetched through the same proxy the host's go uses, GOPROXY.
set -euo pipefail
cd "$(dirname "$0")/../../.."

VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
IMAGE=${IMAGE:-${REGISTRY:+$REGISTRY/}halocta/site-node:$VERSION}

# proxy.golang.org is not reachable from every network. Rather than fail
# there, fall back to the mirror such networks use — and say so; set
# GOPROXY to choose another.
PROXY=${GOPROXY:-$(go env GOPROXY)}
if [ -z "${GOPROXY:-}" ] && [ "$PROXY" = "https://proxy.golang.org,direct" ] &&
   ! curl -s -m 5 -o /dev/null https://proxy.golang.org/; then
  PROXY=https://goproxy.cn,direct
  echo "proxy.golang.org is not reachable from here; fetching modules through $PROXY (set GOPROXY to choose another)"
fi

docker build -f deploy/distributed/site-node/Dockerfile --build-arg "GOPROXY=$PROXY" --build-arg "APT_MIRROR=${APT_MIRROR:-}" -t "$IMAGE" .
[ -z "${REGISTRY:-}" ] || docker push "$IMAGE"
if [ -n "${SAVE:-}" ]; then
  FILE="halocta-site-node-$VERSION.tar.gz"
  docker save "$IMAGE" | gzip > "$FILE"
  echo "saved $FILE — carry it to the site and: docker load -i $FILE"
fi
echo "built $IMAGE"
