#!/usr/bin/env bash
# Read legacy bootstrap configuration from a trusted bundle. Rebuild the
# payload from this checkout, the pinned OCI images and the selected site image.
set -euo pipefail
umask 022
if (( $# < 1 || $# > 2 )); then echo "Usage: $0 [TRUSTED_LEGACY_BASE.tar] OUTPUT.tar" >&2; exit 2; fi
output=$(realpath -m "${!#}")
if (( $# == 2 )); then
    base=$(realpath "$1")
    [[ "$base" != "$output" ]] || { echo "Choose a separate output archive" >&2; exit 2; }
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
tmp=$(mktemp "${output}.XXXXXXXX")
trap 'rm -rf -- "$work"; rm -f -- "$tmp"' EXIT
bundle=$work/halocta-management
mkdir -p "$bundle/packages" "$bundle/third-party"
if (( $# == 2 )); then
    python3 "$root/deploy/release/base-inputs.py" "$base" "$bundle"
else
    cp "$root"/deploy/management/base/{compose.yaml,nginx.conf,node-software.sql} "$bundle/"
fi
cd "$root"
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
version=${HALOCTA_BUILD_VERSION:-$(cat release/VERSION)}
[[ "$version" =~ ^v[0-9]+[.][0-9]+[.][0-9]+[A-Za-z0-9.+-]*$ ]] || { echo "Invalid build version" >&2; exit 1; }
# This distribution contains the standard build only.
[[ ${HALOCTA_EDITION:-standard} == standard && "$version" != *-trial.* ]] || { echo "Expected a standard build"; exit 2; }
flags=()
ldflags="-s -w"
cache=${HALOCTA_CACHED_BUNDLE:-}
# Use an immutable site image. The older portable archive removed the package
# database, which prevents reliable inventory and vulnerability scanning.
site_image=${HALOCTA_SITE_RUNTIME_IMAGE:-sha256:036785c9c21acc4309c2f2e18e473044012ced208b87e19c3be2cfdbf288d254}
[[ "$site_image" =~ (^|@)sha256:[0-9a-f]{64}$ ]] || { echo "Expected an immutable site image ID or digest" >&2; exit 1; }
if [[ -n "$cache" ]]; then
    # Only an unpacked, trusted distribution may be used as a binary cache.
    cache=$(realpath "$cache")
    (cd "$cache" && sha256sum --quiet -c SHA256SUMS)
    for lock in images.lock os-updates.lock; do
        cmp "deploy/release/$lock" <(sed '/^redis /d' "$cache/third-party/$lock")
    done
    # Recheck all source archives using the current sources.lock in with-sources.sh.
    # Older kits include Redis's Alpine revision and lack the previous NGINX layer.
    cmp <(sed '/ busybox-aports-c3ef5d10e6ef6528852c51f0564963e2f8c1be19[.]tar[.]gz /d' deploy/release/sources.lock) \
        <(sed -e '/ busybox-aports-25f5fb6a37f4d6e90ed7605f669d419effd6eff2[.]tar[.]gz /d' -e '/ busybox-aports-c3ef5d10e6ef6528852c51f0564963e2f8c1be19[.]tar[.]gz /d' "$cache/third-party/source/sources.lock")
    cmp deploy/distributed/site-node/native/kea-debs.lock "$cache/third-party/source/halocta-build/deploy/distributed/site-node/native/kea-debs.lock"
    [[ $(cat "$cache/third-party/site-base.txt") == "$site_image" ]] || { echo "Different site base image" >&2; exit 1; }
    cp "$cache/third-party/site-base.txt" "$bundle/third-party/"
    cp "$cache"/packages/native-runtime-*.tar.gz "$work/base-site.tgz"
    export HALOCTA_SOURCE_CACHE="$cache/third-party/source"
else
    docker inspect --type image --format '{{.Id}}' "$site_image" > "$bundle/third-party/site-base.txt"
    bash deploy/distributed/site-node/native/build-runtime.sh "$site_image" "$work/base-site.tgz"
fi
mkdir -p "$work/node-programs"
go build -buildvcs=false -trimpath "${flags[@]}" -ldflags "$ldflags" -o "$bundle/packages/portal-ingress" ./cmd/portal-ingress
mkdir -p "$bundle/packages/portal-gateway"
install -m 0644 deploy/distributed/portal-gateway/guest.nft docs/guest-portal.md "$bundle/packages/portal-gateway/"
install -m 0644 deploy/distributed/portal-gateway/{gateway.py,unifi.py} "$bundle/packages/portal-gateway/"
go build -buildvcs=false -trimpath "${flags[@]}" -ldflags "$ldflags" -o "$work/node-programs/" ./cmd/{dhcp-sensor,native-update,native-ad-members,ad-member,auth-sidecar,tacacsd}
sidecar_hash=$(sha256sum "$work/node-programs/auth-sidecar" | cut -c1-12)
go build -buildvcs=false -trimpath "${flags[@]}" -ldflags "$ldflags -X main.version=$version+$sidecar_hash" -o "$work/node-programs/node-agent" ./cmd/node-agent
python3 deploy/distributed/site-node/native/refresh-runtime.py "$work/base-site.tgz" "$work/site-runtime.tgz" "$work/node-programs/"*
rm -f -- "$work/base-site.tgz"
runtime_hash=$(sha256sum "$work/site-runtime.tgz" | cut -c1-16)
runtime_name=native-runtime-$runtime_hash.tar.gz
mv "$work/site-runtime.tgz" "$bundle/packages/$runtime_name"
if [[ -n "$cache" ]]; then
    images="$cache/images.tar.gz"
    cp "$cache/third-party/gosu-build.txt" "$bundle/third-party/"
    python3 - "$cache/compose.yaml" > "$work/runtime-tags" <<'PYTHON'
import sys, yaml
from pathlib import Path
services = yaml.safe_load(Path(sys.argv[1]).read_text())["services"]
for name, service in [("postgres", "postgres"), ("alpine", "api"), ("nginx", "web")]:
    print(name, services[service]["image"])
PYTHON
    pg_tag=$(awk '$1=="postgres"{print $2}' "$work/runtime-tags")
else
    tags=()
    while read -r name digest; do
        ref="docker.io/library/$name@$digest"
        docker image inspect "$ref" >/dev/null 2>&1 || docker pull --platform linux/amd64 "$ref"
        tag="halocta-preview/$name:${digest#sha256:}"
        if [[ $name == nginx ]]; then
            tag=$(bash deploy/release/patch-alpine.sh "$name" "$digest")
        else
            docker tag "$ref" "$tag"
        fi
        printf '%s %s\n' "$name" "$tag" >> "$work/runtime-tags"
        tags+=("$tag")
    done < deploy/release/images.lock
    # Rebuild the privilege-drop helper with the same patched Go toolchain as the
    # application. Replace the old binary in its own layer, including in downloads.
    gosu_module=github.com/tianon/gosu@v0.0.0-20261025094355-29b939aa5bd4
    [[ $(go mod download -json "$gosu_module" | python3 -c 'import sys,json;print(json.load(sys.stdin)["Sum"])') == 'h1:1SHWv8GcArm5ipwzlVf6Xp4e9mAvzBVlfrkxJTCh4jc=' ]]
    mkdir "$work/helpers"
    release_go=$(go env GOVERSION)
    GOTOOLCHAIN="$release_go" GOBIN="$work/helpers" go install -trimpath -ldflags="-s -w" "$gosu_module"
    [[ $(go version -m "$work/helpers/gosu" | awk 'NR==1{print $NF}') == "$release_go" ]] || { echo "gosu toolchain mismatch" >&2; exit 1; }
    pg_base=$(awk '$1=="postgres" {print $2}' deploy/release/images.lock)
    pg_tag="halocta-preview/postgres:gosu-$(sha256sum "$work/helpers/gosu" | cut -c1-24)-${pg_base#sha256:}"
    docker save -o "$work/upstream-images.tar" "${tags[@]}"
    python3 deploy/release/replace-gosu.py "$work/upstream-images.tar" "$work/helpers/gosu" "$pg_base" "$pg_tag" "$work/images.tar.gz"
    images="$work/images.tar.gz"
    sed -i "s|^postgres .*|postgres $pg_tag|" "$work/runtime-tags"
    rm -f -- "$work/upstream-images.tar"
    go version -m "$work/helpers/gosu" | tail -n +2 > "$bundle/third-party/gosu-build.txt"
fi
python3 deploy/release/management-images.py "$images" "$bundle/images.tar.gz" "$work/runtime-tags"
go build -buildvcs=false -trimpath "${flags[@]}" -ldflags "$ldflags -X halocta/internal/adminapi.Version=${version#v}" -o "$bundle/packages/admin-api" ./cmd/admin-api
go build -buildvcs=false -trimpath "${flags[@]}" -ldflags "$ldflags" -o "$bundle/packages/employee-portal" ./cmd/employee-portal
GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o "$bundle/packages/halocta-offline-ca.exe" ./cmd/offline-ca
(cd ui && npm run build -- --outDir "$work/console")
# Publish exactly the current frontend, excluding obsolete assets from the base bundle.
if [[ -d "$bundle/packages/ui" ]]; then mv "$bundle/packages/ui" "$work/previous-ui"; fi
cp -R "$work/console" "$bundle/packages/ui"
install -m 0755 deploy/management/{host-services.py,enable-host-services.sh} "$bundle/"
install -m 0644 deploy/management/{configure-host.py,first-run.py,first-run-guard.sql,api-role.sql,api-role-verifier.py,protect-storage.sql,portal-grants.sql} "$bundle/"
install -m 0755 deploy/management/install.sh "$bundle/install.sh"
install -m 0755 deploy/management/{enable-https-delivery,https-delivery}.py "$bundle/"
install -m 0644 deploy/postgres/schema.sql deploy/employee-portal/{sso-node-grants,ad-directory}.sql deploy/management/sso-nginx.conf "$bundle/"
python3 - "$bundle/compose.yaml" "$runtime_name" "$pg_tag" "$work/runtime-tags" <<'PY'
import sys
from pathlib import Path
import yaml
from deploy.management.compose_features import configure_backups

path = Path(sys.argv[1])
# A separately applied migration must match the installer for both editions.
if (path.parent / "portal-grants.sql").read_bytes() not in (path.parent / "schema.sql").read_bytes():
    raise SystemExit("Portal grant migration differs from schema.sql")
base = yaml.safe_load(path.read_text())
base["x-logging"] = yaml.safe_load(Path("deploy/management/base/compose.yaml").read_text())["x-logging"]
extra = yaml.safe_load(Path("deploy/management/sso-compose.yaml").read_text())
key_mount = "./secrets/storage-key:/run/secrets/halocta-storage-key:ro"
if key_mount not in base["services"]["postgres"]["volumes"]:
    base["services"]["postgres"]["volumes"].append(key_mount)
# Legacy bootstrap templates can still contain a managed Redis service.
base["services"].pop("redis", None)
base["volumes"].pop("redis-data", None)
for service in base["services"].values():
    service.get("depends_on", {}).pop("redis", None)
api = base["services"]["api"]
api["environment"].pop("HALOCTA_REDIS_ADDR", None)
api["environment"]["HALOCTA_PG_DSN"] = "postgres://halocta_management:${API_DB_PASSWORD:?}@postgres:5432/halocta"
api["environment"]["HALOCTA_NATIVE_RUNTIME"]="/opt/halocta/packages/"+sys.argv[2]
for mount in ("./packages/admin-api:/usr/local/bin/admin-api:ro", "./packages/ui:/opt/halocta/ui:ro"):
    if mount not in api["volumes"]:
        api["volumes"].append(mount)
api["environment"]["HALOCTA_SSO_ISSUER"] = extra["services"]["sso"]["environment"]["PORTAL_ORIGIN"] + "/employee/oidc"
for name, service in extra["services"].items():
    if service["image"] == "MANAGEMENT_IMAGE":
        service["image"] = api["image"]
    base["services"][name] = service
base["volumes"].update(extra["volumes"])
tags = dict(line.split() for line in Path(sys.argv[4]).read_text().splitlines())
tags["postgres"] = sys.argv[3]
for service, img in {"api": "alpine", "sso": "alpine", "sso-bootstrap": "alpine", "web": "nginx", "sso-web": "nginx", "postgres": "postgres"}.items():
    base["services"][service]["image"] = tags[img]
    base["services"][service]["logging"] = base["x-logging"]
api.update(entrypoint=["/usr/local/bin/admin-api"], command=["-listen", "0.0.0.0:8480", "-static", "/opt/halocta/ui"], user="65532:65532",
           read_only=True, tmpfs=["/tmp:rw,nosuid,nodev,noexec"], cap_drop=["ALL"], security_opt=["no-new-privileges:true"])
configure_backups(base)
api["environment"]["HALOCTA_ADMIN"] = "${INITIAL_ADMIN_PASSWORD:+admin:${INITIAL_ADMIN_PASSWORD}}"
api["environment"]["HALOCTA_PUBLIC_URL"] = "https://${HALOCTA_URL_HOST:-localhost}:${WEB_PORT:-443}"
base["services"]["web"]["ports"] = ["${WEB_BIND:-127.0.0.1}:${WEB_PORT:-443}:443"]
path.write_text(yaml.safe_dump(base, sort_keys=False))
PY
install -m 0644 docs/site-dhcp.md "$bundle/site-dhcp.md"
install -m 0644 LICENSE NOTICE THIRD_PARTY_NOTICES.md DEPENDENCY-NOTES.md "$bundle/"
install -m 0644 {BUILD,COMPONENTS,HELP,PILOT,README,START,TACACS,TESTED}{,.en}.md "$bundle/"
cp -R images "$bundle/"
cp -R third-party/extra-notices "$bundle/third-party/"
printf '%s\n' "$version" > "$bundle/VERSION"
cp deploy/release/{images,os-updates}.lock "$bundle/third-party/"
mkdir -p "$bundle/third-party/upstream"
for notice in deploy/release/upstream/*; do
    [[ ${notice##*/} == Redis-* ]] || cp -R "$notice" "$bundle/third-party/upstream/"
done
bash deploy/release/with-sources.sh "$bundle/third-party"
if [[ -n "$cache" && -d "$cache/third-party/source/kea-package-provenance" ]]; then
    cp -R "$cache/third-party/source/kea-package-provenance" "$bundle/third-party/source/"
fi
python3 deploy/release/inventory.py "$bundle" "$work/node-programs"
python3 deploy/release/check-brand.py "$bundle"
(cd "$bundle" && find . -type f ! -path ./SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS)
tar --owner=0 --group=0 --numeric-owner -C "$work" -cf "$tmp" halocta-management
chmod 0644 "$tmp"
mv "$tmp" "$output"
(cd "$(dirname "$output")" && sha256sum "$(basename "$output")" > "$(basename "$output").sha256")
