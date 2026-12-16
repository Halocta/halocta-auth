# Build Halocta Auth and test a login

[简体中文](BUILD.md) · [Home](README.en.md) · [Offline installation](START.en.md)

Work from the repository root in an isolated Linux x86-64 environment with Go 1.26.12, Node.js 22 and npm. A first build needs access to dependencies. Keep production variables, database connections and site credentials out of the test environment.

## Try a device login

```sh
go mod verify
go test -mod=readonly -count=1 -v ./internal/server -run '^(TestPAPLogin|TestASCIILoginFlow|TestPolicyAuthorization)$'
```

The tests start a TACACS+ service on loopback with test accounts. Compare the correct and incorrect password cases, then check the shell privileges and command decisions for the two accounts. The final result should be `PASS`. No physical switch or database is required.

## Build the services and console

```sh
go build -mod=readonly ./...
mkdir -p bin
go build -mod=readonly -o ./bin/ ./cmd/admin-api ./cmd/tacacsd ./cmd/node-agent ./cmd/auth-sidecar ./cmd/employee-portal
npm --prefix ui ci --ignore-scripts --no-audit --no-fund
npm --prefix ui run build
```

The executables are in `bin/` and the console files are in `ui/dist/`. A full management installation also needs database initialization and HTTPS configuration. Use a matching package and the [installation guide](START.en.md) for a new deployment.

## Run local checks

```sh
go test -mod=readonly -count=1 -p 1 ./...
node --test ui/src/vendorConfig.test.mjs ui/src/components/apCommandOutput.test.mjs
```

Database, directory and live device tests require separate disposable resources. Leave `HALOCTA_PG_TEST_DSN` unset for ordinary tests. Some integration tests drop and recreate database objects.

### Optional directory and session tests

Use a non-root account on an isolated Linux host. These checks need PostgreSQL 16 tools, OpenSSL, a C compiler, local Docker access, and local copies of the `osixia/openldap:1.5.0` and `redis:7-alpine` test images. Download the Go dependencies first. Each script creates temporary databases and credentials and cleans up on exit. Use the test images only in an isolated lab.

```sh
bash deploy/acceptance/employee-directory.sh
bash deploy/acceptance/session-integration.sh
```

## Build the management package

The kit contains Alpine, NGINX and PostgreSQL images. To run the console, [provide Redis separately](START.en.md#prepare-redis). The packaging command below does not fetch the Redis server.

Use a separate build host with Docker Engine, Bash, Python 3.11 or later, PyYAML, GNU tar, curl and OpenSSL. Complete the builds above first. Packaging requires a site image, pinned upstream images and the corresponding third-party sources. Retain the archive checksum and source commit together.

```sh
mkdir -p dist
version=$(cat release/VERSION)
env -u REGISTRY VERSION="$version" IMAGE="halocta/site-node:$version" bash deploy/distributed/site-node/build.sh
export HALOCTA_SITE_RUNTIME_IMAGE=$(docker image inspect "halocta/site-node:$version" --format '{{.Id}}')
test -n "$HALOCTA_SITE_RUNTIME_IMAGE" &&
  bash deploy/management/build-package.sh "dist/halocta-${version#v}-linux-amd64.tar"
```

First-time acquisition of upstream materials requires a network connection. The candidate build uses a verified component cache. A complete rebuild of every image layer from upstream remains unverified. A locally built archive is independent of any published release.
