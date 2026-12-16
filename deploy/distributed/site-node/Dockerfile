# The site node: the node agent and its protocol services — TACACS+ (tacacsd)
# and RADIUS (FreeRADIUS beside the auth-sidecar) — in one image
# (docs/design-distributed.md, section 17). One command deploys a site;
# README.md next to this file says how.
#
#   deploy/distributed/site-node/build.sh
FROM golang:1.26-alpine AS build
ARG GOPROXY=https://proxy.golang.org,direct
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/ ./cmd/node-agent ./cmd/dhcp-sensor ./cmd/tacacsd ./cmd/auth-sidecar ./cmd/ad-member ./cmd/native-ad-members ./cmd/native-update

# FreeRADIUS 3.2 from the project's own image: the engine the standalone
# stack runs too (deploy/freeradius), and the one what the node agent writes
# for it was measured on. The distributions' packages are older — Alpine
# 3.20 still has 3.0 — and each lays its configuration out its own way.
FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb AS radiusbuild
COPY deploy/distributed/site-node/native/build-freeradius.sh /make-radius
RUN bash /make-radius

FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb
ENV DEBIAN_FRONTEND=noninteractive
COPY --from=radiusbuild /build/*.deb /tmp/halocta-radius/
RUN apt-get update \
 && apt-get install -y --no-install-recommends /tmp/halocta-radius/freeradius_*.deb /tmp/halocta-radius/freeradius-config_*.deb /tmp/halocta-radius/freeradius-common_*.deb /tmp/halocta-radius/freeradius-rest_*.deb /tmp/halocta-radius/freeradius-utils_*.deb /tmp/halocta-radius/libfreeradius3_*.deb ca-certificates python3 \
 && rm -rf /tmp/halocta-radius
# The helper uses the sockets of a separately managed Samba domain member.
COPY deploy/distributed/site-node/native/kea-packages.py deploy/distributed/site-node/native/kea-debs.lock /opt/halocta/build/
ARG APT_MIRROR
RUN if [ -n "$APT_MIRROR" ]; then \
      sed -i -E "s#https?://(archive|security).ubuntu.com/ubuntu#${APT_MIRROR%/}#g" /etc/apt/sources.list; \
    fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends winbind samba-common-bin \
 && python3 /opt/halocta/build/kea-packages.py install \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/node-agent /out/dhcp-sensor /out/tacacsd /out/auth-sidecar /out/ad-member /out/native-ad-members /out/native-update /halocta/
COPY deploy/distributed/site-node/winbind-member.sh /opt/halocta/winbind-member.sh
# Everything a site node keeps lives under one directory: its credential,
# the configuration snapshot, the events not yet forwarded, and what it
# writes for FreeRADIUS.
VOLUME /var/lib/halocta
ENV HALOCTA_STATE_DIR=/var/lib/halocta/node \
    HALOCTA_SPOOL_DIR=/var/lib/halocta/spool \
    HALOCTA_RADIUS_DIR=/var/lib/halocta/radius \
    HALOCTA_RADIUS_CONFIG=/etc/freeradius \
    HALOCTA_RADIUS_USER=freerad \
    HALOCTA_SUPERVISE=1
EXPOSE 49 1812/udp 1813/udp
# FreeRADIUS reads Halocta Auth's pieces from the directory the node agent keeps
# them in. Links, not copies: the agent replaces the files, and the engine
# reads them when it starts. Its stock sites go, and its stock eap module —
# that link is to a directory, so it has to go before the node's is put in
# its place, or the new link lands inside the old one's target.
RUN cd /etc/freeradius \
 && rm -f clients.conf mods-enabled/eap sites-enabled/default sites-enabled/inner-tunnel \
 && ln -s /var/lib/halocta/radius/clients.conf clients.conf \
 && ln -s /var/lib/halocta/radius/mods-enabled/rest mods-enabled/rest \
 && ln -s /var/lib/halocta/radius/mods-enabled/restmschap mods-enabled/restmschap \
 && ln -s /var/lib/halocta/radius/mods-enabled/eap mods-enabled/eap \
 && ln -s /var/lib/halocta/radius/sites-enabled/default sites-enabled/halocta \
 && ln -s /var/lib/halocta/radius/sites-enabled/inner-tunnel sites-enabled/halocta-inner-tunnel \
 && printf '\n$INCLUDE /var/lib/halocta/radius/dictionary.halocta\n' >> dictionary
# The agent is PID 1 and runs the services under it. Stopping the container
# asks them to leave, and they flush their events first; give it time
# (docker stop -t 30, or stop_grace_period in compose).
STOPSIGNAL SIGTERM
# The agent's local endpoint: with it up, the agent is. (The image has no
# wget; bash can open a TCP connection.)
HEALTHCHECK --interval=30s --timeout=3s CMD bash -c '</dev/tcp/127.0.0.1/8482' || exit 1
ENTRYPOINT ["/halocta/node-agent"]
CMD ["-supervise"]
