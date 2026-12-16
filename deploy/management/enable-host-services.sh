#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname "$0")"
directory=$(pwd -P)
[[ "$directory" =~ ^/[a-zA-Z0-9./_-]+$ ]]
cat >/etc/systemd/system/halocta-management-host.service <<UNIT
[Unit]
Description=Apply service settings for the Halocta Auth management host
After=docker.service
[Service]
Type=oneshot
WorkingDirectory=$directory
ExecStart=/usr/bin/python3 $directory/host-services.py
TimeoutStartSec=5min
UMask=0077
UNIT
cat >/etc/systemd/system/halocta-management-host.timer <<'UNIT'
[Unit]
Description=Reconcile Halocta Auth management host services
[Timer]
OnBootSec=10s
OnUnitInactiveSec=15s
AccuracySec=1s
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now halocta-management-host.timer
systemctl start halocta-management-host.service
