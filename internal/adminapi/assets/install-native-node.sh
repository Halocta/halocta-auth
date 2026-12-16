#!/usr/bin/env bash
# The management server fills in the node registration and appends its release.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
node_id='{{.Node}}'
management='{{.Management}}'
services='{{.Services}}'
release='{{.Digest}}'
state=/var/lib/halocta-site
base=/opt/halocta-site
config=/etc/halocta-site
unit=/etc/systemd/system/halocta-site.service
fail(){ printf 'Halocta Auth: %s\n' "$*" >&2; exit 1; }

[[ $EUID == 0 ]] || fail "请使用 sudo bash 运行安装器。"
[[ $(uname -sm) == 'Linux x86_64' && -d /run/systemd/system ]] || fail "需要使用 systemd 的 Linux x86_64 主机。"
command -v flock >/dev/null || fail "系统缺少 util-linux (flock)。"
exec 9>/run/halocta-site-install.lock
flock -n 9 || fail "另一个安装程序正在运行。"
identity="$management/$node_id"
if [[ '{{.Upgrade}}' == true ]]; then
  [[ -s "$state/node/node.json" && -f "$config/identity" ]] || fail "升级包只能在已注册的原节点上执行。"
fi
if [[ -f "$config/identity" ]]; then
  [[ $(cat "$config/identity") == "$identity" ]] || fail "这台机器已绑定到其他节点或管理端。"
else
  [[ ! -e "$unit" && ! -e "$base" && ! -e "$config" && ! -e "$state" ]] || fail "发现其他安装的目录或服务，请先核对现有节点。"
  if command -v ss >/dev/null; then
    for port in 8482 $( [[ $services == *tacacs* ]] && echo '49 14999' ) $( [[ $services == *radius* ]] && echo '8481 14998' ); do
      [[ -z $(ss -Hltn "sport = :$port") ]] || fail "TCP $port 已被使用。"
    done
    if [[ $services == *radius* ]]; then
      for port in 1812 1813; do [[ -z $(ss -Hlun "sport = :$port") ]] || fail "UDP $port 已被使用。"; done
    fi
  fi
fi
stage=$(mktemp -d /opt/.halocta-install.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
echo "正在校验 Halocta Auth 节点安装文件…"
tail -n +'{{.PayloadLine}}' "$0" > "$stage/runtime.tar.gz"
printf '%s  %s\n' "$release" "$stage/runtime.tar.gz" | sha256sum -c --status || fail "安装文件校验失败，请重新下载。"
mkdir -m 755 "$stage/runtime"
tar --numeric-owner --same-permissions -xzf "$stage/runtime.tar.gz" -C "$stage/runtime"
test -x "$stage/runtime/halocta/node-agent" || fail "运行组件不完整。"
[[ -x "$stage/runtime/halocta/native-update" ]] || fail "节点包缺少更新服务。"
if [[ $services == *radius* ]]; then
  for component in halocta/native-ad-members halocta/ad-member usr/sbin/winbindd usr/bin/net usr/bin/wbinfo usr/bin/ntlm_auth; do
    [[ -x "$stage/runtime/$component" ]] || fail "节点包缺少 AD 组件：$component"
  done
  [[ -f "$stage/runtime/opt/halocta/winbind-member.sh" ]] || fail "缺少 AD 成员服务入口。"
fi
install -d -m 755 "$base" "$state"
install -d -m 700 "$config"
printf '%s\n' "$identity" > "$config/identity"
printf '%s\n' "$release" > "$stage/runtime/halocta/release-id"
chmod 644 "$stage/runtime/halocta/release-id"
if [[ ! -d "$base/$release" ]]; then mv "$stage/runtime" "$base/$release"; fi
cat > "$stage/management.crt" <<'HALOCTA_CA_END'
{{.CA}}HALOCTA_CA_END
install -m 644 "$stage/management.crt" "$config/management.crt"
cat > "$stage/node.env" <<'HALOCTA_ENV_END'
HALOCTA_MANAGEMENT_URL={{.Management}}
HALOCTA_SERVICES={{.Services}}
HALOCTA_NATIVE_DOMAIN_MEMBERS=1
HALOCTA_STATE_DIR=/var/lib/halocta/node
HALOCTA_SPOOL_DIR=/var/lib/halocta/spool
HALOCTA_RADIUS_DIR=/var/lib/halocta/radius
HALOCTA_RADIUS_CONFIG=/etc/freeradius
HALOCTA_RADIUS_USER=freerad
HALOCTA_CA=/etc/halocta-management.crt
HALOCTA_ENV_END
if [[ ! -s "$state/node/node.json" ]]; then
  printf '%s\n' 'HALOCTA_ENROLL_TOKEN={{.Token}}' >> "$stage/node.env"
fi
install -m 600 "$stage/node.env" "$config/node.env.next"
mv -f "$config/node.env.next" "$config/node.env"
cat > "$stage/halocta-site.service" <<UNIT
[Unit]
Description=Halocta Auth site node $node_id
After=network-online.target
Wants=network-online.target
[Service]
RootDirectory=$base/$release
MountAPIVFS=yes
RuntimeDirectory=halocta-native-members
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
BindReadOnlyPaths=/run/halocta-native-members:/run/halocta/joins
PrivateDevices=yes
BindPaths=$state:/var/lib/halocta
BindReadOnlyPaths=$config/management.crt:/etc/halocta-management.crt
BindReadOnlyPaths=-/etc/resolv.conf:/etc/resolv.conf
BindReadOnlyPaths=-/etc/hosts:/etc/hosts
EnvironmentFile=$config/node.env
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/halocta/node-agent -supervise
Restart=on-failure
RestartSec=3s
TimeoutStopSec=30s
[Install]
WantedBy=multi-user.target
UNIT
changed=0
if [[ $(readlink "$base/current" || true) != "$release" ]]; then
  ln -s "$release" "$stage/current"
  mv -Tf "$stage/current" "$base/current"
  changed=1
fi
cmp -s "$stage/halocta-site.service" "$unit" || changed=1
install -m 644 "$stage/halocta-site.service" "$unit"
install -d -m 755 "$unit.d"
printf '[Service]\nRootDirectory=%s/%s\n' "$base" "$release" > "$stage/native-release.conf"
install -m 644 "$stage/native-release.conf" "$unit.d/native-release.conf"
if [[ -x "$base/$release/halocta/native-ad-members" ]]; then
  cat > "$stage/halocta-site-members.service" <<UNIT
[Unit]
Description=Apply Halocta Auth site domain membership settings
After=halocta-site.service
[Service]
Type=oneshot
ExecStart=$base/current/halocta/native-ad-members $base/current
UNIT
  cat > "$stage/halocta-site-members.timer" <<UNIT
[Unit]
Description=Reconcile Halocta Auth site domain members
[Timer]
OnBootSec=5s
OnUnitInactiveSec=15s
AccuracySec=1s
[Install]
WantedBy=timers.target
UNIT
  install -m 644 "$stage/halocta-site-members.service" "$stage/halocta-site-members.timer" /etc/systemd/system/
fi
cat > "$stage/halocta-site-update.service" <<UNIT
[Unit]
Description=Apply an approved Halocta Auth node update
After=network-online.target
[Service]
Type=oneshot
TimeoutStartSec=20min
ExecStart=$base/updater
UNIT
cat > "$stage/halocta-site-update.timer" <<UNIT
[Unit]
Description=Check for assigned Halocta Auth node updates
[Timer]
OnBootSec=30s
OnUnitInactiveSec=30s
AccuracySec=2s
RandomizedDelaySec=5s
[Install]
WantedBy=timers.target
UNIT
install -m 755 "$base/$release/halocta/native-update" "$base/updater.next"
mv -Tf "$base/updater.next" "$base/updater"
install -m 644 "$stage/halocta-site-update.service" "$stage/halocta-site-update.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now halocta-site-update.timer
systemctl enable halocta-site.service
if [[ $changed == 1 || ! -s "$state/node/node.json" ]]; then
  systemctl restart halocta-site.service
else
  systemctl start halocta-site.service
fi
if [[ -x "$base/$release/halocta/native-ad-members" ]]; then
  systemctl enable --now halocta-site-members.timer
  systemctl start halocta-site-members.service
fi
for ((i=0;i<60;i++)); do
  if [[ -s "$state/node/node.json" ]] && systemctl is-active --quiet halocta-site.service; then
    "$base/$release/halocta/native-update" check-health "$release" || fail "节点协议服务未就绪，请查看 journalctl -u halocta-site。"
    sed -i '/^HALOCTA_ENROLL_TOKEN=/d' "$config/node.env"
    echo "节点 $node_id 已注册，已设置开机启动。请在管理界面查看配置同步及协议服务状态。"
    exit 0
  fi
  sleep 1
done
fail "服务已安装，尚未完成注册。请核对到 $management 的连通性和令牌有效期。日志：journalctl -u halocta-site -n 30"
exit 1
