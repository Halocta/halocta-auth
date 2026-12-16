import { useEffect, useState } from "react";

type Parameters = {
  server: string;
  auth_port: number;
  acct_port: number;
  ssid: string;
  identity_source: string;
  server_name: string;
  ca: string;
  route_via?: string;
  node?: string;
  eap_method?: string;
  allowed_ou?: string;
};

export function FortiGateRadiusParameters({ api, device, ip, english }: {
  api: { get(path: string): Promise<any> }; device: string; ip: string; english: boolean;
}) {
  const [params, setParams] = useState<Parameters | null>(null);
  const [failed, setFailed] = useState(false);
  const [certificateAlert, setCertificateAlert] = useState(false);
  useEffect(() => {
    let active = true;
    setFailed(false);
    setParams(null);
    setCertificateAlert(false);
    api.get("/v1/settings/radius").then(async data => {
      const current: Parameters | undefined = data.value?.fortigate_wireless?.[device];
      if (!active || !current) return;
      setParams(current);
      if (current.node) {
        const { alerts } = await api.get("/v1/alerts");
        if (active) setCertificateAlert(alerts.some((a: { node?: string; code: string }) =>
          a.node === current.node && a.code === "node.radius_certificate"));
      }
    }).catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [api, device]);
  const tr = (zh: string, en: string) => english ? en : zh;
  if (failed) return <p role="alert">{tr("无法读取无线对接参数", "Could not load wireless settings")}</p>;
  if (!params) return null;
  const fields = [
    [tr("RADIUS 服务器", "RADIUS server"), params.server],
    [tr("认证 / 计费端口", "Authentication / accounting ports"), `UDP ${params.auth_port} / ${params.acct_port}`],
    [tr("FortiGate 源地址", "FortiGate source address"), ip.replace(/\/32$/, "")],
    [tr("共享密钥", "Shared secret"), tr("使用在本设备上设置的 RADIUS 密钥", "Use this device’s configured RADIUS secret")],
    ["SSID", params.ssid],
    [tr("无线安全 / 终端认证", "Wireless security / client authentication"), `WPA2-Enterprise · ${params.eap_method || "EAP-TLS"}`],
    [tr("配置的服务器名 / CA", "Configured server name / CA"), `${params.server_name} / ${params.ca}`],
    [tr("AD 身份源", "AD identity source"), params.identity_source],
  ];
  if (params.allowed_ou) fields.push([tr("允许接入的 AD OU", "Allowed AD OU"), params.allowed_ou]);
  return <section className="fortigate-parameters">
    <h3>{tr("FortiGate 无线对接参数", "FortiGate wireless RADIUS parameters")}</h3>
    <dl className="access-fields">{fields.map(([key, value]) => <div key={key} style={{display:"contents"}}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>
    {certificateAlert && <p role="alert">{tr("节点报告了 802.1X 证书告警。请在系统告警中查看原因，恢复签发后再验证无线服务器证书。", "The node reported an 802.1X certificate issue. Check system alerts and restore certificate issuance before validating the wireless server certificate.")}</p>}
    {params.route_via && <p>{tr("FortiGate 到 RADIUS 服务器的主机路由", "Host route on the FortiGate")} · {params.server}/32 → {params.route_via}</p>}
    <p>{tr("在 SSID 的认证方式中选择 RADIUS Server，并将 SSID 追加到测试 FortiAP 的无线配置。", "Select RADIUS Server for the SSID, then add the SSID to the test FortiAP radio.")}</p>
    {params.eap_method === "PEAP/MS-CHAPv2" ? <p>{tr("终端选择 PEAP 和 MS-CHAPv2，以 AD 登录名和域密码连接，校验上面配置的 CA 和服务器名。", "On the client, select PEAP and MS-CHAPv2, enter the AD username and password, and verify the configured CA and server name.")}</p> : <p>{tr("终端证书的 CN 填 AD 登录名。", "Use the AD login name as the client certificate CN.")}</p>}
    <h4>{tr("无线会话计费", "Wireless session accounting")}</h4>
    <p>{tr("在此 SSID 使用的 RADIUS 对象中启用计费服务器，填写下列参数。", "Enable an accounting server on the RADIUS object used by this SSID.")}</p>
    <dl className="access-fields">
      <dt>{tr("计费服务器", "Accounting server")}</dt><dd>{params.server} · UDP {params.acct_port}</dd>
      <dt>{tr("计费源地址", "Accounting source IP")}</dt><dd>{ip.replace(/\/32$/, "")}</dd>
      <dt>{tr("计费密钥", "Accounting secret")}</dt><dd>{tr("使用本设备的 RADIUS 共享密钥", "Use the shared secret configured for this NAS")}</dd>
      <dt>{tr("建议更新间隔", "Suggested interim interval")}</dt><dd>300 {tr("秒", "seconds")}</dd>
    </dl>
    <p>{tr("终端重新连接后，计费开始报文建立会话，后续更新维持在线状态。", "Reconnect a wireless client. Its accounting start creates a session and interim updates keep it current.")}</p>
    <nav className="access-shortcuts"><a href="#/active-sessions?protocol=radius">{tr("查看 RADIUS 在线会话", "View RADIUS online sessions")}</a><a href="#/identity-sources">{tr("查看 AD 组映射", "View AD group mappings")}</a>
      <a href="#/radius-settings">{tr("RADIUS 设置", "RADIUS settings")}</a></nav>
  </section>;
}
