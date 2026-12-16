import type { RadiusEndpoint } from "./radiusEndpoint";

export const accessTypes = [
  ["vpn", "全部 VPN", "All VPN"],
  ["vpn-ssl", "SSL VPN", "SSL VPN"],
  ["vpn-ikev1", "IPsec · IKEv1", "IPsec · IKEv1"],
  ["vpn-ikev2", "IPsec · IKEv2", "IPsec · IKEv2"],
  ["vpn-l2tp", "L2TP", "L2TP"],
  ["vpn-pptp", "PPTP", "PPTP"],
  ["wireless", "无线接入", "Wireless"],
  ["wired", "有线接入", "Wired"],
  ["dot1x", "802.1X（介质未知）", "802.1X (medium unknown)"],
  ["mab", "MAC 认证", "MAC authentication"],
  ["portal", "门户认证", "Portal"],
  ["management", "设备管理", "Device administration"],
  ["test", "设备测试", "Device test"],
  ["unknown", "未识别", "Unidentified"],
] as const;

export function accessLabel(type: string, english: boolean) {
  if (!type) return "—";
  if (type === "vpn") return "VPN";
  const choice = accessTypes.find(([key]) => key === type);
  return choice ? choice[english ? 2 : 1] : english ? "Unidentified" : "未识别";
}

export function accessOptions(english: boolean, simulation = false) {
  return accessTypes.map(([value, zh, en]) =>
    <option key={value} value={value}>{simulation ? accessLabel(value,english) : english ? en : zh}</option>);
}

export function accessType(event: Record<string, unknown>): string {
  if (event.protocol === "tacacs") return "management";
  if (event.protocol !== "radius") return "";
  const e = event.endpoint as RadiusEndpoint | undefined;
  if (e?.access_type) return e.access_type;
  if (String(event.method || "").startsWith("portal")) return "portal";
  // Only recover facts actually present on pre-upgrade records.
  if (event.method === "mab") return "mab";
  if (e?.ssid || ["wireless-802.11", "19"].includes(e?.port_type?.toLowerCase() || "")) return "wireless";
  if (["ethernet", "15"].includes(e?.port_type?.toLowerCase() || "")) return "wired";
  return "unknown";
}

// Replaying an authentication must use the input the rule actually saw.
export function detectedAccessType(event: Record<string, unknown>) {
  const e = event.endpoint as RadiusEndpoint | undefined;
  return e?.access_policy ? (e.observed_access_type || "") : accessType(event);
}

export function accessBasis(event: Record<string, unknown>, english: boolean) {
  const e = event.endpoint as RadiusEndpoint | undefined;
  if (!e?.access_policy) return deviceBasis(event, english);
  const policy = (english ? "Policy · " : "策略指定 · ") + e.access_policy;
  const detected = e.observed_access_type ? (english ? "Detected " : "自动识别为") + accessLabel(e.observed_access_type, english) : "";
  return [policy, detected, e.access_evidence && deviceBasis(event,english)].filter(Boolean).join(" / ");
}

function deviceBasis(event: Record<string, unknown>, english: boolean) {
  if (event.protocol === "tacacs") return "TACACS+";
  const e = event.endpoint as RadiusEndpoint | undefined;
  const proof = e?.access_evidence;
  if (proof?.startsWith("mapping:")) return (english ? "Exact device rule · " : "设备精确匹配 · ") + proof.slice(8);
  if (proof === "conflict") return english ? "Conflicting device attributes" : "设备上报的属性相互冲突";
  if (proof === "Acct-Session-Id") return english ? "Matched authentication by Acct-Session-Id" : "按 Acct-Session-Id 关联认证记录";
  if (proof) return proof;
  if (accessType(event) === "unknown") return english ? "Insufficient device attributes" : "设备上报的属性不足";
  if (e?.ssid) return "SSID";
  return e?.port_type ? "NAS-Port-Type=" + e.port_type : String(event.method || "—");
}

export function PolicyAccessType({protocol, value, onChange, english}: {protocol:string; value: string; onChange: (v:string)=>void; english:boolean}) {
  const tr = (zh:string,en:string)=>english ? en : zh;
  const labels = ["vpn","wireless","wired","management","portal","mab"];
  const radius = protocol === "radius";
  const tacacs = protocol === "tacacs";
  const title = tr("认证类型","Authentication type");
  return <label className="policy-access">
    <span>{title}</span>
    <select aria-label={title} disabled={!radius} value={radius ? value : tacacs ? "management" : ""} onChange={e=>onChange(e.target.value)}>
      {!tacacs && <option value="">{radius ? tr("自动识别","Automatic") : tr("请先选择认证协议","Select a protocol first")}</option>}
      {(radius ? labels : tacacs ? ["management"] : []).map(v=><option key={v} value={v}>{accessLabel(v,english)}</option>)}
    </select>
    <small>{tacacs ? tr("TACACS+ 的认证类型固定为设备管理。","TACACS+ always uses device administration.")
      : !radius ? tr("选择认证协议后可查看可用类型。","Select a protocol to see available types.")
      : value
      ? tr("命中后按所选类型记录，不改变放行条件。","Labels matching events without changing access decisions.")
      : tr("按设备上报的属性分类，适合多种业务共用的策略。","Use device attributes for rules shared across services.")}</small>
  </label>;
}

export function AccessTag({type, english}: {type: string; english: boolean}) {
  if (!type) return <>—</>;
  return <span className="access-tag" data-type={type}>{accessLabel(type, english)}</span>;
}
