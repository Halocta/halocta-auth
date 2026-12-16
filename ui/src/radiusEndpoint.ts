export type RadiusEndpoint = {
  access_type?: string;
  access_policy?: string;
  observed_access_type?: string;
  access_evidence?: string;
  dhcp?: {network: string; hostname?: string; assigned_ip?: string; platform?: string; os_family?: string; device_type?: string; evidence?: string; confidence?: string};
  mac?: string;
  observation?: "accounting" | "authentication";
  name?: string;
  type?: string;
  type_source?: string;
  port_type?: string;
  manufacturer?: string;
  address_kind?: string;
  ssid?: string;
  ap?: string;
  called_station?: string; registered_ap?:string; access_site?:string; bssid?:string;
};

// MAC addresses may be copied from a switch, an operating system or a RADIUS log.
export function canonicalEndpointMAC(value: string): string | null {
  const mac = value.trim().toLowerCase();
  if (!/^(?:[0-9a-f]{12}|(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|(?:[0-9a-f]{2}-){5}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4})$/.test(mac)) return null;
  return mac.replace(/[:.-]/g, "").match(/../g)!.join(":");
}

export function sessionEndpointType(endpoint: RadiusEndpoint | undefined, english: boolean): string {
  const known: Record<string, string> = {Computer: "电脑", Laptop: "笔记本电脑", Desktop: "台式电脑", Phone: "手机", Tablet: "平板电脑", Printer: "打印机", "IP phone": "IP 电话"};
  if (endpoint?.type) {
    const source = endpoint.type_source === "inventory" ? (english ? "inventory" : "登记") : (english ? "NAS" : "设备上报");
    return `${english ? endpoint.type : known[endpoint.type] || endpoint.type} · ${source}`;
  }
  if (endpoint?.dhcp?.device_type && endpoint.dhcp.device_type.toLowerCase() !== "unknown") {
    const kind = endpoint.dhcp.device_type;
    return (english ? kind : known[kind] || kind) + " · DHCP";
  }
  if (["Wireless-802.11", "19"].includes(endpoint?.port_type || "")) {
    return english ? "Unidentified · Wi-Fi" : "未识别 · 无线接入";
  }
  return english ? "Unidentified" : "未识别";
}

export function sessionMAC(endpoint: RadiusEndpoint | undefined, english: boolean): string {
  if (!endpoint?.mac) return "—";
  const source = endpoint.observation === "authentication" ? (english ? "linked login" : "关联认证") : (english ? "accounting" : "计费上报");
  const vendor = endpoint.address_kind === "local"
    ? (english ? "locally administered" : "本地管理地址")
    : endpoint.manufacturer ? (english ? "MAC vendor: " : "网卡厂商 ") + endpoint.manufacturer : "";
  return [endpoint.mac, source, vendor].filter(Boolean).join(" · ");
}

export function radiusEndpointLines(endpoint: RadiusEndpoint | undefined, english: boolean, translate: (s: string) => string): string[] {
  if (!endpoint) return [english ? "Not recorded" : "未记录"];
  const source = endpoint.type_source === "inventory" ? translate("Inventory") : translate("NAS");
  const kind = endpoint.type ? translate(endpoint.type) + (english ? ` (${source})` : endpoint.type_source === "inventory" ? "（登记）" : "（设备上报）") : (english ? "Unidentified" : "类型未识别");
  const wireless = ["Wireless-802.11", "19"].includes(endpoint.port_type || "");
  const link = wireless ? (english ? "Wireless" : "无线") : endpoint.port_type;
  const localMAC = endpoint.address_kind === "local" ? (english ? "Locally administered MAC" : "本地管理 MAC") : "";
  const location = [link, endpoint.ssid, endpoint.registered_ap || endpoint.ap || endpoint.called_station, endpoint.access_site].filter(Boolean).join(" · ");
  return [kind, endpoint.name, endpoint.mac, endpoint.manufacturer || localMAC, location].filter((line): line is string => !!line);
}
