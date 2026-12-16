import {useEffect, useState} from "react";
import {deviceAddressGroups, type DeviceAddress} from "../deviceAddresses";
import {ipv4Value} from "../validation";
import type {PortalAPI} from "./PortalApplications";

type Props = {
  request: PortalAPI;
  english: boolean;
  selected: string[];
  portal?: boolean;
  onChange: (devices: string[]) => void;
  field: {name: string; "aria-invalid"?: boolean; "aria-describedby"?: string};
};

export function PortalGatewayDevices({request, english, selected, onChange, field, portal}: Props) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [devices, setDevices] = useState<{name: string; label: string}[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, retry] = useState(0);
  useEffect(() => {
    let active = true;
    setFailed(false);
    request.get<{devices: (DeviceAddress & {site?: string})[]}>("/v1/devices").then(result => {
      if (!active) return;
      const options = deviceAddressGroups(result.devices ?? []).flatMap(({root, addresses}) => {
        const ipv4 = addresses.find(address => ipv4Value(address.ip.split("/")[0]) !== undefined);
        return ipv4 ? [{name: root.name, label: [root.name, ipv4.ip, root.site].filter(Boolean).join(" · ")}] : [];
      });
      setDevices(options.sort((a, b) => a.name.localeCompare(b.name)));
    }).catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [request, attempt]);

  const available = devices?.filter(device => !selected.includes(device.name)) ?? [];
  return <div className="portal-gateway-devices">
    <label htmlFor="portal-gateway-devices">{portal ? t("接入设备", "Access devices") : t("访客网关设备", "Guest gateway devices")}</label>
    <select id="portal-gateway-devices" {...field} value="" onChange={e => onChange([...selected, e.target.value])}>
      <option value="" disabled>{portal ? t("添加设备", "Add a device") : t("选择网关设备", "Select a gateway device")}</option>
      {available.map(device => <option key={device.name} value={device.name}>{device.label}</option>)}
    </select>
    <small id="portal-gateway-devices-help">{portal ? t("选择已启用的网关或 Cisco 接入设备，可添加多台。", "Choose enabled gateways or Cisco access devices.") : t("选择负责访客 VLAN 放行的设备，可逐台添加。", "Select the devices that enforce access on the guest VLAN. Add them one at a time.")}</small>
    {failed ? <small role="alert">{t("读取网络设备失败。", "Could not load network devices.")} <button type="button" className="link-button" onClick={() => retry(n => n + 1)}>{t("重试", "Retry")}</button></small>
      : !devices ? <small role="status">{t("正在读取网络设备…", "Loading network devices…")}</small>
      : devices.length === 0 && <small>{t("暂无可选的 IPv4 设备。", "No IPv4 devices are registered.")} <a href="#/devices">{t("登记网络设备", "Register a network device")}</a></small>}
    {selected.length > 0 && <ul className="portal-selected-gateways" aria-label={portal ? t("已分配的设备", "Assigned devices") : t("已选网关", "Selected gateways")}>
      {selected.map(name => <li key={name}>
        <span>{devices?.find(device => device.name === name)?.label ?? name}</span>
        <button type="button" className="link-button" aria-label={t("移除", "Remove") + " " + name}
          onClick={() => onChange(selected.filter(device => device !== name))}>{t("移除", "Remove")}</button>
      </li>)}
    </ul>}
  </div>;
}
