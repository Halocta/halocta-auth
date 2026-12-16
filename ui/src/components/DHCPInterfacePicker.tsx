import { useId, useState } from "react";
import type { DHCPNode, NetworkMode } from "./DHCPNetworkEditor";
import type { useFieldValidation } from "./FormValidation";
import { recentDHCPReport } from "./DHCPStatus";

type Props = {
  english: boolean;
  label: string;
  mode: NetworkMode;
  nodeID: string;
  node?: DHCPNode;
  value: string;
  saved?: string;
  keepSaved: boolean;
  validation: ReturnType<typeof useFieldValidation>;
  fieldName: string;
  onChange: (name: string) => void;
};

export function DHCPInterfacePicker({english, label, mode, nodeID, node, value, saved, keepSaved, validation, fieldName, onChange}: Props) {
  const t = (zh: string, en: string) => english ? en : zh;
  const id = useId();
  const [manual, setManual] = useState(false);
  const interfaces = node?.status?.network_interfaces;
  const partial = !!node?.status?.network_interfaces_truncated;
  const active = mode !== "disabled";
  const needsIP = mode === "server" || mode === "relay";
  const offline = !recentDHCPReport(node?.last_seen);
  const manualAvailable = !!nodeID && (!interfaces || partial);
  const typing = manualAvailable && manual;
  const selected = interfaces?.find(item => item.name === value);
  const cachedValue = !!value && !selected;
  const preserved = keepSaved && saved === value;
  function reason(item: NonNullable<typeof interfaces>[number]) {
    if (!item.up) return t("接口已关闭", "Interface down");
    if (needsIP && !item.ipv4?.length) return t("无 IPv4 地址", "No IPv4 address");
    return "";
  }
  let problem = "";
  if (active && value && !preserved) {
    if (selected) problem = reason(selected);
    else if (interfaces && !partial) problem = t("接口已不在节点清单中，请重新选择。", "The node no longer lists this interface. Choose another.");
  }
  let hint = "";
  if (!nodeID) hint = t("先选择节点，查看其网络接口。", "Choose a node to see its interfaces.");
  else if (!interfaces) hint = t("节点尚未上报接口清单。可等待节点刷新，或按已核实的接口名手动配置。", "The node has not reported its interfaces. Wait for its report or enter a verified interface name.");
  else if (!interfaces.length) hint = t("节点上报的接口清单为空。请检查节点上的网卡配置。", "The node reported no interfaces. Check its network configuration.");
  else if (partial) hint = t("节点仅上报了部分接口或 IPv4 地址。", "The node reported a partial list of interfaces or IPv4 addresses.");
  else if (cachedValue || (preserved && selected && reason(selected))) hint = t("已保留原有绑定。请核对节点上的接口状态。", "The saved binding is retained. Check the interface on the node.");
  else if (active && interfaces.every(item => !!reason(item))) hint = needsIP
    ? t("此模式需要已启用且配置了 IPv4 的接口。", "This mode requires an interface that is up and has an IPv4 address.")
    : t("镜像采集需要已启用的接口。", "Mirror capture requires an interface that is up.");
  if (interfaces && offline) hint = [t("节点离线，显示最近一次上报。", "Node offline. Showing the last report."), hint].filter(Boolean).join(" ");
  return <div className="dhcp-interface-field">
    <label htmlFor={id}>{label}</label>
    {typing ? <input {...validation.field(fieldName, id+"-hint")} id={id} value={value} required={active} maxLength={15} pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{0,14}"
      autoComplete="off" spellCheck={false}
      ref={el => el?.setCustomValidity(problem)} onChange={e => onChange(e.target.value)}/> :
      <select {...validation.field(fieldName, id+"-hint")} id={id} value={value} required={active} disabled={!nodeID}
        ref={el => el?.setCustomValidity(problem)} onChange={e => onChange(e.target.value)}>
        <option value="">{t("选择网络接口", "Select an interface")}</option>
        {cachedValue && <option value={value}>{value} · {saved === value ? t("已保存 · 当前未确认", "Saved · unconfirmed") : t("尚未确认", "Unconfirmed")}</option>}
        {interfaces?.map(item => {
          const unavailable = reason(item);
          const details = [item.name, ...(item.ipv4 || []), item.vlan ? "VLAN "+item.vlan : "",
            unavailable || (!item.ipv4?.length ? t("无 IPv4 地址", "No IPv4 address") : "")].filter(Boolean);
          return <option key={item.name} value={item.name} disabled={active && !!unavailable}>{details.join(" · ")}</option>;
        })}
      </select>}
    {validation.error(fieldName)}
    <div id={id+"-hint"}>
      {hint && <small>{hint}</small>}
      {problem && <small className="dhcp-interface-error">{problem}</small>}
      {manualAvailable && <button className="link-button" type="button" onClick={() => {
        if (typing && !selected && value !== saved) onChange("");
        setManual(!typing);
      }}>{typing ? t("返回接口列表", "Back to interface list") : t("手动输入接口名", "Enter interface name manually")}</button>}
    </div>
  </div>;
}
