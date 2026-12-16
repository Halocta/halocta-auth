import { useId, useState, type FormEvent } from "react";
import { SSODialog } from "./SSODialog";
import { DHCPOptionsEditor, optionPayload, optionRows, type DHCPOption } from "./DHCPOptionsEditor";
import { DHCPInterfacePicker } from "./DHCPInterfacePicker";
import { recentDHCPReport, type DHCPReport } from "./DHCPStatus";
import { byteLength, dhcpSubnet, integerInRange, ipv4Value, isDHCPIPv4 } from "../validation";
import { useFieldValidation } from "./FormValidation";
import { Icon } from "./Icon";

export type NetworkMode = "disabled" | "server" | "relay" | "mirror";
export type DHCPNetwork = {
  id: string; name: string; mode: NetworkMode; interface: string; cidr: string; vlan: number;
  paused_mode?: Exclude<NetworkMode, "disabled">;
  primary_node: string; standby_node?: string; standby_interface?: string; primary_ip?: string; standby_ip?: string;
  pool_start?: string; pool_end?: string; gateway?: string; dns?: string[]; lease_seconds?: number;
  relay_ips?: string[]; nas_ips?: string[]; generation?: number; options?: DHCPOption[];
};
export type DHCPNode = {
  id: string; name?: string; site: string; enrolled: boolean; disabled?: boolean; last_seen?: string;
  status?: {
    network_interfaces?: {name: string; up: boolean; ipv4?: string[]; vlan?: number}[];
    network_interfaces_truncated?: boolean;
    service_status?: {dhcp?: DHCPReport};
  };
};
export type SiteDHCP = {revision: number; networks: DHCPNetwork[]; retirements?: {network:string; node:string; cidr:string; revision:number; release_after?:string}[]};
export type DHCPClient = {
  get<T>(path: string): Promise<T>;
  put<T>(path: string, value: unknown): Promise<T>;
};
export function modeLabel(mode: NetworkMode, english: boolean) {
  return ({disabled: ["停用", "Disabled"], server: ["分配地址", "Address server"], relay: ["接收中继副本", "Relay collector"], mirror: ["监听镜像口", "Mirror collector"]})[mode][english ? 1 : 0];
}
const split = (value: string) => value.trim().split(/[,，\s]+/).filter(Boolean);
const networkID = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const linuxInterface = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/;

function suggestNetworkId(draft: DHCPNetwork, networks: DHCPNetwork[], service: boolean) {
  const slug = draft.name.trim().toLowerCase().replace(/[^a-z0-9_-]+/g,"-").replace(/^[-_]+|[-_]+$/g,"").slice(0,63);
  const subnet = dhcpSubnet(draft.cidr.trim()) ? draft.cidr.trim().replace(/[./]/g,"-") : "";
  const base = slug || (subnet ? (service ? "scope-" : "source-")+subnet : "");
  if (!base) return "";
  const used = new Set(networks.map(n=>n.id));
  let id = base;
  for (let i=2;used.has(id);i++) {
    const suffix = "-"+i;
    id = base.slice(0,63-suffix.length)+suffix;
  }
  return id;
}

export function DHCPNetworkEditor({area, english, site, nodes, networks, retirements, initial, close, save}: {
  site: string; retirements?: SiteDHCP["retirements"];
  area: "service" | "discovery"; english: boolean; nodes: DHCPNode[]; networks: DHCPNetwork[]; initial?: DHCPNetwork; close: () => void; save: (values: DHCPNetwork) => Promise<void>;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const isService = area === "service";
  const controlId = useId();
  const [draft, setDraft] = useState<DHCPNetwork>(() => initial ? {
    ...initial, standby_interface: initial.standby_node ? initial.standby_interface || initial.interface : undefined,
  } : {
    id: "", name: "", interface: "", cidr: "", vlan: 0, primary_node: "",
    ...(isService ? {mode: "server", lease_seconds: 3600} : {mode: "relay"}),
  });
  const [options, setOptions] = useState(() => optionRows(initial?.options));
  const [dns, setDNS] = useState(initial?.dns?.join(", ") || "");
  const [relays, setRelays] = useState(initial?.relay_ips?.join(", ") || "");
  const [nas, setNAS] = useState(initial?.nas_ips?.join(", ") || "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [customId,setCustomId] = useState(!!initial);
  const [hotStandby, setHotStandby] = useState(() => !!initial?.standby_node);
  const active = draft.mode !== "disabled";
  const server = draft.mode === "server";
  // The storage layer refuses a live handoff, even when every node is online.
  const locked = initial?.mode === "server";
  const pausing = locked && !active;
  const scopeSettings = isService && !pausing;
  const networkId = customId ? draft.id : suggestNetworkId(draft,networks,isService);
  const standbyRequired = isService && hotStandby;
  const primaryRequired = active || standbyRequired;
  const standby = isService && !hotStandby ? undefined : draft.standby_node;
  const eligibleNodes = nodes.filter(node => node.enrolled && !node.disabled);
  const otherNetworks = networks.filter(n => n.id !== initial?.id && n.mode !== "disabled");
  const assignedServer = (id: string) => otherNetworks.find(n => n.mode === "server" && (n.primary_node === id || n.standby_node === id));
  const existing = assignedServer(draft.primary_node);
  const pair = isService && hotStandby && existing?.primary_node === draft.primary_node && existing.standby_node ? existing : undefined;
  const samePair = pair && pair.standby_node === standby && pair.primary_ip === draft.primary_ip && pair.standby_ip === draft.standby_ip;
  const viaRelay = split(relays).length > 0;
  const nodeName = (id:string) => nodes.find(n=>n.id===id)?.name || id;
  function assignmentProblem(id:string, backup:boolean) {
    if (!id || !active || locked) return "";
    if (!eligibleNodes.some(n => n.id === id)) return t("节点不可用，请重新选择。","Node unavailable. Choose another.");
    const conflict = otherNetworks.find(n => ((server && n.mode === "relay") || (draft.mode === "relay" && n.mode === "server")) &&
      (n.primary_node === id || n.standby_node === id));
    if (conflict) return t(`与「${conflict.name}」的监听端口冲突。`,`Listener port in use by ${conflict.name}.`);
    if (!server) return "";
    const bound = assignedServer(id);
    if (!bound) return "";
    if (backup && bound.primary_node !== draft.primary_node) return t("已为其他实例发址。","Assigned to another instance.");
    if (!backup && bound.primary_node !== id) return t("已作为备用节点。","Already a standby.");
    if (!!bound.standby_node !== hotStandby) return bound.standby_node ? t("请使用主备热备。","Use hot standby.") : t("已按单节点发址。","Already serving as a single node.");
    return "";
  }
  function inheritPair(n:DHCPNetwork) {
    return {primary_node:n.primary_node, standby_node:n.standby_node, primary_ip:n.primary_ip, standby_ip:n.standby_ip};
  }
  const cidr = draft.cidr.trim(), subnet = dhcpSubnet(cidr);
  const start = ipv4Value(draft.pool_start?.trim() || ""), end = ipv4Value(draft.pool_end?.trim() || "");
  const usable = (ip: number | undefined): ip is number => !!subnet && ip !== undefined && ip > subnet.first && ip < subnet.last;
  const count = usable(start) && usable(end) && start<=end ? end-start+1 : 0;
  const validation = useFieldValidation(() => {
    const inPool = (ip: string) => {
      const address = ipv4Value(ip);
      return scopeSettings && address !== undefined && start !== undefined && end !== undefined && address >= start && address <= end;
    };
    function ipIssue(value: string | undefined, required = false) {
      const ip = value?.trim() || "";
      if ((required || ip) && !isDHCPIPv4(ip)) return t("请输入有效的单播 IPv4 地址。", "Enter a valid unicast IPv4 address.");
      if (inPool(ip)) return t("此地址不能落在地址池内。", "This address must be outside the pool.");
    }
    function listIssue(value: string, max: number, required = false, reserved = false) {
      const list = split(value);
      if (required && !list.length) return t("请填写至少一个允许的中继地址。", "Enter at least one allowed relay address.");
      if (list.length > max || new Set(list).size !== list.length || list.some(ip => !isDHCPIPv4(ip)))
        return t(`请输入最多 ${max} 个不同的单播 IPv4 地址。`, `Enter up to ${max} distinct unicast IPv4 addresses.`);
      if (reserved && list.some(inPool)) return t("列表中的地址不能落在地址池内。", "Addresses in this list must be outside the pool.");
    }
    const overlapsSubnet = (value:string) => {
      const other = dhcpSubnet(value);
      return subnet && other && subnet.first <= other.last && other.first <= subnet.last;
    };
    const overlaps = server && otherNetworks.find(n=>n.mode==="server" && overlapsSubnet(n.cidr));
    const retired = server && retirements?.find(f=>overlapsSubnet(f.cidr));
    function bindingIssue(id:string|undefined, iface?:string) {
      if (!server || !id || !iface || locked) return;
      const node = eligibleNodes.find(n=>n.id===id);
      const nic = node?.status?.network_interfaces?.find(n=>n.name===iface);
      if (!viaRelay) {
        const taken = otherNetworks.find(n=>n.mode==="server" && !n.relay_ips?.length &&
          ((n.primary_node===id && n.interface===iface) || (n.standby_node===id && (n.standby_interface||n.interface)===iface)));
        if (taken) return t(`「${taken.name}」已直连此接口。请选择独立接口或填写中继地址。`,`${taken.name} already uses this interface. Select a separate interface or specify relay addresses.`);
      }
      if (!nic || !recentDHCPReport(node?.last_seen)) return;
      const ips = (nic.ipv4 || []).map(ip=>ip.split("/")[0]);
      const collision = ips.find(inPool);
      if (collision) return t(`地址池包含接口地址 ${collision}。请调整地址池。`,`Adjust the pool to exclude interface address ${collision}.`);
      if (viaRelay) return;
      if (subnet && ips.length && !node?.status?.network_interfaces_truncated && !ips.some(ip=>usable(ipv4Value(ip))))
        return t("直连接口需有客户端子网内的 IPv4。经中继发址时请填写中继地址。","Direct access requires an interface IPv4 on the client subnet. For relayed traffic, enter the relay addresses.");
      if (draft.vlan && nic.vlan && nic.vlan !== draft.vlan)
        return t(`此直连接口的 VLAN 是 ${nic.vlan}，请核对 VLAN 标签。`,`The interface VLAN is ${nic.vlan}. Check the VLAN tag.`);
    }
    const peers = draft.mode === "relay" || (server && standbyRequired);
    const primaryIP = draft.primary_ip?.trim(), standbyIP = draft.standby_ip?.trim();
    const needsPool = server || (scopeSettings && (!!draft.pool_start || !!draft.pool_end));
    const name = draft.name.trim(), id = networkId.trim();
    return {
      name: (!name || byteLength(name) > 128 || /[^\p{L}\p{M}\p{N}\p{P}\p{S} ]/u.test(name)) &&
        t("请输入最多 128 字节的可打印网络名称。", "Enter a printable network name of up to 128 bytes."),
      id: !networkID.test(id) ? t("网络标识须为 1 至 63 位小写字母、数字、连字符或下划线，以字母或数字开头。", "Use 1 to 63 lowercase letters, digits, hyphens or underscores, starting with a letter or digit.")
        : !initial && networks.some(network => network.id === id) && t("此站点已经使用这个网络标识。", "This network ID already exists at the site."),
      cidr: (active || !!cidr || needsPool || (scopeSettings && !!draft.gateway)) && !subnet ? t("请输入正确的 IPv4 网络地址和前缀（/1 至 /30），例如 10.20.30.0/24。", "Enter an IPv4 network address with a /1 to /30 prefix, such as 10.20.30.0/24.")
        : overlaps ? t(`与「${overlaps.name}」的子网 ${overlaps.cidr} 重叠。`, `Overlaps ${overlaps.name} (${overlaps.cidr}).`)
        : retired && t(`${retired.cidr} 正在回收，请在节点确认停用且旧租约到期后再启用。`,`${retired.cidr} is awaiting release. Wait for stop confirmation and lease expiry before enabling it.`),
      primary_node: primaryRequired && !draft.primary_node ? t("请选择执行节点。", "Select a site node.") : assignmentProblem(draft.primary_node,false) ||
        (server && !!pair && !samePair && !locked && t("请重新选择此主节点，沿用现有主备配置。","Reselect the primary to reuse its existing pair.")),
      interface: (active || !!draft.interface) && !linuxInterface.test(draft.interface.trim()) ? t("请选择网络接口或输入有效的 Linux 接口名。", "Choose an interface or enter a valid Linux interface name.") : bindingIssue(draft.primary_node, draft.interface),
      standby_node: standbyRequired && !standby ? t("主备热备需要选择备用节点。", "Choose a standby node for hot standby.")
        : !!standby && (standby === draft.primary_node ? t("主备节点须为两台不同的节点。", "Choose two different nodes.") : assignmentProblem(standby,true)),
      standby_interface: !!standby && (active || !!draft.standby_interface) && !linuxInterface.test(draft.standby_interface?.trim() || "") ?
        t("请选择备用接口或输入有效的 Linux 接口名。", "Choose a standby interface or enter a valid Linux interface name.") : bindingIssue(standby,draft.standby_interface),
      vlan: !integerInRange(draft.vlan, 0, 4094) && t("请输入 0 至 4094 的整数。", "Enter a whole number from 0 to 4094."),
      pool_start: needsPool && (!isDHCPIPv4(draft.pool_start?.trim() || "") || (!!subnet && !usable(start))) &&
        t("地址池起点须为子网内的可用 IPv4 地址。", "Enter a usable IPv4 address within the subnet."),
      pool_end: needsPool && (!isDHCPIPv4(draft.pool_end?.trim() || "") || (!!subnet && !usable(end)) || (start !== undefined && end !== undefined && end < start)) &&
        t("地址池终点须在子网内，且不得早于起点。", "Enter a usable address within the subnet at or after the pool start."),
      gateway: scopeSettings && (ipIssue(draft.gateway) || (!!draft.gateway?.trim() && !!subnet && !usable(ipv4Value(draft.gateway.trim())) &&
        t("网关须为子网内的可用地址。", "Enter a usable gateway address within the subnet."))),
      dns: scopeSettings && listIssue(dns, 8, false, true),
      lease_seconds: scopeSettings && (server || !!draft.lease_seconds) && !integerInRange(draft.lease_seconds ?? 0, 60, 2592000) && t("租期须为 60 至 2592000 秒的整数。", "Enter a whole-number lease from 60 to 2592000 seconds."),
      primary_ip: (peers || (isService && hotStandby && !!primaryIP)) && ipIssue(primaryIP, peers),
      standby_ip: !!standby && (peers || (isService && hotStandby && !!standbyIP)) && (ipIssue(standbyIP, peers) || (primaryIP === standbyIP &&
        t("主备节点须使用不同的 IPv4 地址。", "Select distinct IPv4 addresses for the two nodes."))),
      relay_ips: (scopeSettings || draft.mode === "relay") && listIssue(relays, 64, draft.mode === "relay", scopeSettings),
      nas_ips: (active || scopeSettings) && listIssue(nas, 64),
    };
  });
  const modes: NetworkMode[] = isService ? ["server", "disabled"] : ["relay", "mirror", "disabled"];
  const title = isService
    ? (initial ? t("编辑 DHCP 服务作用域", "Edit DHCP scope") : t("添加 DHCP 服务作用域", "Add DHCP scope"))
    : (initial ? t("编辑采集来源", "Edit discovery source") : t("添加采集来源", "Add discovery source"));
  let saveLabel = t("保存网络", "Save network");
  if (active && (!initial || initial.mode === "disabled")) {
    saveLabel = isService ? t("保存并启用发址", "Save and start DHCP") : t("保存并开始采集", "Save and start collection");
  } else if (!active && initial && initial.mode !== "disabled") {
    saveLabel = t("保存并停用", "Save and disable");
  }
  function switchMode(mode: NetworkMode) {
    setDraft(previous => ({
      ...previous, mode,
      paused_mode: mode === "disabled" && previous.mode !== "disabled" ? previous.mode : undefined,
      ...(mode === "server" && !previous.lease_seconds ? {lease_seconds: 3600} : {}),
    }));
  }
  function change<K extends keyof DHCPNetwork>(key: K, value: DHCPNetwork[K]) { setDraft(previous => ({...previous, [key]: value})); }
  function textField(key: "name"|"id"|"cidr"|"primary_ip"|"standby_ip"|"pool_start"|"pool_end"|"gateway", label: string, placeholder: string, required = false, list?: string) {
    const immutable = (key === "id" && !!initial) || (locked && ["cidr","pool_start","pool_end"].includes(key));
    return <label>{label}<input {...validation.field(key)} value={key==="id" ? networkId : draft[key] || ""} placeholder={placeholder} required={required} list={list} disabled={busy || immutable} readOnly={!!samePair && (key==="primary_ip" || key==="standby_ip")}
      maxLength={key === "name" ? 128 : 80} onChange={event => {if(key==="id") setCustomId(true); change(key, event.target.value);}}/>{validation.error(key)}
      {key==="id" && !initial && !customId && <small>{t("按名称或子网生成，可修改。","Generated from name or subnet. Editable.")}</small>}</label>;
  }
  function nodePicker(standby: boolean) {
    const key = standby ? "standby_node" : "primary_node";
    const id = `${controlId}-${key}`;
    const choices = eligibleNodes.filter(node => !standby || node.id !== draft.primary_node);
    const current = draft[key] || "";
    const label = standby ? t("备用节点", "Standby node") : isService && hotStandby ? t("主节点", "Primary node") : t("执行节点", "Site node");
    const empty = standby ? isService ? t("选择备用节点", "Select a standby node") : t("单节点", "Single node")
      : t("选择站点节点", "Select site node");
    return <div className="dhcp-node-field"><label htmlFor={id}>{label}</label>
      <select {...validation.field(key)} id={id} value={current} required={standby ? standbyRequired : primaryRequired} disabled={busy || (standby && (!!samePair || (!draft.primary_node && !current)))} onChange={event => {
        const selected = event.target.value;
        setDraft(old => {
          if (standby) return {...old, standby_node: selected, standby_interface: "", standby_ip: ""};
          const next = {...old, primary_node: selected, interface: "", primary_ip: ""};
          const existing = assignedServer(selected);
          if (isService && hotStandby && existing?.primary_node === selected && existing.standby_node) {
            return {...next, ...inheritPair(existing), standby_interface:""};
          }
          if (!selected || selected === old.standby_node || samePair) Object.assign(next, {standby_node: "", standby_interface: "", standby_ip: ""});
          return next;
        });
      }}>
        <option value="">{empty}</option>
        {current && !choices.some(node => node.id === current) && <option value={current}>{current} · {t("不可用", "Unavailable")}</option>}
        {choices.map(node => {
          const issue = assignmentProblem(node.id,standby);
          const note = issue || (!recentDHCPReport(node.last_seen) ? t("离线，恢复后应用","Offline, applies on reconnect") : "");
          return <option key={node.id} value={node.id} disabled={!!issue}>{[node.name||node.id,note].filter(Boolean).join(" · ")}</option>;
        })}
      </select>{validation.error(key)}</div>;
  }
  function interfacePicker(standby: boolean) {
    const nodeID = (standby ? draft.standby_node : draft.primary_node) || "";
    const sameNode = !!initial && nodeID === (standby ? initial.standby_node : initial.primary_node);
    const saved = sameNode && initial ? (standby ? initial.standby_interface || initial.interface : initial.interface) : undefined;
    const key = standby ? "standby_interface" : "interface";
    const label = standby ? t("备用节点接口", "Standby node interface") : draft.mode === "mirror" ? t("镜像采集接口", "Mirror interface") : t("节点网络接口", "Node interface");
    return <DHCPInterfacePicker key={key+"-"+nodeID} english={english} label={label} mode={draft.mode}
      validation={validation} fieldName={key}
      nodeID={nodeID} node={nodes.find(n => n.id === nodeID)} value={draft[key] || ""} saved={saved} keepSaved={initial?.mode === draft.mode}
      onChange={name => setDraft(old => ({...old, [key]: name,
        ...(old.mode === "relay" ? {[standby ? "standby_ip" : "primary_ip"]: ""} : {}),
      }))}/>;
  }
  function peerAddress(standby: boolean) {
    const key = standby ? "standby_ip" : "primary_ip";
    const node = nodes.find(node => node.id === draft[standby ? "standby_node" : "primary_node"]);
    const choices = [...new Set(node?.status?.network_interfaces?.filter(nic => nic.up)
      .flatMap(nic => (nic.ipv4 || []).map(address => address.split("/")[0])) || [])].filter(isDHCPIPv4);
    const list = choices.length && !locked && !samePair ? `${controlId}-${key}` : undefined;
    return <>
      {textField(key, standby ? t("备用节点通信地址", "Standby peer IPv4") : t("主节点通信地址", "Primary peer IPv4"),
        standby ? "10.20.30.3" : "10.20.30.2", server, list)}
      {list && <datalist id={list}>{choices.map(ip => <option key={ip} value={ip}/>)}</datalist>}
    </>;
  }
  const scopeFields = <>
    {textField("name", t("网络名称", "Network name"), t("例如：办公无线", "e.g. Office Wi-Fi"), true)}
    {textField("id", t("网络标识", "Network ID"), "office-wifi", true)}
    <label>{isService ? t("发址状态", "Address service status") : t("工作模式", "Operating mode")}
      <select value={draft.mode} onChange={event => switchMode(event.target.value as NetworkMode)}>
        {modes.map(mode => <option value={mode} key={mode}>{isService && mode === "server" ? t("启用发址", "Enabled") : modeLabel(mode, english)}</option>)}
      </select>
    </label>
    {textField("cidr", t("客户端 IPv4 子网", "Client IPv4 subnet"), "10.20.30.0/24", active)}
  </>;
  const vlanField = <label>{t("VLAN 标签", "VLAN tag")}<input {...validation.field("vlan")} disabled={locked} type="number" min="0" max="4094" value={draft.vlan || 0}
    onChange={event => change("vlan", Number(event.target.value))}/>{validation.error("vlan")}<small>{(draft.mode === "relay" || (server && split(relays).length > 0))
      ? t("中继按网关地址匹配子网。已知客户端 VLAN 时填其编号，未知填 0。", "Relayed requests are matched by gateway address. Enter the client VLAN if known, or 0 if unknown.")
      : t("节点收到未打标签的报文时填 0。", "Use 0 for untagged packets at the node.")}</small></label>;
  const nasField = <label>{t("接入设备 IPv4（可选）", "NAS IPv4 addresses (optional)")}<input {...validation.field("nas_ips")} value={nas} placeholder="10.20.30.254" onChange={e => setNAS(e.target.value)}/>{validation.error("nas_ips")}
    <small>{t("限定可与此网络观测结果关联的 RADIUS 接入设备。", "Limit which RADIUS access devices can match observations from this network.")}</small></label>;
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !validation.check(event.currentTarget)) return;
    setBusy(true); setError("");
    try {
      if (pausing) {
        await save({...initial, name:draft.name.trim(), mode:"disabled", paused_mode:"server"});
        close();
        return;
      }
      const network: DHCPNetwork = {...draft, name: draft.name.trim(), id: networkId.trim(), cidr: draft.cidr.trim(),
        interface: draft.interface.trim(), standby_interface: draft.standby_interface?.trim(), dns: split(dns), relay_ips: split(relays), nas_ips: split(nas)};
      if (isService && !hotStandby) {
        delete network.standby_node;
        network.primary_ip = !initial?.standby_node && initial?.primary_node===network.primary_node ? initial.primary_ip : undefined;
      }
      for (const key of ["pool_start", "pool_end", "gateway", "primary_ip", "standby_ip"] as const) network[key] = network[key]?.trim();
      if (active) delete network.paused_mode;
      else network.paused_mode ??= isService ? "server" : (network.relay_ips?.length || network.primary_ip ? "relay" : "mirror");
      if (isService && options.length) {
        network.options = options.map(optionPayload);
      } else {
        delete network.options;
      }
      if (!isService) {
        delete network.pool_start; delete network.pool_end; delete network.gateway; delete network.lease_seconds;
        delete network.dns;
        if ((network.paused_mode || network.mode) === "mirror") { delete network.primary_ip; delete network.standby_ip; delete network.relay_ips; }
      }
      if (!network.standby_node || !network.standby_interface || network.standby_interface === network.interface) delete network.standby_interface;
      if (locked && initial.standby_interface) network.standby_interface = initial.standby_interface;
      if (!network.standby_node) {delete network.standby_ip;}
      // An omitted list and [] differ in the store. A name-only edit must keep
      // the observation generation unchanged, including on legacy scopes.
      for (const key of ["dns","relay_ips","nas_ips"] as const) {
        if (initial && !initial[key] && !network[key]?.length) delete network[key];
      }
      const sameOptions = locked && initial.options?.length===network.options?.length && network.options?.every(option=>
        initial.options?.some(old=>old.code===option.code && old.type===option.type && old.value===option.value));
      if (server && network.options?.length && !sameOptions) {
        const unsupported = [network.primary_node,network.standby_node].filter((id):id is string=>!!id)
          .filter(id=>!nodes.find(n=>n.id===id)?.status?.service_status?.dhcp?.subnet_options);
        if (unsupported.length) {
          const names = unsupported.map(nodeName).join(", ");
          setError(t(`${names} 尚未上报 DHCP 自定义选项支持。请升级节点并等待心跳，或移除新增的选项。`,`${names} has not reported support for DHCP options. Upgrade and wait for a heartbeat, or remove the added options.`));
          return;
        }
      }
      await save(network); close();
    } catch (err) {
      setError((err as {status?: number}).status === 409
        ? t("配置已被其他管理员更新。请关闭表单、刷新站点配置后再编辑。", "Another administrator changed the site. Close and refresh before editing again.")
        : (err instanceof Error ? err.message : String(err)));
    } finally {setBusy(false);}
  }
  return <SSODialog wide busy={busy} close={close} title={title+" · "+site}>
    <form className={"dhcp-editor" + (isService ? " dhcp-service-editor" : "")} noValidate onSubmit={submit}>
      <div className="modal-body">
        {isService ? <>
          <fieldset disabled={busy}>
            <legend>{t("作用域配置", "Scope settings")}</legend>
            <div className="dhcp-fields">{scopeFields}{vlanField}
              {scopeSettings && <label>{t("允许的中继 IPv4 地址", "Allowed relay IPv4 addresses")}
                <input {...validation.field("relay_ips")} placeholder="10.20.30.1" value={relays} onChange={e => setRelays(e.target.value)}/>{validation.error("relay_ips")}
                <small>{t("直连时留空。中继请求的源 IPv4 用逗号分隔。", "Leave blank for direct access. Separate relay source IPs with commas.")}</small></label>}
            </div>
            {locked && <p className="dhcp-handoff" role="status">{pausing ?
              t("仅保存名称和停用请求，保留原发址配置。节点确认停用后，需等待旧租约到期才能再次启用此网段。",
                "Only the name and stop request will be saved. Wait for all nodes to confirm and old leases to expire before enabling this subnet again.") :
              t("迁移节点、接口、VLAN、子网或地址池时，请先选择停用并保存。确认停用且旧租约到期后，再启用此网段。",
                "To move nodes, interfaces, VLAN, subnet or pool, disable this scope and save first. Wait for stop confirmation and lease expiry before reusing the subnet.")}</p>}
          </fieldset>
          <fieldset className="dhcp-deployment" disabled={busy || locked}>
            <legend>{t("部署方式", "Deployment mode")}</legend>
            <div className="dhcp-deployment-options">
              <label className="dhcp-deployment-option">
                <Icon name="server" size={23}/>
                <span><strong>{t("单节点", "Single node")}</strong><small>{t("一台站点节点提供 DHCP。", "One site node provides DHCP.")}</small></span>
                <input type="radio" name="deployment" value="single" checked={!hotStandby} onChange={() => setHotStandby(false)}/>
              </label>
              <label className="dhcp-deployment-option">
                <Icon name="shield" size={23}/>
                <span><strong>{t("主备热备", "Hot standby")}</strong><small>{t("两台节点同步租约，备用节点可接管发址。", "Two nodes sync leases so the standby can take over.")}</small></span>
                <input type="radio" name="deployment" value="hot-standby" checked={hotStandby} onChange={() => {
                  setHotStandby(true);
                  if (existing?.primary_node===draft.primary_node && existing.standby_node) {
                    setDraft(old=>({...old,...inheritPair(existing),standby_interface:old.standby_node===existing.standby_node ? old.standby_interface : ""}));
                  }
                }}/>
              </label>
            </div>
            <div className={"dhcp-deployment-nodes" + (hotStandby ? " has-standby" : "")}>
              <div className="dhcp-deployment-node">
                {nodePicker(false)}{interfacePicker(false)}{hotStandby && peerAddress(false)}
              </div>
              {hotStandby && <div className="dhcp-deployment-node">
                {nodePicker(true)}{interfacePicker(true)}{peerAddress(true)}
              </div>}
            </div>
            {!locked && samePair && <p className="dhcp-deployment-help" role="status">{t(`已沿用「${pair.name}」的主备节点和通信地址，请分别选择本作用域的接口。`,`Reusing the pair and peer addresses from ${pair.name}. Select interfaces for this scope.`)}</p>}
            {!locked && hotStandby && eligibleNodes.length>=2 && <p className="dhcp-deployment-help">{t("主备通信地址需双向放通 TCP 8474。使用中继时，将客户端请求转发到两台节点。", "Allow TCP 8474 both ways between peer addresses. If using a relay, forward client requests to both nodes.")}</p>}
            {!locked && eligibleNodes.length<(hotStandby ? 2 : 1) && <p className="dhcp-deployment-help">
              {hotStandby ? t("主备热备需要同站点两台已注册并启用的节点。","Hot standby needs two enrolled, enabled nodes at this site.") : t("本站点尚无可用节点。","No eligible node at this site.")}
              <a href={"#/deployment?"+new URLSearchParams({site})} target="_blank" rel="noopener">{t("打开节点管理","Open node management")}</a>
            </p>}
          </fieldset>
        </> : <fieldset disabled={busy}>
          <legend>{t("网络与节点", "Network and node")}</legend><div className="dhcp-fields">
            {scopeFields}{nodePicker(false)}{interfacePicker(false)}{nodePicker(true)}{standby && interfacePicker(true)}{vlanField}
          </div>
        </fieldset>}
        {scopeSettings && <fieldset disabled={busy}><legend>{t("地址分配", "Address assignment")}</legend><div className="dhcp-fields">
          {textField("pool_start", t("地址池起点", "Pool start"), "10.20.30.100", server)}
          {textField("pool_end", t("地址池终点", "Pool end"), "10.20.30.199", server)}
          {textField("gateway", t("客户端网关", "Client gateway"), "10.20.30.1")}
          <label>{t("DNS 服务器", "DNS servers")}<input {...validation.field("dns")} placeholder="10.20.30.2, 10.20.30.3" value={dns} onChange={e => setDNS(e.target.value)}/>{validation.error("dns")}</label>
          <label>{t("租期（秒）", "Lease lifetime (seconds)")}<input {...validation.field("lease_seconds")} required={server} type="number" min="60" max="2592000" value={draft.lease_seconds || ""}
            onChange={e => change("lease_seconds", Number(e.target.value))}/>{validation.error("lease_seconds")}</label>
        </div>{!locked && <p>{server ? t("启用前请核对该网段已有的发址服务。", "Check the subnet’s current address server before enabling it.") :
          t("当前仅保存配置，节点不会按此作用域发址。","This saves the configuration without enabling address assignment.")}</p>}</fieldset>}
        {scopeSettings && <DHCPOptionsEditor rows={options} onChange={setOptions} busy={busy} english={english}/>}
        {draft.mode === "relay" && <fieldset disabled={busy}><legend>{t("中继监听", "Relay listeners")}</legend><div className="dhcp-fields">
          {textField("primary_ip", t("主节点监听 IPv4", "Primary listening IPv4"), "10.20.0.2", true)}
          {standby && textField("standby_ip", t("备用节点监听 IPv4", "Standby listening IPv4"), "10.20.0.3", true)}</div></fieldset>}
        {!isService && active && <fieldset disabled={busy}><legend>{t("报文来源与会话关联", "Sources and session matching")}</legend><div className="dhcp-fields">
          {draft.mode !== "mirror" && <label>{t("允许的中继 IPv4 地址", "Allowed relay IPv4 addresses")}
            <input {...validation.field("relay_ips")} placeholder="10.20.30.1" value={relays} required={draft.mode === "relay"} onChange={e => setRelays(e.target.value)}/>{validation.error("relay_ips")}
            <small>{t("多个地址用逗号分隔。", "Separate addresses with commas.")}</small></label>}
          {nasField}
        </div>{draft.mode === "relay" && <p>{t("保留原 DHCP 服务器，将经过授权的中继请求副本送到此节点。此模式只接收报文。", "Keep the existing DHCP server and forward a copy from the authorized relay to this node. This mode only observes requests.")}</p>}
        {draft.mode === "mirror" && <p>{t("将客户端 VLAN 的 DHCP 流量镜像至所选接口。无线隧道场景应选择能看到解封装报文的位置。", "Mirror client DHCP traffic to this interface. For tunneled Wi-Fi, select a point where client packets are visible after decapsulation.")}</p>}</fieldset>}
        {scopeSettings && <details className="dhcp-session-link" open={!!initial?.nas_ips?.length || undefined}>
          <summary>{t("会话关联（可选）", "Session matching (optional)")}</summary>
          <fieldset disabled={busy} className="dhcp-fields">{nasField}</fieldset>
        </details>}
      </div>
      {error && <p className="dhcp-error dhcp-save-error" role="alert">{error}</p>}
      <footer className="modal-footer">
        {server && count>0 && draft.primary_node && <div className="dhcp-pool-summary">
          <strong>{cidr}</strong> · {t(`${count} 个地址`,`${count} addresses`)}
          <small>{[draft.primary_node,standby].filter((id):id is string=>!!id).map(nodeName).join(" / ")}</small>
        </div>}
        <button type="button" className="button secondary" disabled={busy} onClick={close}>{t("取消","Cancel")}</button>
        <button type="submit" className="button primary" disabled={busy}>{busy ? t("正在保存…","Saving…") : saveLabel}</button></footer>
    </form>
  </SSODialog>;
}
