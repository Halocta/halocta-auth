import { deviceAddressGroups, addressLabel, type DeviceAddress } from "../deviceAddresses";
import { isDHCPIPv4 } from "../validation";
import { radiusMethodName } from "../radiusMethods";
import { FortiGateRadiusParameters } from "./FortiGateRadiusParameters";
import { Fragment, useEffect, useState, type ReactNode } from "react";

import { readRadiusGrant } from "./RadiusAuthorizationLog";

type Source = { id: string; name: string };
type Device = DeviceAddress & { site?: string; name: string; ip: string; vendor: string; groups: string[] | null };
type Rule = { name: string; match?: { devices?: string[]; device_groups?: string[];
  rules?: { field: string; values?: string[] }[] } };
type Config = { devices: Device[]; policies: Rule[] | null; version: number };
type Reader = { get(path: string): Promise<any> };

const locationQuery = () => new URLSearchParams(window.location.hash.split("?")[1]);
const link = (page: string, query: Record<string, string>) =>
  "#/" + page + "?" + new URLSearchParams(query);

function refersToDevice(rule: Rule, device: Device) {
  const match = rule.match || {};
  return [
    { field: "devices", values: match.devices },
    { field: "device_groups", values: match.device_groups },
    ...(match.rules || []),
  ].some(({ field, values }) =>
    field === "devices" ? values?.includes(device.name) :
    field === "device_groups" && values?.some(value => device.groups?.includes(value)));
}

function RecordedPolicies({ api, source, device, config, english }: {
  api: Reader; source: string; device: Device; config: Config; english: boolean;
}) {
  type Event = { policy?: string; protocol: string; detail?: string; result: string };
  const [events, setEvents] = useState<Event[]>([]);
  const names = [...new Set(events.flatMap(e => e.policy ? [e.policy] : []))].sort();
  const snapshots = new Map<string, { policy: string; decision: string; grant: NonNullable<ReturnType<typeof readRadiusGrant>> }>();
  for (const e of events) {
    const grant = e.protocol === "radius" && readRadiusGrant(e.detail);
    if (!grant) continue;
    const key = JSON.stringify([e.policy, e.result, grant.version, grant.method, Object.entries(grant.attributes).sort()]);
    snapshots.set(key, { policy: e.policy || "—", decision: e.result, grant });
  }
  const [errors, setErrors] = useState(false);
  const [busy, setBusy] = useState(true);
  useEffect(() => {
    let active = true;
    const ip = device.ip.replace(/\/(32|128)$/, "");
    const filter = ip.includes("/") ? { q: device.name } : { nas_ip: ip };
    const read = async (protocol: string) => {
      const query = new URLSearchParams({ protocol, limit: "200" });
      for (const [key, value] of Object.entries(filter)) query.set(key, value);
      const result = await api.get("/v1/access/" + encodeURIComponent(source) + "/authzlog?" + query);
      return (result.events || []) as Event[];
    };
    setBusy(true);
    setEvents([]);
    setErrors(false);
    Promise.allSettled([read("radius"), read("tacacs")]).then(results => {
      if (!active) return;
      setEvents(results.flatMap(r => r.status === "fulfilled" ? r.value : []));
      setErrors(results.some(r => r.status === "rejected"));
      setBusy(false);
    });
    return () => { active = false; };
  }, [api, source, device]);
  return <div><p>{english ? "Policies in authorization records" : "授权记录中命中的策略"}
    <small>{english ? "Latest 200 decisions per protocol" : "每种协议最近 200 条决定"}</small></p>
    <nav className="access-shortcuts">{names.map(rule => (config.policies || []).some(p => p.name === rule)
      ? <a key={rule} href={link("policy", { source, rule })}>{rule}</a>
      : <span key={rule}>{rule} · {english ? "Historical" : "历史策略"}</span>)}</nav>
    {busy && <small>{english ? "Loading…" : "正在读取…"}</small>}
    {errors && <small role="alert">{english ? "Could not read authorization records" : "授权记录读取失败"}</small>}
    {!busy && !errors && !names.length && <small>{english ? "No recorded policy" : "暂无命中策略记录"}</small>}
    {snapshots.size > 0 && <details className="device-grants">
      <summary>{english ? "Recorded RADIUS configurations" : "历次 RADIUS 授权配置"} ({snapshots.size})</summary>
      <table><thead><tr>{[english ? "Version" : "配置版本", english ? "Policy" : "命中策略",
        english ? "Method" : "认证方式", english ? "Decision" : "决定", english ? "Reply attributes" : "当时返回的属性"]
        .map(label => <th key={label}>{label}</th>)}</tr></thead><tbody>
        {[...snapshots.entries()].map(([key, { policy, decision, grant }]) => <tr key={key}>
          <td>{grant.version}</td><td>{policy}</td><td>{grant.method}</td><td>{decision}</td>
          <td>{Object.entries(grant.attributes).map(([k,v]) => <div key={k}>{k} = {v.join(", ")}</div>)}
            {!Object.keys(grant.attributes).length && "—"}</td></tr>)}
      </tbody></table>
    </details>}
  </div>;
}

export function DeviceDirectory({ api, english, revision, children }: {
  api: Reader; english: boolean; revision: number; children: ReactNode;
}) {
  const tr = (zh: string, en: string) => english ? en : zh;
  const [query, setQuery] = useState(locationQuery);
  const [sources, setSources] = useState<Source[]>([]);
  const [configs, setConfigs] = useState<Record<string, Config | null>>({});
  const [failed, setFailed] = useState(false);
  const [search, setSearch] = useState("");
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    const onChange = () => { setQuery(locationQuery()); setSearch(""); };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  useEffect(() => {
    let active = true;
    setFailed(false);
    api.get("/v1/access/sources").then(({ sources }) => {
      if (active) setSources(sources);
    }).catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [api, refresh]);
  const local = query.get("view") === "manage" || (sources.length === 1 && !query.has("source") && !query.has("device"));
  useEffect(() => {
    if (local) return;
    let active = true;
    setConfigs({});
    for (const source of sources) {
      api.get("/v1/access/" + encodeURIComponent(source.id) + "/configuration").catch(() => null)
        .then(config => { if (active) setConfigs(prev => ({ ...prev, [source.id]: config })); });
    }
    return () => { active = false; };
  }, [sources, api, revision, local]);
  const sourceID = query.get("source") || "all";
  const name = (source: Source) => source.name || tr("当前管理平台", "Current platform");
  const term = search.trim().toLocaleLowerCase();
  const scoped = sources.filter(s => sourceID === "all" || sourceID === s.id);
  const rows = scoped.flatMap(source => deviceAddressGroups(configs[source.id]?.devices || [])
    .map(group => ({ source, ...group })))
    .filter(({ source, addresses }) => addresses.some(d => [d.name, d.ip, d.address_description, d.vdom, d.site || tr("待确认", "Unassigned"), d.vendor, ...(d.groups || []), name(source)]
      .join(" ").toLocaleLowerCase().includes(term)))
    .sort((a, b) => a.root.name.localeCompare(b.root.name) || a.source.id.localeCompare(b.source.id));
  const loading = !failed && (!sources.length || scoped.some(s => configs[s.id] === undefined));
  const errors = scoped.filter(s => configs[s.id] === null);
  if (local) return <>{sources.length > 1 && <nav className="access-shortcuts"><a href="#/devices">{tr("全部实例的设备", "All network devices")}</a></nav>}{children}</>;
  return <section className="access-workspace">
    <header><h1>{tr("网络设备", "Network Devices")}</h1><nav className="access-shortcuts">
      <a href="#/devices?view=manage">{tr("管理本机设备", "Manage local devices")}</a>
      <a href="#/devices?view=portal">{tr("本机 Portal 跳转配置", "Local Portal redirect settings")}</a>
      <button className="button secondary" onClick={() => setRefresh(n => n + 1)}>{tr("刷新", "Refresh")}</button>
    </nav></header>
    <div className="access-controls">
      <label>{tr("管理实例", "Management instance")} <select value={sourceID}
        onChange={e => { window.location.hash = link("devices", { source: e.target.value }); }}>
        <option value="all">{tr("全部可见实例", "All available instances")}</option>
        {sources.map(s => <option key={s.id} value={s.id}>{name(s)}</option>)}
      </select></label>
      <input type="search" aria-label={tr("搜索设备", "Search devices")}
        placeholder={tr("设备名、IP、厂商或设备组", "Name, IP, vendor or group")} value={search} onChange={e => setSearch(e.target.value)} />
    </div>
    {(failed || errors.length > 0) && <p role="alert">{tr("设备目录读取失败", "Device directory unavailable")} {errors.map(name).join(", ")}</p>}
    {loading && <p role="status">{tr("正在读取设备…", "Loading devices…")}</p>}
    <div className="access-table"><table><thead><tr>{[tr("设备名称", "Device"), "NAS IP", tr("资产归属站点","Inventory site"), tr("厂商", "Vendor"),
      tr("设备组", "Device groups"), tr("管理实例", "Management instance")].map(h => <th key={h}>{h}</th>)}</tr></thead>
      <tbody>{rows.map(({ source, root, addresses }) => {
        const selected = addresses.find(d => d.name === query.get("device"));
        const expanded = source.id === sourceID && !!selected;
        const device = selected || root;
        const scope = { source: source.id };
        const address = device.ip.replace(/\/(32|128)$/, "");
        const logs = { ...scope, q: address.includes("/") ? device.name : address };
        const config = configs[source.id]!;
        return <Fragment key={JSON.stringify([source.id, root.name])}><tr>
          <td><a href={link("devices", expanded ? scope : { ...scope, device: root.name })} aria-expanded={expanded}>{root.name}</a></td>
          <td>{addresses.map(a => a.ip).join(" · ")}</td><td>{device.site || tr("待确认", "Unassigned")}</td><td>{device.vendor || "—"}</td><td>{[...new Set(addresses.flatMap(a => a.groups || []))].join(", ") || "—"}</td><td>{name(source)}</td>
        </tr>{expanded && <tr><td colSpan={6}><section className="device-config">
          <h3>{tr("接入配置", "Access configuration")} <small>{tr("配置版本", "Version")} {config.version}</small></h3>
          {addresses.length > 1 && <label>{tr("认证地址", "Authentication address")} <select value={device.name}
            onChange={e => {window.location.hash = link("devices", {...scope, device:e.target.value});}}>
            {addresses.map(a => <option key={a.name} value={a.name}>{a.vdom ? addressLabel(a) + " · " : ""}{a.ip}{a.address_description && " · " + a.address_description}</option>)}
          </select></label>}
          {device.auth_protocols?.length ? <p>{tr("认证协议", "Authentication protocols")} · {device.auth_protocols.map(p => p === "tacacs" ? "TACACS+" : "RADIUS").join(" · ")}</p> : null}
          {device.address_description && <p>{tr("描述", "Description")} · {device.address_description}</p>}
          {source.id === "local" && device.auth_protocols?.includes("radius") && isDHCPIPv4(address) && (
            <a href={link("devices", {view:"portal", device:device.name})}>{tr("Portal 跳转配置", "Portal redirect settings")} →</a>
          )}
          {source.id === "local" && ["fortigate", "fortinet"].includes(device.vendor?.toLowerCase()) &&
            <FortiGateRadiusParameters api={api} device={device.name} ip={device.ip} english={english} />}
          <p>{tr("按设备名或设备组引用的策略", "Policies referencing this name or group")}</p>
          <nav className="access-shortcuts">{(config.policies || []).filter(p => refersToDevice(p, device)).map(p =>
            <span key={p.name}><a href={link("policy", { ...scope, rule: p.name })}>{p.name}</a>
              {p.match?.rules?.filter(r => r.field === "radius_method" && r.values?.length).map((r, i) =>
                <small key={i}> · {tr("认证方式", "Authentication methods")} {r.values?.map(radiusMethodName).join(" / ")}</small>)}</span>)}
            <a href={link("policy", scope)}>{tr("该实例的全部策略", "All instance policies")}</a></nav>
          <RecordedPolicies api={api} source={source.id} device={device} config={config} english={english} />
          <p>{tr("设备实际记录", "Recorded device activity")}</p>
          <nav className="access-shortcuts">{[
            ["logs", tr("RADIUS 认证", "RADIUS authentication")], ["radius-authorization", tr("RADIUS 授权属性", "RADIUS authorization attributes")],
            ["tacacs-logs", tr("TACACS+ 认证", "TACACS+ authentication")], ["tacacs-authorization", tr("TACACS+ 授权", "TACACS+ authorization")],
            ["tacacs-accounting", tr("TACACS+ 计费", "TACACS+ accounting")],
          ].map(([page, label]) => <a key={page} href={link(page, logs)}>{label}</a>)}</nav>
        </section></td></tr>}</Fragment>;
      })}</tbody></table></div>
    {!loading && !failed && !errors.length && !rows.length && <p>{tr("没有匹配的设备", "No matching devices")}</p>}
  </section>;
}
