import { accessTypes, accessLabel } from "../accessTypes";
import { radiusPolicyMethods, radiusMethodName } from "../radiusMethods";
import { lazy, Suspense, useEffect, useState } from "react";

const Select = lazy(() => import("antd/es/select"));

type Reader = { get(path: string): Promise<any>; post(path: string, body: unknown): Promise<any> };
type Source = { name: string; type: string; group_map?: Record<string, string[]>; default_groups?: string[] };
type Catalog = { devices: {name:string;ip:string;vendor?:string}[]; values: Record<string, string[]>; directories: string[]; adSources: string[]; failed: string[] };

const lists = [
  ["devices", "devices"], ["users", "users"], ["identity-sources", "identity_sources"],
  ["groups/user", "groups"], ["groups/device", "groups"], ["groups/endpoint", "groups"],
  ["time-ranges", "time_ranges"],["access-points","access_points"],["sites","sites"],
] as const;

export function usePolicyCatalog(api: Reader) {
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  useEffect(() => {
    let active = true;
    Promise.allSettled(lists.map(async ([path, key]) => (await api.get("/v1/" + path))[key] ?? []))
      .then(results => {
        if (!active) return;
        const rows = results.map(r => r.status === "fulfilled" ? r.value : []);
        const [devices, users, sources, userGroups, deviceGroups, endpointGroups, times, aps, sites] = rows as [
          { name: string; ip: string; groups?: string[]; parent_device?: string }[], { username: string; groups?: string[] }[], Source[],
          { name: string }[], { name: string }[], { name: string }[], { name: string }[], {name:string}[], {name:string}[],
        ];
        setCatalog({
          devices,
          values: {
            access_point:aps.map(a=>a.name), access_site:sites.map(s=>s.name),
            // A policy names a device, not one of its addresses.
            devices: devices.filter(d => !d.parent_device).map(d => d.name), device_ips: devices.map(d => d.ip),
            usernames: users.map(u => u.username), radius_source: sources.map(s => s.name),
            device_groups: [...deviceGroups.map(g => g.name), ...devices.flatMap(d => d.groups ?? [])],
            endpoint_groups: endpointGroups.map(g => g.name),
            user_groups: userGroups.map(g => g.name)
              .concat(users.flatMap(u => u.groups ?? []), sources.flatMap(s =>
                [...Object.values(s.group_map ?? {}).flat(), ...(s.default_groups ?? [])])),
            time_range: times.map(t => t.name),
          },
          adSources: sources.filter(s => s.type === "ad").map(s => s.name),
          directories: sources.filter(s => s.type === "ad" || s.type === "ldap").map(s => s.name),
          failed: lists.filter((_, i) => results[i].status === "rejected").map(([path]) => path),
        });
      });
    return () => { active = false; };
  }, [api]);
  return catalog;
}

export function PolicyConditionPicker({ api, catalog, field, label, values, onChange, english }: {
  api: Reader; catalog: Catalog | null; field: string; label: string; values: string[];
  onChange: (values: string[]) => void; english: boolean;
}) {
  const tr = (zh: string, en: string) => english ? en : zh;
  const [directory, setDirectory] = useState("");
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<string[]>([]);
  const [lookup, setLookup] = useState<"idle" | "loading" | "failed">("idle");
  useEffect(() => {
    setResults([]);
    setLookup("idle");
    const term = query.trim();
    if (field !== "usernames" || !directory || !term) return;
    let active = true;
    setLookup("loading");
    const timer = window.setTimeout(async () => {
      try {
        const data = await api.post("/v1/identity-sources/" + encodeURIComponent(directory) + "/search", { query: term });
        if (!active) return;
        if (data.error) throw new Error();
        setResults((data.users ?? []).map((u: { username: string }) => u.username));
        setLookup("idle");
      } catch {
        if (active) setLookup("failed");
      }
    }, 300);
    return () => { active = false; window.clearTimeout(timer); };
  }, [api, directory, field, query]);

  const protocols = ["radius", "tacacs"];
  const single = (field === "protocol" || field === "time_range") && values.length <= 1;
  const custom = field === "device_ips" || field === "ssid";
  let names = catalog?.values[field] ?? [];
  if (field === "protocol") names = protocols;
  if (field === "access_type") names = accessTypes.map(item=>item[0]).filter(v=>v!=="test" && v!=="unknown");
  if (field === "nas_port_type") names = ["Wireless-802.11","Virtual","Ethernet"];
  if (field === "radius_method") names = Object.keys(radiusPolicyMethods);
  if (field === "usernames" && directory) names = results;
  const caption = (name: string) => field === "radius_method" && name === "mab" ? tr("MAC 认证（MAB）", "MAC authentication (MAB)")
    : field === "radius_method" ? radiusMethodName(name)
    : field === "access_type" ? name === "vpn" ? (english ? "All VPN" : "全部 VPN") : accessLabel(name,english)
    : field === "protocol" ? ({ radius: "RADIUS", tacacs: "TACACS+" }[name] ?? name) : name;
  const choices = [...new Set([...names, ...values])].filter(Boolean);
  if (field !== "access_type") choices.sort();
  const options = choices.map(value => ({ value, label: caption(value) }));
  const placeholder = field === "ssid" ? tr("输入完整 SSID，按回车添加（区分大小写）", "Enter an exact SSID and press Enter (case-sensitive)")
    : field === "device_ips" ? tr("选择地址或输入 CIDR", "Select an address or enter CIDR")
    : directory ? tr("输入登录名搜索目录", "Search directory usernames")
    : tr("请选择", "Select");
  return <div className="policy-condition-picker">
    {field === "usernames" && !!catalog?.directories.length && <select aria-label={tr("搜索用户的目录", "User directory")}
      value={directory} onChange={e => { setDirectory(e.target.value); setQuery(""); }}>
      <option value="">{tr("本地用户", "Local users")}</option>
      {catalog.directories.map(s => <option key={s}>{s}</option>)}
    </select>}
    <Suspense fallback={<span>{tr("正在载入选项…", "Loading choices…")}</span>}>
    <Select aria-label={label} showSearch allowClear
      getPopupContainer={trigger => trigger.closest("dialog") ?? document.body}
      onInputKeyDown={event => {
        // Escape closes the open list before the native dialog handles it.
        if (event.key === "Escape" && event.currentTarget.getAttribute("aria-expanded") === "true") event.preventDefault();
      }}
      mode={single ? undefined : custom && !directory ? "tags" : "multiple"}
      value={single ? values[0] : values} options={options} optionFilterProp="label"
      searchValue={query} onSearch={setQuery} placeholder={placeholder}
      loading={lookup === "loading" || (!catalog && field !== "radius_method" && field !== "protocol")}
      notFoundContent={lookup === "loading" ? tr("搜索中…", "Searching…") : tr("没有匹配项", "No matches")}
      onChange={next => {
        onChange(Array.isArray(next) ? next : typeof next === "string" ? [next] : []);
        setQuery("");
      }} />
    </Suspense>
    {field === "radius_source" && <small>{tr("此项筛选账号身份源。匹配终端台账请添加「RADIUS 认证方式 → MAC 认证（MAB）」和「终端组」。", "This filters account sources. For the endpoint inventory, use MAC authentication (MAB) and Endpoint Group.")}</small>}
    {field === "endpoint_groups" && catalog && !catalog.failed.includes("groups/endpoint") && !names.length &&
      <small>{tr("请先创建终端组", "Create an endpoint group first")} · <a target="_blank" rel="noopener noreferrer" href="#/endpoint-groups">{tr("终端组", "Endpoint groups")} ↗</a></small>}
    {lookup === "failed" && <small role="alert">{tr("目录搜索失败", "Directory search failed")}</small>}
  </div>;
}
