import { useEffect, useState } from "react";
import { DHCPNetworkEditor, modeLabel, type DHCPClient, type DHCPNetwork, type DHCPNode, type SiteDHCP } from "./DHCPNetworkEditor";
import { SSODialog } from "./SSODialog";
import { DHCPLeasePanel, type DHCPServingNode } from "./DHCPLeasePanel";
import { dhcpRuntime, recentDHCPReport } from "./DHCPStatus";
import { validIPv4 } from "./DHCPOptionsEditor";
import { Icon } from "./Icon";
import { DHCPPlatformIcon, dhcpPlatform } from "./DHCPPlatform";
import "./site-dhcp.css";

type Site = {name: string; global?: boolean};
type Observation = {
  network: string; generation: number; node: string; source: string; mac: string; vlan: number;
  relay?: string; ip?: string; assigned_ip?: string; lease_expires_at?: string; platform?: string; observed_at: string; first_seen: string; hostname?: string; vendor_class?: string;
  last_accounting_ip?: string; last_accounting_at?: string;
  parameter_list?: number[]; os_family?: string; device_type?: string; confidence: string; evidence?: string; fingerprint_at?: string;
};
type Area = "service" | "discovery";
type Props = {api: DHCPClient; english: boolean; admin: boolean; area: Area};
const message = (error: unknown) => error instanceof Error ? error.message : String(error);
const route = () => new URLSearchParams(location.hash.split("?")[1]);
const pageSize = 30;
const scopesPerPage = 6;
const addressOrder = new Intl.Collator("en", {numeric: true});
const time = (value: string, en: boolean) => value && !Number.isNaN(Date.parse(value)) ? new Date(value).toLocaleString(en ? "en-GB" : "zh-CN", {hour12: false}) : "—";

function networkArea(network: DHCPNetwork): Area | undefined {
  const mode = network.mode === "disabled" ? network.paused_mode : network.mode;
  if (mode) return mode === "server" ? "service" : "discovery";
  // Older disabled networks have no saved mode. Keep an unclassified record reachable.
  if (network.pool_start || network.pool_end || network.gateway || network.dns?.length || network.options?.length) return "service";
  if (network.primary_ip || network.relay_ips?.length) return "discovery";
}

function scopeMatches(scope: DHCPNetwork, query: string) {
  const term = query.trim().toLowerCase();
  const range = [scope.pool_start, scope.pool_end].filter(Boolean).join("-");
  if ([scope.name, scope.id, scope.cidr, range].some(value => value?.toLowerCase().includes(term))) return true;
  if (range && range === term.replace(/\s*[-–—]\s*/g, "-")) return true;
  return validIPv4(term) && !!scope.pool_start && !!scope.pool_end &&
    addressOrder.compare(scope.pool_start, term) <= 0 && addressOrder.compare(term, scope.pool_end) <= 0;
}

export function SiteDHCPPage({api, english, admin, area}: Props) {
  const [sites, setSites] = useState<Site[]>();
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);
  const [params, setParams] = useState(route);
  useEffect(() => {
    const handle = () => setParams(route());
    window.addEventListener("hashchange", handle);
    return () => window.removeEventListener("hashchange", handle);
  }, []);
  useEffect(() => {
    let active = true;
    setError("");
    api.get<{sites: Site[]}>("/v1/sites").then(d => {if (active) setSites(d.sites || []);})
      .catch(e => {if (active) setError(message(e));});
    return () => {active = false;};
  }, [api, retry]);
  function navigate(changes: Record<string, string>, replace = false) {
    const next = new URLSearchParams(params);
    Object.entries(changes).forEach(([k,v]) => {if (v) next.set(k,v); else next.delete(k);});
    const hash = (area === "service" ? "/dhcp-service" : "/endpoint-discovery") + (next.size ? "?" + next : "");
    if (replace) {
      history.replaceState(history.state, "", "#" + hash);
      setParams(next);
    } else {
      location.hash = hash;
    }
  }
  const site = params.get("site") || sites?.find(s => s.global)?.name || sites?.[0]?.name || "";
  const t = (zh: string, en: string) => english ? en : zh;
  const known = sites?.some(s => s.name === site);
  return <section className={"dhcp-page" + (area === "service" ? " dhcp-service-page" : "")}>
    <header className="dhcp-scope"><div><h2>{area === "service" ? t("站点地址分配","Site address assignment") : t("终端识别与采集","Endpoint profiling and collection")}</h2>
      {known && <a className="link-button" href={"#/" + (area === "service" ? "endpoint-discovery" : "dhcp-service") + "?" + new URLSearchParams({site})}>
        {area === "service" ? t("查看终端发现","View endpoint discovery") : t("DHCP 服务","DHCP service")}</a>}
      {known && <a className="link-button" href={"#/deployment?"+new URLSearchParams({site})}>{t("查看站点节点","View site nodes")}</a>}</div>
      <label>{t("站点","Site")}<select value={site} onChange={e=>navigate({site:e.target.value,q:"",network:"",scope_filter:"",scope_page:""})}>
        {site && !known && <option value={site}>{site}</option>}
        {(sites || []).map(s => <option key={s.name}>{s.name}</option>)}</select></label></header>
    {error && <p role="alert">{error} <button className="link-button" onClick={()=>setRetry(v=>v+1)}>{t("重试","Retry")}</button></p>}
    {!sites && !error && <p role="status">{t("正在读取站点…","Loading sites…")}</p>}
    {sites && !known && <p role="status">{sites.length ? t("请选择可用的站点。","Select an available site.") :
      <a href="#/deployment">{t("请先在节点管理中创建站点。","Create a site in Node management first.")}</a>}</p>}
    {known && <SiteWorkspace key={site} area={area} api={api} english={english} admin={admin} site={site} params={params} navigate={navigate}/>}
  </section>;
}

function SiteWorkspace({api, english, admin, area, site, params, navigate}: Props & {
  site:string; params:URLSearchParams; navigate:(changes:Record<string,string>, replace?:boolean)=>void;
}) {
  const t = (zh:string,en:string) => english ? en : zh;
  const service = area === "service";
  const networksTab = service || params.get("tab") === "sources";
  const network = params.get("network") || "";
  const term = params.get("q") || "";
  const [filter, setFilter] = useState(term);
  const [offset, setOffset] = useState(0);
  const [tick, setTick] = useState(0);
  const [config, setConfig] = useState<SiteDHCP>();
  const [nodes, setNodes] = useState<DHCPNode[]>([]);
  const [nodesLoaded,setNodesLoaded] = useState(false);
  const [listing, setListing] = useState<{total:number;observations:Observation[]}>();
  const [configError,setConfigError] = useState("");
  const [nodesError,setNodesError] = useState("");
  const [listError,setListError] = useState("");
  const [loading,setLoading] = useState(false);
  const [edit,setEdit] = useState<{initial?:DHCPNetwork; base:SiteDHCP}>();
  const [selected,setSelected] = useState<Observation>();
  const [notice,setNotice] = useState("");
  const [saving,setSaving] = useState(false);
  const base = "/v1/sites/" + encodeURIComponent(site) + "/dhcp";
  const reload = () => setTick(n=>n+1);
  useEffect(()=>{setFilter(term);setOffset(0);},[term,network]);
  useEffect(()=>{
    let active = true;
    api.get<SiteDHCP>(base).then(d=>{if(active){setConfigError("");setConfig({...d,networks:d.networks||[]});}}).catch(e=>{if(active)setConfigError(message(e));});
    api.get<{nodes:DHCPNode[]}>("/v1/nodes").then(d=>{if(active){setNodesError("");setNodesLoaded(true);setNodes((d.nodes||[]).filter(n=>n.site===site));}}).catch(e=>{if(active)setNodesError(message(e));});
    return ()=>{active=false;};
  },[api,site,base,tick]);
  useEffect(()=>{
    if(networksTab)return;
    let active = true;
    setLoading(true);setListError("");setListing(undefined);
    const query = new URLSearchParams({limit:String(pageSize),offset:String(offset),q:term,network});
    api.get<{total:number;observations:Observation[]}>(base+"/observations?"+query)
      .then(d=>{if(active)setListing({...d,observations:d.observations||[]});})
      .catch(e=>{if(active)setListError(message(e));}).finally(()=>{if(active)setLoading(false);});
    return ()=>{active=false;};
  },[api,networksTab,base,offset,term,network,tick]);
  async function update(original:SiteDHCP, next:DHCPNetwork[]) {
    setSaving(true);setNotice("");
    try {
      await api.put(base,{revision:original.revision,networks:next});
      setNotice(service ? t("作用域配置已保存。节点同步后生效，请核对下方状态。","Scope saved. Check the status below for confirmation from the nodes.")
        : t("配置已保存，可在节点状态中核对应用结果。","Configuration saved. Check the node status for application progress."));
      reload();
    } finally {setSaving(false);}
  }
  useEffect(()=>{
    if (!networksTab) return;
    const timer=window.setInterval(()=>{ if (!document.hidden) setTick(current=>current+1); },20000);
    return ()=>clearInterval(timer);
  }, [networksTab]);
  function nodeStatus(id:string) {
    const node = nodes.find(n => n.id === id);
    const runtime = dhcpRuntime(node,english,config?.revision);
    if (!node) return id+" · "+runtime.label;
    const state = nodesError || configError ? t("状态未知","Status unknown") : runtime.detail || runtime.label;
    return `${node.name || id} · ${state}`;
  }
  function scopeNodes(scope: DHCPNetwork): DHCPServingNode[] {
    const pair = !!scope.standby_node;
    const mutualFailure = pair && [scope.primary_node,scope.standby_node].every(id=>{
      const node = nodes.find(n=>n.id===id);
      const report = node?.status?.service_status?.dhcp;
      return node?.enrolled && !node.disabled && recentDHCPReport(node.last_seen) && report?.state==="running" &&
        report.reporting && report.revision===config?.revision && report.ha?.state==="partner-down";
    });
    return [scope.primary_node, scope.standby_node].filter((id): id is string => !!id).map(id => {
      const node = nodes.find(n => n.id === id);
      const primary = id === scope.primary_node;
      const role = primary ? "primary" : "standby";
      return {id, role, name:node?.name || id, interface:primary ? scope.interface : scope.standby_interface || scope.interface,
        ip:pair ? (primary ? scope.primary_ip : scope.standby_ip) : undefined,
        runtime:scope.mode !== "server" ? undefined : nodesError || configError ? {tone:"warning",label:t("状态未知","Status unknown")}
          : mutualFailure ? {tone:"warning",label:t("两端均报告对端故障","Both peers report partner down"),
            detail:t("存在重复发址风险。请核查两端状态、心跳与客户端转发路径。","Risk of duplicate allocation. Check both peers, heartbeats and client forwarding paths.")}
          : !nodesLoaded ? undefined : dhcpRuntime(node,english,config?.revision,pair ? role : undefined)};
    });
  }
  const label=(id:string) => config?.networks.find(n=>n.id===id)?.name || id;
  const inferred=(s?:string)=>s && s.toLowerCase()!=="unknown"
    ? ({Phone:t("手机","Phone"),Tablet:t("平板电脑","Tablet"),Computer:t("电脑","Computer"),Printer:t("打印机","Printer")}[s] || s) : t("未识别","Unknown");
  const confidence=(s:string)=>({inferred:t("推测","Inferred"),unknown:t("未知","Unknown")}[s]||s||"—");
  const source=(s:string)=>s==="server"||s==="relay"||s==="mirror"?modeLabel(s,english):s;
  const vlanLabel = (vlan: number, relayed: boolean) => relayed
    ? (vlan ? t("客户端 VLAN "+vlan+"（配置）","Client VLAN "+vlan+" (configured)") : t("客户端 VLAN 未指定","Client VLAN unspecified"))
    : (vlan ? "VLAN "+vlan : t("无 VLAN 标签","Untagged"));
  const visibleNetworks = config?.networks.filter(n => {
    const owner = networkArea(n);
    return !owner || owner === area;
  }) || [];
  const browseScopes = service && visibleNetworks.length > scopesPerPage;
  const linkedScope = browseScopes && network ? visibleNetworks.find(n => n.id === network) : undefined;
  const query = browseScopes ? params.get("scope_filter") || "" : "";
  const scopeFilter = linkedScope && !scopeMatches(linkedScope, query) ? "" : query;
  const matchingScopes = scopeFilter ? visibleNetworks.filter(n => scopeMatches(n, scopeFilter)) : visibleNetworks;
  const scopePages = Math.max(1, Math.ceil(matchingScopes.length / scopesPerPage));
  const requestedPage = Math.floor(Number(params.get("scope_page"))) || 1;
  const scopePage = linkedScope ? Math.floor(matchingScopes.indexOf(linkedScope) / scopesPerPage) + 1
    : Math.max(1, Math.min(requestedPage, scopePages));
  const displayedNetworks = browseScopes ? matchingScopes.slice((scopePage-1)*scopesPerPage, scopePage*scopesPerPage) : visibleNetworks;
  function changeScopePage(page: number) {
    navigate({scope_filter:scopeFilter, scope_page:page > 1 ? String(page) : "", network:""});
  }
  function interfaceLabel(n: DHCPNetwork) {
    const ports = n.standby_interface && n.standby_interface !== n.interface
      ? t("主接口 ", "Primary ")+n.interface+" · "+t("备用接口 ", "Standby ")+n.standby_interface
      : n.interface || "—";
    return vlanLabel(n.vlan, !!n.relay_ips?.length) + " · " + ports;
  }
  function networkActions(n: DHCPNetwork) {
    if (!admin || !config) return null;
    const editText = t("编辑","Edit"), deleteText = t("删除","Delete");
    return <><button type="button" className="link-button" disabled={saving || !!configError} onClick={()=>setEdit({base:config,initial:n})}>{editText}</button>
      <button type="button" className="link-button" aria-label={deleteText} title={deleteText} disabled={saving || !!configError} onClick={async()=>{
        const prompt = service ? t("删除这个作用域？","Delete this scope?") : t("删除这个采集来源？节点同步后将停止采集。","Delete this source? Collection will stop after the node synchronizes.");
        const handoff = n.mode==="server" ? t("节点确认前可能继续发址。停用确认且旧租约到期后才能重新使用该网段。","Nodes may still assign addresses until they confirm the change. Reuse the subnet only after confirmation and lease expiry.") : "";
        if(!window.confirm([prompt,[site,n.name,n.cidr].filter(Boolean).join(" · "),handoff].filter(Boolean).join("\n")))return;
        try{await update(config,config.networks.filter(v=>v.id!==n.id));}catch(e){setConfigError(message(e));}
      }}>{service ? <Icon name="trash" size={16}/> : deleteText}</button></>;
  }
  const tabs=[{net:false,text:t("发现记录","Observations")},{net:true,text:t("采集来源","Collection sources")}];
  return <>
    {!service && <div className="dhcp-tabs"><div role="group" aria-label={t("终端发现视图","Endpoint discovery views")}>{tabs.map(tab=><button key={tab.text} type="button" aria-pressed={networksTab===tab.net} onClick={()=>navigate({tab:tab.net?"sources":""})}>{tab.text}</button>)}</div>
      <button type="button" className="button secondary compact" onClick={reload}>{t("刷新","Refresh")}</button></div>}
    {(configError||nodesError) && <p role="alert" className="dhcp-error">{[configError,nodesError].filter(Boolean).join(" · ")}</p>}
    {notice && <p role="status" className="dhcp-notice">{notice}</p>}
    {service && !!config?.retirements?.length && <section className="dhcp-card">
      <header><h3>{t("待回收网段","Subnets awaiting release")}</h3></header>
      <ul className="dhcp-list">{config.retirements.map(f=><li key={[f.network,f.node,f.revision].join("/")}>
        <div><strong>{f.cidr}</strong><small>{label(f.network)} · <a href={"#/deployment?"+new URLSearchParams({site,node:f.node})}>{nodes.find(n=>n.id===f.node)?.name||f.node}</a></small></div>
        <div>{f.release_after ? t("旧租约到期后可重新启用","Available after previous leases expire") : t("等待节点确认已停止分址","Awaiting node confirmation that address assignment has stopped")}
          {f.release_after && <small>{time(f.release_after,english)}</small>}</div>
      </li>)}</ul>
    </section>}
    {networksTab ? <section className={"dhcp-card" + (service ? " dhcp-scope-inventory" : "")}><header><h3>{service ? t("地址作用域","Address scopes") : t("采集来源","Collection sources")}</h3>
      <div className="dhcp-actions">{service && <button type="button" className="button secondary compact" onClick={reload}><Icon name="refresh" size={15}/>{t("刷新","Refresh")}</button>}
      {admin && <button className="button primary" disabled={!config||!!configError||saving} onClick={()=>{if(config)setEdit({base:config});}}>{service ? t("添加作用域","Add scope") : t("添加采集来源","Add source")}</button>}</div></header>
      {browseScopes && <div className="dhcp-scope-search">
        <label><span className="dhcp-filter-name">{t("筛选作用域","Filter scopes")}</span><input type="search" value={scopeFilter} placeholder={t("名称、标识、CIDR 或地址池 IP","Name, ID, CIDR or pool IP")}
          onChange={e=>navigate({scope_filter:e.target.value, scope_page:"", network:""},true)}/></label>
        <span>{t(`匹配 ${matchingScopes.length} / ${visibleNetworks.length} 个作用域`,`${matchingScopes.length} of ${visibleNetworks.length} scopes`)}</span>
        {scopePages>1 && <nav aria-label={t("作用域分页","Scope pagination")} className="dhcp-paging">
          <button type="button" className="button secondary compact" disabled={scopePage===1} onClick={()=>changeScopePage(scopePage-1)}>{t("上一页","Previous")}</button>
          <span>{scopePage} / {scopePages}</span>
          <button type="button" className="button secondary compact" disabled={scopePage===scopePages} onClick={()=>changeScopePage(scopePage+1)}>{t("下一页","Next")}</button>
        </nav>}
      </div>}
      {!config && !configError && <p role="status">{t("正在读取配置…","Loading configuration…")}</p>}
      {config && (!visibleNetworks.length ? <div className="dhcp-empty"><h4>{service ? t("此站点尚无地址作用域","No address scopes at this site") : t("此站点尚无采集来源","No collection sources at this site")}</h4>
        {nodesLoaded && !nodesError && !nodes.some(n=>n.enrolled && !n.disabled)
          ? <p>{t("本站点暂无可用节点。","There are no eligible nodes at this site. ")}<a href={"#/deployment?"+new URLSearchParams({site})}>{t("查看节点注册与启用状态","Review node enrollment and status")}</a></p>
          : <p>{service ? t("创建作用域，为客户端子网选择地址池和发址节点。","Create a scope to assign a pool and serving node to a client subnet.") : t("选择中继副本或镜像接口以接收 DHCP 请求。","Add a relay copy or mirror interface to receive DHCP requests.")}</p>}</div> :
        !displayedNetworks.length ? <div className="dhcp-empty" role="status"><h4>{t("没有匹配的作用域","No matching scopes")}</h4>
          <button type="button" className="link-button" onClick={()=>navigate({scope_filter:"",scope_page:"",network:""},true)}>{t("清除筛选","Clear filter")}</button></div> :
        service ? <div className={"dhcp-scope-directory" + (admin ? " can-edit" : "")}>
          <div className="dhcp-scope-columns" aria-hidden="true">
            <span>{t("作用域 / 子网","Scope / subnet")}</span><span>{t("动态地址池","Dynamic pool")}</span>
            <div className="dhcp-metric-columns"><span>{t("容量","Capacity")}</span><span>{t("已分配 / 客户端 IPv4","Allocated / client IPv4")}</span><span>{t("可用","Free")}</span><span>{t("使用率","Use")}</span></div>
            {admin && <span>{t("操作","Actions")}</span>}
          </div>
          <ul className="dhcp-scope-list">{displayedNetworks.map(n=><li key={n.id}><DHCPLeasePanel key={n.generation} api={api} base={base} english={english}
            site={site} retirements={config.retirements?.filter(f=>f.network===n.id && f.cidr===n.cidr)}
            scope={n} nodes={scopeNodes(n)} vlan={vlanLabel(n.vlan, !!n.relay_ips?.length)} actions={networkActions(n)}
            expanded={network===n.id} onToggle={()=>navigate({network: network===n.id ? "" : n.id,
              scope_filter:scopeFilter,scope_page:browseScopes && scopePage>1 ? String(scopePage) : ""})} tick={tick}/></li>)}</ul>
        </div> :
        <ul className="dhcp-list">{displayedNetworks.map(n=><li key={n.id}><div><strong>{n.name || n.id}</strong><small>{n.cidr||"—"} · {interfaceLabel(n)}</small>
          {!networkArea(n) && <small>{t("旧配置 · 用途待指定","Legacy configuration · purpose unspecified")}</small>}</div>
          <div><strong>{modeLabel(n.mode,english)}</strong><small>{[n.primary_node,n.standby_node].filter((id):id is string=>!!id)
            .map(id=>n.mode==="disabled" ? nodes.find(node=>node.id===id)?.name||id : nodeStatus(id)).join(" / ")||"—"}</small></div>
          <div className="dhcp-actions">{networkActions(n)}</div>
        </li>)}</ul>)}
      </section> : <section className="dhcp-card"><header><h3>{t("发现记录","Observations")}</h3>{listing && <span>{listing.total} {t("条记录","records")}</span>}</header>
        <form className="dhcp-filters" onSubmit={e=>{e.preventDefault();setOffset(0);navigate({q:filter.trim()});}}>
          <label>{t("查找终端","Find endpoint")}<input type="search" placeholder={t("MAC 或主机名","MAC or hostname")} value={filter} onChange={e=>setFilter(e.target.value)}/></label>
          <label>{t("网络","Network")}<select value={network} onChange={e=>navigate({network:e.target.value,q:filter.trim()})}><option value="">{t("全部网络","All networks")}</option>
            {network&&!config?.networks.some(n=>n.id===network)&&<option>{network}</option>}{config?.networks.map(n=><option value={n.id} key={n.id}>{n.name||n.id}</option>)}</select></label>
          <button className="button secondary">{t("查询","Search")}</button></form>
        {loading && <p role="status">{t("正在读取记录…","Loading observations…")}</p>}
        {listError && <p className="dhcp-error" role="alert">{listError}</p>}
        {listing && (!listing.observations.length ? <div className="dhcp-empty"><h4>{(term||network)?t("没有匹配的终端","No matching endpoints"):t("尚未收到 DHCP 请求","No DHCP requests observed yet")}</h4>
        <p>{(term||network)?t("可调整网络筛选条件或搜索词。","Try adjusting the network or search term."):t("已启用的节点收到客户端请求后，这里会显示来源和识别依据。","Observations appear here after an enabled node receives a client request.")}</p></div>
        : <div className="dhcp-table"><table><thead><tr>{[t("主机名 / MAC","Hostname / MAC"),t("识别结果","Fingerprint"),t("客户端 IPv4","Client IPv4"),t("网络","Network"),t("最近发现","Last seen")].map(x=><th key={x}>{x}</th>)}</tr></thead>
          <tbody>{listing.observations.map(o=><tr key={[o.network,o.generation,o.mac,o.vlan].join("/")}><td><button className="link-button" onClick={()=>setSelected(o)}>{o.hostname||o.mac}</button><small>{o.hostname ? o.mac : o.ip||"—"}</small></td>
          <td>{dhcpPlatform(o) ? <DHCPPlatformIcon platform={dhcpPlatform(o)} english={english}/> : <>{inferred(o.os_family)}<small>{confidence(o.confidence)} · {t("设备类型","Device type")} · {inferred(o.device_type)}</small></>}</td>
          <td>{o.assigned_ip || o.ip || o.last_accounting_ip || "—"}
            {o.assigned_ip ? <small>{t("有效租约","Active lease")}</small> : o.ip ? <small>{t("请求中观测","Observed in request")}</small>
              : o.last_accounting_ip && <small>{t("上次计费","Last accounting")}{o.last_accounting_at && " · "+time(o.last_accounting_at,english)}</small>}</td>
          <td>{label(o.network)}<small>{o.relay ? t("中继 ","Relay ")+o.relay : source(o.source)} · {vlanLabel(o.vlan, !!o.relay || o.source==="relay")}</small></td><td>{time(o.observed_at,english)}</td></tr>)}</tbody></table></div>)}
        {listing && (offset>0||listing.total>pageSize) && <div className="dhcp-paging"><button className="button secondary" disabled={!offset} onClick={()=>setOffset(v=>Math.max(0,v-pageSize))}>{t("上一页","Previous")}</button>
        <span>{Math.floor(offset/pageSize)+1} / {Math.max(1,Math.ceil(listing.total/pageSize))}</span><button className="button secondary" disabled={offset+pageSize>=listing.total} onClick={()=>setOffset(v=>v+pageSize)}>{t("下一页","Next")}</button></div>}
      </section>}
    {edit && <DHCPNetworkEditor area={area} english={english} site={site} nodes={nodes} networks={edit.base.networks} retirements={config?.retirements} initial={edit.initial} close={()=>setEdit(undefined)} save={async n=>{
      await update(edit.base,edit.initial?edit.base.networks.map(v=>v.id===edit.initial?.id?n:v):[...edit.base.networks,n]);
      if (service) navigate({network:n.id});
    }}/>}
    {selected && <SSODialog title={selected.hostname||selected.mac} close={()=>setSelected(undefined)}><div className="modal-body"><dl className="dhcp-details">{[
      ["MAC",selected.mac],[t("已分配 IPv4","Assigned IPv4"),selected.assigned_ip],[t("租约到期","Lease expires"),selected.lease_expires_at && time(selected.lease_expires_at,english)],[t("请求中观测的 IPv4","IPv4 observed in request"),selected.ip],
      ...(selected.last_accounting_ip ? [[t("上次计费 IPv4","Last accounting IPv4"),selected.last_accounting_ip],[t("上次计费时间","Last accounting time"),selected.last_accounting_at && time(selected.last_accounting_at,english)]] : []),
      [t("网络","Network"),label(selected.network)],[t("节点","Node"),selected.node],[t("来源","Source"),source(selected.source)],
      ["VLAN",vlanLabel(selected.vlan, !!selected.relay || selected.source==="relay")],[t("平台系列","Platform family"),dhcpPlatform(selected)],[t("中继地址","Relay address"),selected.relay],[t("设备类型","Device type"),inferred(selected.device_type)],
      [t("操作系统","Operating system"),inferred(selected.os_family)],[t("置信度","Confidence"),confidence(selected.confidence)],[t("识别依据","Evidence"),selected.evidence],[t("指纹采样时间","Fingerprint sampled"),selected.fingerprint_at && time(selected.fingerprint_at,english)],
      [t("主机名","Hostname"),selected.hostname],["DHCP Option 60",selected.vendor_class],["DHCP Option 55",selected.parameter_list?.join(", ")],
      [t("首次发现","First seen"),time(selected.first_seen,english)],[t("最近发现","Last seen"),time(selected.observed_at,english)]
    ].map(([k,v])=><div key={k}><dt>{k}</dt><dd>{k===t("平台系列","Platform family") && v ? <DHCPPlatformIcon platform={v} english={english}/> : v||"—"}</dd></div>)}</dl></div>
      <footer className="modal-footer"><a className="button secondary" href={"#/endpoint-details?"+new URLSearchParams({site,mac:selected.mac})}>{t("终端详情","Endpoint details")}</a>
        <a className="button secondary" href={"#/authentication-log?"+new URLSearchParams({source:"local",site,protocol:"radius",endpoint_mac:selected.mac})}>{t("查看此 MAC 的 RADIUS 认证记录","RADIUS authentication for this MAC")}</a>
        <a className="button secondary" href={"#/endpoints?"+new URLSearchParams({q:selected.mac})}>{t("查看终端台账","View endpoint inventory")}</a>
      <button className="button primary" onClick={()=>setSelected(undefined)}>{t("关闭","Close")}</button></footer></SSODialog>}
  </>;
}
