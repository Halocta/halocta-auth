import { Fragment, useEffect, useRef, useState, type ReactNode } from "react";
import { ApartmentOutlined, ClusterOutlined, DownOutlined, EllipsisOutlined, RightOutlined, SearchOutlined } from "@ant-design/icons";
import { SSODialog } from "./SSODialog";
import "./node-inventory.css";

export type LoginRole = {
  target: string; enabled: boolean; node_disabled: boolean; last_seen: string | null;
  key_matches: boolean; db_role?: string; site?:string; host?:string;
};
export type InventoryNode = {
  key: string; name: string; id: string; aliases?:string[]; location: string; site?: string; services: string[];
  state: string; tone: string; disabled?: boolean; lastContact?: string | null; issue?: string;
};
export function loginState(role: LoginRole, en: boolean) {
  if (role.node_disabled) return en ? "Node revoked" : "节点已撤销";
  if (!role.enabled) return en ? "Disabled" : "已停用";
  if (!role.last_seen) return en ? "Awaiting connection" : "等待节点连接";
  if (Date.now() - Date.parse(role.last_seen) > 60000) return en ? "Offline" : "离线";
  return role.key_matches ? (en ? "Online" : "在线") : (en ? "Signing identity mismatch" : "签名身份不匹配");
}

export function SiteActions({name,en,add,addRedundant,assignManagement,edit,forward,remove}:{
  name:string; en:boolean; add:()=>void; addRedundant?:()=>void; assignManagement?:()=>void; edit:()=>void; forward:()=>void; remove?:()=>void;
}) {
  const [open,setOpen] = useState(false);
  const wrap = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(()=>{
    if (!open) return;
    const dismiss = (e:PointerEvent|FocusEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    const escape = (e:KeyboardEvent) => {
      if (e.key==="Escape") {setOpen(false);trigger.current?.focus();}
    };
    document.addEventListener("pointerdown",dismiss);
    document.addEventListener("focusin",dismiss);
    document.addEventListener("keydown",escape);
    return ()=>{
      document.removeEventListener("pointerdown",dismiss);
      document.removeEventListener("focusin",dismiss);
      document.removeEventListener("keydown",escape);
    };
  },[open]);
  function run(action:()=>void) {
    setOpen(false);
    trigger.current?.focus();
    action();
  }
  return <div className="fleet-site-actions">
    <button type="button" className="fleet-add" aria-label={en?"Add node to site":"在此站点添加节点"} onClick={add}><span aria-hidden="true">＋</span>{en?"Add node":"添加节点"}</button>
    <button type="button" className="fleet-add fleet-settings" onClick={edit}>{en?"Site settings":"站点设置"}</button>
    <div className="fleet-options" ref={wrap}>
      <button type="button" className="fleet-more" ref={trigger} aria-expanded={open} aria-label={(en?"More actions for ":"站点操作 ")+name} onClick={()=>setOpen(!open)}><EllipsisOutlined/></button>
      {open&&<div className="fleet-popover">
        {addRedundant&&<button type="button" onClick={()=>run(addRedundant)}>{en?"Add HA node":"添加高可用节点"}</button>}
        {assignManagement && <button type="button" onClick={()=>run(assignManagement)}>{en?"Assign management node":"关联管理节点"}</button>}
        <button type="button" onClick={()=>run(forward)}>{en?"Accounting forwarding":"计费转发"}</button>
        {remove&&<button type="button" className="fleet-delete" onClick={()=>run(remove)}>{en?"Delete site":"删除站点"}</button>}
      </div>}
    </div>
  </div>;
}

type Site = {name:string; description?:string; global?:boolean};
export function ManagementSiteDialog({sites,current,initial,en,save,close}:{
  sites:Site[]; current:string; initial:string; en:boolean; save:(site:string)=>Promise<void>; close:()=>void;
}) {
  const [selection,setSelection] = useState(initial);
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  const unassigned = en?"Unassigned":"未分配";
  const valid = !selection || sites.some(site=>site.name===selection);
  async function submit(event:React.FormEvent) {
    event.preventDefault();
    if (busy || !valid || selection===current) return;
    setBusy(true);
    setError("");
    try { await save(selection); }
    catch (err) { setError(err instanceof Error ? err.message : String(err)); }
    finally { setBusy(false); }
  }
  return <SSODialog title={en?"Set management node site":"设置管理节点所属站点"} close={close} busy={busy}>
    <form onSubmit={submit}>
      <div className="modal-body fleet-editor">
        <p>{en?"Current site":"当前站点"} · <strong>{current||unassigned}</strong></p>
        <label>{en?"Assign to site":"归属站点"}<select value={selection} disabled={busy} onChange={e=>setSelection(e.target.value)}>
          <option value="">{unassigned}</option>
          {sites.map(site=><option key={site.name} value={site.name}>{site.name}</option>)}
        </select></label>
        {!sites.length&&<p>{en?"Create a site in Node management to assign this node.":"请先在节点管理中新建站点，再关联管理节点。"}</p>}
        {error&&<div role="alert">{error}</div>}
      </div>
      <footer className="modal-footer"><button type="button" className="button secondary" disabled={busy} onClick={close}>{en?"Cancel":"取消"}</button>
        <button className="button primary" type="submit" disabled={busy||!valid||selection===current}>{busy?(en?"Saving…":"保存中…"):(en?"Save":"保存")}</button></footer>
    </form>
  </SSODialog>;
}

type Props = {
  nodes:InventoryNode[]; roles:LoginRole[]; sites:Site[]; siteActions:(site:string)=>ReactNode;
  canManage:boolean; available:boolean; english:boolean; ago:(stamp:string)=>string;
  renderDetails:(node:InventoryNode)=>ReactNode;
};
export function NodeInventory({nodes,roles,sites,siteActions,canManage,available,english:en,ago,renderDetails}:Props) {
  const query = new URLSearchParams(location.hash.split("?")[1]);
  const filter = query.get("function") || "";
  const siteFilter = query.get("site") || "";
  const attention = query.get("status")==="attention";
  const requested = query.get("node") ? "site/"+query.get("node") : query.get("target");
  const targetKey = nodes.find(n=>requested&&n.aliases?.includes(requested))?.key || requested;
  const [search,setSearch] = useState("");
  const [collapsed,setCollapsed] = useState<string[]>([]);
  const term = search.trim().toLocaleLowerCase();
  const labels:Record<string,string> = {
    management:en?"Platform management":"平台管理", radius:en?"Network access (RADIUS)":"网络接入（RADIUS）",
    tacacs:en?"Device administration (TACACS+)":"设备管理（TACACS+）", sso:en?"Single sign-on":"单点登录",
  };
  const headings = en ? ["Node","Functions","Node status","Last contact","Details"] : ["节点名称","承担功能","节点状态","最近联系","详情"];
  const byTarget = new Map(roles.map(r=>[r.target,r]));
  const groups = new Map<string, {site:Site; members:InventoryNode[]}>();
  for (const site of sites) groups.set(site.name,{site,members:[]});
  for (const node of nodes) {
    const key = node.site || "";
    if (!groups.has(key)) groups.set(key,{site:{name:key},members:[]});
    groups.get(key)!.members.push(node);
  }
  function navigate(next:URLSearchParams) {
    const qs = next.toString();
    const hash = "#/deployment" + (qs?"?"+qs:"");
    if (hash===location.hash) return;
    history.pushState(null,"",hash);
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  }
  function changeFilter(field:string,value:string) {
    const next = new URLSearchParams(query);
    next.delete("node");next.delete("target");
    if (value) next.set(field,value); else next.delete(field);
    navigate(next);
  }
  function toggle(node:InventoryNode) {
    const next = new URLSearchParams(query);
    next.delete("node");next.delete("target");
    if (targetKey!==node.key) {
      if (node.key.startsWith("site/")) next.set("node",node.id); else next.set("target",node.key);
    }
    navigate(next);
  }
  function reset() {setSearch("");navigate(new URLSearchParams());}
  const hasFilters = Boolean(term || filter || siteFilter || attention);
  function issueFor(n:InventoryNode) {
    const role = byTarget.get(n.key);
    if (n.issue) return n.issue;
    if (available && role?.enabled && !role.node_disabled && role.last_seen &&
        (!role.key_matches || Date.now()-Date.parse(role.last_seen)>60000)) {
      return (en?"Single sign-on · ":"单点登录 · ")+loginState(role,en);
    }
    return "";
  }
  const sections = [...groups.values()].filter(({site})=>!siteFilter||site.name===siteFilter).map(({site,members})=>{
    const visible=members.filter(n=>(!filter||n.services.includes(filter)) && (!attention||issueFor(n)) &&
      (!term||[n.name,n.id,n.site,...n.aliases||[]].some(value=>value?.toLocaleLowerCase().includes(term))));
    return {site,visible,total:members.length};
  }).filter(s=>s.visible.length || (s.site.name && (siteFilter || (!term&&!filter&&!attention) || (!filter&&!attention&&s.site.name.toLocaleLowerCase().includes(term)))));
  const visibleCount = sections.reduce((count,s)=>count+s.visible.length,0);
  const targetNode = nodes.find(n=>n.key===targetKey);
  const targetExists = Boolean(targetNode);
  useEffect(()=>{
    if(targetKey && targetNode) setSearch(previous=>{
      const text=previous.trim().toLocaleLowerCase();
      return [targetNode.name,targetNode.id,targetNode.site,...targetNode.aliases||[]].some(v=>v?.toLocaleLowerCase().includes(text))?previous:"";
    });
  },[targetKey,targetExists]);
  useEffect(()=>{
    if (targetKey && targetExists) {
      const row=document.getElementById("fleet-row-"+targetKey);
      if (row&&!row.contains(document.activeElement)) row.focus({preventScroll:true});
      if(row && (row.getBoundingClientRect().top<0 || row.getBoundingClientRect().bottom>window.innerHeight)) row.scrollIntoView({block:"center"});
    }
  },[targetKey,targetExists]);
  const lastTime = (stamp:string)=>new Date(stamp).toLocaleString(en?"en-GB":"zh-CN",{hour12:false});
  return <div className="fleet">
    <div className="fleet-toolbar">
      <label className="fleet-search"><SearchOutlined aria-hidden="true"/><input type="search" aria-label={en?"Search nodes":"搜索节点"} placeholder={en?"Search node name, ID or site":"搜索节点名称、ID 或站点"} value={search} onChange={e=>setSearch(e.target.value)}/></label>
      <label className="fleet-select"><span id="fleet-site-label">{en?"Site":"所属站点"}</span><select aria-labelledby="fleet-site-label" value={siteFilter} onChange={e=>changeFilter("site",e.target.value)}>
        <option value="">{en?"All sites":"全部站点"}</option>
        {[...groups.keys()].filter(Boolean).map(name=><option key={name} value={name}>{name}</option>)}
      </select></label>
      <label className="fleet-select"><span id="fleet-function-label">{en?"Function":"按功能筛选"}</span><select aria-labelledby="fleet-function-label" value={filter} onChange={e=>changeFilter("function",e.target.value)}>
        <option value="">{en?"All functions":"全部功能"}</option>
        {Object.entries(labels).filter(([k])=>k!=="sso"||canManage||roles.length>0||filter===k).map(([k,v])=><option key={k} value={k}>{v}</option>)}
      </select></label>
      <label className="fleet-attention"><input type="checkbox" checked={attention} onChange={e=>changeFilter("status",e.target.checked?"attention":"")}/>{en?"Issues only":"仅看异常"}</label>
    </div>
    {hasFilters&&<div className="fleet-result"><span role="status">{en?visibleCount+" matching nodes":"匹配 "+visibleCount+" 个节点"}</span><button className="link-button" onClick={reset}>{en?"Clear filters":"清除筛选"}</button></div>}
    {sections.map(({site,visible,total})=>{
      const title=site.name || (en?"Nodes outside sites":"非站点部署");
      const folded=collapsed.includes(site.name) && !visible.some(n=>n.key===targetKey);
      const listId="fleet-members-"+encodeURIComponent(site.name || "-");
      return <section key={site.name} className="fleet-site" aria-label={title}>
        <header className="fleet-site-head">
          <div className="fleet-site-identity"><span className="fleet-site-symbol" aria-hidden="true">{site.name?<ApartmentOutlined/>:<ClusterOutlined/>}</span><div>
            <h2><button className="business-disclosure" aria-expanded={!folded} aria-controls={listId}
              onClick={()=>{if(!folded && targetKey && visible.some(n=>n.key===targetKey)){const next=new URLSearchParams(query);next.delete("node");next.delete("target");navigate(next);}
                setCollapsed(current=>folded?current.filter(k=>k!==site.name):[...new Set([...current,site.name])]);}}>
              {folded?<RightOutlined aria-hidden="true"/>:<DownOutlined aria-hidden="true"/>}{title}</button></h2>{(site.global||site.description)&&<p>{[site.global?(en?"Global site":"全局站点"):"",site.description].filter(Boolean).join(" · ")}</p>}
          </div><span className="fleet-count">{visible.length===total?total:visible.length+" / "+total}{en?" nodes":" 个节点"}</span></div>
          {site.name&&<div className="fleet-site-tools">
            <a className="fleet-add" href={"#/dhcp-service?"+new URLSearchParams({site:site.name})}>{en?"DHCP service":"DHCP 服务"}</a>
            {siteActions(site.name)}
          </div>}
        </header>
        <div id={listId} hidden={folded}>{visible.length>0?<table className="fleet-table" aria-label={title}><thead><tr>{headings.map(h=><th scope="col" key={h}>{h}</th>)}</tr></thead><tbody>
        {visible.map(n=>{
          const role = byTarget.get(n.key);
          const open = targetKey===n.key;
          const issue = issueFor(n);
          const detailId="fleet-detail-"+n.key;
          const metadata=[n.name!==n.id?n.id:"",!n.site?n.location:""].filter(Boolean).join(" · ");
          return <Fragment key={n.key}><tr id={"fleet-row-"+n.key} className={"fleet-record"+(open?" expanded":"")} tabIndex={-1}>
            <th scope="row"><strong>{n.name}</strong>{metadata&&<small>{metadata}</small>}</th>
            <td className="fleet-services" data-title={headings[1]}><div className="fleet-functions">{n.services.length?n.services.map(k=><span key={k}>{labels[k]||k}{k==="sso"&&role&&!role.enabled&&(en?" · Disabled":" · 已停用")}</span>):"—"}</div></td>
            <td className="fleet-state"><span className={"status-badge "+n.tone}>{n.state}</span>{issue&&issue!==n.state&&<small className="fleet-issue">{issue}</small>}</td>
            <td className="fleet-contact" data-title={headings[3]}>{n.lastContact?<time dateTime={n.lastContact} title={lastTime(n.lastContact)}>{ago(n.lastContact)}</time>:"—"}</td>
            <td className="fleet-action"><button className="fleet-details-button" aria-expanded={open} aria-controls={open?detailId:undefined} onClick={()=>toggle(n)}>{open?(en?"Collapse":"收起"):(en?"Details":"查看详情")}{open?<DownOutlined aria-hidden="true"/>:<RightOutlined aria-hidden="true"/>}</button></td>
          </tr>{open&&<tr className="fleet-detail"><td colSpan={5} id={detailId}><div className="fleet-detail-body">
            {renderDetails(n)}
            {canManage&&available&&n.key!=="management"&&role?.db_role&&<section>
              <h3>{en?"SSO deployment account":"SSO 部署账号"}</h3><code>{role.db_role}</code>
              {role.enabled&&!role.last_seen&&<p>{en?"Configure the deployment account and signing credentials on the host to receive its first heartbeat.":"在主机配置部署账号和签名材料后，这里会显示首次心跳。"}</p>}
            </section>}
          </div></td></tr>}</Fragment>;
        })}</tbody></table>:<p className="fleet-empty">{total?(en?"No nodes here match your filters":"该站点没有符合筛选条件的节点"):(en?"No nodes in this site yet":"该站点还没有节点")}</p>}</div>
      </section>;
    })}
    {!sections.length&&<p className="fleet-empty">{en?"No matching nodes":"没有符合条件的节点"}</p>}
  </div>;
}
