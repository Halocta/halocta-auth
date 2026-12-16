import { useEffect, useRef, useState } from "react";
import { byteLength, integerInRange, isUnicastIPv4 } from "../validation";
import { useFieldValidation } from "./FormValidation";
import "./accounting-targets.css";

type Target = {id?:string; name:string; kind:string; address:string; port:number; groups?:string[]; enabled:boolean};
export type ForwardStatus = {sent:number; pending:number; skipped:number; last_ack?:number; last_skip?:string; error?:string};
type Node = {id:string; name?:string; services?:string[]; status?:{service_status?:Record<string,{accounting_forward?:Record<string,ForwardStatus>}>}};
type Api = {get<T>(url:string):Promise<T>; post(url:string,body:unknown):Promise<unknown>; put(url:string,body:unknown):Promise<unknown>; delete(url:string):Promise<unknown>};
const fresh = ():Target => ({name:"",kind:"fortigate",address:"",port:1813,enabled:true});
const vendors:Record<string,string> = {fortigate:"FortiGate RSSO",sophos:"Sophos Firewall",radius:"RADIUS Accounting"};
const reasons:Record<string,[string,string]> = {
  "missing-ip":["缺少终端 IPv4 地址","Missing endpoint IPv4"],"missing-user":["缺少用户名","Missing username"],
  "missing-class":["缺少 Class","Missing Class"],"missing-station":["缺少 Calling-Station-Id","Missing Calling-Station-Id"],
  "group-filtered":["组未匹配","Group did not match"],"invalid-session":["会话字段无效","Invalid session"],
  "identity-conflict":["同一会话用户名冲突","Conflicting usernames"],superseded:["较旧的会话事件","Superseded session event"],expired:["事件已过期","Expired event"]
};
export function AccountingTargets({site,api,nodes,english,close}:{site:string;api:Api;nodes:Node[];english:boolean;close:()=>void}) {
  const t = (zh:string,en:string)=>english?en:zh;
  const base = "/v1/sites/"+encodeURIComponent(site)+"/accounting-targets";
  const dialog = useRef<HTMLDialogElement>(null);
  const [targets,setTargets] = useState<Target[]|null>(null);
  const [draft,setDraft] = useState<Target|null>(null);
  const [secret,setSecret] = useState("");
  const [groups,setGroups] = useState("");
  const [error,setError] = useState("");
  const [busy,setBusy] = useState(false);
  const name = draft?.name.trim() || "";
  const address = draft?.address.trim() || "";
  const previous = targets?.find(row => row.id && row.id === draft?.id);
  const differentTargets = targets?.filter(row => row.id !== draft?.id) || [];
  const needsSecret = !previous || address !== previous.address || draft?.port !== previous.port;
  const classGroups = groups.split(/[,，\n]/).map(group => group.trim()).filter(Boolean);
  const validation = useFieldValidation(() => draft ? {
    name: !name || byteLength(name) > 80 ? t("目标名称须为 1 至 80 字节。", "Enter a destination name of 1 to 80 bytes.")
      : differentTargets.some(row => row.name === name) && t("本站已使用此名称。", "This destination name already exists at this site."),
    address: !isUnicastIPv4(address) && t("请输入有效的单播 IPv4 地址。", "Enter a valid unicast IPv4 address."),
    port: !integerInRange(draft.port, 1, 65535) ? t("请输入 1 至 65535 的整数端口。", "Enter a whole-number port from 1 to 65535.")
      : differentTargets.some(row => row.address === address && row.port === draft.port) && t("本站已有相同地址和端口的目标。", "This address and port already exist at this site."),
    secret: needsSecret && !secret ? t("新建目标或变更地址、端口时，请输入共享密钥。", "Enter a shared secret for a new destination or when changing its address or port.")
      : (byteLength(secret) > 253 || secret.includes("\0")) && t("共享密钥最多 253 字节，且不能包含空字符。", "Enter up to 253 bytes without a null character."),
    groups: draft.kind === "fortigate" && !classGroups.length ? t("FortiGate 至少需要一个 Class 组名。", "FortiGate needs at least one Class group.")
      : (classGroups.length > 64 || classGroups.some(group => byteLength(group) > 253 || /[\r\0]/.test(group))) &&
        t("最多可填写 64 个 Class 组，每个组名最多 253 字节。", "Enter up to 64 Class groups of up to 253 bytes each."),
  } : {});
  useEffect(()=>{ dialog.current?.showModal(); },[]);
  useEffect(()=>{ let active=true;api.get<Target[]>(base).then(rows=>{if(active)setTargets(rows)}).catch(e=>{if(active)setError(String(e.message||e))});return ()=>{active=false}; },[api,base]);
  function edit(row:Target) {validation.reset();setDraft({...row});setGroups(row.groups?.join(", ")||"");setSecret("");setError("");}
  async function apply(row:Target,remove=false) {
    if (busy || (remove && !window.confirm(t("删除转发目标 ","Delete forwarding target ")+row.name+"?"))) return;
    setBusy(true); setError("");
    try {
      const path = row.id ? base+"/"+row.id : base;
      const body={...row,name,address,groups:classGroups,secret};
      if(remove) await api.delete(path);
      else if(row.id) await api.put(path,body);
      else await api.post(path,body);
      setSecret("");setDraft(null);
      setTargets(await api.get<Target[]>(base));
    } catch(e) {setError(e instanceof Error?e.message:String(e));}
    finally {setBusy(false);}
  }
  return <dialog className="forward-dialog" ref={dialog} aria-labelledby="forward-title" onCancel={e=>{e.preventDefault(); if(!busy) close()}}>
    <header><div><small>{site}</small><h2 id="forward-title">{t("计费转发","Accounting forwarding")}</h2></div><button type="button" className="icon-button" aria-label={t("关闭","Close")} disabled={busy} onClick={close}>×</button></header>
    {error && <p role="alert" className="form-error">{error}</p>}
    {draft ? <form noValidate onSubmit={e=>{e.preventDefault();if(!busy && validation.check(e.currentTarget))void apply(draft)}}>
      <h3>{draft.id?t("编辑目标","Edit destination"):t("添加目标","Add destination")}</h3>
      <div className="forward-fields">
        <label>{t("目标名称","Name")}<input {...validation.field("name")} autoFocus required value={draft.name} onChange={e=>setDraft({...draft,name:e.target.value})}/>{validation.error("name")}</label>
        <label>{t("接收端类型","Receiver type")}<select value={draft.kind} onChange={e=>setDraft({...draft,kind:e.target.value})}>{Object.entries(vendors).map(([v,name])=><option value={v} key={v}>{name}</option>)}</select></label>
        <label>{t("接收端 IPv4","Receiver IPv4")}<input {...validation.field("address")} required placeholder="192.0.2.254" value={draft.address} onChange={e=>setDraft({...draft,address:e.target.value})}/>{validation.error("address")}</label>
        <label>{t("UDP 端口","UDP port")}<input {...validation.field("port")} type="number" required min={1} max={65535} value={draft.port || ""} onChange={e=>setDraft({...draft,port:Number(e.target.value)})}/>{validation.error("port")}</label>
        <label>{t("共享密钥","Shared secret")}<input {...validation.field("secret")} type="password" autoComplete="new-password" required={needsSecret} placeholder={!needsSecret?t("保留当前密钥","Keep current secret"):""} value={secret} onChange={e=>setSecret(e.target.value)}/>{validation.error("secret")}</label>
        <label>{t("匹配的 Class 组","Match Class groups")}<input {...validation.field("groups")} required={draft.kind==="fortigate"} placeholder={draft.kind==="fortigate"?"VPN-Staff, Employees":t("留空匹配所有组","Leave empty to match all groups")} value={groups} onChange={e=>setGroups(e.target.value)}/>{validation.error("groups")}</label>
      </div>
      <p>{draft.kind==="fortigate"?t("在接收 VDOM 启用 RSSO 和计费响应，将 Class 值映射到防火墙用户组。","Enable RSSO and accounting responses on the receiving VDOM and map Class values to firewall groups."):t("在接收端登记发送节点的源 IP 和共享密钥，并启用 RADIUS 计费。","Register the sending node IP and shared secret on the receiver and enable RADIUS accounting.")}</p>
      <label className="form-choice"><input type="checkbox" checked={draft.enabled} onChange={e=>setDraft({...draft,enabled:e.target.checked})}/> {t("启用转发","Enable forwarding")}</label>
      <footer><button className="button secondary" type="button" disabled={busy} onClick={()=>{setDraft(null);setSecret("");setError("")}}>{t("取消","Cancel")}</button><button className="button primary" disabled={busy}>{t("保存目标","Save destination")}</button></footer>
    </form> : <>
      <div className="forward-toolbar"><span>{t("接收端","Destinations")} {targets?.length??""}</span><button className="button secondary compact" disabled={busy||!targets} onClick={()=>edit(fresh())}>{t("添加目标","Add destination")}</button></div>
      {targets===null ? <p>{t("正在读取…","Loading…")}</p>:!targets.length && <p>{t("此站点尚未配置接收端。添加防火墙后，节点可将终端的登录和下线事件发送给它。","Add a firewall to receive endpoint sign-in and sign-out events from this site.")}</p>}
      {targets?.map(row=><article key={row.id}>
        <div className="forward-toolbar"><strong>{row.name}</strong><span>{row.enabled?t("已启用","Enabled"):t("已停用","Disabled")}</span></div>
        <p>{vendors[row.kind]} · {row.address}:{row.port}{row.groups?.length?" · Class "+row.groups.join(", "):""}</p>
        {row.enabled && nodes.filter(n=>n.services?.includes("radius")).map(n=>{
          const status=Object.values(n.status?.service_status||{}).find(s=>s.accounting_forward?.[row.id!])?.accounting_forward?.[row.id!];
          const reason=status?.last_skip && reasons[status.last_skip];
          return <div className="forward-health" key={n.id}><b>{n.name||n.id}</b> · {status?<>{t("已确认","Acknowledged")} {status.sent} · {t("待发送","Pending")} {status.pending} · {t("跳过","Skipped")} {status.skipped}{reason && " · "+t(...reason)}{status.last_ack && " · "+new Date(status.last_ack*1000).toLocaleString()}{status.error && <p role="status">{status.error}</p>}</>:t("尚无节点上报","No node report yet")}</div>
        })}
        <footer><button className="button secondary compact" disabled={busy} onClick={()=>edit(row)}>{t("编辑","Edit")}</button><button className="button secondary compact" disabled={busy} onClick={()=>void apply(row,true)}>{t("删除","Delete")}</button></footer>
      </article>)}
    </>}
  </dialog>
}
