import {useEffect, useRef, useState, type ReactNode} from "react";
import {Icon} from "./Icon";
import {describeTask} from "./taskCatalog";

type Site = {name:string; description?:string; global?:boolean};
const sections = [
  {title:["登录与身份","Sign-in and identity"], icon:"key", pages:[
    ["admin-access","管理台登录","Console sign-in"],["sso","员工单点登录","Employee SSO"],["enrollment-settings","验证器与邮件","Authenticator and email"]]},
  {title:["网络接入","Network access"], icon:"server", pages:[
    ["radius-settings","RADIUS 认证","RADIUS authentication"],["tacacs-settings","TACACS+ 设备管理","TACACS+ administration"],["portal","门户管理","Portal management"]]},
  {title:["系统维护","System maintenance"], icon:"settings", pages:[
    ["deployment","站点与节点","Sites and nodes"],["deployment-planner","站点检查","Site checks"],["pki","服务证书","Service certificates"],["backup","配置备份","Configuration backups"],["logging","日志转发","Log forwarding"]]},
];

export function GuestIngressLink({english}: {english:boolean}) {
  const tr=(zh:string,en:string)=>english?en:zh;
  return <a href="#/general-settings?view=guest-ingress" className="settings-domain-link"><Icon name="server" size={20}/><span><strong>{tr("共享访客入口","Shared guest origin")}</strong><small>{tr("用于网关、设备外置页和未设置独立域名的门户","Default for gateways, external pages and portals without their own domain")}</small></span><Icon name="chevron" size={16}/></a>;
}

export function GeneralSettings({api,english,canWrite,siteChanged,advanced}:{api:{
  get:(path:string)=>Promise<{sites:Site[]}>;
  post:(path:string,data:unknown)=>Promise<Site>;
};english:boolean;canWrite:boolean;siteChanged:(name:string)=>void;advanced:ReactNode}) {
  const tr=(zh:string,en:string)=>english?en:zh;
  const [site,setSite]=useState<Site|null>(null),[draft,setDraft]=useState("");
  const [ready,setReady]=useState(false),[editing,setEditing]=useState(false),[busy,setBusy]=useState(false);
  const [error,setError]=useState(""),[saved,setSaved]=useState(false),[attempt,setAttempt]=useState(0);
  const input=useRef<HTMLInputElement>(null);
  const editButton=useRef<HTMLButtonElement>(null);
  useEffect(()=>{
    let active=true;
    setError("");setReady(false);
    api.get("/v1/sites").then(({sites})=>{if(active)setSite(sites.find(s=>s.global)??null);})
      .catch(e=>{if(active)setError(String(e.message||e));})
      .finally(()=>{if(active)setReady(true);});
    return ()=>{active=false};
  },[api,attempt]);
  useEffect(()=>{if(editing)input.current?.focus();},[editing]);
  function finish() {
    setEditing(false);
    requestAnimationFrame(()=>editButton.current?.focus());
  }
  async function rename() {
    if(!site || busy || !draft.trim())return;
    setBusy(true);setError("");
    try{
      const updated=await api.post("/v1/sites",{name:site.name,description:draft.trim()});
      setSite(updated);siteChanged(updated.description||updated.name);setSaved(true);finish();
    }catch(e){setError(e instanceof Error?e.message:String(e));}finally{setBusy(false);}
  }
  return <div className="settings-home">
    <header className="page-header"><div><h1>{tr("通用设置","General settings")}</h1></div></header>
    <section className="settings-site" aria-label={tr("全局站点","Global site")}>
      <div className="settings-site-symbol"><Icon name="server" size={28}/></div>
      <div className="settings-site-info"><span>{tr("全局站点","Global site")}</span>
        {editing ? <form onSubmit={e=>{e.preventDefault();void rename();}}>
          <label>{tr("站点显示名称","Site display name")}<input ref={input} value={draft} required maxLength={80} onChange={e=>setDraft(e.target.value)} disabled={busy}/></label>
          <div><button type="submit" className="button primary" disabled={busy||!draft.trim()}>{busy?tr("保存中…","Saving…"):tr("保存名称","Save name")}</button>
          <button className="button secondary" type="button" disabled={busy} onClick={()=>{setError("");finish();}}>{tr("取消","Cancel")}</button></div>
        </form> : <><h2>{site ? site.description||site.name : ready ? tr("未指定全局站点","No global site assigned") : tr("正在读取…","Loading…")}</h2>
          {site && <small>{tr("站点标识","Site ID")} · {site.name}</small>}</>}
        {saved&&!editing&&<small role="status">{tr("站点名称已保存","Site name saved")}</small>}
        {error&&<p role="alert">{error} {!site&&<button className="link-button" onClick={()=>setAttempt(n=>n+1)}>{tr("重试","Retry")}</button>}</p>}
      </div>
      {!editing && canWrite && site && <button ref={editButton} className="button secondary" type="button" onClick={()=>{setDraft(site.description||site.name);setSaved(false);setEditing(true);}}>{tr("修改名称","Rename site")}</button>}
      {!editing && !site && ready && !error && <a href="#/deployment">{tr("查看站点","View sites")}</a>}
    </section>
    <GuestIngressLink english={english}/>
    <div className="settings-sections">{sections.map(s=><section className="settings-category" key={s.icon}><h2><Icon name={s.icon} size={20}/>{s.title[english?1:0]}</h2>
      <ul>{s.pages.map(([id,zh,en])=><li key={id}><a href={"#/"+id}>
        <span><strong>{tr(zh,en)}</strong><small>{describeTask(id,english)}</small></span><Icon name="chevron" size={16}/></a></li>)}</ul>
    </section>)}</div>
    <details className="settings-custom"><summary>{tr("自定义配置项","Custom configuration fields")}</summary>{advanced}</details>
  </div>;
}
