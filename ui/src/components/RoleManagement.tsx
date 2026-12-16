import { useEffect, useMemo, useState } from "react";
import { childRoutes, workspaces } from "../navigation";
import { getLang, t } from "../consoleI18n";
import { useModalDialog } from "./useModalDialog";
import { Icon } from "./Icon";
import "./role-management.css";

type Role = {
  id:string; name:string; description?:string; permissions:string[];
  revision:number; assigned:number; builtin:boolean;
};
type Entry={page:string;actions:string[];scope:"global"|"site"|"portal"};
type RoleData={roles:Role[];catalog:Entry[]};
type Reader={get<T>(url:string):Promise<T>};
type API=Reader & {
  put(url:string,data:unknown):Promise<unknown>;
  post(url:string,data:unknown):Promise<unknown>;
  delete(url:string):Promise<unknown>;
};
const url="/v1/admin-roles";
const tr=(zh:string,en:string)=>getLang()==="en"?en:zh;
const pages=workspaces.flatMap(g=>g.pages.map(name=>({label:name,group:g.label,page:childRoutes[name]})));
const labels:Record<string,string>={view:"查看",create:"新建",edit:"编辑",delete:"删除",export:"导出",run:"执行",grants:"查看终端授权",revoke:"撤销终端授权",disconnect:"断开会话"};
const action=(value:string)=>tr(labels[value]||value,value.charAt(0).toUpperCase()+value.slice(1));
const scopes={site:["指定站点","Sites"],portal:["站点与门户","Sites and portals"],global:["实例共享","Instance-wide"]};
const roleLabels:Record<string,string[]>={admin:["管理员","Administrator"],super_admin:["系统管理员","Super administrator"],policy_admin:["策略管理员","Policy administrator"],operator:["运维员","Operator"],auditor:["审计员","Auditor"]};
export function roleLabel(id:string,name?:string){const pair=roleLabels[id];return pair?tr(pair[0],pair[1]):name||id}

export function useRoleCatalog(api:Reader,enabled=true){
  const [data,setData]=useState<RoleData>();
  const [error,setError]=useState("");
  const [version,reload]=useState(0);
  useEffect(()=>{
    if(!enabled)return;
    let active=true;
    setData(undefined);setError("");
    api.get<RoleData>(url).then(d=>{
      if(!Array.isArray(d.roles)||!Array.isArray(d.catalog))throw new Error(tr("没有获取到角色清单","Role catalog unavailable"));
      if(active)setData({...d,roles:d.roles.map(r=>({...r,permissions:r.permissions||[]}))});
    }).catch(e=>{if(active)setError(String(e.message||e))});
    return ()=>{active=false};
  },[api,enabled,version]);
  return {data,error,retry:()=>reload(n=>n+1)};
}

type Mode="new"|"copy"|"view"|"edit"|"delete";
type Target={role?:Role;mode:Mode};
type EditorProps={target:Target;api:API;data:RoleData;close:()=>void;saved:(text:string)=>void};
function RoleEditor({target,api,data,close,saved}:EditorProps){
  const dialog=useModalDialog();
  const {mode,role}=target;
  const editing=mode==="edit",readOnly=mode==="view",removing=mode==="delete";
  const titles={
    new:tr("新建角色","New role"),copy:tr("复制角色","Copy role"),
    edit:tr("编辑角色","Edit role"),view:tr("查看权限","View permissions"),delete:tr("删除角色","Delete role"),
  };
  const [name,setName]=useState(mode==="copy"?(role?.name||"")+tr(" 副本"," copy"):role?.name||"");
  const [description,setDescription]=useState(role?.description||"");
  const [error,setError]=useState(""),[busy,setBusy]=useState(false);
  const [query,setQuery]=useState(""),[group,setGroup]=useState(""),[only,setOnly]=useState(readOnly);
  const catalog=useMemo(()=>new Map(data.catalog.map(entry=>[entry.page,entry])),[data]);
  const [selected,setSelected]=useState(()=>{
    const keys=new Set<string>();
    for(const entry of data.catalog){
      const actions=entry.actions||[];
      for(const id of readOnly&&!actions.length?["view"]:actions){
        const key=entry.page+"."+id;
        if(role?.permissions.includes(key)||role?.permissions.includes("*"))keys.add(key);
      }
    }
    return keys;
  });
  const [dirty,setDirty]=useState(false);
  const [confirm,setConfirm]=useState(false);
  const rows=pages.filter(p=>{
    const actions=catalog.get(p.page)?.actions||[];
    return (!group||p.group===group)&&(!only||selected.has(p.page+".view"))&&
      [t(p.label),p.page,t(p.group),...actions.map(action)].join(" ").toLowerCase().includes(query.trim().toLowerCase());
  });
  const count=pages.filter(p=>selected.has(p.page+".view")).length;
  const dismiss=()=>{if(!busy&&(!dirty||window.confirm(tr("放弃本次编辑？","Discard unsaved changes?"))))close()};
  const update=(page:string,op:string,on:boolean)=>{
    const next=new Set(selected);
    const key=page+"."+op;
    if(on){
      next.add(key);
      if(key==="portal.revoke")next.add("portal.grants");
    }else{
      next.delete(key);
      if(op==="view")for(const k of next)if(k.startsWith(page+"."))next.delete(k);
      if(key==="portal.grants")next.delete("portal.revoke");
    }
    setSelected(next);setDirty(true);setConfirm(false);setError("");
  };
  const dependency=([["endpoints","endpoint-groups"],["shell-profiles","command-sets"]]).find(([from,to])=>
    (selected.has(from+".edit")||selected.has(from+".create"))&&!selected.has(to+".view"));
  const pageName=(page:string)=>t(pages.find(p=>p.page===page)?.label||page);
  async function submit(){
    if(busy||readOnly)return;
    setError("");
    if(!removing){
      if(!name.trim()||!count){setError(tr("请填写角色名称并选择至少一个页面。","Enter a role name and select at least one page."));return}
      if(dependency){setError(tr("请先补齐关联页面的查看权限。","Select required page access first."));return}
      if(data.roles.some(r=>(!editing||r.id!==role?.id)&&r.name.trim().toLowerCase()===name.trim().toLowerCase())){
        setError(tr("该角色名称已存在。","This role name is in use."));return;
      }
      if(editing&&role?.assigned&&!confirm){setConfirm(true);return}
    }
    setBusy(true);
    const path=url+"/"+encodeURIComponent(role?.id||"");
    const payload={name:name.trim(),description:description.trim(),permissions:[...selected].sort()};
    try{
      if(removing&&role)await api.delete(path+"?revision="+role.revision);
      else if(editing&&role)await api.put(path,{...payload,revision:role.revision});
      else await api.post(url,payload);
      saved(removing?tr("已删除角色","Role deleted"):tr("已保存角色","Role saved"));
    }catch(e){setError(e instanceof Error?e.message:String(e));setBusy(false);setConfirm(false)}
  }
  return <dialog ref={dialog} className={"modal role-editor"+(removing?" role-delete":"")} aria-labelledby="role-heading" onCancel={e=>{e.preventDefault();dismiss()}}>
    <div className="modal-header"><div><h2 id="role-heading">{titles[mode]}{readOnly&&role?" · "+roleLabel(role.id,role.name):""}</h2>
      {!removing&&<p>{readOnly?description||tr("已授予的页面及操作","Granted pages and actions"):tr("先选查看，再选允许的操作。站点和门户在分配角色时指定。","Select View before other actions. Set sites and portals when assigning the role.")}</p>}</div>
      <button type="button" className="icon-button" onClick={dismiss} disabled={busy} aria-label={t("Close")}><Icon name="close"/></button></div>
    {removing?<p className="role-delete-note">{tr("确认删除未分配的角色","Delete the unassigned role")}「{name}」？</p>:<>
      {!readOnly&&<div className="role-fields">
        <label>{tr("角色名称","Role name")}<input autoFocus disabled={busy} value={name} maxLength={64} onChange={e=>{setName(e.target.value);setDirty(true);setConfirm(false)}}/></label>
        <label>{tr("用途说明（可选）","Description (optional)")}<input disabled={busy} value={description} maxLength={256} onChange={e=>{setDescription(e.target.value);setDirty(true);setConfirm(false)}}/></label>
      </div>}
      <div className="role-controls">
        <input type="search" aria-label={tr("搜索页面或操作","Find a page or action")} placeholder={tr("搜索页面或操作","Find a page or action")} value={query} onChange={e=>setQuery(e.target.value)}/>
        <select aria-label={tr("工作区","Workspace")} value={group} onChange={e=>setGroup(e.target.value)}>
          <option value="">{tr("全部工作区","All workspaces")}</option>
          {workspaces.map(g=><option key={g.label} value={g.label}>{t(g.label)}</option>)}
        </select>
        <label><input type="checkbox" checked={only} onChange={e=>setOnly(e.target.checked)}/>{tr("仅看已选","Selected only")}</label>
        <b>{tr("已选","Selected")} {count} / {pages.length}</b>
      </div>
      {mode==="copy"&&role?.builtin&&<p className="role-help">{tr("仅复制允许委派的权限。管理身份及系统敏感操作始终保留。","Only delegable permissions are copied. Privileged system actions are excluded.")}</p>}
      <div className="role-scroll" tabIndex={0}>
        <table className="role-grid">
          <thead><tr><th>{tr("页面","Page")}</th><th>{tr("操作","Actions")}</th><th>{tr("数据范围","Scope")}</th></tr></thead>
          <tbody>{rows.map(({page,label,group})=>{
            const entry=catalog.get(page);
            const ops=entry?.actions||[],scope=entry&&scopes[entry.scope];
            return <tr key={page}>
              <th scope="row"><small>{t(group)}</small>{t(label)}</th>
              <td><div className="role-ops">{readOnly?(selected.has(page+".view")?
                ops.length?ops.filter(op=>selected.has(page+"."+op)).map(action).join(" · "):tr("内置角色权限","Built-in access"): "—"):
                !ops.length?<small>{tr("仅限内置角色","Reserved for built-in roles")}</small>:
                ops.map(op=><label key={op}><input type="checkbox" aria-label={t(label)+" "+action(op)}
                  disabled={busy||(op!=="view"&&!selected.has(page+".view"))} checked={selected.has(page+"."+op)}
                  onChange={e=>update(page,op,e.target.checked)}/>{action(op)}</label>)}</div></td>
              <td>{scope&&ops.length?tr(scope[0],scope[1]):"—"}</td></tr>
          })}</tbody>
        </table>
        {!rows.length&&<p role="status">{tr("没有符合条件的页面。","No matching pages.")}</p>}
      </div>
    </>}
    {dependency&&!readOnly&&!removing&&<p className="role-help">
      {pageName(dependency[0])}{tr("需要查看"," requires access to ")}{pageName(dependency[1])}。
      <button type="button" className="link-button" onClick={()=>update(dependency[1],"view",true)}>{tr("添加查看权限","Grant view access")}</button>
    </p>}
    {confirm&&<p className="role-help" role="alert">{tr("更改将立即影响以下数量的管理员，请确认","This change takes effect for the following number of administrators")}　{role?.assigned}</p>}
    {error&&<p className="role-error" role="alert">{error}</p>}
    <div className="modal-footer"><div>
      <button className="button secondary" disabled={busy} onClick={dismiss}>{t(readOnly?"Close":"Cancel")}</button>
      {!readOnly&&<button className={"button "+(removing?"danger":"primary")} disabled={busy} onClick={submit}>
        {busy?t("Saving…"):removing?tr("确认删除","Confirm deletion"):confirm?tr("确认更改","Confirm changes"):tr("保存角色","Save role")}</button>}
    </div></div>
  </dialog>;
}

export function RoleManagement({api,notify}:{api:API;notify:(message:string)=>void}){
  const {data,error,retry}=useRoleCatalog(api);
  const [target,select]=useState<Target>();
  const [query,setQuery]=useState("");
  const roles=(data?.roles||[]).filter(r=>[roleLabel(r.id,r.name),r.description,r.id].join(" ").toLowerCase().includes(query.trim().toLowerCase()))
    .sort((a,b)=>Number(a.builtin)-Number(b.builtin));
  return <div className="role-page">
    <header><div><h1>{tr("角色与权限","Roles and permissions")}</h1>
      <p>{tr("定义管理台可用的页面和操作。在管理员账号中分配角色、范围和有效期。","Define console access. Set scope and expiry when assigning a role to an administrator.")}</p></div>
      <button type="button" className="button primary" disabled={!data} onClick={()=>select({mode:"new"})}><Icon name="plus" size={16}/>{tr("新建角色","New role")}</button></header>
    <section className="panel">
      <div className="role-controls">
        <input type="search" value={query} onChange={e=>setQuery(e.target.value)} aria-label={tr("搜索角色","Search roles")} placeholder={tr("搜索角色","Search roles")}/>
        <a href="#/admins">{tr("分配管理员角色","Assign administrators")}</a>
        <button className="icon-button" type="button" onClick={retry} aria-label={t("Refresh")}><Icon name="refresh"/></button>
      </div>
      {error?<p role="alert">{error}</p>:!data?<p role="status">{t("Loading…")}</p>:!roles.length?<p role="status">{tr("未找到角色","No matching roles")}</p>:
      <table className="role-grid">
        <thead><tr><th>{tr("角色","Role")}</th><th>{tr("类型","Type")}</th><th>{tr("管理员","Administrators")}</th><th>{tr("操作","Actions")}</th></tr></thead>
        <tbody>{roles.map(role=><tr key={role.id}>
          <th scope="row">{roleLabel(role.id,role.name)}<small>{role.description||role.id}</small></th>
          <td>{role.builtin?tr("内置","Built-in"):tr("自定义","Custom")}</td>
          <td>{role.assigned||0} {tr("人","assigned")}</td>
          <td><div className="role-ops">
            <button type="button" className="link-button" onClick={()=>select({role,mode:"view"})}>{t("View")}</button>
            <button type="button" className="link-button" onClick={()=>select({role,mode:"copy"})}>{tr("复制","Copy")}</button>
            {!role.builtin&&<>
              <button type="button" className="link-button" onClick={()=>select({role,mode:"edit"})}>{t("Edit")}</button>
              <button type="button" className="link-button delete-action" disabled={!!role.assigned}
                title={role.assigned?tr("请先解除账号绑定","Unassign administrators first"):undefined}
                onClick={()=>select({role,mode:"delete"})}>{t("Delete")}</button>
            </>}
          </div></td>
        </tr>)}</tbody>
      </table>}
    </section>
    {target&&data&&<RoleEditor api={api} target={target} data={data} close={()=>select(undefined)} saved={text=>{select(undefined);retry();notify(text)}}/>}
  </div>;
}

type FormValues=Record<string,string>;
type Portal={portal_name?:string;portal_path?:string;app_scope?:string};
type Choice={id:string;name:string};

export async function readPortalChoices(api:Reader){
  const {value}=await api.get<{value:Portal & {portals?:Portal[]}}>("/v1/settings/portal");
  return [{id:"default",name:value.portal_name||tr("默认门户","Default portal"),path:value.portal_path||"default"},
    ...(value.portals||[]).flatMap(p=>p.app_scope&&p.portal_path?[{id:p.app_scope,name:p.portal_name||p.portal_path,path:p.portal_path}]:[])];
}

function parseList(key:string|undefined):string[]{return key?JSON.parse(key):[]}
function localTime(raw:unknown){
  if(!raw)return "";
  const d=new Date(String(raw));
  return Number.isNaN(d.getTime())?"":new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,19);
}

export function grantForm(row:Record<string,unknown>):FormValues{
  return {
    sites:JSON.stringify(row.sites||[]),portals:JSON.stringify(row.portals||[]),
    global_access:row.global_access?"on":"",valid_until:localTime(row.valid_until)
  };
}

export function grantBody(v:FormValues){
  if(!v.role.startsWith("custom_"))return {};
  const expiry=v.valid_until?new Date(v.valid_until):undefined;
  if(expiry&&!(expiry.getTime()>Date.now()))throw new Error(tr("有效期须晚于当前时间。","Choose a future expiration time."));
  const sites=parseList(v.sites),portals=parseList(v.portals);
  if(portals.length&&!sites.length)throw new Error(tr("门户授权还须指定站点。","Select sites for portal access."));
  return {sites,portals,global_access:v.global_access==="on",valid_until:expiry?.toISOString()};
}

function ChoiceGroup({title,choices,selected,update}:{title:string;choices:Choice[];selected:string[];update:(list:string[])=>void}){
  const gone=selected.filter(id=>!choices.some(c=>c.id===id));
  const options=[...choices,...gone.map(id=>({id,name:tr("已不可用","Unavailable")+" · "+id}))];
  return <fieldset><legend>{title}</legend><div className="role-ops">
    {options.map(c=><label key={c.id}><input type="checkbox" checked={selected.includes(c.id)}
      onChange={e=>update(e.target.checked?[...selected,c.id]:selected.filter(id=>id!==c.id))}/>{c.name}</label>)}
    {!options.length&&<small>{tr("暂无可选项","No available choices")}</small>}
  </div></fieldset>;
}

export function GrantFields({api,role,catalog,values,set,busy}:{
  api:Reader;role:Role;catalog:Entry[];values:FormValues;set:(key:string,value:string)=>void;busy:boolean;
}){
  const enabled=catalog.filter(p=>role.permissions.includes(p.page+".view"));
  const global=enabled.some(p=>p.scope==="global"),portal=enabled.some(p=>p.scope==="portal"),site=portal||enabled.some(p=>p.scope==="site");
  const [options,setOptions]=useState<{sites:Choice[];portals:Choice[]}>();
  const [error,setError]=useState(""),[rev,reload]=useState(0);
  useEffect(()=>{
    let live=true;
    setOptions(undefined);setError("");
    Promise.all([site?api.get<{sites:{name:string;description?:string}[]}>("/v1/sites"):Promise.resolve({sites:[]}),
      portal?readPortalChoices(api):Promise.resolve([])]).then(([s,p])=>{
      if(live)setOptions({sites:(s.sites||[]).map(({name,description})=>({id:name,name:description&&description!==name?description+" · "+name:name})),portals:p});
    }).catch(e=>{if(live)setError(String(e.message||e))});
    return ()=>{live=false};
  },[api,site,portal,rev]);
  const sites=parseList(values.sites),portals=parseList(values.portals);
  const effective=enabled.filter(p=>p.scope==="global"?values.global_access:sites.length&&(p.scope!=="portal"||portals.length));
  return <fieldset disabled={busy} className="grant-fields">
    <legend>{tr("授权范围","Scope")}</legend>
    <p>{tr("只开放选定范围。选中所有站点也不会授予实例共享权限。","Only selected scopes apply. Selecting all sites does not grant instance-wide access.")}</p>
    {global&&<label><input type="checkbox" checked={values.global_access==="on"} onChange={e=>set("global_access",e.target.checked?"on":"")}/>
      {tr("允许访问角色中的实例共享资源","Allow instance-wide resources in this role")}</label>}
    {error?<p role="alert">{error} <button type="button" className="link-button" onClick={()=>reload(rev+1)}>{t("Retry")}</button></p>:
      !options?<p role="status">{t("Loading…")}</p>:<>
        {site&&<ChoiceGroup title={tr("允许的站点","Allowed sites")} choices={options.sites} selected={sites} update={ids=>set("sites",JSON.stringify(ids))}/>}
        {portal&&<ChoiceGroup title={tr("允许的门户（适用于以上各站点）","Allowed portals at each selected site")} choices={options.portals} selected={portals} update={ids=>set("portals",JSON.stringify(ids))}/>}
      </>}
    <label className="grant-expiry">{tr("到期时间（可选）","Expires (optional)")} · {Intl.DateTimeFormat().resolvedOptions().timeZone}
      <input type="datetime-local" step={1} value={values.valid_until||""} onChange={e=>set("valid_until",e.target.value)}/></label>
    <p role="status">{effective.length?tr("可用页面","Available pages")+" · "+effective.map(p=>t(pages.find(x=>x.page===p.page)?.label||p.page)).join("、"):
      tr("尚无可访问的页面，请指定范围。","No accessible pages yet. Select a scope.")}</p>
  </fieldset>;
}
