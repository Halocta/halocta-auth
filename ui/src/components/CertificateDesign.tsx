import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Icon } from "./Icon";
import { SSODialog } from "./SSODialog";
import { IntermediateCA, type IntermediateRequest } from "./IntermediateCA";
import { CertificateInventory } from "./CertificateInventory";
import { CertificateRequests } from "./CertificateRequests";
import { CertificateTemplate, ProfileSummary, functionLabel, selectedFunctions, templateScenarioGroup, templateScenarioNames, type CertificateProfile } from "./CertificateTemplate";
import { certificateAPI, deleteCertificate, downloadCertificate, type RequestPerson } from "./certificateRequests";
import { byteLength, integerInRange, isCertificateBundle } from "../validation";
import { useFieldValidation } from "./FormValidation";
import "./certificate-design.css";
import "./certificate-governance.css";

type Translate = (zh: string, en: string) => string;
type Authority = {name:string; key:string; signing:boolean; subject:string; expires:string; fingerprint:string};
type Props = {page:string; english:boolean; actor:string; canReview:boolean; loadPeople():Promise<RequestPerson[]>};

function useRows<T>(path: string, enabled = true) {
  const [rows,setRows] = useState<T[]>();
  const [error,setError] = useState("");
  const generation = useRef(0);
  const refresh = useCallback(async () => {
    if (!enabled) return;
    const n = ++generation.current;
    try {
      const items = await certificateAPI<T[] | null>(path);
      if (items!==null && !Array.isArray(items)) throw new Error("Invalid API response");
      if (n === generation.current) { setRows(items ?? []); setError(""); }
    } catch (e) {
      if (n === generation.current) setError(e instanceof Error ? e.message : String(e));
    }
  },[path,enabled]);
  useEffect(()=>{void refresh(); return ()=>{++generation.current;};},[refresh]);
  return {rows,error,refresh};
}

function ReadError({label,error,retry,t}:{label:string;error:string;retry():void;t:Translate}) {
  return error ? <div role="alert" className="gov-error"><span>{label} · {error}</span><button className="text-button" onClick={retry}>{t("重试","Retry")}</button></div> : null;
}

function requestHref(p: Pick<CertificateProfile,"name">, service?:string | null) {
  const query=new URLSearchParams({new:"1",template:p.name});
  if(service)query.set("service",service);
  return "#/ca-requests?"+query;
}
function dateText(value:string, t:Translate) {
  if (!value || !Number.isFinite(Date.parse(value))) return "—";
  return new Date(value).toLocaleDateString(t("zh-CN","en"),{year:"numeric",month:"short",day:"numeric"});
}

function AuthorityDirectory({t,canReview}:{t:Translate;canReview:boolean}) {
  const list=useRows<Authority>("certificate-authorities");
  const queue=useRows<IntermediateRequest>("certificate-authorities/intermediates",canReview);
  const [mode,setMode]=useState<"trust"|"signer"|"intermediate"|"detail"|"delete"|null>(null);
  const [pending,setPending]=useState<IntermediateRequest|null>(null),[selected,setSelected]=useState<Authority|null>(null);
  const [name,setName]=useState(""),[days,setDays]=useState("1825"),[pem,setPEM]=useState("");
  const [error,setError]=useState(""),[busy,setBusy]=useState(false),[message,setMessage]=useState("");
  const [query,setQuery]=useState("");
  const [role,setRole]=useState("all");
  const fileGeneration=useRef(0);
  const validation = useFieldValidation(() => ({
    name: (!name.trim() || byteLength(name.trim())>160) ? t("机构名称须为 1 至 160 字节。", "Enter an authority name of 1 to 160 bytes.")
      : (list.rows ?? []).some(authority=>authority.name===name.trim()) && t("该机构名称已使用。", "This authority name already exists."),
    days: mode==="signer" && !integerInRange(Number(days),1,3650) && t("请输入 1 至 3650 天的整数有效期。", "Enter a whole-number lifetime from 1 to 3650 days."),
    pem: mode==="trust" && (byteLength(pem.trim())>32*1024 || !isCertificateBundle(pem,true)) &&
      t("请提供一张 32 KiB 以内的 PEM 格式公开 CA 证书。", "Provide one public CA certificate in PEM format, up to 32 KiB."),
  }));
  const visible=(list.rows ?? []).filter(a=>
    (role==="all" || (role==="signing")===a.signing) &&
    [a.name,a.subject,a.fingerprint].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  function open(next:typeof mode) {
    ++fileGeneration.current;
    validation.reset();
    setError(""); setMessage(""); setName(""); setDays("1825"); setPEM(""); setMode(next);
  }
  const refresh=async()=>{await Promise.all([list.refresh(),queue.refresh()]);};
  async function readFile(file?:File) {
    const n=++fileGeneration.current;
    setError("");
    if (!file) return;
    try {
      if (file.size > 32*1024) throw Error(t("证书文件超过 32 KB。","The certificate exceeds 32 KB."));
      const content=(await file.text()).trim();
      if (!isCertificateBundle(content,true))
        throw Error(t("请选择只含一张公开 CA 证书的 PEM 文件。","Select a PEM file containing a single public CA certificate."));
      if (n===fileGeneration.current) setPEM(content);
    } catch(e) {if(n===fileGeneration.current)setError(e instanceof Error?e.message:String(e));}
  }
  async function create(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !validation.check(event.currentTarget)) return;
    setBusy(true);setError("");
    try {
      await certificateAPI("certificate-authorities",{name:name.trim(),days:Number(days),pem:mode==="trust"?pem.trim():""});
      setMessage(t("已登记机构","Authority registered")+" · "+name.trim());setMode(null);setQuery("");setRole("all");await list.refresh();
    } catch(e) {setError(e instanceof Error?e.message:String(e));} finally {setBusy(false);}
  }
  async function remove() {
    if (busy || !selected) return;
    setBusy(true);setError("");
    try {
      await deleteCertificate(selected.name,selected.fingerprint);
      setMessage(t("已删除机构","Authority deleted")+" · "+selected.name);setMode(null);setSelected(null);await list.refresh();
    } catch(e) {setError(e instanceof Error?e.message:String(e));} finally {setBusy(false);}
  }
  const paths = [
    {id:"trust" as const,icon:"shield",label:t("登记企业 CA","Register an enterprise CA"),desc:t("现有 CA 继续签发，平台登记其公开证书。","Your existing CA issues certificates. Register its public certificate here.")},
    {id:"signer" as const,icon:"key",label:t("创建在线签发机构","Create an online issuer"),desc:t("平台生成并保管 CA 私钥，可直接为模板签发。","Generate and store the CA key here to issue certificates for templates.")},
    {id:"intermediate" as const,icon:"lock",label:t("接入离线根 CA","Use an offline root CA"),desc:t("导出中间 CA 的 CSR，离线签回后启用签发。","Export an intermediate CSR and activate it after the offline root signs it.")}
  ];
  return <section className="ca-console cert-governance">
    <header className="gov-heading"><div><h1>{t("签发机构与信任","Authorities and trust")}</h1><p>{t("建立 CA 信任关系，管理签发机构和中间 CA 的签回。","Manage CA trust, online issuers and the return of signed intermediate certificates.")}</p></div></header>
    {canReview && <section aria-label={t("建立机构","Set up an authority")} className="gov-paths">{paths.map(p=>
      <button type="button" key={p.id} onClick={()=>{setPending(null);open(p.id);}}>
        <span className="gov-pathicon"><Icon name={p.icon} size={21}/></span><span><strong>{p.label}</strong><small>{p.desc}</small></span><Icon name="chevron" size={15}/>
      </button>)}</section>}
    {message&&<p className="gov-confirmed" role="status">{message}</p>}
    {canReview&&<ReadError label={t("未能读取中间 CA 待办","Could not read intermediate requests")} error={queue.error} retry={queue.refresh} t={t}/>}
    {!!queue.rows?.length && <section className="gov-queue"><h2><Icon name="clock" size={18}/>{t("等待离线签回","Awaiting offline signatures")} <small>{queue.rows.length}</small></h2>
      {queue.rows.map(r=><div key={r.id}><span><strong>{r.name}</strong><small>{t("已生成中间 CA 请求，可下载 CSR 或提交签回证书。","The CSR is ready to download. Return the signed certificate here.")}</small></span>
        <button type="button" className="button secondary" onClick={()=>{setPending(r);open("intermediate");}}>{t("继续签回","Resume request")}</button></div>)}</section>}
    <section className="gov-list" aria-labelledby="registered-authorities"><header><h2 id="registered-authorities">{t("已登记机构","Registered authorities")}</h2>
      <div className="gov-filters"><label><Icon name="search" size={16}/><input aria-label={t("搜索名称、主体或指纹","Search name, subject or fingerprint")} type="search" placeholder={t("名称、主体或指纹","Name, subject or fingerprint")} value={query} onChange={e=>setQuery(e.target.value)}/></label>
      <select aria-label={t("签发能力","Issuing capability")} value={role} onChange={e=>setRole(e.target.value)}><option value="all">{t("全部能力","All capabilities")}</option><option value="signing">{t("可在线签发","Online signing")}</option><option value="trust">{t("未启用在线签发","No online signing")}</option></select></div></header>
      <ReadError label={t("读取机构失败","Could not read authorities")} error={list.error} retry={list.refresh} t={t}/>
      {!list.rows && !list.error && <p className="gov-empty" role="status">{t("正在读取机构…","Loading authorities…")}</p>}
      {list.rows && !list.error && !visible.length && <p className="gov-empty">{list.rows.length?t("没有匹配的机构。","No matching authorities."):t("还没有已登记的机构。","No authorities registered yet.")}</p>}
      {visible.map(a=><div key={a.name} className="gov-row"><div className="gov-name"><button className="gov-title" onClick={()=>{setSelected(a);open("detail");}}>{a.name}</button><small>{a.subject}</small></div>
        <span className="gov-badge" data-signing={a.signing}>{a.signing?t("可在线签发","Online signing"):t("未启用在线签发","No online signing")}</span>
        <span className="gov-meta"><small>{t("到期日期","Expires")}</small>{dateText(a.expires,t)}</span>
        <button className="gov-action" onClick={()=>{setSelected(a);open("detail");}} aria-label={t("查看机构","View authority")+" "+a.name}>{t("详情","Details")}<Icon name="chevron" size={15}/></button>
      </div>)}
    </section>
    {mode==="intermediate"&&<IntermediateCA initial={pending} t={t} refresh={refresh} close={()=>setMode(null)}/>}
    {(mode==="signer"||mode==="trust")&&<SSODialog title={paths.find(p=>p.id===mode)!.label} busy={busy} close={()=>open(null)}>
      <form noValidate onSubmit={create}><div className="modal-body gov-form"><p>{mode==="trust"?t("仅提交 CA 公开证书。802.1X 等服务的信任链需在对应服务中配置。","Submit the public CA certificate. Configure trust chains for services such as 802.1X in their own settings."):t("创建自签 RSA 2048 CA。签发私钥加密保存于管理平台。","Create a self-signed RSA 2048 CA. Its signing key is encrypted on the management platform.")}</p>
      <label>{t("机构名称","Authority name")}<input {...validation.field("name")} required maxLength={160} value={name} onChange={e=>setName(e.target.value)}/>{validation.error("name")}</label>
      {mode==="signer"?<label>{t("有效期（天）","Validity (days)")}<input {...validation.field("days")} type="number" min={1} max={3650} required value={days} onChange={e=>setDays(e.target.value)}/>{validation.error("days")}</label>:<>
        <label>{t("读取 PEM 文件","Read a PEM file")}<input type="file" accept=".pem,.crt,.cer" onChange={e=>void readFile(e.target.files?.[0])}/></label>
        <label>{t("公开 CA 证书（PEM）","Public CA certificate (PEM)")}<textarea {...validation.field("pem")} required rows={5} value={pem} spellCheck={false} onChange={e=>{++fileGeneration.current;setPEM(e.target.value);setError("");}}/>{validation.error("pem")}</label></>}
        {error && <p role="alert">{error}</p>}</div>
      <footer className="modal-footer"><button type="button" className="button secondary" disabled={busy} onClick={()=>open(null)}>{t("取消","Cancel")}</button><button className="button primary" disabled={busy}>{mode==="trust"?t("登记公开证书","Register certificate"):t("创建签发机构","Create issuer")}</button></footer></form>
    </SSODialog>}
    {selected && (mode==="detail"||mode==="delete") && <SSODialog title={mode==="delete"?t("删除 CA","Delete CA"):selected.name} busy={busy} close={()=>open(null)}>
      <div className="modal-body gov-form">{mode==="delete"?<p>{t("将永久删除该机构的记录及平台保存的签发密钥。","This permanently deletes this authority record and its stored signing key.")} <strong>{selected.name}</strong></p>:
        <dl className="gov-info">{[[t("主体","Subject"),selected.subject],[t("公钥算法","Public key"),selected.key],[t("到期日期","Expires"),dateText(selected.expires,t)],[t("签发能力","Issuing capability"),selected.signing?t("可在线签发","Online signing"):t("未启用在线签发","No online signing")]].map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>}
        <label>SHA-256<code>{selected.fingerprint}</code></label>{error&&<p role="alert">{error}</p>}</div>
      <footer className="modal-footer">{mode==="detail"?<>
        {canReview&&<button type="button" className="gov-delete" onClick={()=>open("delete")}>{t("删除机构","Delete authority")}</button>}
        <button className="button secondary" onClick={()=>void downloadCertificate(selected.name,false,true).catch(e=>setError(String(e)))}>{t("下载 CA 证书","Download CA certificate")}</button>
        <button className="button secondary" onClick={()=>open(null)}>{t("关闭","Close")}</button></>:<>
        <button className="button secondary" disabled={busy} onClick={()=>open("detail")}>{t("返回","Back")}</button>
        <button className="button danger" disabled={busy} onClick={()=>void remove()}>{t("确认删除","Confirm deletion")}</button></>}</footer>
    </SSODialog>}
  </section>;
}

const templateGroups=[
  ["web","Web 与应用","Web and applications"],["access","网络接入","Network access"],
  ["mtls","服务间双向 TLS","Service-to-service TLS"],["signing","签名与邮件","Signing and email"]
] as const;
function templateRoute() {
  const p=new URLSearchParams(location.hash.split("?")[1]);
  return {create:p.get("new"),edit:p.get("edit"),detail:p.get("detail"),service:p.get("service")};
}
function TemplateDirectory({t,canReview}:{t:Translate;canReview:boolean}) {
  const list=useRows<CertificateProfile>("certificate-templates");
  const authorities=useRows<Authority>("certificate-authorities",canReview);
  const [route,setRoute]=useState(templateRoute);
  const [group,setGroup]=useState(""),[query,setQuery]=useState(""),[saved,setSaved]=useState("");
  const refreshAfterClose=useRef(false);
  const names=templateScenarioNames(t);
  const available=(authorities.rows ?? []).filter(a=>a.signing);
  const current=list.rows?.find(p=>p.name===(route.edit||route.detail));
  const httpsSetup=route.create==="https";
  const serviceReturnHref="#/https-endpoints"+(route.service?"?"+new URLSearchParams({service:route.service}):"");
  const creating=httpsSetup||route.create==="1";
  const editing=Boolean(current&&route.edit);
  const editor=canReview&&(creating||editing)&&!!list.rows&&available.length>0;
  const rows=(list.rows ?? []).filter(p=>(!group||templateScenarioGroup(p)===group) &&
    [p.name,p.issuer,names[p.scenario||""]].filter(Boolean).join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  useEffect(()=>{
    const update=()=>setRoute(templateRoute());
    window.addEventListener("hashchange",update);return ()=>window.removeEventListener("hashchange",update);
  },[]);
  function close() {
    if(httpsSetup) location.hash=serviceReturnHref;
    else {
      history.replaceState(history.state,"","#/ca-templates");
      setRoute(templateRoute());
      if(refreshAfterClose.current){refreshAfterClose.current=false;void list.refresh();}
    }
  }
  function link(key:string,value:string){return "#/ca-templates?"+new URLSearchParams({[key]:value});}
  async function save(p:CertificateProfile) {
    try {await certificateAPI("certificate-templates",p);}
    catch(e) {refreshAfterClose.current=true;throw e;}
    refreshAfterClose.current=false;
    if(httpsSetup) {location.hash=requestHref(p,route.service);return;}
    setSaved(p.name);close();setQuery("");setGroup("");await list.refresh();
  }
  return <section className="ca-console cert-governance"><header className="gov-heading"><div>
    <h1>{t("证书模板","Certificate templates")}</h1><p>{t("按业务场景规定要验证的身份、签发机构和证书有效期。","Set the identity, issuing authority and lifetime for each business use.")}</p></div>
    {canReview && <a className="button primary" href={link("new","1")}>{t("新建证书模板","New certificate template")}</a>}</header>
    {saved&&<p className="gov-confirmed" role="status">{t("模板已保存","Template saved")} · {saved} <a href={requestHref({name:saved})}>{t("用此模板申请","Request with template")}</a></p>}
    {canReview&&<ReadError label={t("未能读取可用签发机构","Could not read available issuers")} error={authorities.error} retry={authorities.refresh} t={t}/>}
    {canReview && authorities.rows && !authorities.error && !available.length && <div className="gov-guidance"><strong>{t("需要可用的签发机构","A signing authority is required")}</strong>
      <p>{t("创建在线签发机构，或完成中间 CA 签回后，即可保存模板。","Create an online issuer or activate a signed intermediate before saving a template.")}</p>
      <a className="button secondary" href="#/ca">{t("管理签发机构","Manage authorities")}</a> {httpsSetup&&<a className="gov-action" href={serviceReturnHref}>{t("返回 HTTPS 服务管理","Return to HTTPS service management")}</a>}</div>}
    <section className="gov-list" aria-label={t("按业务查找模板","Browse templates by use")}><header>
      <h2>{t("模板目录","Template directory")}</h2><div className="gov-filters"><label><Icon name="search" size={16}/><input type="search" value={query} onChange={e=>setQuery(e.target.value)} placeholder={t("名称、场景或签发机构","Name, scenario or issuer")} aria-label={t("搜索模板","Search templates")}/></label></div></header>
      <div className="gov-groups" role="group" aria-label={t("业务场景","Business use")}><button type="button" aria-pressed={!group} onClick={()=>setGroup("")}>{t("全部场景","All uses")}</button>
        {templateGroups.map(([id,zh,en])=><button key={id} type="button" aria-pressed={id===group} onClick={()=>setGroup(id)}>{t(zh,en)}</button>)}</div>
      <ReadError label={t("读取模板失败","Could not read templates")} error={list.error} retry={list.refresh} t={t}/>
      {!list.rows&&!list.error &&<p className="gov-empty" role="status">{t("正在读取模板…","Loading templates…")}</p>}
      {list.rows&&!list.error&&!rows.length&&<p className="gov-empty">{list.rows.length?t("没有匹配的模板。","No matching templates."):t("还没有证书模板。","No certificate templates yet.")}</p>}
      {rows.map(p=><article className="gov-row gov-template" key={p.name}><div className="gov-name">
        <a href={link("detail",p.name)} className="gov-title">{p.name}</a><small>{(names[p.scenario||""]!==p.name&&names[p.scenario||""]) || selectedFunctions(p).map(id=>functionLabel(id,t)).join(" · ")}</small></div>
        <span className="gov-meta"><small>{t("签发机构","Issuer")}</small>{p.issuer}</span><span className="gov-meta"><small>{t("有效期 / 版本","Validity / revision")}</small>{t(p.days+" 天",p.days+" days")} · v{p.revision ?? "—"}</span>
        <div className="gov-row-actions"><a className="gov-action" href={requestHref(p)}>{t("用此模板申请","Request with template")}<Icon name="arrow" size={15}/></a>
        {canReview&&<a className="gov-action" aria-label={t("修订模板","Revise template")+" "+p.name} href={link("edit",p.name)}>{t("修订","Revise")}</a>}</div>
      </article>)}</section>
    {((route.edit||route.detail)&&list.rows&&!current)&&<p className="gov-guidance" role="status">{t("该模板已不存在。","This template no longer exists.")} <button className="gov-action" onClick={close}>{t("返回模板目录","Return to templates")}</button></p>}
    {!canReview&&(creating||editing)&&<p className="gov-guidance" role="status">{t("管理模板需要管理员权限。","Administrator access is required to manage templates.")} <button className="gov-action" onClick={close}>{t("返回","Back")}</button></p>}
    {editor&&<CertificateTemplate key={editing?current?.name:"new"} defaultScenario={httpsSetup?"https":undefined} initial={editing?current:undefined}
      existing={list.rows!} issuers={available} t={t} close={close} save={save}/>}
    {route.detail&&current&&<SSODialog title={current.name} close={close}><div className="modal-body gov-form"><ProfileSummary profile={current} t={t}/></div>
      <footer className="modal-footer"><button type="button" className="button secondary" onClick={close}>{t("关闭","Close")}</button>
        {canReview&&<a className="button secondary" href={link("edit",current.name)}>{t("修订模板","Revise template")}</a>}<a className="button primary" href={requestHref(current)}>{t("用此模板申请","Request with template")}</a></footer></SSODialog>}
  </section>;
}

export function CertificateDesign({page,english,actor,canReview,loadPeople}:Props){
  const t:Translate=(zh,en)=>english?en:zh;
  if(page==="ca-inventory")return <CertificateInventory t={t} canReview={canReview}/>;
  if(page==="ca-requests")return <CertificateRequests t={t} actor={actor} canReview={canReview} loadPeople={loadPeople}/>;
  if(page==="ca-templates")return <TemplateDirectory t={t} canReview={canReview}/>;
  return <AuthorityDirectory t={t} canReview={canReview}/>;
}
