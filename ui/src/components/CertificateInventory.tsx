import { useEffect, useRef, useState } from "react";
import { Icon } from "./Icon";
import { ExternalCertificateImport } from "./ServiceCertificate";
import { certificateAPI, downloadCertificate, readRequests, type HTTPSMember, type InventoryCertificate as Certificate } from "./certificateRequests";
import { templateScenarioNames } from "./CertificateTemplate";
import { useModalDialog } from "./useModalDialog";
import {oneDay, priority, revocation, validity} from "./certificateAssessment";
import "./certificate-inventory.css";

type Translate = (zh: string, en: string) => string;
function label(t:Translate,pair:readonly [string,string]) {return t(pair[0],pair[1]);}
const columns = {
  name:["证书主体","Subject"], kind:["用途","Purpose"], binding:["登记标识或申请对象","Registry name or requested identity"], issuer:["签发机构","Issuer"],
  end:["到期时间","Expires"], status:["有效期状态","Validity period"], revocation:["吊销状态","Revocation status"],
  revocationSource:["吊销信息来源","Revocation source"], checkedAt:["吊销核验时间","Revocation checked at"], updatedAt:["清单签发时间","CRL issued at"], evidence:["核验结果","Verification result"],
  requester:["申请人","Requester"], owner:["所属用户 / 负责人","Owner or responsible user"], reviewer:["审批人","Reviewer"], requestId:["申请单号","Request ID"],
  requestedAt:["申请时间","Requested at"], reviewedAt:["审批时间","Reviewed at"], serial:["序列号","Serial number"], start:["生效时间","Valid from"], remaining:["剩余天数","Days remaining"],
  template:["签发模板","Issuance template"], custody:["密钥保管","Key custody"], services:["选用此证书的服务","Assigned services"], source:["来源","Origin"], san:["主体备用名称（SAN）","Subject alternative names"], eku:["扩展密钥用途","Extended key usage"],
  key:["公钥算法","Public key"], signature:["签名算法","Signature algorithm"], fingerprint:["SHA-256 指纹","SHA-256 fingerprint"], reason:["吊销原因","Revocation reason"], revokedAt:["吊销时间","Revocation time"],
} as const;
type Column = keyof typeof columns;
const allColumns = Object.keys(columns) as Column[];
const defaults: Column[] = ["name","kind","end","status","revocation"];
const colsKey = "halocta.ca-design.columns.v1";
const validityLabels = {active:["有效期内","Within validity period"],soon:["即将到期","Expiring soon"],expired:["已过期","Expired"],unknown:["日期未知","Dates unknown"],future:["尚未生效","Not yet valid"]} as const;
const revocationLabels = {unknown:["未知","Unknown"],revoked:["已吊销","Revoked"],unlisted:["未列入本期清单","Absent from current CRL"]} as const;
const evidenceLabels:Record<string,readonly [string,string]> = {verified:["已核对签名与时效","Signature and freshness verified"],unavailable:["无法读取签发机构清单","Issuer CRL unavailable"],invalid:["清单核验失败","CRL verification failed"],stale:["清单不在有效期内","CRL outside its validity period"],unsupported:["清单范围或格式暂不支持","Unsupported CRL scope or format"]};
type Queue = "all" | "attention" | "evidence";

function readColumns():Column[] {
  try {
    const saved:unknown=JSON.parse(sessionStorage.getItem(colsKey)||"null");
    if(Array.isArray(saved)) return allColumns.filter(k=>k==="name"||saved.includes(k));
  } catch { /* Session storage is optional. */ }
  return defaults;
}
function hashParams(){ return new URLSearchParams(location.hash.split("?")[1]); }
function dateText(raw:string|undefined,t:Translate,short=false) {
  if(!raw || !Number.isFinite(Date.parse(raw))) return "—";
  const date=new Date(raw), locale=t("zh-CN","en");
  return short ? date.toLocaleDateString(locale,{year:"numeric",month:"2-digit",day:"2-digit"}) : date.toLocaleString(locale);
}
function normalHex(value:string|undefined){return (value || "").replace(/[\s:-]/g,"").toLowerCase();}
function purposeNames(t:Translate):Record<string,string> {
  return {
    ca:t("签发与信任","CA and trust"), eap:t("RADIUS / EAP 服务","RADIUS / EAP service"), tls:t("TLS 服务","TLS service"),
    wifi:t("Wi-Fi 用户认证","Wi-Fi user"),device:t("设备接入","Device access"),mtls:t("mTLS 客户端","mTLS client"),
    ...templateScenarioNames(t),
  };
}
function field(c:Certificate,k:Column,t:Translate,kinds:Record<string,string>,now:number):string {
  switch(k){
    case "kind":return kinds[c.kind]||c.kind||"—";
    case "status":return label(t,validityLabels[validity(c,now)]);
    case "revocation":return label(t,revocationLabels[revocation(c)]);
    case "revocationSource":return c.revocation?.source || t("暂无签发机构的吊销记录","No issuer revocation record available");
    case "evidence":return t(...(evidenceLabels[c.revocation?.evidence||""]||["缺少可核验的清单","No verifiable CRL"] as const));
    case "checkedAt":case "updatedAt":return dateText(c.revocation?.[k],t);
    case "requestedAt":case "reviewedAt":return dateText(c[k],t);
    case "remaining":return validity(c,now)==="unknown" ? "—" : String(Math.max(0,Math.ceil((Date.parse(c.end)-now)/oneDay)));
    case "san":return (c.san||[]).join(" · ")||"—";
    case "start":case "end":return dateText(c[k],t,true);
    case "custody":return c.kind!=="https"?"—":c.managed?t("平台已托管","Platform-managed"):
      c.legacyName?t("仅登记公开证书","Public registration"):c.requestId?t("由申请方保管","Requester-held"):"—";
    case "services":return c.services?.length?c.services.join(" · "):"—";
    case "source":return c.enrollment==="managed"?t("平台代生成","Platform-generated key"):c.enrollment==="csr"?t("CSR 申请","Requester CSR"):c.template?t("平台签发","Platform-issued"):t("PKI 登记","PKI registry");
    case "reason":return revocation(c)==="revoked" ? c.revocation?.reason || "—" : "—";
    case "revokedAt":return revocation(c)==="revoked" ? dateText(c.revocation?.revokedAt,t) : "—";
    default:return String(c[k]||"—");
  }
}
function StateMark({code,children}:{code:string;children:string}) {
  return <span className="cert-state" data-state={code}>{children}</span>;
}
function reportedMatches(c:Certificate, endpoints:HTTPSMember[]) {
  const fp=normalHex(c.fingerprint);
  if(!/^[0-9a-f]{64}$/.test(fp)) return [];
  return endpoints.filter(m=>[m.observed,m.expected].some(value=>normalHex(value)===fp));
}

function CertificateDetails({c,t,canReview,onClose,manage}:{c:Certificate;t:Translate;canReview:boolean;onClose:()=>void;manage:()=>void}) {
  const dialog=useModalDialog();
  const [downloadError,setDownloadError]=useState("");
  const [downloading,setDownloading]=useState(false);
  const [targets,setTargets]=useState<HTTPSMember[]|null>(null);
  const [reportError,setReportError]=useState(false);
  const [retry,setRetry]=useState(0);
  const usage=purposeNames(t), now=Date.now();
  const rows=(fields:Column[])=>fields.map(k=><div key={k}><dt>{label(t,columns[k])}</dt>
    <dd>{k==="requestId"&&c.requestId ? <a href={"#/ca-requests?id="+encodeURIComponent(c.requestId)}>{c.requestId}</a> :
      k==="start"||k==="end" ? dateText(c[k],t) : field(c,k,t,usage,now)}</dd></div>);
  useEffect(()=>{
    if(!canReview||c.kind!=="https")return;
    let active=true;
    setTargets(null);setReportError(false);
    certificateAPI<HTTPSMember[]>("certificate-services/targets").then(r=>{if(active)setTargets(r??[]);})
      .catch(()=>{if(active)setReportError(true);});
    return ()=>{active=false;};
  },[canReview,c.kind,retry]);
  const matches=reportedMatches(c,targets||[]);
  const needsReplacement=revocation(c)==="revoked" || ["expired","soon"].includes(validity(c,now));
  async function download(chain=false){
    const id=c.requestId||c.legacyName;
    if(!id||downloading)return;
    setDownloading(true);setDownloadError("");
    try {await downloadCertificate(id,chain,!!c.legacyName);}catch(e){setDownloadError(String(e));}finally{setDownloading(false);}
  }
  return <dialog className="inventory-dialog" ref={dialog} aria-label={t("证书详情","Certificate details")} onCancel={e=>{e.preventDefault();onClose();}}>
    <header><div><p>{field(c,"kind",t,usage,now)}</p><h2>{c.name||c.legacyName||t("未命名证书","Unnamed certificate")}</h2></div>
      <button type="button" className="inventory-icon" onClick={onClose} aria-label={t("关闭","Close")}><Icon name="close" size={20}/></button></header>
    <div className="inventory-dossier">
      <section><h3>{t("有效期与吊销证据","Validity and revocation evidence")}</h3>
        <div className="inventory-findings"><div><h4>{t(...columns.status)}</h4><StateMark code={validity(c,now)}>{field(c,"status",t,usage,now)}</StateMark>
          <dl>{rows(["start","end"])}</dl></div>
          <div><h4>{t(...columns.revocation)}</h4><StateMark code={revocation(c)}>{field(c,"revocation",t,usage,now)}</StateMark>
          <dl>{rows(["revocationSource","evidence"])}</dl></div></div>
        {(c.revocation?.checkedAt || c.revocation?.updatedAt || revocation(c)==="revoked")&&<dl className="inventory-facts">{rows(["updatedAt","checkedAt",...(revocation(c)==="revoked"?["revokedAt","reason"] as Column[]:[])])}</dl>}
      </section>
      <section><h3>{t("用途与使用位置","Purpose and observed use")}</h3>
        <dl className="inventory-facts"><div><dt>{c.legacyName?t("登记名称","Registry name"):t("申请关联对象","Requested identity")}</dt><dd>{c.binding||c.legacyName||"—"}</dd></div>{rows(["issuer","san","eku"])}</dl>
        {canReview&&c.kind==="https"&&<>
          <dl className="inventory-facts">{rows(["custody"])}<div><dt>{t(...columns.services)}</dt><dd>{c.services?.length?<span className="inventory-service-links">{c.services.map(service=><a key={service} href={"#/https-endpoints?"+new URLSearchParams({service})}>{service}</a>)}</span>:t("尚无服务选用此版本","No service has selected this version")}</dd></div></dl>
          <div className="inventory-observed"><h4>{t("节点实际出示与上报","Observed node certificates")}</h4>
          {reportError?<p role="alert">{t("入口上报暂时无法读取。","Endpoint observations could not be read.")} <button type="button" onClick={()=>setRetry(n=>n+1)}>{t("重试","Retry")}</button></p>:
            targets===null?<p role="status">{t("正在读取入口上报…","Loading endpoint observations…")}</p>:
            matches.length ? <ul>{matches.map(m=><li key={m.service+"/"+m.node}><a href={"#/https-endpoints?"+new URLSearchParams({service:m.service,node:m.node})}>{m.service} · {m.node}</a>
              <span>{normalHex(m.observed)===normalHex(c.fingerprint)?t("上报的证书指纹匹配","Reported fingerprint matches"):t("已分配，尚无匹配上报","Assigned, no matching observation")}</span>
              <small>{t("上报时间","Reported at")} {dateText(m.seen,t)}</small></li>)}</ul>:
              <p>{t("当前入口上报中没有匹配的证书指纹。","No matching fingerprint in the current endpoint reports.")}</p>}
          </div></>}
      </section>
      <details><summary>{t("签发记录与技术信息","Issuance record and technical details")}</summary>
        <dl className="inventory-facts">{rows(["source","template","owner","requester","requestedAt","requestId","reviewer","reviewedAt","serial","fingerprint","key","signature"])}</dl></details>
      {downloadError&&<p className="inventory-error" role="alert">{t("下载失败","Download failed")} · {downloadError}</p>}
    </div>
    <footer>{canReview&&c.kind==="https"&&c.legacyName&&!c.managed&&<button type="button" className="button secondary" onClick={manage}>{t("托管此证书","Manage this certificate")}</button>}{c.requestId&&<button type="button" className="button secondary" disabled={downloading} onClick={()=>void download(true)}>{t("下载证书链","Download chain")}</button>}
      <button type="button" className={"button "+(needsReplacement?"secondary":"primary")} disabled={downloading||!(c.requestId||c.legacyName)} onClick={()=>void download()}>{t("下载证书","Download certificate")}</button>
      {needsReplacement && (c.kind==="ca" ? canReview&&<a className="button primary" href="#/ca">{t("查看签发机构","View authorities")}</a> :
        <a className="button primary" href="#/ca-requests?new=1">{t("新建证书申请","Start a new request")}</a>)}</footer>
  </dialog>;
}

type Source = "registry"|"requests";
type InventoryData = Partial<Record<Source,Certificate[]>>;
const queueNames = {all:["全部证书","All certificates"],attention:["需处理","Needs attention"],evidence:["吊销待核验","Revocation unverified"]} as const;
export function CertificateInventory({t,canReview=false}:{t:Translate;canReview?:boolean}){
  const [data,setData]=useState<InventoryData>({});
  const [failed,setFailed]=useState<Source[]>([]);
  const [loading,setLoading]=useState(true),[attempt,setAttempt]=useState(0);
  const [params,setParams]=useState(hashParams);
  const [registeredCertificate,setRegisteredCertificate]=useState<{host:string;fingerprint:string}>();
  const [importing,setImporting]=useState(()=>hashParams().get("import")==="manage");
  const [downloadError,setDownloadError]=useState("");
  const [query,setQuery]=useState(""), [status,setStatus]=useState(""),[crl,setCRL]=useState(""),[usage,setUsage]=useState(""),[issuer,setIssuer]=useState("");
  const [order,setOrder]=useState("priority"),[showColumns,setShowColumns]=useState(false),[showFilters,setShowFilters]=useState(false);
  const [visible,setVisible]=useState(readColumns);
  const firstHeading=useRef<HTMLHeadingElement>(null);
  useEffect(()=>{
    const read=()=>{setRegisteredCertificate(undefined);setParams(hashParams());setDownloadError("");setImporting(hashParams().get("import")==="manage");};
    window.addEventListener("hashchange",read);
    return ()=>window.removeEventListener("hashchange",read);
  },[]);
  useEffect(()=>{
    let active=true;
    setLoading(true);
    const reads = [certificateAPI<Certificate[]|null>("certificate-inventory"),readRequests().then(requests=>(requests||[]).flatMap(r=>r.certificate?[r.certificate]:[]))];
    Promise.allSettled(reads).then(results=>{
      if(!active)return;
      const issue:Source[]=[], fresh:InventoryData={};
      results.forEach((r,i)=>{const source=i===0?"registry":"requests";if(r.status==="fulfilled")fresh[source]=r.value||[];else issue.push(source);});
      setData(previous=>({...previous,...fresh}));setFailed(issue);setLoading(false);
    });
    return ()=>{active=false;};
  },[attempt]);
  const inventory=[...(data.registry||[]),...(data.requests||[])];
  const now=Date.now(), kinds=purposeNames(t), queueParam=params.get("view");
  const queue:Queue=queueParam==="attention"||queueParam==="evidence"?queueParam:"all";
  const registry=params.get("certificate"), request=params.get("request"), fingerprint=params.get("fingerprint");
  const hasTarget=Boolean(registry||request||fingerprint);
  const selected=hasTarget?inventory.find(c=>(request?c.requestId===request:!registry||c.legacyName===registry)&&(!fingerprint||normalHex(c.fingerprint)===normalHex(fingerprint))):undefined;
  const counts={all:inventory.length,attention:inventory.filter(c=>priority(c,now)<5).length,evidence:inventory.filter(c=>revocation(c)==="unknown").length};
  const term=query.trim().toLowerCase(), hexTerm=normalHex(term);
  const rows=inventory.filter(c=>{
    if(queue==="attention"&&priority(c,now)===5 || queue==="evidence"&&revocation(c)!=="unknown")return false;
    if(status&&status!==validity(c,now)||crl&&crl!==revocation(c)||usage&&usage!==c.kind||issuer&&issuer!==c.issuer)return false;
    if(!term)return true;
    return (/^[0-9a-f]{4,}$/.test(hexTerm)&&[c.serial,c.fingerprint].some(v=>normalHex(v).includes(hexTerm))) ||
      allColumns.some(k=>field(c,k,t,kinds,now).toLowerCase().includes(term));
  }).sort((a,b)=>{
    const rank=order==="priority"?priority(a,now)-priority(b,now):0;
    const stamp=(c:Certificate)=>{const d=Date.parse(order==="newest"?c.start:c.end);return Number.isFinite(d)?(order==="newest"?-d:d):Infinity;};
    return rank||stamp(a)-stamp(b)||a.name.localeCompare(b.name);
  });
  function changeURL(next:URLSearchParams,push=false) {
    const url="#/ca-inventory"+(next.size?"?"+next:"");
    if(push)history.pushState({...history.state,inventoryDetail:true},"",url);
    else history.replaceState(history.state,"",url);
    setParams(next);setDownloadError("");
  }
  function chooseQueue(next:Queue){const p=new URLSearchParams(params);if(next==="all")p.delete("view");else p.set("view",next);changeURL(p);}
  function open(c:Certificate){const p=new URLSearchParams(params);if(c.requestId)p.set("request",c.requestId);else p.set("certificate",c.legacyName||"");p.set("fingerprint",c.fingerprint);changeURL(p,true);}
  function viewRegistered(value:string) {
    setImporting(false);
    const next=new URLSearchParams(params);
    next.delete("import");next.delete("service");next.delete("request");next.delete("certificate");next.set("fingerprint",value);
    changeURL(next,!params.has("import")&&next.toString()!==params.toString());
  }
  function close(){
    if(history.state?.inventoryDetail){history.back();return;}
    const p=new URLSearchParams(params);for(const k of ["certificate","request","fingerprint"])p.delete(k);changeURL(p);
    requestAnimationFrame(()=>firstHeading.current?.focus());
  }
  function restoreFilters(){setQuery("");setStatus("");setCRL("");setUsage("");setIssuer("");setOrder("priority");}
  const filterCount=[status,crl,usage,issuer,order!=="priority"].filter(Boolean).length;
  function setColumns(next:Column[]){setVisible(next);try {sessionStorage.setItem(colsKey,JSON.stringify(next));}catch{/* Optional preference. */}}
  async function download(c:Certificate){const id=c.requestId||c.legacyName;if(!id)return;setDownloadError("");try{await downloadCertificate(id,false,!!c.legacyName);}catch(e){setDownloadError(String(e));}}
  const title=(k:Column)=>label(t,columns[k]);
  const filterSelect=(label:string,v:string,change:(v:string)=>void,opts:Record<string,string>)=><label>{label}<select aria-label={label} value={v} onChange={e=>change(e.target.value)}><option value="">{t("全部","All")}</option>
    {Object.entries(opts).map(([id,name])=><option key={id} value={id}>{name}</option>)}</select></label>;
  const translated=(labels:Record<string,readonly [string,string]>)=>Object.fromEntries(Object.entries(labels).map(([key,text])=>[key,t(...text)]));
  const complete=!loading&&!failed.length;
  const lookupIncomplete=request?failed.includes("requests"):registry?failed.includes("registry"):failed.length>0;
  const missing=hasTarget&&!selected&&!loading&&!lookupIncomplete;
  return <section className="certificate-inventory">
    <header className="inventory-head"><div><h1 ref={firstHeading} tabIndex={-1}>{t("证书清单","Certificate inventory")}</h1>
      <p>{t("按用途定位证书，检查有效期、吊销证据和使用位置。","Find a certificate by purpose and inspect its validity, revocation evidence and observed use.")}</p></div>
      <div className="inventory-head-actions">
        {canReview&&<button type="button" className="button primary" onClick={()=>{setRegisteredCertificate(undefined);setImporting(true);}}>{t("导入外部证书","Import external certificate")}</button>}
        <a className="button secondary" href="#/ca-requests?new=1">{t("申请证书","Request certificate")}<Icon name="arrow" size={16}/></a>
      </div></header>
    <nav className="inventory-queues" aria-label={t("证书视图","Certificate views")}>{(["all","attention","evidence"] as const).map(k=>
      <button type="button" key={k} aria-pressed={queue===k} onClick={()=>chooseQueue(k)}>
        <Icon name={k==="all"?"list":k==="attention"?"clock":"shield"} size={19}/><span>{label(t,queueNames[k])}</span><b>{complete?counts[k]:"—"}</b></button>)}</nav>
    {!!failed.length&&<div className="inventory-error" role="alert"><p>{t("证书清单读取失败","Unable to load certificate inventory")} · {failed.map(s=>s==="registry"?t("PKI 登记库","PKI registry"):t("签发记录","Issuance records")).join("、")}
      {failed.some(source=>data[source]?.length) && <small>{t("以上来源保留上次读取的记录。","The last records from these sources are retained.")}</small>}</p>
      <button type="button" disabled={loading} onClick={()=>setAttempt(n=>n+1)}>{t("重试","Retry")}</button></div>}
    {missing&&<p role="alert" className="inventory-error">{t("当前清单中找不到这张证书，请检查记录或查看权限。","Certificate unavailable in this inventory. Check the record or viewing permissions.")}</p>}
    {downloadError&&<p role="alert" className="inventory-error">{t("下载失败","Download failed")} · {downloadError}</p>}
    <section className="inventory-ledger" aria-label={t("证书记录","Certificate records")}>
      <div className="inventory-toolbar"><label className="inventory-search"><Icon name="search" size={18}/><input type="search" aria-label={t("搜索证书","Search certificates")} placeholder={t("搜索主体、登记名、负责人或指纹","Search subject, registry name, owner or fingerprint")} value={query} onChange={e=>setQuery(e.target.value)}/></label>
        <div><button type="button" aria-expanded={showFilters} aria-controls="inventory-filters" onClick={()=>{setShowFilters(!showFilters);setShowColumns(false);}}><Icon name="filter" size={16}/>{t("筛选与排序","Filter and sort")}{filterCount>0&&" · "+filterCount}</button>
          <button type="button" aria-expanded={showColumns} aria-controls="inventory-columns" onClick={()=>{setShowColumns(!showColumns);setShowFilters(false);}}><Icon name="sliders" size={16}/>{t("显示字段","Columns")}</button>
          <button type="button" disabled={loading} onClick={()=>setAttempt(n=>n+1)} aria-label={t("刷新","Refresh")} title={t("刷新","Refresh")}><Icon name="refresh" size={17}/></button></div></div>
      {showColumns&&<fieldset id="inventory-columns" className="inventory-columns"><legend>{t("显示字段","Columns")}</legend>{allColumns.map(k=><label key={k}><input type="checkbox" checked={visible.includes(k)} disabled={k==="name"} onChange={()=>setColumns(allColumns.filter(id=>id===k?!visible.includes(id):visible.includes(id)))}/>{title(k)}</label>)}<button type="button" onClick={()=>setColumns(defaults)}>{t("恢复默认字段","Restore default columns")}</button></fieldset>}
      {showFilters&&<div id="inventory-filters" className="inventory-filters">{filterSelect(title("kind"),usage,setUsage,Object.fromEntries(inventory.filter(c=>c.kind).map(c=>[c.kind,kinds[c.kind]||c.kind])))}
        {filterSelect(title("status"),status,setStatus,translated(validityLabels))}{filterSelect(title("revocation"),crl,setCRL,translated(revocationLabels))}
        {filterSelect(title("issuer"),issuer,setIssuer,Object.fromEntries(inventory.filter(c=>c.issuer).map(c=>[c.issuer,c.issuer])))}
        <label>{t("排序","Sort")}<select value={order} onChange={e=>setOrder(e.target.value)}><option value="priority">{t("风险优先","By priority")}</option><option value="expiry">{t("最早到期","Earliest expiry")}</option><option value="newest">{t("最新生效","Newest first")}</option></select></label>
        {!!(filterCount||query)&&<button type="button" onClick={restoreFilters}>{t("清除筛选","Clear filters")}</button>}</div>}
      {queue!=="all"&&<p className="inventory-context">{queue==="attention"?t("已吊销、30 天内到期或有效期异常的记录。","Revoked, expiring within 30 days, or outside a known validity period."):t("缺少可核验的当前吊销清单，无法判断证书是否已吊销。","A current verifiable CRL is unavailable for these records.")}</p>}
      {rows.length>0&&<div className="inventory-scroll" tabIndex={0} role="region" aria-label={t("证书清单","Certificate inventory")}><table role="table"><thead><tr role="row">{visible.map(k=><th role="columnheader" key={k} scope="col">{title(k)}</th>)}<th role="columnheader" scope="col">{t("操作","Actions")}</th></tr></thead>
        <tbody>{rows.map(c=><tr role="row" key={JSON.stringify([c.requestId,c.legacyName,c.fingerprint])}>{visible.map(k=>k==="name"?<th key={k} role="rowheader" scope="row"><button type="button" className="inventory-subject" onClick={()=>open(c)}>{c.name||c.legacyName||"—"}</button>
        {c.kind==="https"&&canReview?<small>{field(c,"custody",t,kinds,now)}{c.services?.length? t(` · ${c.services.length} 个服务选用`,` · ${c.services.length} assigned services`):""}</small>:c.issuer&&<small>{c.issuer}</small>}</th>:<td role="cell" data-field={k} key={k}><span className="mobile-field" aria-hidden="true">{title(k)}</span>
          {k==="status"||k==="revocation"?<StateMark code={k==="status"?validity(c,now):revocation(c)}>{field(c,k,t,kinds,now)}</StateMark>:field(c,k,t,kinds,now)}</td>)}
          <td className="inventory-actions" role="cell"><button type="button" onClick={()=>open(c)}>{t("详情","Details")}</button><button type="button" aria-label={t("下载证书","Download certificate")} onClick={()=>void download(c)}>{t("下载","Download")}</button></td></tr>)}</tbody></table></div>}
      <div className="inventory-footer" role="status">{loading?t("正在读取证书…","Loading certificates…"):rows.length?(failed.length?t(`当前显示 ${rows.length} 条，清单不完整`,`Showing ${rows.length} records from an incomplete inventory`):t(`显示 ${rows.length} 张证书`,`Showing ${rows.length} certificates`)):failed.length?"":!inventory.length?t("当前可见范围内暂无证书。","No certificates in your visible inventory."):queue==="attention"&&!filterCount&&!query?t("当前没有需要处理的证书。","No certificates currently need attention."):t("没有匹配证书","No matching certificates")}
      </div>
    </section>
    {selected&&!importing&&<CertificateDetails key={JSON.stringify([selected.requestId,selected.legacyName,selected.fingerprint])} c={selected} t={t} canReview={canReview} onClose={close} manage={()=>{
      const registeredHost=selected.legacyName?.match(/^HTTPS · (.+) · [A-F\d]+$/i)?.[1];
      const endpoint=selected.san?.find(name=>/^(DNS|IP):/i.test(name)&&!name.includes("*"));
      setRegisteredCertificate({host:registeredHost||endpoint?.replace(/^(DNS|IP):/i,"")||"",fingerprint:selected.fingerprint});
      setImporting(true);
    }}/>}
    {canReview&&importing&&<ExternalCertificateImport t={t} startManaged={params.get("import")==="manage"} registeredCertificate={registeredCertificate} service={params.get("service")||undefined} close={()=>{
      const service=params.get("service");
      if(service&&params.has("import")){location.hash="#/https-endpoints?"+new URLSearchParams({service});return;}
      setImporting(false);
      if(params.has("import")){const next=new URLSearchParams(params);next.delete("import");changeURL(next);}
    }} registered={()=>setAttempt(n=>n+1)} viewCertificate={viewRegistered}/>}
  </section>;
}
