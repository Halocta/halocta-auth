import { useEffect, useRef, useState } from "react";
import { ServiceCertificatePicker } from "./ServiceCertificatePicker";
import { Icon } from "./Icon";
import { certificateAPI, type CertificateRequest, type HTTPSMember, type InventoryCertificate } from "./certificateRequests";
import {oneDay, priority} from "./certificateAssessment";
import "./certificate-workplace.css";

type Translate = (zh:string,en:string)=>string;
type Tone = "urgent" | "attention" | "quiet" | "ok";
const reportWindow = 5 * 60000;

function useCertificateList<T>(path:string | null, revision:number, poll=false) {
  const [data,setData]=useState<T[]>();
  const [error,setError]=useState(false);
  useEffect(()=>{
    let active=true, latest=0;
    if (!path) return;
    async function load() {
      const id=++latest;
      try {
        const result=await certificateAPI<T[] | null>(path!);
        if(result!==null&&!Array.isArray(result))throw new Error("Invalid certificate list");
        if(active && id===latest){setData(result ?? []);setError(false);}
      } catch {
        if(active && id===latest)setError(true);
      }
    }
    void load();
    const timer=poll?window.setInterval(load,15000):undefined;
    return ()=>{active=false;window.clearInterval(timer);};
  },[path,revision,poll]);
  return {data,error};
}

function displayDate(raw:string | undefined,english:boolean,withTime=false) {
  if(!raw || !Number.isFinite(Date.parse(raw)))return "—";
  return new Intl.DateTimeFormat(english?"en":"zh-CN",{year:"numeric",month:"short",day:"numeric",
    ...(withTime?{hour:"2-digit",minute:"2-digit"} as const:{})}).format(new Date(raw));
}
function recentReport(m:HTTPSMember, now:number) {
  const seen=Date.parse(m.seen);
  return Number.isFinite(seen) && Math.abs(now-seen)<=reportWindow;
}
function fingerprint(value:string | undefined) {
  const hex=(value || "").replace(/:/g,"").toUpperCase();
  return /^[0-9A-F]{64}$/.test(hex) ? hex : "";
}
function showFingerprint(value:string) {
  return fingerprint(value).match(/../g)?.join(":") || value || "—";
}
function targetMatches(member:HTTPSMember) {
  const observed=fingerprint(member.observed);
  return member.desired>0 && member.generation===member.desired && Boolean(observed) && observed===fingerprint(member.expected);
}
function failureReason(m:HTTPSMember,t:Translate) {
  const reasons:Record<string,[string,string]>={
    verify_chain:["证书链校验失败","The certificate chain failed verification"],
    verify_key:["证书与私钥校验失败","Certificate and key verification failed"],
    identity:["证书未通过入口身份核验","The certificate failed endpoint identity verification"],
    reload:["代理配置校验或重新加载失败","The proxy configuration check or reload failed"],
    handshake:["入口握手未确认目标证书","The TLS handshake did not confirm the target certificate"],
    stale_version:["节点收到了较旧的目标版本","The node received an older target version"],
    delivery:["节点未能完成证书加载","The node could not finish applying the certificate"],
  };
  const label=reasons[m.failureCode||""];
  return label?t(label[0],label[1]):t("节点未提供详细原因，请查看该节点的 HTTPS 服务日志。","The node did not report a cause. Check its HTTPS service logs.");
}
function endpointState(m:HTTPSMember,t:Translate,now:number):{label:string;tone:Tone;rank:number} {
  if(m.result==="failed"&&m.attemptedGeneration&&m.attemptedGeneration!==m.desired&&recentReport(m,now))return {label:t("等待新版本上报","Awaiting new version report"),tone:"attention",rank:2};
  if(!recentReport(m,now))return {label:t("上报待确认","Report out of date"),tone:"attention",rank:2};
  if(m.result==="failed")return {label:t("部署失败","Deployment failed"),tone:"urgent",rank:0};
  if(!m.observed)return {label:t("未观测到证书","No certificate observed"),tone:"attention",rank:2};
  const end=Date.parse(m.expires ?? "");
  if(Number.isFinite(end)&&end<=now)return {label:t("入口证书已过期","Presented certificate expired"),tone:"urgent",rank:0};
  if(!fingerprint(m.observed)||(m.desired>0&&!fingerprint(m.expected)))return {label:t("指纹待核验","Fingerprint unconfirmed"),tone:"attention",rank:2};
  if(m.desired>0&&!targetMatches(m))return {label:t("等待入口加载","Awaiting rollout"),tone:"attention",rank:2};
  if(m.pending)return {label:t("换证待审批","Replacement pending approval"),tone:"attention",rank:3};
  if(!Number.isFinite(end))return {label:t("有效期待核验","Expiry unknown"),tone:"attention",rank:2};
  if(end-now<=30*oneDay)return {label:t("入口证书即将到期","Presented certificate expiring"),tone:"attention",rank:2};
  return m.desired>0 ? {label:t("已核对目标指纹","Target fingerprint matched"),tone:"ok",rank:5} :
    {label:t("已观测到证书","Certificate observed"),tone:"quiet",rank:5};
}
function href(page:string,fields:Record<string,string>) {return "#/"+page+"?"+new URLSearchParams(fields);}
type Task={id:string;title:string;detail:string;label:string;href:string;rank:number;date:number;tone:Tone};

export function CertificateWorkplace({english,admin}:{english:boolean;admin:boolean}) {
  const t:Translate=(zh,en)=>english?en:zh;
  const [revision,setRevision]=useState(0);
  const inventory=useCertificateList<InventoryCertificate>("certificate-inventory",revision);
  const requests=useCertificateList<CertificateRequest>("certificate-requests",revision);
  const sources=[{...inventory,label:t("已登记证书","Registered certificates")},{...requests,label:t("申请记录","Requests")}];
  const failed=sources.filter(s=>s.error).map(s=>s.label);
  const loading=sources.some(s=>!s.data&&!s.error);
  const tasks:Task[]=[];
  const now=Date.now();
  const issued=(requests.data??[]).flatMap(r=>r.certificate?[{...r.certificate,requestId:r.id}]:[]);
  const records=[...issued,...(inventory.data??[])];
  for (const c of records) {
    const end=Date.parse(c.end),rank=priority(c,now);
    if(rank===5)continue;
    const label=[t("已吊销","Revoked"),t("已过期","Expired"),t("即将到期","Expiring"),t("尚未生效","Not yet valid"),t("期限待核验","Dates unknown")][rank];
    const link=c.requestId?href("ca-inventory",{request:c.requestId}):href("ca-inventory",{certificate:c.legacyName||c.name});
    tasks.push({id:link,title:c.name||c.legacyName||"—",detail:[c.issuer,Number.isFinite(end)?t("到期 ","Expires ")+displayDate(c.end,english):""].filter(Boolean).join(" · "),label,href:link,rank,date:end||0,tone:rank<=1?"urgent":"attention"});
  }
  const certificateTasks=tasks.length;
  const pending=(requests.data??[]).filter(r=>r.state==="pending");
  for(const r of pending)tasks.push({id:r.id,title:r.draft.name||r.id,detail:[r.draft.template,r.requester].filter(Boolean).join(" · "),label:t("待审批","Pending review"),href:href("ca-requests",{id:r.id}),rank:4,date:Date.parse(r.at),tone:"quiet"});
  tasks.sort((a,b)=>a.rank-b.rank||a.date-b.date||a.id.localeCompare(b.id));
  const [limit,setLimit]=useState(6);
  const lanes=[
    {name:t("证书需处理","Certificates to review"),count:certificateTasks,unknown:!inventory.data||!requests.data||inventory.error||requests.error,href:"#/ca-inventory?view=attention",icon:"shield",hint:t("期限与吊销证据","Validity and revocation")},
    {name:admin?t("等待审批","Awaiting approval"):t("我的待审申请","My pending requests"),count:pending.length,unknown:!requests.data||requests.error,href:"#/ca-requests?status=pending",icon:"list",hint:t("检查用途与申请人","Purpose and requester")},
  ];
  return <section className="cert-workplace">
    <header className="cert-pagehead"><div><h1>{t("证书工作台","Certificate workbench")}</h1><p>{t("检查证书有效期与吊销状态，处理签发申请。","Check certificate validity and revocation, and review issuance requests.")}</p></div>
      <a className="button primary" href="#/ca-requests?new=1">{t("申请证书","Request certificate")}<Icon name="arrow" size={16}/></a></header>
    <div className="cert-lanes">{lanes.map(l=><a className="cert-lane" href={l.href} key={l.href}><span><Icon name={l.icon} size={19}/>{l.name}</span>
      <strong>{l.unknown?"—":l.count}</strong><small>{l.hint}<Icon name="chevron" size={15}/></small></a>)}</div>
    <div className="cert-desk"><section className="cert-sheet"><header><h2>{t("处理队列","Work queue")}</h2><button className="cert-link" onClick={()=>setRevision(n=>n+1)}>{t("刷新","Refresh")}</button></header>
      {failed.length>0 && <p className="cert-notice" role="alert">{t("无法刷新：","Could not refresh: ")+failed.join("、")}</p>}
      {tasks.length>0?<ul className="cert-queue">{tasks.slice(0,limit).map(row=><li key={row.id}><a href={row.href}><div><strong>{row.title}</strong><small>{row.detail}</small></div><span className="cert-state" data-tone={row.tone}>{row.label}</span><Icon name="chevron" size={16}/></a></li>)}</ul>:
        <p className="cert-empty" role="status">{loading?t("正在读取处理队列…","Loading work queue…"):failed.length?t("待办数量尚未确认。","The work queue could not be confirmed."):t("当前可见范围内没有待处理事项。","No outstanding items in your visible records.")}</p>}
      {tasks.length>limit&&<button className="cert-more" onClick={()=>setLimit(n=>n+12)}>{t("显示更多","Show more")} · {tasks.length-limit}</button>}
    </section><aside className="cert-sheet cert-tools"><header><h2>{t("签发配置","Issuance configuration")}</h2></header>
      <a href="#/ca"><Icon name="shield"/><span><strong>{t("签发机构与信任","Authorities and trust")}</strong><small>{t("在线签发、企业信任和离线签回","Online issuers, trusted roots and offline signing")}</small></span><Icon name="chevron" size={16}/></a>
      <a href="#/ca-templates"><Icon name="sliders"/><span><strong>{t("证书模板","Certificate templates")}</strong><small>{t("用途、密钥要求和有效期","Usages, key policy and lifetime")}</small></span><Icon name="chevron" size={16}/></a>
    </aside></div>
  </section>;
}

export function ServiceDeployment({english,admin}:{english:boolean;admin:boolean}) {
  const t:Translate=(zh,en)=>english?en:zh;
  const params=new URLSearchParams(location.hash.split("?")[1]);
  const service=params.get("service")||"", node=params.get("node")||"", attention=params.get("view")==="attention";
  const [revision,setRevision]=useState(0);
  const requestId=params.get("request")||"", importedFingerprint=params.get("fingerprint")||"";
  const [choosing,setChoosing]=useState(service&&(requestId||importedFingerprint)?service:"");
  const [published,setPublished]=useState<{service:string;generation:number}>();
  useEffect(()=>{
    const leave=()=>{
      const next=new URLSearchParams(location.hash.split("?")[1]);
      setChoosing(next.has("request")||next.has("fingerprint")?next.get("service")||"":"");
      setPublished(undefined);
    };
    window.addEventListener("hashchange",leave);
    return ()=>window.removeEventListener("hashchange",leave);
  },[]);
  const members=useCertificateList<HTTPSMember>(admin?"certificate-services/targets":null,revision,true);
  const grouped=new Map<string,HTTPSMember[]>();
  const now=Date.now();
  for (const member of members.data??[]) {
    if(service&&member.service!==service)continue;
    const group=grouped.get(member.service);
    if(group)group.push(member);else grouped.set(member.service,[member]);
  }
  const services=[...grouped].filter(([,rows])=>!attention||rows.some(m=>endpointState(m,t,now).rank<5));
  function closePicker(){
    setChoosing("");
    if(requestId||importedFingerprint){
      params.delete("request");params.delete("fingerprint");
      history.replaceState(history.state,"","#/https-endpoints?"+params);
    }
  }
  const target=useRef<HTMLDetailsElement>(null);
  useEffect(()=>{if(target.current){target.current.open=true;target.current.querySelector("summary")?.focus();}},[service,node,Boolean(members.data)]);
  return <section className="cert-workplace"><header className="cert-pagehead"><div><h1>{t("HTTPS 服务管理","HTTPS service management")}</h1><p>{t("查看各服务实际出示的证书，更换证书并跟踪每个节点的生效结果。","Inspect the certificate presented by each service, choose a replacement and track rollout by node.")}</p></div></header>
    {!admin?<p className="cert-notice">{t("服务节点的部署证据需要管理员权限。你可以在证书清单查看有权访问的证书。","An administrator can view endpoint deployment evidence. Your visible certificates are available in the inventory.")} <a href="#/ca-inventory">{t("打开证书清单","Open inventory")}</a></p>:<>
    <div className="cert-scope"><div><a aria-current={!attention&&!service?"page":undefined} href="#/https-endpoints">{t("全部入口","All endpoints")}</a>
    <a aria-current={attention?"page":undefined} href="#/https-endpoints?view=attention">{t("需核对","Needs review")}</a></div>
    <button className="cert-link" onClick={()=>setRevision(n=>n+1)}>{t("刷新上报","Refresh reports")}</button></div>
    {published&&<p role="status" className="cert-binding-success">{t(`已为 ${published.service} 设置目标版本 ${published.generation}。请查看节点上报确认生效。`,`Target generation ${published.generation} assigned to ${published.service}. Check node reports to confirm rollout.`)}</p>}
    {service&&<p className="cert-filter">{t("当前服务","Selected service")} · {service} <a href="#/https-endpoints">{t("清除筛选","Clear filter")}</a></p>}
    {members.error&&<p className="cert-notice" role="alert">{t("本次读取入口上报失败。","Could not refresh endpoint reports.")} {members.data?.length?t("以下是上次取得的记录。","Showing the last records received."):""}</p>}
    {!members.data&&!members.error&&<p className="cert-empty" role="status">{t("正在读取入口上报…","Reading endpoint reports…")}</p>}
    {members.data && !members.error && services.length===0 && <p className="cert-empty" role="status">{service?t("未找到该服务的上报记录。","No reports for this service."):attention?t("当前没有需核对的上报记录。","No reported endpoints require review."):t("尚无受管 HTTPS 入口上报。外部负载均衡器的证书需要在设备上核对。","No managed HTTPS endpoint has reported. Verify external load balancers on the device.")}</p>}
    {services.map(([id,rows])=>{
      const targetVersion=rows[0].desired;
      const applied=rows.filter(m=>recentReport(m,now)&&m.result!=="failed"&&targetMatches(m)).length;
      const failed=rows.filter(m=>recentReport(m,now)&&m.result==="failed"&&(!m.attemptedGeneration||m.attemptedGeneration===targetVersion)).length;
      const confirmed=rows.filter(m=>recentReport(m,now)&&fingerprint(m.observed));
      const actual=[...new Set(confirmed.map(m=>fingerprint(m.observed)))];
      const expiry=confirmed.map(m=>m.expires).filter((end):end is string=>!!end&&Number.isFinite(Date.parse(end))).sort((a,b)=>Date.parse(a)-Date.parse(b))[0];
      const addresses=[...new Set(rows.map(m=>m.verifyName))];
      const observedSubject=actual.length===1?(confirmed[0]?.subject||t("已读取证书","Certificate observed")):
        actual.length>1?t(`${actual.length} 张不同证书`,`${actual.length} different certificates`):t("等待有效上报","Awaiting a fresh report");
      return <section className="cert-sheet cert-service" key={id}><header><div><h2>{id}</h2><small>{addresses.join(" · ")}</small></div>
      <button className="button primary" type="button" onClick={()=>{setPublished(undefined);setChoosing(id);}}>{t("选择证书","Choose certificate")}</button></header>
      <dl className="cert-service-overview">
        <div><dt>{t("入口正在出示","Presented by endpoints")}</dt><dd>{observedSubject}</dd>
          <small>{expiry?t("最早到期 ","Earliest expiry ")+displayDate(expiry,english):t("暂无可核验的到期时间","Expiry not reported")}</small></div>
        <div><dt>{t("服务目标证书","Assigned certificate")}</dt><dd>{targetVersion?rows[0].expectedSubject||"—":t("尚未指定","Unassigned")}</dd>
          {targetVersion>0&&<small>{t("目标版本 ","Target generation ")}{targetVersion}</small>}</div>
        <div><dt>{t("节点生效进度","Node rollout")}</dt>{targetVersion&&!members.error?<><dd className="cert-rollout-count">{t(`${applied} / ${rows.length} 已生效`,`${applied} / ${rows.length} applied`)}</dd>
          <progress aria-label={t("节点生效进度","Node rollout")} value={applied} max={rows.length}/>{failed>0&&<small className="cert-rollout-fail">{t(`${failed} 个节点失败`,`${failed} failed`)}</small>}</>:
          <dd>{members.error?t("上报待确认","Reports unavailable"):t(`${rows.length} 个节点已登记`,`${rows.length} registered nodes`)}</dd>}</div>
      </dl>
      {rows.filter(m=>!attention||endpointState(m,t,now).rank<5).map(m=>{const status=endpointState(m,t,now);const addr=m.verifyName.includes(":")&&!m.verifyName.startsWith("[")?"["+m.verifyName+"]":m.verifyName;
        return <details key={m.node} ref={node===m.node&&service===id?target:undefined}><summary><span><strong>{m.node}</strong><small>{addr}{m.port?":"+m.port:""}</small></span><span className="cert-state" data-tone={members.error?"attention":status.tone}>{members.error?t("上次上报","Previous report"):status.label}</span><Icon name="down" size={16}/></summary>
          {m.result==="failed"&&<p className="cert-node-failure"><strong>{t("最近一次失败","Last failed attempt")}{m.attemptedGeneration?" · "+t("版本 ","Generation ")+m.attemptedGeneration:""}</strong> {failureReason(m,t)}</p>}
          <div className="cert-evidence"><section><h3>{t("入口实际出示","Presented by endpoint")}</h3><dl>
          <dt>{t("证书主体","Subject")}</dt><dd>{m.subject||"—"}</dd><dt>{t("签发者","Issuer")}</dt><dd>{m.issuer||"—"}</dd><dt>{t("有效期至","Expires")}</dt><dd>{displayDate(m.expires,english,true)}</dd><dt>SHA-256</dt><dd><code>{showFingerprint(m.observed)}</code></dd></dl></section>
          <section><h3>{t("平台期望部署","Deployment target")}</h3>{m.desired>0?<dl><dt>{t("目标主体","Target subject")}</dt><dd>{m.expectedSubject||"—"}</dd><dt>{t("目标版本","Target generation")}</dt><dd>{m.desired}</dd><dt>SHA-256</dt><dd><code>{showFingerprint(m.expected)}</code></dd></dl>:<p>{t("尚无平台下发的目标版本。","No deployment target has been assigned.")}</p>}</section></div>
          <p className="cert-report-time">{t("上报版本","Reported generation")} {m.generation} · {t("最近上报","Last report")} {displayDate(m.seen,english,true)}</p>
        </details>;})}</section>;})}
    {choosing&&<ServiceCertificatePicker key={choosing+requestId+importedFingerprint} service={choosing} english={english} requestId={requestId} importedFingerprint={importedFingerprint} close={closePicker} applied={result=>{closePicker();setPublished(result);setRevision(n=>n+1);}}/>}
    </>}
  </section>;
}
