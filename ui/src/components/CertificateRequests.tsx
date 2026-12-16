import {useCallback, useEffect, useRef, useState} from "react";
import {Icon} from "./Icon";
import {CertificateIssuePreview} from "./CertificateIssuePreview";
import {selectedFunctions, type CertificateProfile} from "./CertificateTemplate";
import {certificateAPI, downloadCertificate, readRequests, type CertificateRequest, type RequestPerson} from "./certificateRequests";
import {useModalDialog} from "./useModalDialog";
import "./certificate-enrollment.css";

type Translate = (zh: string, en: string) => string;
type State = CertificateRequest["state"];
const labels = {pending:["待审批","Pending review"], issued:["已签发","Issued"], rejected:["已驳回","Rejected"], withdrawn:["已撤回","Withdrawn"]} as const;
const states = Object.keys(labels) as State[];
function readLocation() {
  const params = new URLSearchParams(location.hash.split("?")[1]);
  const status = params.get("status") as State;
  return {
    id:params.get("id") || params.get("request") || "", template:params.get("template") || "",
    creating:params.get("new")==="1", service:params.get("service")||"", status:states.includes(status) ? status : "",
  };
}
function date(value: string | undefined, t:Translate) {
  if (!value) return "—";
  const stamp = new Date(value);
  return Number.isNaN(stamp.getTime()) ? "—" : stamp.toLocaleString(t("zh-CN","en"),{year:"numeric",month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"});
}
function RequestState({state,t}:{state:State;t:Translate}) {
  return <span className="enroll-state" data-state={state}>{t(labels[state][0],labels[state][1])}</span>;
}

export function CertificateRequests({profiles,t,actor,canReview,loadPeople}:{
  profiles?:CertificateProfile[];t:Translate;actor:string;canReview:boolean;loadPeople():Promise<RequestPerson[]>;
}) {
  const [rows,setRows] = useState<CertificateRequest[]>([]);
  const [loaded,setLoaded] = useState(false), [error,setError] = useState("");
  const [query,setQuery] = useState(""), [mine,setMine] = useState(false);
  const [route,setRoute] = useState(readLocation);
  const generation = useRef(0);
  const opener = useRef<HTMLElement|null>(null);
  const createButton = useRef<HTMLButtonElement>(null);
  const reload = useCallback(async () => {
    const id = ++generation.current;
    try {
      const next = await readRequests();
      if (id===generation.current) {setRows(next || []);setLoaded(true);setError("");}
    } catch(e) {
      if (id===generation.current) setError(e instanceof Error?e.message:String(e));
    }
  },[]);
  useEffect(()=>{void reload();return ()=>{generation.current++;};},[reload]);
  useEffect(()=>{
    const changed=()=>setRoute(readLocation());
    window.addEventListener("hashchange",changed);
    return ()=>window.removeEventListener("hashchange",changed);
  },[]);
  function navigate(params:URLSearchParams, replace=false) {
    const next="#/ca-requests"+(params.size?"?"+params.toString():"");
    if (replace) {history.replaceState(history.state,"",next);setRoute(readLocation());}
    else if(location.hash!==next) location.hash=next;
  }
  function paramsForList() {
    const params = new URLSearchParams();
    if (route.status) params.set("status",route.status);
    return params;
  }
  function close() {
    if(route.creating&&route.service){location.hash="#/https-endpoints?"+new URLSearchParams({service:route.service});return;}
    navigate(paramsForList(),true);
    requestAnimationFrame(()=>{const target=opener.current; (target?.isConnected?target:createButton.current)?.focus({preventScroll:true});});
  }
  function open(key:"id"|"new", value:string, from:HTMLElement) {
    opener.current=from;
    const params=paramsForList();
    params.set(key,value);
    navigate(params,true);
  }
  function submitted(record:CertificateRequest) {
    generation.current++;
    setLoaded(true);setError("");setQuery("");
    setRows(previous=>[record,...previous.filter(row=>row.id!==record.id)]);
    const params=new URLSearchParams({id:record.id});
    if(route.service)params.set("service",route.service);
    navigate(params,true);
    void reload();
  }
  const term=query.trim().toLocaleLowerCase();
  const scoped=rows.filter(r=>!mine || r.requester===actor);
  const counts = Object.fromEntries(states.map(state=>[state,scoped.filter(r=>r.state===state).length]));
  const matches = scoped.filter(r=>(!route.status || r.state===route.status) &&
    [r.id,r.draft.name,r.draft.subjectDN,r.draft.owner,r.requester,r.draft.template,r.reviewer,...(r.draft.san||[])].some(v=>v?.toLocaleLowerCase().includes(term)));
  const selected=rows.find(r=>r.id===route.id);
  useEffect(()=>{
    if(!selected || selected.state!=="pending")return;
    const refresh=()=>{if(!document.hidden)void reload();};
    const timer=window.setInterval(refresh,15000);
    window.addEventListener("focus",refresh);
    return ()=>{window.clearInterval(timer);window.removeEventListener("focus",refresh);};
  },[selected?.id,selected?.state,reload]);
  return <section className="ca-console enroll-workspace">
    <header className="enroll-page-head"><div><h1>{t("证书申请","Certificate requests")}</h1>
      <p>{canReview?t("核对申请的身份与用途，签发后将证书交付给使用方。","Review the requested identity and purpose, then deliver the issued certificate."):
        t("提交申请、跟踪审批，并在签发后领取证书。","Submit a request, track its review and collect the issued certificate.")}</p></div>
      <button ref={createButton} type="button" className="button primary" disabled={!actor} onClick={e=>open("new","1",e.currentTarget)}>{t("申请证书","Request certificate")}</button>
    </header>
    <div className="enroll-queue">
      <div className="enroll-queue-tools">
        <div className="enroll-queue-status" role="group" aria-label={t("申请状态","Request status")}>
          {(["",...states] as const).map(state=><button key={state} type="button" aria-pressed={route.status===state}
            onClick={()=>navigate(state?new URLSearchParams({status:state}):new URLSearchParams(),true)}>
            {state?t(labels[state][0],labels[state][1]):t("全部","All")}{loaded && <span>{state?counts[state]:scoped.length}</span>}
          </button>)}
        </div>
        <div className="enroll-search-line"><label className="enroll-search"><Icon name="search" size={17}/>
          <input type="search" aria-label={t("搜索申请","Search requests")} placeholder={t("搜索证书名称、申请单号或负责人","Search by certificate, request ID or owner")} value={query} onChange={e=>setQuery(e.target.value)}/></label>
          {canReview && <select aria-label={t("申请范围","Request scope")} value={mine?"mine":"all"} onChange={e=>setMine(e.target.value==="mine")}><option value="all">{t("所有申请人","All requesters")}</option><option value="mine">{t("我发起的","Requested by me")}</option></select>}
        </div>
      </div>
      {error && <p className="enroll-error" role="alert">{t("无法读取申请。","Could not read requests.")} {error} <button type="button" className="ca-link" onClick={()=>void reload()}>{t("重试","Retry")}</button></p>}
      {route.id && loaded && !selected && !error && <p className="enroll-error" role="alert">{t("这份申请不存在或当前账号无权查看。","This request is missing or unavailable to your account.")} <button className="ca-link" onClick={close}>{t("返回申请列表","Back to requests")}</button></p>}
      <ul className="enroll-rows" aria-label={t("申请列表","Request list")}>{matches.map(r=><li key={r.id}>
        <button type="button" className="enroll-request-row" onClick={e=>open("id",r.id,e.currentTarget)}>
          <span className="enroll-row-identity"><strong>{r.draft.name||r.draft.owner||r.id}</strong><small>{r.draft.template} · {r.draft.owner}</small></span>
          <span className="enroll-row-date"><time dateTime={r.at}>{date(r.at,t)}</time><small>{r.id}</small></span>
          <RequestState state={r.state} t={t}/><Icon name="chevron" size={17}/>
        </button></li>)}</ul>
      {!matches.length && !error && <p role="status" className="enroll-empty">{!loaded?t("正在读取申请…","Loading requests…"):
        query?t("没有与搜索条件匹配的申请。","No requests match this search."):route.status==="pending"?t("没有待审批的申请。","No requests are waiting for review."):
        t("当前范围内没有申请。","No requests in this view.")}</p>}
    </div>
    {route.creating && <EnrollmentStart key={route.template+"|"+route.service} initialService={route.service} initialTemplate={route.template} canReview={canReview} profiles={profiles} t={t} actor={actor} loadPeople={loadPeople}
      close={close} save={submitted}/>}
    {!!selected && !route.creating && <RequestDetail key={selected.id} item={selected} originService={selected.draft.originService||route.service} actor={actor} canReview={canReview} t={t} close={close} reload={reload}
      changed={next=>setRows(current=>current.map(row=>row.id===selected.id?{...row,...next}:row))}/>}
  </section>;
}

function EnrollmentStart(props:{
  profiles?:CertificateProfile[]; t:Translate; actor:string; initialTemplate:string; initialService:string;
  canReview:boolean;loadPeople():Promise<RequestPerson[]>;close():void;save(record:CertificateRequest):void;
}) {
  const [registry,setRegistry]=useState<CertificateProfile[]|null>(props.profiles??null);
  const [error,setError]=useState(""), [attempt,setAttempt]=useState(0);
  useEffect(()=>{
    if(props.profiles){setRegistry(props.profiles);return;}
    let active=true;
    setError("");
    certificateAPI<CertificateProfile[]>("certificate-templates").then(list=>{if(active)setRegistry(list||[]);})
      .catch(e=>{if(active)setError(e instanceof Error?e.message:String(e));});
    return ()=>{active=false;};
  },[props.profiles,attempt]);
  const t=props.t;
  const eligible=registry?.filter(p=>p.scenario==="https" && selectedFunctions(p).includes("serverAuth"));
  if(registry && (!props.initialService || (props.canReview && eligible?.length))) {
    const choices=props.initialService?eligible!:registry;
    return <CertificateIssuePreview {...props} profiles={choices} initialTemplate={props.initialTemplate || (props.initialService?choices[0].name:"")}/>;
  }
  return <StartNotice title={t("申请证书","Request certificate")} close={props.close} closeLabel={t("返回","Back")}>
    {registry && props.initialService ? <><p>{props.canReview?t("此服务需要具有服务端认证用途的 HTTPS 模板。","This service needs an HTTPS template that permits server authentication."):
      t("只有管理员可以从服务发起证书申请。","Administrator access is required to request a certificate from a service.")}</p>
      {props.canReview&&<a className="button primary" href={"#/ca-templates?"+new URLSearchParams({new:"https",service:props.initialService})}>{t("创建 HTTPS 模板","Create HTTPS template")}</a>}</>:
      error?<p role="alert" className="enroll-error">{t("无法读取签发模板。","Could not read issuance templates.")} {error} <button className="ca-link" onClick={()=>setAttempt(n=>n+1)}>{t("重试","Retry")}</button></p>:
      <p role="status">{t("正在读取签发模板…","Loading issuance templates…")}</p>}
  </StartNotice>;
}
function StartNotice({title,close,closeLabel,children}:{title:string;close():void;closeLabel:string;children:React.ReactNode}) {
  const dialog=useModalDialog();
  return <dialog ref={dialog} className="enroll-dialog" aria-labelledby="enroll-start-heading" onCancel={e=>{e.preventDefault();close();}}>
    <header className="enroll-dialog-head"><h2 id="enroll-start-heading">{title}</h2></header><div className="enroll-dialog-body">{children}</div>
    <footer className="enroll-dialog-footer"><button className="button secondary" onClick={close}>{closeLabel}</button></footer>
  </dialog>;
}

function RequestDetail({item,originService,actor,canReview,t,close,reload,changed}:{
  item:CertificateRequest;originService:string;actor:string;canReview:boolean;t:Translate;close():void;reload():Promise<void>;changed(next:Partial<CertificateRequest>):void;
}) {
  const dialog = useModalDialog();
  const [decision,setDecision] = useState<"rejected"|"withdrawn"|null>(null);
  const [reason,setReason] = useState(""), [busy,setBusy] = useState(false), [error,setError] = useState("");
  const busyRef=useRef(false);
  const noteField=useRef<HTMLTextAreaElement>(null);
  useEffect(()=>{if(decision==="rejected")noteField.current?.focus();},[decision]);
  const draft=item.draft;
  const serviceHref="#/https-endpoints?"+new URLSearchParams({service:originService});
  const applyHref=serviceHref+"&"+new URLSearchParams({request:item.id});
  const field=(label:string,value:string|number|undefined)=><div><dt>{label}</dt><dd>{value||"—"}</dd></div>;
  async function decide(state:State) {
    if(busyRef.current||item.state!=="pending")return;
    busyRef.current=true;setBusy(true);setError("");
    try {
      await certificateAPI("certificate-requests/"+encodeURIComponent(item.id)+"/decision",{state,reason:state==="rejected"?reason.trim():""});
      changed({state,reason:state==="rejected"?reason.trim():""});setDecision(null);setReason("");
      await reload();
    } catch(e) {setError(e instanceof Error?e.message:String(e));await reload();}
    finally{busyRef.current=false;setBusy(false);}
  }
  async function download(chain:boolean) {
    try {setError("");await downloadCertificate(item.id,chain);}
    catch(e) {setError(e instanceof Error?e.message:String(e));}
  }
  function onCancel(){if(busy)return;if(decision){setDecision(null);return;}close();}
  return <dialog ref={dialog} className="enroll-dialog" aria-labelledby="enroll-detail-title" onCancel={e=>{e.preventDefault();onCancel();}}>
    <header className="enroll-dialog-head"><div><p>{t("申请详情","Request details")}</p><h2 id="enroll-detail-title">{draft.name||draft.owner}</h2></div>
      <button className="enroll-close" type="button" aria-label={t("关闭","Close")} disabled={busy} onClick={close}><Icon name="close" size={18}/></button></header>
    <div className="enroll-dialog-body">
      <div className="enroll-record-id"><RequestState state={item.state} t={t}/><span>{item.id}</span></div>
      {canReview&&originService&&draft.kind==="https"&&<section className="enroll-context">
        <h3>{t("申请来源","Requested from")} · {originService}</h3>
        <p>{item.state==="issued"?t("证书已签发，可以回到服务核对并应用。","This certificate is issued and ready to review for the service."):
          item.state==="pending"?t("审批中。签发后可从这里回到原服务选用证书。","Awaiting approval. Return here to select the certificate for this service after issuance."):
          t("申请已结束。可以返回服务查看当前证书。","This request is closed. Return to the service to inspect its current certificate.")}</p>
        <a className="button secondary" href={item.state==="issued"?applyHref:serviceHref}>{item.state==="issued"?t("返回服务选择此证书","Review this certificate for the service"):t("查看原服务","View originating service")}</a>
      </section>}
      <section><h3>{t("拟签发身份","Requested identity")}</h3><dl className="enroll-facts">
        {field(t("证书主体 DN","Subject DN"),draft.subjectDN||"CN="+draft.name)}
        {field(t("负责人","Owner"),draft.owner)}
        {field(t("备用名称（SAN）","Alternative names (SAN)"),(draft.san||[]).join(" · "))}
        {field(t("交付位置","Delivery"),draft.delivery||(draft.holdKey?t("平台托管，签发后由服务选择","Platform custody; assign after issuance"):t("由申请方部署","Requester deployment")))}
      </dl></section>
      <section><h3>{t("签发条件","Issuance terms")}</h3><dl className="enroll-facts">
        {field(t("模板","Template"),draft.template)}{field(t("签发机构","Issuer"),draft.issuer)}
        {field(t("用途","Key usages"),draft.eku)}{field(t("公钥算法","Public key"),draft.key)}
        {field(t("有效期","Validity"),draft.days?draft.days+t(" 天"," days"):"—")}
        {field(t("申请方式","Enrollment method"),draft.enrollment==="managed"?t("平台生成密钥","Platform-generated key"):t("申请方提供 CSR","Requester-supplied CSR"))}
      </dl></section>
      <section><h3>{t("办理记录","Request history")}</h3><dl className="enroll-facts">
        {field(t("提交人","Requester"),item.requester)}{field(t("提交时间","Submitted"),date(item.at,t))}
        {draft.note && field(t("申请说明","Request note"),draft.note)}
        {item.reviewer && field(t("审批人","Reviewer"),item.reviewer)}
        {item.reviewedAt && field(t("处理时间","Decision time"),date(item.reviewedAt,t))}
        {item.reason && field(t("驳回原因","Reason for rejection"),item.reason)}
      </dl></section>
      {item.state==="issued" && <section className="enroll-result"><h3>{t("领取证书","Collect certificate")}</h3>
        <div className="enroll-downloads"><button type="button" className="button primary" onClick={()=>void download(false)}>{t("下载证书","Download certificate")}</button>
          <button type="button" className="button secondary" onClick={()=>void download(true)}>{t("下载证书链","Download chain")}</button>
          {canReview&&!originService&&draft.kind==="https"&&<a href="#/https-endpoints">{t("前往 HTTPS 服务管理","Open HTTPS service management")}</a>}
          <a href={"#/ca-inventory?request="+encodeURIComponent(item.id)}>{t("查看对应证书","View issued certificate")} <Icon name="arrow" size={15}/></a></div>
      </section>}
      {decision && item.state==="pending" && <section className="enroll-decision">
        {decision==="rejected"?<label>{t("驳回原因","Reason for rejection")}<textarea ref={noteField} rows={3} maxLength={400} value={reason} onChange={e=>setReason(e.target.value)}/></label>:
          <p>{t("撤回后，这份申请将停止审批。若仍需证书，请重新提交申请。","Withdrawing ends this review. Submit a new request if you still need the certificate.")}</p>}
      </section>}
      {error && <p role="alert" className="enroll-error">{error}</p>}
    </div>
    <footer className="enroll-dialog-footer"><button className="button secondary" type="button" disabled={busy} onClick={onCancel}>{decision?t("取消操作","Cancel action"):t("返回","Back")}</button>
      {item.state==="pending" && <div>{decision?
        <button type="button" className="button danger" disabled={busy || (decision==="rejected" && !reason.trim())} onClick={()=>void decide(decision)}>{decision==="rejected"?t("确认驳回","Confirm rejection"):t("确认撤回","Confirm withdrawal")}</button>:
        <>{item.requester===actor && <button type="button" className="ca-link" disabled={busy} onClick={()=>setDecision("withdrawn")}>{t("撤回申请","Withdraw request")}</button>}
          {canReview && <><button type="button" className="button secondary" disabled={busy} onClick={()=>setDecision("rejected")}>{t("驳回","Reject")}</button>
          <button type="button" className="button primary" disabled={busy} onClick={()=>void decide("issued")}>{busy?t("处理中…","Processing…"):t("批准并签发","Approve and issue")}</button></>}</>}</div>}
    </footer>
  </dialog>;
}
