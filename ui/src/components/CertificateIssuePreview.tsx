import {useModalDialog} from "./useModalDialog";
import {Icon} from "./Icon";
import {useEffect,useId,useRef,useState,type FormEvent} from "react";
import {validDomain,validServiceIP,selectedFunctions,functionLabel,type CertificateProfile} from "./CertificateTemplate";
import {certificateAPI,saveFile,type HTTPSMember,type RequestPerson,type CertificateRequest} from "./certificateRequests";
function escapeDN(value:string){return value.replace(/[,+"\\<>;]|^#|^ | $/g,char=>"\\"+char);}
type Translate=(zh:string,en:string)=>string;
type SANProps = {
 kind:"dns"|"ip"; primary:string; values:string[]; draft:string;
 onDraft(value:string):void; onChange(values:string[]):void; t:Translate;
};
function addressKey(value:string){
 const name=value.trim().toLowerCase();
 return name.includes(":") && validServiceIP(name)?new URL("http://["+name+"]").hostname.slice(1,-1):name;
}
function SANField({kind,primary,values,draft,onDraft,onChange,t}:SANProps){
 const id=useId(), field=useRef<HTMLInputElement>(null);
 const [error,setError]=useState("");
 const dns=kind==="dns";
 const label=dns?t("附加域名（DNS SAN）","Additional hostnames (DNS SAN)"):t("附加 IP 地址（IP SAN）","Additional IP addresses (IP SAN)");
 
 function add(){
   const value=addressKey(draft);
   if(!(dns?validDomain(value):validServiceIP(value)))setError(dns?t("请输入完整域名，例如 app.example.com。","Enter a fully qualified hostname, such as app.example.com."):t("请输入有效的 IPv4 或 IPv6 地址。","Enter a valid IPv4 or IPv6 address."));
   else if(addressKey(primary)===value || values.includes(value))setError(t("该地址已包含在本次申请中。","This address is already included."));
   else {onChange([...values,value]);onDraft("");setError("");}
   field.current?.focus();
 }
 return <fieldset className="ca-san-field"><legend>{label}</legend>
   <div className="ca-san-entry"><input id={id} ref={field} aria-label={label} value={draft} autoComplete="off" spellCheck={false}
     placeholder={dns?"app.example.com":"192.0.2.10"} aria-invalid={!!error} aria-describedby={id+"-help"}
     onChange={e=>{onDraft(e.target.value);setError("")}} onKeyDown={e=>{if(e.key==="Enter"&&!e.nativeEvent.isComposing){e.preventDefault();if(draft.trim())add()}}}/>
     <button type="button" className="button secondary" onClick={add} disabled={!draft.trim()}>{t("添加","Add")}</button>
   </div>
   <small id={id+"-help"} role={error?"alert":undefined} className={error?"ca-error":undefined}>{error||t("输入后按回车或点击添加。","Press Enter or Add to include the address.")}</small>
   {values.some(v=>v!==primary)&&<ul className="ca-san-values">{values.filter(v=>v!==primary).map(v=><li key={v}><span>{v}</span><button type="button" className="ca-link" aria-label={t("移除 ","Remove ")+v} onClick={()=>onChange(values.filter(other=>other!==v))}>{t("移除","Remove")}</button></li>)}</ul>}
 </fieldset>;
}
export function CertificateIssuePreview({profiles,t,actor,initialTemplate,initialService="",canReview,loadPeople,close,save}:{
  profiles:CertificateProfile[];t:Translate;actor:string;initialTemplate:string;initialService?:string;canReview:boolean;
  loadPeople():Promise<RequestPerson[]>;close():void;save(record:CertificateRequest):void;
}) {
  const dialog=useModalDialog(), heading=useRef<HTMLHeadingElement>(null);
  const [step,setStep]=useState(0), [discard,setDiscard]=useState(false);
  const [submission]=useState(()=>Array.from(crypto.getRandomValues(new Uint8Array(16)),v=>v.toString(16).padStart(2,"0")).join(""));
  const [name,select]=useState(initialTemplate), [owner,setOwner]=useState(actor);
  const [people,setPeople]=useState<RequestPerson[]>([]), [peopleError,setPeopleError]=useState("");
  const [primary,setPrimary]=useState(""), [subject,setSubject]=useState(""), [uri,setURI]=useState("");
  const [dns,setDNS]=useState<string[]>([]), [ips,setIPs]=useState<string[]>([]);
  const [dnsDraft,setDNSDraft]=useState(""), [ipDraft,setIPDraft]=useState("");
  const [mode,setMode]=useState<""|"hold"|"download"|"csr">(""), [key,setKey]=useState("");
  const [note,setNote]=useState(""), [csr,setCSR]=useState("");
  const [material,setMaterial]=useState<{csr:string;key:string;inputs:string}|null>(null);
  const [saved,setSaved]=useState(false), [busy,setBusy]=useState(false), [error,setError]=useState("");
  const [members,setMembers]=useState<HTTPSMember[]>([]);
  const [targetsLoaded,setTargetsLoaded]=useState(false);
  const seededService=useRef("");
  const [targetError,setTargetError]=useState(""), [targetAttempt,retryTargets]=useState(0);
  const profile=profiles.find(p=>p.name===name);
  const eligible=!!profile&&canReview&&profile.scenario==="https"&&profile.enrollment!=="csr"&&selectedFunctions(profile).includes("serverAuth");
  const alive=useRef(true), running=useRef(false), fileRead=useRef(0);
  useEffect(()=>{alive.current=true;return()=>{alive.current=false;};},[]);
  useEffect(()=>{
    if(!canReview)return; let active=true;
    loadPeople().then(users=>{if(active)setPeople(users);}).catch(e=>{if(active)setPeopleError(String(e));});
    return ()=>{active=false;};
  },[canReview,loadPeople]);
  useEffect(()=>{
    if(!initialService||!canReview)return; let active=true;
    setTargetError("");setTargetsLoaded(false);
    certificateAPI<HTTPSMember[]>("certificate-services/targets").then(data=>{if(active){setMembers(data||[]);setTargetsLoaded(true);}})
      .catch(e=>{if(active)setTargetError(String(e));});
    return ()=>{active=false;};
  },[initialService,canReview,targetAttempt]);
  useEffect(()=>{heading.current?.focus();},[step,discard]);
  const dnsIdentity=!!profile&&/dns|fqdn/.test(profile.identity);
  const userIdentity=!!profile&&profile.identity.startsWith("user-");
  const acceptsIP=!!profile&&["web-dns","web-dns-ip","gateway-dns","gateway-dns-ip"].includes(profile.identity);
  const acceptsDNS=!!profile&&(dnsIdentity||selectedFunctions(profile).includes("serverAuth"));
  const needsURI=!!profile&&["workload-uri","service-dns-uri"].includes(profile.identity);
  const cn=dnsIdentity?addressKey(primary):userIdentity?owner:subject.trim();
  const primaryIP=dnsIdentity&&validServiceIP(cn);
  const selectedDNS=dnsIdentity&&cn&&!primaryIP?[cn,...dns.filter(v=>v!==cn)]:dns;
  const selectedIPs=primaryIP?[cn,...ips.filter(v=>v!==cn)]:ips;
  const subjectDN=profile?([["CN",cn],["OU",profile.orgUnit],["O",profile.organization]].filter(([,v])=>v).map(([k,v])=>k+"="+escapeDN(v!)).join(", ")):"";
  const keyMode=mode||(eligible?"hold":profile?.enrollment==="managed"?"download":"csr");
  const managed=keyMode!=="csr", holdKey=keyMode==="hold";
  const actualKey=key||profile?.key||"";
  const input={...(initialService?{originService:initialService}:{}),...(holdKey?{holdKey:true}:{}),template:name,owner,dns:selectedDNS,commonName:dnsIdentity?cn:undefined,subject,ipAddresses:selectedIPs,uri,key:actualKey,method:managed?"managed":"csr"};
  const inputSignature=JSON.stringify(input);
  const prepared=material?.inputs===inputSignature?material:null;
  const targets=[...new Set(members.filter(m=>m.service===initialService).map(m=>addressKey(m.verifyName)))];
  const missing=targets.filter(address=>!selectedDNS.includes(address)&&!selectedIPs.includes(address));
  useEffect(()=>{
    if(!initialService || !targetsLoaded || seededService.current===name || !targets.length)return;
    seededService.current=name;
    if(!primary && !dns.length && !ips.length) {
      setPrimary(targets[0]);
      setDNS(targets.slice(1).filter(v=>!validServiceIP(v)));
      setIPs(targets.slice(1).filter(validServiceIP));
    }
  },[name,initialService,targetsLoaded,members,primary,dns.length,ips.length]);
  const steps=[t("申请对象","Identity"),t("密钥与交付","Key and delivery"),t("核对提交","Review")];
  function chooseTemplate(value:string) {
    select(value);setMode("");setKey("");setMaterial(null);setSaved(false);
    setDNS([]);setIPs([]);setDNSDraft("");setIPDraft("");setPrimary("");setSubject("");setURI("");
    fileRead.current++;setCSR("");setError("");
  }
  function move(next:number){setError("");setStep(next);}
  function closeOrConfirm() {
    if(running.current)return;
    if(material?.key && !saved && !discard){setDiscard(true);return;}
    close();
  }
  function readCSR(value:string) {
    if(/-----BEGIN [^-]*PRIVATE KEY-----/.test(value)){setError(t("这里需要 CSR 公共请求文件，请将私钥保留在原设备。","Supply a public CSR here. Keep the private key on the originating device."));setCSR("");return;}
    setCSR(value);setError("");
  }
  function selectFile(file:File|undefined) {
    const version=++fileRead.current;
    if(!file)return;
    if(file.size>32768){setCSR("");setError(t("请选择 32 KB 以内的 CSR。","Choose a CSR of 32 KB or less."));return;}
    file.text().then(value=>{if(alive.current&&fileRead.current===version)readCSR(value);})
      .catch(()=>{if(alive.current&&fileRead.current===version){setCSR("");setError(t("文件读取失败，请重新选择。","The file could not be read. Choose it again."));}});
  }
  function checkIdentity() {
    if(!profile)return t("请选择签发模板。","Choose an issuance template.");
    if(initialService && (!targetsLoaded || !targets.length))return t("无法核实原服务入口，请检查登记状态后重试。","The original service endpoint could not be verified. Check registration and retry.");
    if(!cn || cn.length>253 || /[\r\n\0]/.test(cn))return t("请填写有效的证书主体。","Enter a valid certificate subject.");
    if(dnsIdentity && !validDomain(cn) && !(acceptsIP&&primaryIP))return t("请填写符合模板的主要域名或 IP。","Enter a primary name allowed by this template.");
    if(dnsDraft.trim()||ipDraft.trim())return t("请先添加或清除尚未加入的备用地址。","Add or clear the uncommitted alternative name first.");
    if(needsURI && !/^[a-z][a-z\d+.-]*:[^\s]+$/i.test(uri))return t("请填写包含协议的绝对 URI。","Enter an absolute URI with its scheme.");
    if(["user-email","user-upn"].includes(profile.identity)&&!/^\S+@[^@\s]+$/.test(owner))return t("此模板需要以邮件地址或 UPN 命名的负责人账号。","This template needs an owner account named with an email address or UPN.");
    return "";
  }
  function checkKey() {
    if(missing.length)return t("证书必须包含所选入口地址：","Include the selected endpoint names: ")+missing.join(", ");
    if(!managed && !/^-----BEGIN CERTIFICATE REQUEST-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE REQUEST-----$/.test(csr.trim()))
      return t("请提供一份完整的 PEM 编码 CSR。","Supply one complete PEM-encoded CSR.");
    if(keyMode==="download"&&(!prepared||!saved))return t("请生成并下载与当前申请匹配的私钥。","Generate and download the private key for the current request.");
    return "";
  }
  async function prepare() {
    if(running.current)return;
    running.current=true;setBusy(true);setError("");
    try {
      const pair=await certificateAPI<{key:string;csr:string}>("certificate-requests/prepare",input);
      if(alive.current){setMaterial({...pair,inputs:inputSignature});setSaved(false);}
    } catch(e){if(alive.current)setError(e instanceof Error?e.message:String(e));}
    finally{running.current=false;if(alive.current)setBusy(false);}
  }
  function downloadKey() {
    if(!prepared?.key)return;
    saveFile(new Blob([prepared.key],{type:"application/x-pem-file"}),"request-"+submission.slice(0,8)+"-private-key.pem");
    setSaved(true);setError("");
  }
  async function submit(event:FormEvent) {
    event.preventDefault();
    if(running.current||discard)return;
    const identityError=checkIdentity();
    if(identityError){setStep(0);setError(identityError);return;}
    if(step===0){move(1);return;}
    const keyError=checkKey();
    if(keyError){setStep(1);setError(keyError);return;}
    if(step===1){move(2);return;}
    running.current=true;setBusy(true);setError("");
    try {
      let publicRequest=managed?prepared?.csr:csr.trim();
      if(holdKey&&!publicRequest){
        const pair=await certificateAPI<{key:string;csr:string}>("certificate-requests/prepare",input);
        if(!alive.current)return;
        if(!pair.csr||pair.key)throw new Error(t("服务端未确认私钥托管，请重新申请。","The server did not confirm key custody. Retry the request."));
        setMaterial({csr:pair.csr,key:"",inputs:inputSignature});publicRequest=pair.csr;
      }
      if(!publicRequest)throw new Error(t("缺少已准备的 CSR。","The prepared CSR is missing."));
      const record=await certificateAPI<CertificateRequest>("certificate-requests",{...input,submission,note,csr:publicRequest});
      if(alive.current)save(record);
    } catch(e){if(alive.current)setError(e instanceof Error?e.message:String(e));}
    finally{running.current=false;if(alive.current)setBusy(false);}
  }
  const fact=(label:string,value:string)=><div><dt>{label}</dt><dd>{value}</dd></div>;
  return <dialog ref={dialog} className="enroll-dialog" aria-labelledby="enroll-new-title" onCancel={e=>{e.preventDefault();if(discard)setDiscard(false);else closeOrConfirm();}}>
    <form onSubmit={submit}>
      <header className="enroll-dialog-head"><h2 id="enroll-new-title">{t("申请证书","Request certificate")}</h2>
        <button type="button" className="enroll-close" aria-label={t("关闭","Close")} onClick={closeOrConfirm} disabled={busy}><Icon name="close" size={18}/></button></header>
      {discard?<div className="enroll-dialog-body"><h3 ref={heading} tabIndex={-1}>{t("私钥还未下载","Private key has not been downloaded")}</h3><p>{t("离开会清除这份私钥和未提交的申请。","Leaving discards this key and the unsubmitted request.")}</p></div>:<>
      <ol className="enroll-progress" aria-label={t("申请步骤","Request steps")}>{steps.map((label,i)=><li key={i} aria-current={i===step?"step":undefined} data-done={i<step||undefined}><span>{i<step?<Icon name="check" size={13}/>:i+1}</span>{label}</li>)}</ol>
      <div className="enroll-dialog-body enroll-form">
        <h3 ref={heading} tabIndex={-1}>{[t("这张证书用于谁？","Who will use this certificate?"),t("选择密钥和交付方式","Choose key and delivery"),t("核对签发申请","Review the issuance request")][step]}</h3>
        {step===0 && <>
          {initialService && <div className="enroll-context"><strong>{t("申请用途","Requested for")} · {initialService}</strong>
            <p>{targetError|| (targets.length?t("请核对该组入口的全部地址。","Check the names of every endpoint in this group.")+" "+targets.join(", "):
              targetsLoaded?t("该服务已不在登记列表中。","The service is no longer registered."):t("正在核实登记的入口…","Verifying registered endpoints…"))}</p>
            {(!targets.length && (targetError||targetsLoaded))&&<button type="button" className="ca-link" onClick={()=>retryTargets(n=>n+1)}>{t("重新读取入口","Reload endpoints")}</button>} {targetsLoaded && !targets.length && <a href={"#/https-endpoints?"+new URLSearchParams({service:initialService})}>{t("返回 HTTPS 服务管理","Return to HTTPS service management")}</a>}</div>}
          <label>{t("签发模板","Issuance template")}<select required value={name} onChange={e=>chooseTemplate(e.target.value)}>
            <option value="">{t("请选择证书模板","Choose a certificate template")}</option>{profiles.map(p=><option key={p.name}>{p.name}</option>)}</select></label>
          {!profiles.length&&<p>{t("尚无签发模板。","No issuance templates are available.")} {canReview&&<a href="#/ca-templates">{t("创建证书模板","Create a template")}</a>}</p>}
          {!!initialTemplate&&!profile&&name && <p className="enroll-error" role="alert">{t("链接指定的模板已不可用，请重新选择。","The linked template is unavailable. Choose another template.")}</p>}
          {profile && <>
            <p className="enroll-context">{profile.issuer} · {selectedFunctions(profile).map(f=>functionLabel(f,t)).join(" / ")} · {profile.days}{t(" 天"," days")}</p>
            <label>{t("所属用户 / 负责人","Owner or responsible user")}<select required value={owner} disabled={!canReview} onChange={e=>setOwner(e.target.value)}>
              <option>{actor}</option>{people.filter(p=>p.account!==actor).map(p=><option key={p.account} value={p.account}>{p.label} · {p.account}</option>)}</select></label>
            {peopleError&&<small role="status">{t("其他负责人的列表暂不可用。","Other owners could not be listed.")}</small>}
            {!dnsIdentity&&!userIdentity&&<label>{t("证书主体","Certificate subject")}<input required maxLength={253} value={subject} onChange={e=>setSubject(e.target.value)}/></label>}
            {dnsIdentity&&<label>{t("主要名称（CN）","Primary name (CN)")}<input required value={primary} onChange={e=>setPrimary(e.target.value)} aria-label={t("主要名称（CN）","Primary name (CN)")} maxLength={253} autoCapitalize="none" spellCheck={false} placeholder="app.example.com" aria-describedby="enroll-cn-help"/>
              <small id="enroll-cn-help">{acceptsIP?t("域名或单个 IP 会自动加入 SAN。","The hostname or IP address is included in the SAN."):t("完整域名将同时用于 CN 和 DNS SAN。","The hostname is included in both the CN and DNS SAN.")}</small></label>}
            {acceptsDNS&&<SANField key={name+"-dns"} kind="dns" primary={cn} values={dns} draft={dnsDraft} onDraft={setDNSDraft} onChange={setDNS} t={t}/>}
            {acceptsIP&&<SANField key={name+"-ip"} kind="ip" primary={cn} values={ips} draft={ipDraft} onDraft={setIPDraft} onChange={setIPs} t={t}/>}
            {needsURI&&<label>URI SAN<input required spellCheck={false} value={uri} onChange={e=>setURI(e.target.value)}/></label>}
          </>}
        </>}
        {step===1 && profile && <>
          {(eligible||profile.enrollment==="choice")&&<label>{t("私钥保管方式","Private key custody")}<select value={keyMode} onChange={e=>{
            setMode(e.target.value as "hold"|"download"|"csr");setMaterial(null);setSaved(false);setError("");
          }}>
            {eligible&&<option value="hold">{t("平台托管，供受管服务选用","Platform custody for managed services")}</option>}
            <option value="download">{t("生成私钥，由申请方下载保管","Generate a key for the requester to download")}</option>
            {profile.enrollment==="choice"&&<option value="csr">{t("申请方已有私钥，提交 CSR","Requester submits a CSR for an existing key")}</option>}
          </select></label>}
          {managed?<>
            <label>{t("密钥算法","Key algorithm")}<select value={actualKey} onChange={e=>{setKey(e.target.value);setMaterial(null);setSaved(false);}}>{(profile.allowedKeys||[profile.key]).map(k=><option key={k}>{k}</option>)}</select></label>
            {holdKey?<p className="enroll-context">{t("平台加密保管私钥。签发后，在「系统与部署 → HTTPS 服务管理」选择证书并应用到服务。","The platform encrypts and retains the key. After issuance, choose and apply the certificate in HTTPS service management.")}</p>:
              <div className="enroll-key"><strong>{t("私钥交接","Private key handoff")}</strong><p>{t("私钥只在本次申请窗口提供。保存后，审批通过时再领取配套证书。","Download the private key in this window. Collect the matching certificate after approval.")}</p>
                {!prepared?<button type="button" className="button secondary" disabled={busy} onClick={()=>void prepare()}>{busy?t("正在生成…","Generating…"):t("生成本张证书的私钥和 CSR","Generate private key and CSR for this certificate")}</button>:
                <button type="button" className="button secondary" onClick={downloadKey}>{saved?t("重新下载私钥","Download key again"):t("下载并保管私钥","Download and keep private key")}</button>}
                {saved&&prepared&&<small role="status">{t("已发起下载。请确认文件已保存，再继续。","Download started. Confirm that you have saved the file before continuing.")}</small>}</div>}
          </>:<>
            <label>{t("上传 CSR 文件","Upload a CSR file")}<input type="file" accept=".csr,.pem,.req" onChange={e=>selectFile(e.target.files?.[0])}/></label>
            <label>{t("证书签名请求（PEM）","Certificate signing request (PEM)")}<textarea required rows={5} spellCheck={false} value={csr} maxLength={32768} placeholder="-----BEGIN CERTIFICATE REQUEST-----" onChange={e=>{fileRead.current++;readCSR(e.target.value);}}/></label>
          </>}
        </>}
        {step===2 && profile && <>
          <dl className="enroll-facts enroll-review">
            {fact(t("证书主体 DN","Subject DN"),subjectDN)}{fact(t("负责人","Owner"),owner)}
            {fact(t("签发模板","Issuance template"),profile.name)}{fact(t("签发机构","Issuer"),profile.issuer)}
            {fact(t("用途","Key usages"),selectedFunctions(profile).map(f=>functionLabel(f,t)).join(" · "))}
            {fact(t("有效期","Validity"),profile.days+t(" 天"," days"))}
            {fact(t("密钥与交付","Key and delivery"),holdKey?t("平台托管，签发后由服务选择","Platform custody; assign from a service after issuance"):managed?t("已下载配套私钥","Matching key downloaded"):t("申请方持有私钥","Requester holds the key"))}
            {(selectedDNS.length>0||selectedIPs.length>0||uri) && fact("SAN",[...selectedDNS.map(v=>"DNS:"+v),...selectedIPs.map(v=>"IP:"+v),uri&&"URI:"+uri].filter(Boolean).join(" · "))}
          </dl>
          <label>{t("申请说明（选填）","Request note (optional)")}<textarea rows={2} maxLength={400} value={note} onChange={e=>setNote(e.target.value)}/></label>
        </>}
        {error&&<p role="alert" className="enroll-error">{error}</p>}
      </div></>}
      <footer className="enroll-dialog-footer">{discard?<>
        <button type="button" className="button secondary" onClick={close}>{t("放弃申请","Discard request")}</button>
        <button type="button" className="button primary" onClick={()=>{setStep(1);setDiscard(false);}}>{t("返回保管私钥","Return to key handoff")}</button></>:<>
        <button type="button" className="button secondary" disabled={busy} onClick={step===0?closeOrConfirm:()=>move(step-1)}>{step===0?t("取消","Cancel"):t("上一步","Back")}</button>
        <button className="button primary" type="submit" disabled={busy||!profile||!actor||(!!initialService && (!targetsLoaded||!targets.length))||(step===1&&keyMode==="download"&&(!prepared||!saved))}>{busy?t("处理中…","Processing…"):step===0?t("下一步：密钥与交付","Next: key and delivery"):step===1?t("下一步：核对申请","Next: review request"):t("提交申请","Submit request")}</button></>}
      </footer>
    </form>
  </dialog>;
}
