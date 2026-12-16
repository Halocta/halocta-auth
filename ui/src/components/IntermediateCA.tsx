import {useEffect, useRef, useState, type FormEvent} from "react";
import {certificateAPI, downloadOfflineCATool, saveFile} from "./certificateRequests";
import {byteLength, isCertificateBundle} from "../validation";
import {useFieldValidation} from "./FormValidation";

export type IntermediateRequest = {id:string;name:string;csr:string;rootFingerprint:string;csrFingerprint:string};
type Translate=(zh:string,en:string)=>string;
const endpoint="certificate-authorities/intermediates";

export function IntermediateCA({initial,initialCancel=false,t,refresh,close}:{initial:IntermediateRequest|null;initialCancel?:boolean;t:Translate;refresh:()=>Promise<void>;close:()=>void}) {
  const dialog=useRef<HTMLDialogElement>(null);
  const [request,setRequest]=useState(initial);
  const [platform,setPlatform]=useState<"windows"|"bash">(/Windows/i.test(navigator.userAgent)?"windows":"bash");
  const toolCommand=platform==="windows"?".\\halocta-offline-ca.exe":"bash offline-ca.sh";
  const [name,setName]=useState(""),[pem,setPEM]=useState(""),[digest,setDigest]=useState("");
  const [busy,setBusy]=useState(false),[error,setError]=useState(""),[cancel,setCancel]=useState(initialCancel);
  const [confirmed,setConfirmed]=useState(false);
  const uploadVersion=useRef(0);
  const validation = useFieldValidation(() => ({
    name: !cancel && !request && (!name.trim() || byteLength(name.trim())>160 || /[\0\r\n]/.test(name)) &&
      t("请输入有效的中间 CA 名称，最多 160 字节。","Enter an intermediate CA name of up to 160 bytes."),
  }));
  useEffect(()=>{const el=dialog.current;el?.showModal();return ()=>el?.close()},[]);
  async function readPublic(file?:File){
    const version=++uploadVersion.current;
    setError("");setPEM("");setDigest("");setConfirmed(false);
    if(!file)return;
    try {
      if(file.size>32*1024)throw Error(t("证书文件过大。","Certificate file too large."));
      const content=(await file.text()).trim();
      const match=/^-----BEGIN CERTIFICATE-----\s+([a-zA-Z0-9+/=\s]+)\s+-----END CERTIFICATE-----$/.exec(content);
      if(!match || !isCertificateBundle(content,true))throw Error(t("请选择仅含一张公开证书的 PEM 文件。","Select a PEM file containing one public certificate."));
      const der=Uint8Array.from(atob(match[1].replace(/\s/g,"")),c=>c.charCodeAt(0));
      const hash=await crypto.subtle.digest("SHA-256",der);
      if(version===uploadVersion.current){setDigest(Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,"0")).join("").toUpperCase());setPEM(content)}
    } catch(e){if(version===uploadVersion.current)setError(String(e))}
  }
  async function submit(event:FormEvent<HTMLFormElement>){
    event.preventDefault();if(busy||(!cancel&&(!pem||(!request&&!confirmed)))||!validation.check(event.currentTarget))return;setError("");setBusy(true);
    try {
      if(request && cancel){
        await certificateAPI(endpoint+"/"+request.id+"/cancel",{});await refresh();close();
      }else if(request){
        await certificateAPI(endpoint+"/"+request.id+"/activate",{certificate:pem});await refresh();close();
      }else{
        const saved=await certificateAPI<IntermediateRequest>(endpoint,{name:name.trim(),root:pem});
        setRequest(saved);setPEM("");setDigest("");setConfirmed(false);await refresh();
      }
    }catch(e){setError(String(e))}finally{setBusy(false)}
  }
  return <dialog ref={dialog} className="ca-dialog ca-intermediate" aria-label={t("离线根与中间 CA","Offline root and intermediate CA")} onCancel={e=>{e.preventDefault();if(!busy)close()}}>
    <form noValidate onSubmit={submit}><header><h2>{request?t("签回中间 CA","Activate intermediate CA"):t("初始化自有 CA","Initialize internal CA")}</h2></header>
    <div className="ca-form">
      {cancel?<p><strong>{request?.name}</strong><br/>{t("取消后将删除本次申请的中间私钥。已下载的 CSR 将无法在此激活。","Cancellation deletes the pending intermediate key. This CSR can no longer be activated.")}</p>:<>
        <p className="ca-note">{request?t("将 CSR 带到离线根所在的电脑，核对指纹并签署。签回前可以关闭此窗口。","Take the CSR to the offline root, compare its fingerprint, and sign it. You can close this window and resume later."):t("在离线电脑生成根 CA，只将公开根证书带回。Halocta Auth 在管理端生成并加密保存中间 CA 私钥。","Generate the root on an offline computer and bring back its public certificate. Halocta Auth generates and encrypts the intermediate key on the management host.")}</p>
        <label>{t("离线电脑系统","Offline computer OS")}<select value={platform} onChange={e=>setPlatform(e.target.value==="windows"?"windows":"bash")}><option value="windows">Windows x64</option><option value="bash">Linux / macOS</option></select></label>
        <div><button type="button" className="ca-link" onClick={()=>downloadOfflineCATool(platform).catch(e=>setError(String(e)))}>{t("下载离线工具","Download offline tool")} ({platform==="windows"?".exe":"Bash / OpenSSL"})</button>
        {request&&<button type="button" className="ca-link" onClick={()=>saveFile(new Blob([request.csr]),"intermediate.csr")}>{t("下载中间 CA 的 CSR","Download intermediate CSR")}</button>}</div>
        <code className="ca-command">{toolCommand} {request?"sign root-ca intermediate.csr intermediate.crt":'init root-ca "Halocta Root CA"'}</code>
        {request&&<details className="ca-adcs-help">
          <summary>{t("使用 Windows AD CS 签回","Return a certificate issued by Windows AD CS")}</summary>
          <p>{t("将本次 CSR 交给已登记的根 CA，使用从属 CA 模板。记录 Windows 返回的请求编号。同一名称可能对应多次申请。","Submit this CSR to the registered root with a subordinate CA template. Record the Windows request ID. Several requests can share a subject name.")}</p>
          <p>{t("在签发 CA 的 PowerShell 中查询状态。运行后在提示处输入实际编号。","Run this in PowerShell on the issuing CA. Enter the actual request ID at the prompt.")}</p>
          <pre className="ca-command"><code>{`$requestId = Read-Host 'AD CS request ID'
if ($requestId -notmatch '^[1-9][0-9]*$') { throw 'Enter a numeric AD CS request ID' }
certutil.exe -view -restrict "RequestID=$requestId" -out "RequestID,CommonName,Disposition,StatusCode,DispositionMessage"`}</code></pre>
          <p>{t("确认名称和“已颁发”状态后，在同一窗口按编号取回公开证书。若提示选择 CA，请选择刚才查询的 CA。","Confirm the subject and Issued status, then retrieve the public certificate by ID in the same window. If prompted, select the CA you just queried.")}</p>
          <pre className="ca-command"><code>{`$out = Join-Path ([Environment]::GetFolderPath('Desktop')) "Halocta-request-$requestId.cer"
certreq.exe -retrieve $requestId "$out"
if ($LASTEXITCODE -eq 0) { certutil.exe -dump "$out" }`}</code></pre>
          <p>{t("检查基本约束为 CA、路径长度为 0，密钥用法包含 Certificate Signing。选择刚取回的文件，核对下方文件指纹与 dump 中的证书 SHA-256。若显示 CA=FALSE，请核对请求编号和从属 CA 模板，保留本次 Halocta Auth 申请及 CSR。","Check for CA=TRUE, path length 0 and Certificate Signing. Select the retrieved file and compare its fingerprint below with the certificate SHA-256 in the dump. For CA=FALSE, check the request ID and subordinate CA template, and keep this Halocta Auth request and CSR.")}</p>
        </details>}
        {request?<><strong>{request.name}</strong><div className="ca-info"><small>{t("离线根指纹","Offline root fingerprint")} · SHA-256</small><code>{request.rootFingerprint}</code></div><div className="ca-info"><small>CSR SHA-256</small><code>{request.csrFingerprint}</code></div></>:<label>{t("中间 CA 名称","Intermediate CA name")}<input {...validation.field("name")} required disabled={busy} maxLength={160} value={name} onChange={e=>setName(e.target.value)} placeholder="Halocta Auth Issuing CA"/>{validation.error("name")}</label>}
        <label key={request?.id||"root"}>{request?t("签回的中间 CA 公开证书","Signed intermediate certificate"):t("离线根的公开证书","Offline root certificate")}
          <input type="file" required accept=".pem,.crt,.cer" disabled={busy} onChange={e=>void readPublic(e.target.files?.[0])}/></label>
        {digest&&<div className="ca-info"><small>{t("文件指纹","File fingerprint")} · SHA-256</small><code>{digest}</code></div>}
        {!request&&digest&&<label className="ca-check"><input type="checkbox" required checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/>{t("已与离线根显示的 SHA-256 指纹核对","I compared this fingerprint with the offline root.")}</label>}
      </>}
      {error&&<p className="ca-error" role="alert">{error}</p>}
    </div><footer>
      {request&&!cancel&&<button type="button" className="ca-link" disabled={busy} onClick={()=>{setCancel(true);setError("")}}>{t("取消申请","Cancel request")}</button>}
      <button type="button" className="button secondary" disabled={busy} onClick={()=>cancel?setCancel(false):close()}>{cancel?t("返回","Back"):t("关闭","Close")}</button>
      <button className="button primary" disabled={busy||(!cancel&&(!pem||(!request&&!confirmed)))}>{cancel?t("确认取消","Confirm cancellation"):request?t("验证并启用","Verify and activate"):t("生成中间 CA 的 CSR","Generate intermediate CSR")}</button>
    </footer></form>
  </dialog>
}
