import { useEffect, useRef, useState } from "react";
import { certificateAPI } from "./certificateRequests";
import { SSODialog } from "./SSODialog";

type Choice = {
  assetId:string; source:"internal"|"external"; requestId?:string; name:string; issuer:string; expires:string; fingerprint:string; needsKey:boolean;
};
type Choices = {
  service:string; generation:number; currentAssetId:string; names:string[]; certificates:Choice[];
};
type Assignment = {service:string;assetId:string;generation:number};
type Props = {
  service:string; english:boolean; requestId?:string; importedFingerprint?:string;
  close:()=>void; applied:(assignment:Assignment)=>void;
};

export function ServiceCertificatePicker({service,english,requestId,importedFingerprint,close,applied}:Props) {
  const t=(zh:string,en:string)=>english?en:zh;
  const [choices,setChoices]=useState<Choices>();
  const [returnNote,setReturnNote]=useState("");
  const [selectedId,setSelectedId]=useState("");
  const [revision,setRevision]=useState(0);
  const [loadError,setLoadError]=useState("");
  const [applyError,setApplyError]=useState("");
  const [review,setReview]=useState(false);
  const [busy,setBusy]=useState(false);
  const sending=useRef(false);
  const keyFile=useRef<HTMLInputElement>(null);
  const reviewHeading=useRef<HTMLHeadingElement>(null);
  const choiceField=useRef<HTMLSelectElement>(null);
  const active=useRef(true);
  useEffect(()=>{active.current=true;return ()=>{active.current=false;};},[]);
  useEffect(()=>{
    let live=true;
    setLoadError("");setChoices(undefined);setSelectedId("");setReview(false);
    certificateAPI<Choices>("certificate-services/choices?"+new URLSearchParams({service})).then(data=>{
      if(!data||data.service!==service||!Number.isSafeInteger(data.generation)||!Array.isArray(data.names)||!Array.isArray(data.certificates)) {
        throw new Error(english?"Invalid certificate list.":"证书列表格式异常。");
      }
      if(live){
        setChoices(data);
        if((requestId||importedFingerprint)&&revision===0){
          const candidate=data.certificates.find(c=>requestId?c.requestId===requestId:c.fingerprint===importedFingerprint);
          if(candidate&&candidate.assetId!==data.currentAssetId)setSelectedId(candidate.assetId);
          setReturnNote(candidate&&candidate.assetId===data.currentAssetId?t("这张证书已经是服务的目标证书。","This certificate is already assigned to the service."):
            candidate?t("已选中刚办理的证书，请核对后应用。","Your certificate is selected. Review it before applying."):
            t("刚办理的证书目前不符合这个服务的条件。请核对入口名称、信任链和证书状态。","The certificate is currently ineligible for this service. Check endpoint names, chain and certificate status."));
        }else setReturnNote("");
      }
    }).catch(error=>{if(live)setLoadError(error instanceof Error?error.message:String(error));});
    return ()=>{live=false;};
  },[service,requestId,importedFingerprint,revision,english]);
  useEffect(()=>{if(review)reviewHeading.current?.focus();},[review]);

  const selected=choices?.certificates.find(c=>c.assetId===selectedId);
  const current=choices?.certificates.find(c=>c.assetId===choices.currentAssetId);
  const date=(raw:string)=>new Date(raw).toLocaleDateString(english?"en":"zh-CN");
  const requestHref="#/ca-requests?"+new URLSearchParams({new:"1",service});
  function edit() {
    setReview(false);setApplyError("");
    requestAnimationFrame(()=>choiceField.current?.focus());
  }
  async function apply(event:React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(!choices||!selected||selected.assetId===choices.currentAssetId||sending.current)return;
    if(!review){setReview(true);return;}
    sending.current=true;setBusy(true);setApplyError("");
    try{
      let key:string|undefined;
      if(selected.needsKey){
        if(!window.isSecureContext)throw new Error(t("请通过 HTTPS 打开管理台后再上传私钥。","Open the console over HTTPS to upload the private key."));
        const file=keyFile.current?.files?.[0];
        if(!file||!file.size)throw new Error(t("请选择配对的 PEM 私钥文件。","Choose the matching PEM private key."));
        if(file.size>64*1024)throw new Error(t("应用请求总大小不能超过 64 KiB。","The assignment request must fit within 64 KiB."));
        key=await file.text();
      }
      if(!active.current)return;
      const payload={service,assetId:selected.assetId,expectedFingerprint:selected.fingerprint,expectedGeneration:choices.generation,key};
      if(new TextEncoder().encode(JSON.stringify(payload)).length>64*1024)throw new Error(t("应用请求总大小不能超过 64 KiB。","The assignment request must fit within 64 KiB."));
      const result=await certificateAPI<Assignment>("certificate-services/assignment",payload);
      if(active.current){
        if(keyFile.current)keyFile.current.value="";
        applied(result);
      }
    }catch(error){
      if(!active.current)return;
      if(error instanceof Error && "status" in error && error.status===409) {
        setApplyError(t("服务状态已变化，已重新读取。请重新选择并核对证书。","The service changed. Review the refreshed choices before applying."));
        setReview(false);setSelectedId("");setChoices(undefined);setRevision(n=>n+1);
      }else setApplyError(error instanceof Error?error.message:String(error));
    }finally{sending.current=false;if(active.current)setBusy(false);}
  }
  return <SSODialog title={t("选择服务证书","Choose service certificate")} close={close} busy={busy}>
    <form onSubmit={apply}>
      <div className="modal-body cert-binding">
        <div className="cert-binding-service"><span>{t("HTTPS 服务","HTTPS service")}</span><strong>{service}</strong></div>
        {returnNote&&<p role="status" className="cert-binding-context">{returnNote}</p>}
        {applyError&&<p role="alert" className="cert-notice">{applyError}</p>}
        {loadError?<p role="alert" className="cert-notice">{t("无法读取可用证书。","Could not load eligible certificates.")} {loadError} <button type="button" className="cert-link" onClick={()=>setRevision(n=>n+1)}>{t("重试","Retry")}</button></p>:
          !choices?<p role="status">{t("正在检查适用于此服务的证书…","Checking certificates for this service…")}</p>:<>
            <dl className="cert-binding-facts">
              <dt>{t("入口域名 / IP","Endpoint names / IPs")}</dt><dd>{choices.names.join(" · ")||"—"}</dd>
              <dt>{t("当前目标证书","Current target")}</dt><dd>{choices.currentAssetId ? <>{current?.name||t("已绑定的证书","Assigned certificate")}<small>{t("版本 ","Generation ")}{choices.generation}</small></> : t("尚未指定","Unassigned")}</dd>
            </dl>
            {!review?<>{choices.certificates.length>0?<label className="cert-binding-field">{t("可用证书","Eligible certificates")}
              <select required ref={choiceField} value={selectedId} onChange={e=>{setSelectedId(e.target.value);setApplyError("");}}>
                <option value="">{t("选择一张证书","Select a certificate")}</option>
                {(["internal","external"] as const).map(source=>{
                  const list=choices.certificates.filter(c=>c.source===source);
                  if(!list.length)return null;
                  return <optgroup key={source} label={source==="internal"?t("内部签发","Internally issued"):t("外部托管","Managed external")}>
                    {list.map(c=><option value={c.assetId} key={c.assetId} disabled={c.assetId===choices.currentAssetId}>
                      {c.name} · {date(c.expires)} · {c.fingerprint.replace(/:/g,"").slice(-8)}{c.assetId===choices.currentAssetId?t("（当前）"," (current)"):""}
                    </option>)}
                  </optgroup>;
                })}
              </select></label>:<p role="status">{t("目前没有适用于全部入口的证书。","No certificate currently covers every endpoint.")}</p>}
              <p className="cert-binding-help">{t("候选证书须在有效期内、通过签发链核验，并覆盖上列全部入口。","Eligible certificates must be valid, pass chain verification and cover every endpoint listed above.")}</p>
              <div className="cert-binding-links"><a href={requestHref}>{t("申请内部证书","Request an internal certificate")}</a>
                <a href={"#/ca-inventory?"+new URLSearchParams({import:"manage",service})}>{t("托管外部证书","Import a managed external certificate")}</a></div></>:
              <h3 ref={reviewHeading} tabIndex={-1}>{t("核对本次应用","Review this assignment")}</h3>}
            {selected&&<div className="cert-binding-preview"><strong>{selected.name}</strong><dl className="cert-binding-facts">
              <dt>{t("来源","Source")}</dt><dd>{selected.source==="internal"?t("内部签发","Internally issued"):t("外部托管","Managed external")}</dd>
              <dt>{t("签发机构","Issuer")}</dt><dd>{selected.issuer}</dd><dt>{t("有效期至","Expires")}</dt><dd>{date(selected.expires)}</dd>
              <dt>SHA-256</dt><dd><code>{selected.fingerprint}</code></dd>
              <dt>{t("配对私钥","Matching key")}</dt><dd>{selected.needsKey?t("应用时提供 PEM 文件","Provide a PEM file when applying"):t("平台已托管","Held by the platform")}</dd>
            </dl></div>}
            {review&&selected?.needsKey&&<label className="cert-binding-field">{t("配对的 PEM 私钥","Matching PEM private key")}
              <input type="file" ref={keyFile} required accept=".pem,.key" disabled={busy}/>
              <small>{t("请选择签发时对应的未加密私钥。平台核对配对关系后加密保存，供此服务的节点加载。","Use the unencrypted private key corresponding to this certificate. The platform verifies the match and encrypts the key for this service's nodes.")}</small>
            </label>}
            {review&&<p>{t("确认后，受管节点将陆续加载新证书。返回服务页可查看每台节点的实际上报。","After confirmation, managed nodes load the certificate. Follow their reports on the service page.")}</p>}
          </>}
      </div>
      <footer className="modal-footer"><button className="button secondary" type="button" disabled={busy} onClick={review?edit:close}>{review?t("上一步","Back"):t("取消","Cancel")}</button>
        <button className="button primary" type="submit" disabled={!selected||busy}>{busy?t("正在应用…","Applying…"):review?t("确认应用","Confirm assignment"):t("核对应用","Review assignment")}</button>
      </footer>
    </form>
  </SSODialog>;
}
