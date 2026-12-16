import { useRef, useState, type FormEvent } from "react";
import { certificateAPI } from "./certificateRequests";
import { SSODialog } from "./SSODialog";
import { byteLength, isCertificateBundle, isHostname, isIPAddress } from "../validation";
import { useFieldValidation } from "./FormValidation";

type Result = {host:string;issuer:string;expires:string;fingerprint:string;managed:boolean};
type Props = {
  t:(zh:string,en:string)=>string;close:()=>void;registered:()=>void;viewCertificate:(fingerprint:string)=>void;
  startManaged?:boolean;service?:string;registeredCertificate?:{host:string;fingerprint:string};
};

export function ExternalCertificateImport({t,close,registered,viewCertificate,startManaged=false,service,registeredCertificate}:Props) {
  const [mode,setMode]=useState<"register"|"manage">(startManaged||registeredCertificate?"manage":"register");
  const [busy,setBusy]=useState(false),[error,setError]=useState(""),[result,setResult]=useState<Result>();
  const [host,setHost]=useState(registeredCertificate?.host ?? "");
  const sending=useRef(false);
  const manage=mode==="manage";
  const validation = useFieldValidation(() => {
    const value = host.trim();
    const ip = value.startsWith("[") && value.endsWith("]") && value.includes(":") ? value.slice(1,-1) : value;
    return {host: !isHostname(value.replace(/\.$/, "")) && !isIPAddress(ip) &&
      t("请输入实际访问服务使用的域名或 IP 地址。","Enter the hostname or IP address used to access the service.")};
  });
  async function submit(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if(sending.current || !validation.check(e.currentTarget))return;
    const form=e.currentTarget, data=new FormData(form);
    sending.current=true;setBusy(true);setError("");
    try{
      async function read(name:string) {
        const file=data.get(name);
        if(!(file instanceof File)||!file.size)return "";
        if(file.size>64*1024)throw Error(t("文件总大小须在 64 KiB 以内。","The request must fit within 64 KiB."));
        return file.text();
      }
      if(manage&&!window.isSecureContext)throw Error(t("请通过 HTTPS 打开管理台后再上传私钥。","Open the console over HTTPS to upload a private key."));
      const [chain,root]=await Promise.all([read("chain"),manage?read("root"):""]);
      if(/-----BEGIN [^-]*PRIVATE KEY-----/.test(chain+root))throw Error(t("公开证书文件中含有私钥。请选择仅含证书的 PEM 文件。","The public certificate file contains a private key. Choose a certificate-only PEM file."));
      if(!isCertificateBundle(chain))throw Error(t("请选择 PEM 格式的服务器证书及中间证书链。","Choose a PEM-encoded server certificate and intermediate chain."));
      if(root && !isCertificateBundle(root,true))throw Error(t("请选择一张 PEM 格式的公开根证书。","Choose one PEM-encoded public root certificate."));
      if(registeredCertificate){
        const leaf=chain.match(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/);
        if(!leaf)throw Error(t("请选择已登记的服务器证书。","Choose the registered server certificate."));
        const der=Uint8Array.from(atob(leaf[1].replace(/\s/g,"")),c=>c.charCodeAt(0));
        const hash=new Uint8Array(await crypto.subtle.digest("SHA-256",der));
        const fp=Array.from(hash,byte=>byte.toString(16).padStart(2,"0")).join("");
        if(fp!==registeredCertificate.fingerprint.replace(/:/g,"").toLowerCase())
          throw Error(t("所选证书与这条登记记录的指纹不同，请重新选择。","The selected certificate does not match this record’s fingerprint."));
      }
      const payload={mode,host:host.trim(),chain,...(manage?{root,key:await read("key")}:{})};
      if(byteLength(JSON.stringify(payload))>64*1024)throw Error(t("提交内容须在 64 KiB 以内。","The request must fit within 64 KiB."));
      const record=await certificateAPI<Result>("certificate-services/https",payload);
      form.reset();setResult(record);registered();
    }catch(cause){setError(cause instanceof Error?cause.message:String(cause));}
    finally{sending.current=false;setBusy(false);}
  }
  return <SSODialog title={registeredCertificate?t("托管已登记证书","Manage registered certificate"):t("导入外部 HTTPS 证书","Import external HTTPS certificate")} close={close} busy={busy}>
    {result?<><div className="modal-body cert-import"><h3>{result.managed?t("证书已托管","Certificate under management"):t("公开证书已登记","Public certificate registered")}</h3>
      <dl><dt>{t("访问地址","Hostname")}</dt><dd>{result.host}</dd><dt>{t("签发者","Issuer")}</dt><dd>{result.issuer}</dd><dt>{t("有效期至","Expires")}</dt><dd>{result.expires.slice(0,10)}</dd><dt>SHA-256</dt><dd><code>{result.fingerprint}</code></dd></dl>
      <p>{result.managed?t("可在符合域名和用途要求的 HTTPS 服务中选用这张证书。","This certificate can be selected for HTTPS services with matching endpoint names and usage."):
        t("已加入到期跟踪。如需让受管服务选用这张证书，可在此重新导入并选择托管。","Expiry tracking is active. Import the certificate with its matching key to make it available for managed services.")}</p></div>
      <footer className="modal-footer"><button className="button secondary" onClick={close}>{t("完成","Done")}</button>
        <a className={service&&result.managed?"button secondary":"button primary"} href={"#/ca-inventory?fingerprint="+encodeURIComponent(result.fingerprint)} onClick={e=>{
          if(e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;
          e.preventDefault();viewCertificate(result.fingerprint);
        }}>{t("查看这张证书","View this certificate")}</a>
        {service&&result.managed&&<a className="button primary" href={"#/https-endpoints?"+new URLSearchParams({service,fingerprint:result.fingerprint})}>{t("返回服务选择此证书","Review this certificate for the service")}</a>}</footer></>:
    <form noValidate onSubmit={submit}><fieldset className="modal-body cert-import" disabled={busy}>
      {registeredCertificate?<p>{t("补充此证书的签发链和配对私钥。平台会核对登记指纹，验证通过后即可在服务中选用。","Supply this certificate’s chain and matching key. The platform checks its registered fingerprint before making it available for service assignment.")}</p>:<fieldset className="cert-import-modes"><legend>{t("如何使用这张证书？","How will you use this certificate?")}</legend>
        <label><input type="radio" name="mode" checked={!manage} onChange={()=>{setMode("register");setError("");}}/><span><strong>{t("登记公开证书","Register public certificate")}</strong><small>{t("查看证书身份和到期时间，私钥由设备保管。","Track identity and expiry. The key stays on your device.")}</small></span></label>
        <label><input type="radio" name="mode" checked={manage} onChange={()=>{setMode("manage");setError("");}}/><span><strong>{t("托管并供服务使用","Manage for service use")}</strong><small>{t("加密保管配对私钥，供符合条件的服务选用。","Retain the matching key encrypted for eligible services.")}</small></span></label>
      </fieldset>}
      <label>{t("访问域名或 IP","Hostname or IP")}<input {...validation.field("host")} value={host} onChange={e=>setHost(e.target.value)} required maxLength={253} autoComplete="off" placeholder="sso.example.com"/>{validation.error("host")}</label>
      <label>{manage?t("服务器证书及中间证书链（PEM）","Server certificate and intermediate chain (PEM)"):t("公开服务器证书（PEM）","Public server certificate (PEM)")}<input required type="file" name="chain" accept=".pem,.crt,.cer"/>{manage&&<small>{t("服务证书放在第一张，其后依次放入中间证书。","Place the server certificate first, followed by the intermediates.")}</small>}</label>
      {manage&&<>
        <label>{t("配对的私钥（PEM）","Matching private key (PEM)")}<input required type="file" name="key" accept=".pem,.key"/><small>{t("使用未加密 PEM 文件。平台完成配对校验后加密保存。","Use an unencrypted PEM file. The platform verifies the pair and stores the key encrypted.")}</small></label>
        <details><summary>{t("使用企业内部根 CA","Use a private enterprise root")}</summary><label>{t("公开根证书（PEM）","Public root certificate (PEM)")}<input type="file" name="root" accept=".pem,.crt,.cer"/></label></details>
      </>}
      {error&&<p className="cert-notice" role="alert">{error}</p>}</fieldset>
      <footer className="modal-footer"><button type="button" className="button secondary" onClick={close} disabled={busy}>{t("取消","Cancel")}</button><button type="submit" className="button primary" disabled={busy}>{busy?t("正在校验…","Verifying…"):manage?t("校验并托管","Verify and manage"):t("登记证书","Register certificate")}</button></footer>
    </form>}
  </SSODialog>;
}
