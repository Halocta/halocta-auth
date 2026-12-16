import {useEffect,useState} from "react";
import {certificateAPI,type HTTPSMember} from "./certificateRequests";

type Translate=(zh:string,en:string)=>string;
function deliveryStatus(m:HTTPSMember,t:Translate){
  if(m.result==="failed")return t("部署失败，等待重试","Delivery failed, awaiting retry");
  if(m.desired && (m.observed!==m.expected||m.generation!==m.desired))
    return t("已签发，等待入口加载","Issued, awaiting deployment");
  if(m.pending)return t("换证申请待审批","Certificate request awaiting approval");
  return "";
}
export function HTTPSCertificateStatus({t,manage}:{t:Translate;manage():void}){
  const [members,setMembers]=useState<HTTPSMember[]|null>(null);
  const [error,setError]=useState("");
  useEffect(()=>{
    let live=true;
    async function refresh(){
      try{const rows=await certificateAPI<HTTPSMember[]>("certificate-services/targets");
        if(live){setMembers(rows||[]);setError("");}}
      catch(e){if(live)setError(String(e));}
    }
    void refresh();const timer=setInterval(refresh,15000);
    return()=>{live=false;clearInterval(timer);};
  },[]);
  return <section className="ca-panel ca-live-https">
    <header><h2>{t("HTTPS 服务证书","HTTPS service certificates")}</h2>
      <button type="button" className="button secondary" onClick={manage}>{t("申请或导入证书","Request or import a certificate")}</button></header>
    {error&&<p role="alert">{t("入口状态暂时无法更新","Endpoint status could not be refreshed")} · {error}</p>}
    {!members&&!error&&<p role="status">{t("正在读取入口证书…","Reading endpoint certificates…")}</p>}
    {members?.length===0&&<p>{t("尚无入口上报 HTTPS 证书。外部负载均衡的证书请在设备上查看。","No HTTPS endpoint has reported a certificate. Check an external load balancer directly.")}</p>}
    {members?.map(m=>{
      const stale=Boolean(error)||Date.now()-Date.parse(m.seen)>300000, expired=Boolean(m.expires)&&Date.parse(m.expires!)<=Date.now();
      const status=deliveryStatus(m,t);
      const address=m.verifyName.includes(":")?"["+m.verifyName+"]":m.verifyName;
      return <article key={m.service+"/"+m.node}>
        <div className="ca-live-heading"><strong>{address}:{m.port}</strong>
          <span className={"ca-badge"+(stale||expired||!m.observed?" warning":"")}>{stale?t("最近未确认","Last reported"):!m.observed?t("未取得入口证书","No certificate observed"):expired?t("入口证书已过期","Presented certificate expired"):t("正在使用","In use")}</span></div>
        {m.observed&&<dl>
          <div><dt>{t("证书主体","Certificate subject")}</dt><dd>{m.subject}</dd></div>
          <div><dt>{t("签发者","Issuer")}</dt><dd>{m.issuer}</dd></div>
          <div><dt>{t("到期时间","Expires")}</dt><dd>{m.expires?new Date(m.expires).toLocaleString():"—"}</dd></div>
        </dl>}
        {status&&<p className="ca-live-pending"><strong>{status}</strong>{m.expectedSubject&&m.generation!==m.desired&&" · "+m.expectedSubject}</p>}
        <details><summary>{t("查看入口核验详情","Endpoint verification details")}</summary>
          <p>{m.service} · {m.node} · {t("最近上报","Last report")} {new Date(m.seen).toLocaleString()}</p>
          {m.observed&&<p>SHA-256 <code>{m.observed}</code></p>}
          {m.desired>0&&m.expected!==m.observed&&<p>{t("待部署指纹","Target fingerprint")} <code>{m.expected}</code></p>}
        </details>
      </article>;
    })}
  </section>;
}
