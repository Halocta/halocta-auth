import {useState} from "react";
type Translate=(zh:string,en:string)=>string;

export function samlApplicationURL(issuer:string,id:string){
  return new URL(issuer).origin+"/sso/saml/"+encodeURIComponent(id);
}

export function SAMLConnection({issuer,id,tr}:{issuer:string;id:string;tr:Translate}){
  const [notice,setNotice]=useState("");
  if(!issuer)return <p className="warning-banner">{tr("请先在“接入参数”中设置 SSO 对外签发地址。","Set the public issuer under Connection settings first.")}</p>;
  const root=samlApplicationURL(issuer,id);
  async function copy(value:string){
    try{await navigator.clipboard.writeText(value);setNotice(tr("已复制","Copied"));}
    catch{setNotice(tr("请选择字段中的地址并复制。","Select the address in the field and copy it."));}
  }
  return <section className="saml-idp-settings"><h3>{tr("提供给应用的 IdP 参数","IdP settings for the application")}</h3>
    {[["IdP Entity ID",root+"/metadata"],[tr("单点登录 URL","Single sign-on URL"),root+"/sso"],[tr("单点登出 URL（Logout URL）","Single logout URL"),root+"/logout"]].map(([label,url])=>
      <div className="saml-url" key={label}><label><span>{label}</span><input readOnly value={url} onFocus={e=>e.target.select()}/></label>
        <button type="button" className="button secondary compact" aria-label={tr("复制","Copy")+" "+label} onClick={()=>void copy(url)}>{tr("复制","Copy")}</button></div>)}
    <div className="sso-actions"><a href={root+"/signing.cer"} className="button secondary compact">{tr("下载 IdP 签名证书（.cer）","Download IdP signing certificate (.cer)")}</a>
      <a href={root+"/metadata"} className="button secondary compact">{tr("下载 IdP 元数据 XML","Download IdP metadata XML")}</a>
      <span role="status">{notice}</span></div>
  </section>;
}
