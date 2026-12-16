import {SAMLMetadata, samlMetadataIssue} from "./SAMLMetadata";
import {SSODialog} from "./SSODialog";
import {DownloadOutlined} from "@ant-design/icons";
import {useEffect,useState} from "react";
import {byteLength, httpsURL, isCertificateBundle} from "../validation";
import {useFieldValidation} from "./FormValidation";

type Connection={protocol?:string;metadata_xml?:string;enabled:boolean;issuer:string;source:string;client_id:string;resource:string;ca_pem?:string;has_secret:boolean;revision:number};
type API={get<T>(path:string):Promise<T>;put(path:string,body:unknown):Promise<unknown>};
const endpoint="/v1/sso/adfs";
export function ADFSSettings({api,admin,english}:{api:API;admin:boolean;english:boolean}){
 const tr=(zh:string,en:string)=>english?en:zh;
 const [data,setData]=useState<{connection:Connection;callback:string}|null>(null);
 const [sources,setSources]=useState<string[]>([]),[draft,setDraft]=useState<Connection|null>(null);
 const [secret,setSecret]=useState(""),[error,setError]=useState(""),[busy,setBusy]=useState(false),[reload,setReload]=useState(0);
 const [reading,setReading]=useState(false);
 const usingSAML=draft?.protocol==="saml";
 const needsSecret = !!draft && (!draft.has_secret || draft.issuer!==data?.connection.issuer || draft.client_id!==data?.connection.client_id);
 const validation = useFieldValidation(() => {
   if (!draft) return {};
   const issuer = httpsURL(draft.issuer);
   return {
     source: (!draft.source || draft.source === "local" || (draft.enabled && !sources.includes(draft.source))) &&
       tr("请选择已配置的 AD 身份源。", "Select a configured AD identity source."),
     metadata: usingSAML && (draft.metadata_xml ? samlMetadataIssue(draft.metadata_xml, true, tr) : tr("请导入 AD FS 元数据。", "Import the AD FS metadata.")),
     issuer: !usingSAML && (!issuer || /\?/.test(draft.issuer) || draft.issuer.endsWith("/")) &&
       tr("请输入 AD FS 发布的 HTTPS Issuer，例如 https://fs.example.com/adfs。", "Enter the HTTPS issuer published by AD FS, such as https://fs.example.com/adfs."),
     client_id: !usingSAML && (!draft.client_id.trim() || byteLength(draft.client_id) > 512) && tr("Client ID 须为 1 至 512 字节。", "Enter a client ID of 1 to 512 bytes."),
     client_secret: !usingSAML && needsSecret && !secret && tr("首次配置或变更 Issuer、Client ID 时，请输入客户端密钥。", "Enter the client secret when configuring or changing the issuer or client ID."),
     resource: !usingSAML && (!draft.resource.trim() || byteLength(draft.resource) > 2048) && tr("Web API 标识须为 1 至 2048 字节。", "Enter a Web API identifier of 1 to 2048 bytes."),
     ca_pem: !usingSAML && !!draft.ca_pem && draft.ca_pem !== data?.connection.ca_pem && !isCertificateBundle(draft.ca_pem) &&
       tr("请输入 PEM 格式的公开 CA 证书。", "Enter a PEM-encoded public CA certificate."),
   };
 });
 useEffect(()=>{if(!admin)return;let active=true;setError("");
  Promise.all([api.get<{connection:Connection;callback:string}>(endpoint),api.get<{identity_sources:{name:string;type:string}[]}>("/v1/identity-sources")]).then(([d,list])=>{if(active){setData(d);setSources(list.identity_sources.filter(x=>x.type==="ad").map(x=>x.name))}}).catch(e=>{if(active)setError(e.message)});
  return ()=>{active=false};
 },[admin,api,reload]);

 function close(){validation.reset();setDraft(null);setSecret("");setError("")}
 async function save(){if(!draft)return;setBusy(true);setError("");
  try{await api.put(endpoint,{...draft,client_secret:secret});close();setReload(v=>v+1)}catch(e){setError(e instanceof Error?e.message:String(e))}finally{setBusy(false)}
 }
 const change=(key:keyof Connection,value:string|boolean)=>setDraft(d=>d&&({...d,[key]:value}));
 const spMetadata=data?.callback?.replace(/callback$/,"saml/metadata")||"";
 const savedSAML=(data?.connection.protocol ?? (data?.connection.revision?"oidc":"saml"))==="saml";
 if(!admin)return <p>{tr("系统管理员可配置联合信任。","System administrators can manage federation.")}</p>;
 return <section className="sso-settings"><div className="page-header"><div><h1>{tr("上游身份提供方","Upstream identity provider")}</h1><p>{tr("员工通过 AD FS 登录，再按 Halocta Auth 的应用访问范围获得授权。","Employees sign in through AD FS. Halocta Auth controls which applications they can access.")}</p></div>
 <button className="button primary" disabled={!data} onClick={()=>{if(data){setSecret("");setError("");setDraft({...data.connection,protocol:data.connection.protocol||(data.connection.revision?"oidc":"saml"),source:data.connection.source||sources[0]||""})}}}>{data?.connection.revision?tr("编辑连接","Edit connection"):tr("配置 AD FS","Configure AD FS")}</button></div>
 {error&&!draft&&<p className="warning-banner" role="alert">{error}<button onClick={()=>setReload(v=>v+1)}>{tr("重试","Retry")}</button></p>}
 {data&&<div className="panel sso-parameters"><h2>Microsoft AD FS</h2><dl>{[
 [tr("状态","Status"),data.connection.enabled?tr("已启用","Enabled"):tr("未启用","Disabled")],
 [tr("协议","Protocol"),data.connection.revision?(data.connection.protocol==="saml"?"SAML 2.0":"OpenID Connect"):"—"],[tr("绑定的身份源","Linked directory"),data.connection.source||"—"],["Issuer",data.connection.issuer||"—"],
 [savedSAML?"ACS":tr("Halocta Auth 回调地址","Halocta Auth redirect URI"),(savedSAML?data.callback.replace(/callback$/,"saml/acs"):data.callback)||tr("请先在接入参数中配置签发者","Configure the Halocta Auth issuer first")]
 ].map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
 <details><summary>{tr("在 AD FS 中登记 Halocta Auth","Register Halocta Auth in AD FS")}</summary>
 {savedSAML?<ol><li>{tr("在 AD FS 管理中添加信赖方信任，导入 Halocta Auth 的 SP 元数据。","Add a relying party trust in AD FS and import the Halocta Auth SP metadata.")} {spMetadata&&<a href={spMetadata}>{tr("下载 SP 元数据","Download SP metadata")}</a>}</li><li>{tr("在声明颁发策略中传递 Windows 帐户名和主 SID，也可分别映射为 halocta_sam 和 halocta_sid。使用 AES-CBC 加密时，将响应签名设为 MessageAndAssertion。","Pass through Windows account name and primary SID, or issue halocta_sam and halocta_sid. Set MessageAndAssertion for AES-CBC encryption.")}</li><li>{tr("将 AD FS 的 FederationMetadata.xml 导入此连接，然后启用。","Import the AD FS FederationMetadata.xml into this connection and enable it.")}</li></ol>:<ol><li>{tr("在应用程序组中创建服务器应用程序和 Web API。将上方回调地址原样登记到服务器应用程序。","In Application Groups, create a server application and Web API. Register the redirect URI shown above.")}</li>
 <li>{tr("给客户端授予 Web API 的 openid 和 allatclaims 权限。","Grant the client openid and allatclaims for the Web API.")}</li>
 <li>{tr("在 Web API 的颁发转换规则中，将 AD 的 sAMAccountName 和主 SID 分别发行为 halocta_sam 和 halocta_sid 两个字符串声明。","In the Web API issuance transform rules, issue sAMAccountName and primary SID as the string claims halocta_sam and halocta_sid.")}</li></ol>}</details></div>}
 {draft&&<SSODialog wide title={tr("配置 AD FS","Configure AD FS")} close={close} busy={busy||reading}>
   <form noValidate onSubmit={e=>{e.preventDefault();if(!busy&&!reading&&validation.check(e.currentTarget))void save()}}>
     <div className="modal-body sso-editor">
       <section><h3>{tr("目录与协议","Directory and protocol")}</h3><div className="field-grid">
         <label><span>{tr("AD 身份源","AD directory")}</span><select {...validation.field("source")} required value={draft.source} onChange={e=>change("source",e.target.value)}><option value="">{tr("请选择身份源","Select a directory")}</option>{Array.from(new Set([...sources,...(draft.source?[draft.source]:[])])).map(v=><option key={v}>{v}</option>)}</select>{validation.error("source")}</label>
         <label><span>{tr("登录协议","Sign-in protocol")}</span><select disabled={reading} value={draft.protocol||"oidc"} onChange={e=>{change("protocol",e.target.value);setError("")}}><option value="saml">SAML 2.0</option><option value="oidc">OpenID Connect</option></select></label>
       </div></section>
       {usingSAML?<section><h3>{tr("交换元数据","Exchange metadata")}</h3>
         <div className="sso-export"><div><strong>{tr("Halocta Auth 服务提供方（SP）","Halocta Auth service provider (SP)")}</strong><small>{spMetadata?tr("在 AD FS 中创建信赖方信任时导入此文件。","Import this file when creating the relying party trust in AD FS."):tr("请先在接入参数中配置签发者。","Configure the issuer in Connection settings first.")}</small></div>
           {spMetadata&&<a className="button secondary compact" href={spMetadata}><DownloadOutlined/>{tr("下载 SP 元数据","Download SP metadata")}</a>}
         </div>
         <SAMLMetadata upstream validation={validation} value={draft.metadata_xml||""} tr={tr} onBusy={setReading} onChange={xml=>{change("metadata_xml",xml);setError("")}}/>
       </section>:<section><h3>{tr("连接凭据","Connection credentials")}</h3><div className="field-grid">
         <label className="span-all"><span>AD FS Issuer</span><input {...validation.field("issuer")} required type="url" placeholder="https://fs.example.com/adfs" value={draft.issuer} onChange={e=>change("issuer",e.target.value)}/>{validation.error("issuer")}</label>
         <label><span>Client ID</span><input {...validation.field("client_id")} required value={draft.client_id} onChange={e=>change("client_id",e.target.value)}/>{validation.error("client_id")}</label>
         <label><span>{tr("客户端密钥","Client secret")}</span><input {...validation.field("client_secret")} autoComplete="new-password" type="password" required={needsSecret} placeholder={!needsSecret?tr("留空保留当前密钥","Leave empty to retain the current secret"):""} value={secret} onChange={e=>setSecret(e.target.value)}/>{validation.error("client_secret")}</label>
         <label className="span-all"><span>{tr("Web API 标识","Web API identifier")}</span><input {...validation.field("resource")} required value={draft.resource} onChange={e=>change("resource",e.target.value)}/>{validation.error("resource")}</label>
         <details className="span-all sso-ca" open={data?.connection.ca_pem?true:undefined}><summary>{tr("内部 CA 证书（可选）","Internal CA certificate (optional)")}</summary><label><span>{tr("PEM 证书","PEM certificate")}</span><textarea {...validation.field("ca_pem")} rows={3} placeholder="-----BEGIN CERTIFICATE-----" value={draft.ca_pem||""} onChange={e=>change("ca_pem",e.target.value)}/>{validation.error("ca_pem")}</label></details>
       </div></section>}
     </div>
     {error&&<p role="alert" className="sso-form-error">{error}</p>}
     <footer className="modal-footer"><label className="sso-enable"><input type="checkbox" checked={draft.enabled} onChange={e=>change("enabled",e.target.checked)}/>{tr("启用 AD FS 联合登录","Enable AD FS federation")}</label>
       <div><button type="button" className="button secondary" onClick={close} disabled={busy||reading}>{tr("取消","Cancel")}</button><button className="button primary" disabled={busy||reading}>{busy?tr("正在保存…","Saving…"):tr("保存","Save")}</button></div>
     </footer>
   </form>
 </SSODialog>}</section>;
}
