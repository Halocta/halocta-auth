import {ADSourceGroups, type ADLink} from "./UserGroupEditor";
import {SAMLConnection,samlApplicationURL} from "./SAMLConnection";
import {SAMLMetadata, samlMetadataIssue} from "./SAMLMetadata";
import {useEffect, useState} from "react";
import {ApplicationIcon,IconEditor} from "./SSOIcon";
import {SSODialog as Dialog} from "./SSODialog";
import {byteLength, httpsURL, isCertificateBundle, isSSOPublicDomain} from "../validation";
import {useFieldValidation} from "./FormValidation";

type ManualSP={entity_id:string;acs_url:string;logout_url?:string;allow_unsigned_login?:boolean;signing_certificate?:string};
const emptySP:ManualSP={entity_id:"",acs_url:""};
type Application = {ad_groups?: ADLink[];saml_username_attribute?:string;saml_allow_long_relay_path?:boolean;manual_sp?:ManualSP;protocol?:string;metadata_xml?:string;icon?:string;id:string; name:string; launch_url:string; redirect_uris:string[]; sources:string[]; groups:string[]; enabled:boolean};
type Registry = {issuer:string; applications:Application[]};
type API = {
  get<T>(path:string):Promise<T>;
  post<T>(path:string,body:unknown):Promise<T>;
  put(path:string,body:unknown):Promise<unknown>;
};
type Translate = (zh:string,en:string)=>string;
const path="/v1/sso/applications";
const emptyApplication:Application={id:"",name:"",launch_url:"",redirect_uris:[],sources:[],groups:[],enabled:false};
const message=(error:unknown)=>error instanceof Error?error.message:String(error);

function employeePortal(issuer?:string) {
  if (!issuer) return "";
  try {
    const url = new URL(issuer);
    if (url.protocol === "https:" && !url.username && !url.password && url.pathname.replace(/\/$/, "") === "/employee/oidc") {
      return new URL("/employee/", url.origin).href;
    }
  } catch { /* An issuer can be absent during initial configuration. */ }
  return "";
}

function groupSummary(app:Application,tr:Translate) {
  const labels=[...(app.groups??[]),...(app.ad_groups??[]).map(g=>g.source+" / "+(g.name||g.dn))];
  return labels.join("、")||tr("不限用户组","Any group membership");
}

function ScopePicker({label,choices,value,onChange,all,tr}:{label:string;choices:string[];value:string[];onChange:(values:string[])=>void;all:string;tr:Translate}){
  const options=Array.from(new Set([...choices,...value]));
  return <fieldset className="sso-scope"><legend>{label}</legend><small>{value.length?tr("匹配任意一个所选项","Match any selected value"):all}</small>
    <div>{options.map(option=><label key={option}><input type="checkbox" checked={value.includes(option)} onChange={e=>onChange(e.target.checked?[...value,option]:value.filter(v=>v!==option))}/>{option}</label>)}</div>
  </fieldset>;
}

function ApplicationEditor({english,initial,issuer,api,close,saved,tr,ids}:{english:boolean;initial:Application;issuer:string;api:API;close:()=>void;saved:(secret?:string,created?:Application)=>void;tr:Translate;ids:string[]}){
  const [draft,setDraft]=useState(initial);
  const [sp,setSP]=useState<ManualSP>(initial.manual_sp||emptySP);
  const [spMode,setSPMode]=useState<"manual"|"xml">(initial.metadata_xml&&!initial.manual_sp?"xml":"manual");
  const [reading,setReading]=useState(false);
  const [readingMetadata,setReadingMetadata]=useState(false);
  const [uris,setUris]=useState((initial.redirect_uris??[]).join("\n"));
  const [adSources,setADSources]=useState<string[]>([]);
  const [sources,setSources]=useState<string[]>([]);
  const [groups,setGroups]=useState<string[]>([]);
  const [ready,setReady]=useState(false);
  const [catalogError,setCatalogError]=useState("");
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  useEffect(()=>{
    let active=true;
    Promise.all([api.get<{identity_sources:{type:string;name:string;group_map?:Record<string,string|string[]>;default_groups?:string[]}[]}>("/v1/identity-sources"),api.get<{groups:{name:string}[]}>("/v1/groups/user")])
      .then(([directory,catalog])=>{
        if(!active)return;
        const dirs=directory.identity_sources.filter(s=>s.type==="local"||s.type==="ad");
        setADSources(dirs.filter(s=>s.type==="ad").map(s=>s.name));
        setSources(dirs.map(s=>s.name));
        setGroups(Array.from(new Set([...(catalog.groups??[]).map(g=>g.name),...dirs.flatMap(s=>[...(s.default_groups??[]),...Object.values(s.group_map??{}).flat()])])).sort());
        setReady(true);
      }).catch(e=>{if(active)setCatalogError(message(e))});
    return ()=>{active=false};
  },[api]);
  const field=(key:keyof Application,val:string|string[]|boolean)=>setDraft(d=>({...d,[key]:val}));
  const isNew=!initial.id;
  const saml=draft.protocol==="saml";
  const creatingSAML=isNew&&saml;
  const completeSP=spMode==="manual"?Boolean(sp.entity_id.trim()&&sp.acs_url.trim()):Boolean(draft.metadata_xml);
  const canEnable=!saml||(!isNew&&completeSP);
  const missingSP=spMode==="xml"?tr("请先导入应用的 SP 元数据。","Import the application’s SP metadata first."):tr("启用前请填写 SP Entity ID 和 ACS 回调地址。","Enter the SP Entity ID and ACS URL to enable this application.");
  const redirectList=Array.from(new Set(uris.split("\n").map(value=>value.trim()).filter(Boolean)));
  const validation = useFieldValidation(() => {
    const samlConfig = saml && !isNew;
    const manual = samlConfig && spMode === "manual";
    const entity = sp.entity_id;
    const attr = draft.saml_username_attribute || "";
    const redirect = redirectList.findIndex(url => !httpsURL(url));
    const adGroups = draft.ad_groups || [];
    return {
      name: (!draft.name.trim() || byteLength(draft.name) > 240) && tr("应用名称须为 1 至 240 字节。", "Enter an application name of 1 to 240 bytes."),
      launch_url: !creatingSAML && (!saml || !!draft.launch_url) && !httpsURL(draft.launch_url) &&
        tr("请输入完整的 HTTPS 应用入口。", "Enter an HTTPS launch URL."),
      id: isNew && (!/^[A-Za-z0-9._-]{1,100}$/.test(draft.id) || [".", ".."].includes(draft.id)
        ? tr("应用标识限 1 至 100 位字母、数字、点、下划线或连字符，不能是单点或双点。", "Use 1 to 100 letters, digits, dots, underscores or hyphens. A single or double dot is invalid.")
        : ids.includes(draft.id) && tr("此应用标识已使用。", "This application ID already exists.")),
      redirect_uris: !saml && (redirectList.length < 1 || redirectList.length > 32
        ? tr("请输入 1 至 32 个 HTTPS 回调地址，每行一个。", "Enter 1 to 32 HTTPS redirect URIs, one per line.")
        : redirect >= 0 && tr(`第 ${redirect + 1} 个回调地址须为完整的 HTTPS URL，且不能含通配符或片段。`, `Redirect URI ${redirect + 1} must be an exact HTTPS URL without a wildcard or fragment.`)),
      metadata: samlConfig && spMode === "xml" && (draft.metadata_xml ? samlMetadataIssue(draft.metadata_xml,false,tr) : draft.enabled && missingSP),
      entity_id: manual && (draft.enabled || !!entity) && (!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(entity) || /\s/u.test(entity) || byteLength(entity)>2048) &&
        tr("SP Entity ID 须为完整 URI，例如 urn:example:service 或 HTTPS 地址。", "Enter an absolute SP Entity ID such as urn:example:service or an HTTPS URL."),
      acs_url: manual && (draft.enabled || !!sp.acs_url) && !httpsURL(sp.acs_url) && tr("ACS 须为完整的 HTTPS 地址。", "Enter a complete HTTPS ACS URL."),
      logout_url: manual && !!sp.logout_url && !httpsURL(sp.logout_url) && tr("登出回调须为完整的 HTTPS 地址。", "Enter a complete HTTPS logout URL."),
      signing_certificate: manual && !!sp.signing_certificate && !isCertificateBundle(sp.signing_certificate, true) &&
        tr("请输入一张 PEM 格式的 SP 签名公钥证书。", "Enter one PEM-encoded SP signing certificate."),
      username_attribute: samlConfig && !!attr && (byteLength(attr)>256 || /[\s\p{Cc}]/u.test(attr) || attr==="urn:oid:1.3.6.1.4.1.5923.1.1.1.1") &&
        tr("属性名最多 256 字节，且不能含空白、控制字符或使用保留的用户组属性名。", "Use up to 256 bytes without whitespace, control characters or the reserved group attribute name."),
      ad_groups: (adGroups.length > 128 || adGroups.some(group => !!draft.sources?.length && !draft.sources.includes(group.source))) &&
        tr("最多可选 128 个 AD 组，所选组须来自允许的身份源。", "Select up to 128 AD groups from the allowed identity sources."),
    };
  });
  async function save(){
    setBusy(true);setError("");
    try{
      const body={...draft,enabled:creatingSAML?false:draft.enabled,
        manual_sp:saml&&!creatingSAML&&spMode==="manual"?sp:undefined,
        metadata_xml:saml&&!creatingSAML&&spMode==="xml"?draft.metadata_xml:undefined,redirect_uris:saml?[]:redirectList};
      if(isNew){const result=await api.post<{client_secret:string}>(path,body);saved(result.client_secret,creatingSAML?body:undefined)}
      else {await api.put(path+"/"+encodeURIComponent(initial.id),body);saved()}
    }catch(e){setError(message(e));setBusy(false)}
  }
  const working=busy||reading||readingMetadata;
  return <Dialog wide title={isNew?tr("注册应用","Register application"):tr("编辑应用","Edit application")} close={close} busy={working}>
    <form noValidate onSubmit={e=>{e.preventDefault();if(!working && (ready || creatingSAML) && validation.check(e.currentTarget))void save()}}>
      <div className="modal-body sso-editor">
        {saml&&!isNew&&<SAMLConnection issuer={issuer} id={initial.id} tr={tr}/>}
        <section><h3>{tr("应用信息","Application details")}</h3>
          <div className="field-grid">
            <label><span>{tr("应用名称","Application name")}</span><input {...validation.field("name")} autoFocus required value={draft.name} onChange={e=>field("name",e.target.value)} />{validation.error("name")}</label>
            {!creatingSAML&&<label><span>{saml?tr("门户应用入口（可选）","Portal launch URL (optional)"):tr("应用入口","Launch URL")}</span><input {...validation.field("launch_url")} required={!saml} type="url" placeholder="https://app.example.com/" value={draft.launch_url} onChange={e=>field("launch_url",e.target.value)} />{validation.error("launch_url")}{saml&&<small>{tr("从 FortiGate 等应用发起登录可留空。填写后，用户可从 Halocta Auth 门户打开应用。","Leave empty for sign-in initiated by the application. Add a URL to list the application in the Halocta Auth portal.")}</small>}</label>}
            {!creatingSAML&&<div className="span-all"><IconEditor name={draft.name} icon={draft.icon} launch={draft.launch_url} onChange={v=>field("icon",v)} request={launch_url=>api.post("/v1/sso/icon-preview",{launch_url})} tr={tr} onBusy={setReading}/></div>}
          </div>
        </section>
        <section><h3>{tr("协议配置","Protocol settings")}</h3>
          <div className="field-grid">
            <label><span>{tr("登录协议","Sign-in protocol")}</span><select disabled={!isNew||readingMetadata} value={draft.protocol||"oidc"} onChange={e=>{field("protocol",e.target.value);if(e.target.value==="saml")field("enabled",false);setError("")}}><option value="oidc">OpenID Connect</option><option value="saml">SAML 2.0</option></select></label>
            <label><span>{saml?tr("应用标识","Application ID"):tr("应用标识（Client ID）","Client ID")}</span><input {...validation.field("id")} required disabled={!isNew} maxLength={100} placeholder="service-desk" value={draft.id} onChange={e=>field("id",e.target.value)} />{validation.error("id")}</label>
            {saml?(creatingSAML?<p className="span-all">{tr("创建后即可复制 IdP 参数并下载签名证书。SP 配置可以稍后完成。","Create the application to obtain IdP settings and the signing certificate. Add SP settings later.")}</p>:null):
              <label className="span-all"><span>{tr("回调地址（每行一个）","Redirect URIs (one per line)")}</span><textarea {...validation.field("redirect_uris")} required rows={2} placeholder="https://app.example.com/callback" value={uris} onChange={e=>setUris(e.target.value)}/>{validation.error("redirect_uris")}</label>}
          </div>
        </section>
        {saml&&!isNew&&<section><h3>{tr("应用返回的 SP 参数","Service provider settings")}</h3>
          <label>{tr("配置方式","Configuration method")}<select value={spMode} onChange={e=>setSPMode(e.target.value==="xml"?"xml":"manual")}><option value="manual">{tr("手动填写","Enter manually")}</option><option value="xml">{tr("导入 SP 元数据 XML","Import SP metadata XML")}</option></select></label>
          {spMode==="xml"?<SAMLMetadata validation={validation} value={draft.metadata_xml||""} onChange={xml=>{field("metadata_xml",xml);setError("")}} onBusy={setReadingMetadata} tr={tr}/>:
          <div className="field-grid"><label className="span-all"><span>SP Entity ID</span><input {...validation.field("entity_id")} value={sp.entity_id} onChange={e=>setSP({...sp,entity_id:e.target.value})}/>{validation.error("entity_id")}</label>
          <label className="span-all"><span>{tr("ACS 回调地址（HTTP-POST）","ACS URL (HTTP-POST)")}</span><input {...validation.field("acs_url")} type="url" value={sp.acs_url} onChange={e=>setSP({...sp,acs_url:e.target.value})}/>{validation.error("acs_url")}</label>
          <label className="span-all"><span>{tr("SP 登出回调 URL（可选，HTTP-Redirect）","SP logout response URL (optional, HTTP-Redirect)")}</span><input {...validation.field("logout_url")} type="url" value={sp.logout_url||""} onChange={e=>setSP({...sp,logout_url:e.target.value})}/>{validation.error("logout_url")}<small>{tr("启用单点登出时，填写 FortiGate 提供的 Single logout service URL，并配置下方的 SP 签名公钥证书。","For single logout, enter the SP’s single logout service URL and configure its signing certificate below.")}</small></label>
          <details className="span-all" open={initial.manual_sp?.signing_certificate?true:undefined}><summary>{tr("SP 请求签名","SP request signatures")}</summary>
          <label><span>{tr("SP 签名公钥证书（PEM）","SP request signing certificate (PEM)")}</span><textarea {...validation.field("signing_certificate")} value={sp.signing_certificate||""} onChange={e=>setSP({...sp,signing_certificate:e.target.value})} placeholder="-----BEGIN CERTIFICATE-----"/>{validation.error("signing_certificate")}</label>
          {sp.signing_certificate&&<label className="form-choice"><input type="checkbox" checked={!sp.allow_unsigned_login} onChange={e=>setSP({...sp,allow_unsigned_login:!e.target.checked})}/>{tr("要求 SP 对登录请求签名（登出请求始终须签名）","Require signed sign-in requests (logout requests always require a signature)")}</label>}</details></div>}
          <label className="form-choice"><input type="checkbox" checked={draft.saml_allow_long_relay_path ?? true} onChange={e=>field("saml_allow_long_relay_path",e.target.checked)}/>{tr("允许较长的站内返回路径（RelayState）","Allow longer in-app return paths (RelayState)")}</label>
          <small>{tr("默认开启。重新登录时，应用可携带最长 2,048 字节的站内路径返回原页面。关闭后，所有 RelayState 均限 80 字节。","Enabled by default. Apps can send a local path of up to 2,048 bytes to return to the previous page after sign-in. Turn off to limit all RelayState values to 80 bytes.")}</small>
        </section>}
        {saml&&!isNew&&<section><h3>{tr("SAML 用户属性","SAML user attributes")}</h3>
          <label><span>{tr("用户名属性名","Username attribute name")}</span><input {...validation.field("username_attribute")} type="text" maxLength={256} placeholder="username" value={draft.saml_username_attribute||""} onChange={e=>field("saml_username_attribute",e.target.value)}/>{validation.error("username_attribute")}</label>
          <small>{tr("按应用要求填写，区分大小写。FortiGate 管理员登录填写 username。留空时仅使用默认用户名属性。","Enter the case-sensitive name required by the application. FortiGate administrator sign-in uses username. Leave empty to use the default username attribute.")}</small>
        </section>}
        <details className="sso-access" open>
          <summary><strong>{tr("访问范围","Access scope")}</strong><small>{[draft.sources?.length?draft.sources.join("、"):tr("全部身份源","All sources"),groupSummary(draft,tr)].join(" · ")}</small></summary>
          <ScopePicker label={tr("允许的身份源","Allowed identity sources")} choices={sources} value={draft.sources??[]} all={tr("未选择时允许全部身份源","All identity sources when empty")} tr={tr} onChange={v=>field("sources",v)}/>
          <fieldset {...validation.field("ad_groups")} tabIndex={-1} className="sso-directory-scope"><legend>{tr("允许的 AD 组","Allowed AD groups")}</legend>
            {(adSources.length>0||draft.ad_groups?.length)?<ADSourceGroups api={api} english={english}
              sources={adSources.filter(source=>!draft.sources?.length||draft.sources.includes(source))}
              links={draft.ad_groups??[]}
              onAdd={link=>setDraft(d=>({...d,ad_groups:[...(d.ad_groups??[]),link]}))}
              onRemove={link=>setDraft(d=>({...d,ad_groups:(d.ad_groups??[]).filter(g=>g.source!==link.source||g.dn!==link.dn)}))}/>
              :<small>{tr("尚未配置 AD 身份源。","No AD directory configured.")}</small>}
            {validation.error("ad_groups")}
            <small>{tr("按 AD 的 memberOf 校验直接成员。嵌套组和主组不计入。","Checks direct membership in AD memberOf. Nested and primary groups are excluded.")}</small>
          </fieldset>
          <ScopePicker label={tr("允许的 Halocta Auth 用户组","Allowed Halocta Auth groups")} choices={groups} value={draft.groups??[]} all={tr("可与 AD 组一起选择","Can be combined with AD groups")} tr={tr} onChange={v=>field("groups",v)}/>
          <small>{tr("账号须来自允许的身份源，并属于任一所选组。两类组均留空时，不限制组成员身份。","Accounts must come from an allowed source and belong to any selected group. Leave both group lists empty to allow any membership.")}</small>
        </details>
      </div>
      {!creatingSAML&&!canEnable&&<p className="sso-form-error" id="sso-enable-reason">{missingSP}</p>}
      {(error||catalogError)&&<p className="sso-form-error" role="alert">{error||catalogError}</p>}
      <footer className="modal-footer"><label className="sso-enable">{!creatingSAML&&<><input type="checkbox" aria-describedby={!canEnable?"sso-enable-reason":undefined} disabled={!draft.enabled&&!canEnable} checked={draft.enabled} onChange={e=>field("enabled",e.target.checked)}/>{tr("启用应用","Enable application")}</>}</label>
        <div><button type="button" className="button secondary" disabled={working} onClick={close}>{tr("取消","Cancel")}</button><button className="button primary" disabled={working||(!ready&&!creatingSAML)}>{busy?tr("正在保存…","Saving…"):creatingSAML?tr("创建并获取 IdP 参数","Create and get IdP settings"):saml&&!draft.enabled?tr("保存配置","Save configuration"):tr("保存","Save")}</button></div>
      </footer>
    </form>
  </Dialog>;
}

export function SSOSettings({api,admin,endpoints,english}:{api:API;admin:boolean;endpoints:boolean;english:boolean}){
  const tr:Translate=(zh,en)=>english?en:zh;
  const [data,setData]=useState<Registry|null>(null);
  const [rev,setRev]=useState(0);
  const [search,setSearch]=useState("");
  const [protocol,setProtocol]=useState("");
  const needle=search.trim().toLocaleLowerCase();
  const apps=(data?.applications??[]).filter(app=>
    (!protocol || (app.protocol || "oidc")===protocol) &&
    (!needle || [app.name,app.id,...(app.sources??[]),...(app.groups??[])].join(" ").toLocaleLowerCase().includes(needle)));
  const [error,setError]=useState("");
  const [editing,setEditing]=useState<Application|null>(null);
  const [rotating,setRotating]=useState<Application|null>(null);
  const [busy,setBusy]=useState(false);
  const [secret,setSecret]=useState("");
  const [rotateError,setRotateError]=useState("");
  const [domainDraft,setDomainDraft]=useState<string|null>(null);
  const domainValidation = useFieldValidation(() => ({
    public_domain: !isSSOPublicDomain(domainDraft || "") && tr("请输入域名或 IP，可附加 1 至 65535 的端口。", "Enter a hostname or IP, optionally with a port from 1 to 65535."),
  }));
  async function saveDomain(){
    setBusy(true);setError("");
    try{await api.put("/v1/sso/provider",{public_domain:domainDraft?.trim()});setDomainDraft(null);setRev(v=>v+1)}
    catch(e){setError(message(e))}finally{setBusy(false)}
  }
  useEffect(()=>{
    if(!admin)return;
    let active=true;setError("");
    api.get<Registry>(path).then(x=>{if(active)setData(x)}).catch(e=>{if(active)setError(message(e))});
    return ()=>{active=false};
  },[api,admin,rev]);
  const saved=(key?:string,created?:Application)=>{setEditing(created||null);setRotating(null);setSecret(key??"");setRev(n=>n+1)};
  async function rotate(){
    if(!rotating)return;setBusy(true);setRotateError("");
    try{const result=await api.post<{client_secret:string}>(path+"/"+encodeURIComponent(rotating.id)+"/rotate-secret",{});saved(result.client_secret)}
    catch(e){setRotateError(message(e))}finally{setBusy(false)}
  }
  const portal=employeePortal(data?.issuer);
  if(!admin)return <p>{tr("系统管理员可以管理单点登录应用。","System administrators can manage single sign-on applications.")}</p>;
  const domainAction = data && <button type="button" className={endpoints ? "button primary" : "sso-text-action"} onClick={() => {
    setError("");domainValidation.reset();
    setDomainDraft(data.issuer.replace(/^https:\/\//, "").replace(/\/employee\/oidc$/, ""));
  }}>{tr("设置 SSO 对外域名","Set public SSO domain")}</button>;
  return <section className="sso-settings"><header className="page-header sso-page-heading">
    <div className="sso-title-row"><h1>{endpoints?tr("接入参数","Connection settings"):tr("应用管理","SSO applications")}</h1>
      {endpoints ? domainAction : <button type="button" className="button primary" disabled={!data} onClick={()=>setEditing(emptyApplication)}>{tr("注册应用","Register application")}</button>}
    </div>
    <p>{endpoints?tr("将下列参数提供给接入 Halocta Auth 的应用。","Use these settings to connect an application to Halocta Auth."):tr("管理应用的登录协议和用户访问范围。","Manage sign-in protocols and choose who can access each application.")}</p>
    {(portal || (!endpoints && data)) && <div className="sso-secondary-actions">
      {!endpoints && domainAction}
      {portal && <a className="sso-text-action" href={portal} target="_blank" rel="noopener noreferrer">{tr("打开员工门户","Open employee portal")} <span aria-hidden="true">↗</span></a>}
    </div>}
  </header>
    {error&&<p role="alert">{error} <button className="button secondary compact" onClick={()=>setRev(v=>v+1)}>{tr("重试","Retry")}</button></p>}
    {!data&&!error&&<p role="status">{tr("正在读取配置…","Loading configuration…")}</p>}
    {data&&(endpoints?<><div className="panel sso-parameters"><h2>OpenID Connect</h2><dl>
      {[[tr("签发者（Issuer）","Issuer"),data.issuer],[tr("自动发现地址","Discovery URL"),data.issuer&&data.issuer+"/.well-known/openid-configuration"],[tr("授权流程","Grant type"),"Authorization Code + PKCE (S256)"],[tr("客户端认证","Client authentication"),"client_secret_basic"],[tr("可用范围","Scopes"),"openid · profile"]].map(([name,value])=><div key={name}><dt>{name}</dt><dd><code>{value||tr("尚未配置签发者地址","Issuer URL has not been configured")}</code></dd></div>)}
    </dl></div><div className="panel sso-parameters"><h2>SAML 2.0</h2><p>{tr("注册 SAML 应用后即可获取其 IdP 元数据和登录地址。","Each application has a separate IdP metadata file and sign-in URL. Settings are available as soon as the application is registered.")}</p><dl>{data.applications.filter(a=>a.protocol==="saml"&&data.issuer).map(a=><div key={a.id}><dt>{a.name}</dt><dd><a href={samlApplicationURL(data.issuer,a.id)+"/metadata"}>{tr("下载 IdP 元数据","Download IdP metadata")}</a></dd></div>)}</dl></div></>:<div className="panel table-panel business-apps">
      <div className="table-toolbar"><label className="table-search"><input type="search" aria-label={tr("搜索应用","Search applications")} placeholder={tr("搜索应用名称、标识或访问组","Search name, ID or access group")} value={search} onChange={e=>setSearch(e.target.value)}/></label>
        <select aria-label={tr("登录协议","Sign-in protocol")} value={protocol} onChange={e=>setProtocol(e.target.value)}><option value="">{tr("全部协议","All protocols")}</option><option value="oidc">OIDC</option><option value="saml">SAML 2.0</option></select>
        <span className="toolbar-spacer"/><span role="status">{tr("应用","Applications")} · {apps.length}</span></div>
      <div className="table-scroll" role="region" tabIndex={0} aria-label={tr("应用管理","SSO applications")}><table className="data-table sso-application-list" role="table"><thead role="rowgroup"><tr role="row">{[tr("应用","Application"),tr("协议","Protocol"),tr("访问范围","Access scope"),tr("状态","Status"),tr("操作","Actions")].map(v=><th scope="col" role="columnheader" key={v}>{v}</th>)}</tr></thead><tbody role="rowgroup">
    {apps.map(a=><tr role="row" key={a.id}><td role="cell" className="sso-name"><div className="sso-app-cell"><ApplicationIcon icon={a.icon} name={a.name}/><div><strong>{a.name}</strong><small>{a.id}</small></div></div></td><td role="cell" className="sso-protocol" data-label={tr("协议","Protocol")}>{a.protocol==="saml"?"SAML 2.0":"OIDC"}</td><td role="cell" className="sso-audience" data-label={tr("访问范围","Access scope")}>{a.sources?.join("、")||tr("全部身份源","All sources")}<small>{groupSummary(a,tr)}</small></td><td role="cell" className="sso-app-status">{a.enabled?tr("已启用","Enabled"):a.protocol==="saml"&&!a.metadata_xml?tr("待配置","Draft"):tr("已停用","Disabled")}</td><td role="cell" className="sso-row-actions"><div className="sso-actions"><a className="button secondary compact" href={"#/authentication-log?"+new URLSearchParams({protocol:"sso",q:a.id})}>{tr("登录日志","Sign-in log")}</a><button className="button secondary compact" onClick={()=>setEditing(a)}>{a.protocol==="saml"?tr("接入配置","Connection settings"):tr("编辑","Edit")}</button>{a.protocol==="saml"?(data.issuer?<a className="button secondary compact" href={samlApplicationURL(data.issuer,a.id)+"/metadata"}>{tr("IdP 元数据","IdP metadata")}</a>:null):<button className="button secondary compact" onClick={()=>{setRotateError("");setRotating(a)}}>{tr("轮换密钥","Rotate secret")}</button>}</div></td></tr>)}
    {!apps.length&&<tr role="row"><td role="cell" colSpan={5} className="empty-row">{data.applications.length ? <>{tr("没有符合条件的应用","No matching applications")} <button className="link-button" onClick={()=>{setSearch("");setProtocol("");}}>{tr("清除筛选","Clear filters")}</button></> : tr("尚无已注册应用","No registered applications")}</td></tr>}</tbody></table></div></div>)}
    {domainDraft!==null&&<Dialog title={tr("设置 SSO 对外域名","Set public SSO domain")} busy={busy} close={()=>setDomainDraft(null)}>
      <form noValidate onSubmit={e=>{e.preventDefault();if(!busy && domainValidation.check(e.currentTarget))void saveDomain()}}>
        <div className="modal-body field-grid"><label className="span-all"><span>{tr("SSO 对外域名","Public SSO domain")}</span>
          <input {...domainValidation.field("public_domain")} required type="text" autoCapitalize="none" spellCheck={false} placeholder="sso.example.com" value={domainDraft} onChange={e=>setDomainDraft(e.target.value)}/>
          {domainValidation.error("public_domain")}
          <small>{tr("可填写域名或域名:端口。请先将 DNS 指向 SSO 入口，并配置覆盖该域名的 HTTPS 证书。保存后，所有应用使用新域名生成接入参数；已接入的应用需更新信任的 IdP 地址。","Enter a hostname with an optional port. Point DNS at the SSO listener and provision its HTTPS certificate. Saving updates SAML and OIDC settings for all applications. Update the trusted IdP in connected applications.")}</small>
        </label>{error&&<p className="warning-banner" role="alert">{error}</p>}</div>
        <footer className="modal-footer"><span/><div>
          <button type="button" className="button secondary" disabled={busy} onClick={()=>setDomainDraft(null)}>{tr("取消","Cancel")}</button><button className="button primary" disabled={busy}>{tr("保存","Save")}</button>
        </div></footer>
      </form>
    </Dialog>}
    {editing&&<ApplicationEditor english={english} key={editing.id||"new"} issuer={data?.issuer||""} ids={data?.applications.map(app=>app.id)||[]} initial={editing} api={api} close={()=>setEditing(null)} saved={saved} tr={tr}/>}
    {rotating&&<Dialog title={tr("轮换客户端密钥","Rotate client secret")} busy={busy} close={()=>setRotating(null)}><div className="modal-body"><p>{rotating.name} · {tr("轮换后，应用需要使用新密钥换取令牌。","Once rotated, the application needs the new secret to exchange tokens.")}</p>{rotateError&&<p role="alert">{rotateError}</p>}</div><footer className="modal-footer"><span/><div><button className="button secondary" onClick={()=>setRotating(null)} disabled={busy}>{tr("取消","Cancel")}</button><button className="button primary" onClick={()=>void rotate()} disabled={busy}>{tr("确认轮换","Rotate secret")}</button></div></footer></Dialog>}
    {secret&&<Dialog title={tr("客户端密钥","Client secret")} close={()=>setSecret("")}><div className="modal-body field-grid"><label className="span-all"><span>{tr("将此密钥保存到应用的凭据配置中。关闭后无法再次查看。","Save this secret in the application’s credential configuration. It is shown only once.")}</span><input readOnly aria-label="Client secret" value={secret} onFocus={e=>e.target.select()}/></label></div><footer className="modal-footer"><span/><div><button className="button primary" onClick={()=>setSecret("")}>{tr("已保存，关闭","Saved, close")}</button></div></footer></Dialog>}
  </section>;
}
