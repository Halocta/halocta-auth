import { useEffect, useRef, useState } from "react";
import { isCertificateBundle } from "../validation";
import { Icon } from "./Icon";
import { useModalDialog } from "./useModalDialog";
import "./directory-source.css";

type Transport = "ldaps" | "starttls" | "plain";
type Server = { name: string; url: string; site?: string };
type Directory = {
  name: string; type: string; url: string; start_tls?: boolean;
  bind_dn?: string; bind_password_set?: boolean; base_dn?: string; user_filter?: string; ca_cert?: string;
  group_map?: Record<string, string[]>; default_groups?: string[]; servers?: Server[];
};
type Step = { name: string; ok: boolean; detail: string; ms: number };
type TLSReport = { steps: Step[]; tls?: {endpoint: string; transport: string; version: string; subject: string; expires_at: string} };
type API = { get: (path: string) => Promise<any>; post: (path: string, body: unknown) => Promise<any>; put: (path: string, body: unknown) => Promise<any> };
type Props = { api: API; editName: string | null; english: boolean; close: () => void; saved: () => void; editExisting: (name: string) => void };
const endpoint = "/v1/identity-sources";
const filters = { ldap: "(uid=%s)", ad: "(&(objectClass=user)(sAMAccountName=%s))" };
const asList = (s: string) => s.split(",").map(part => part.trim()).filter(Boolean);
const message = (e: unknown) => e instanceof Error ? e.message : String(e);
const containsPrivateKey = (text: string) => /-----BEGIN [^-]*PRIVATE KEY-----/i.test(text);

function initialForm(src?: Directory) {
  const servers = src?.servers || [];
  const mode: Transport = /^ldap:\/\//i.test(src?.url || "") ? src?.start_tls ? "starttls" : "plain" : "ldaps";
  const type: keyof typeof filters = src?.type === "ad" ? "ad" : "ldap";
  return {
    name: src?.name || "", type, mode, url: src?.url || "", alternateStartTLS: src ? !!src.start_tls : true,
    bindMode: (src ? src.bind_dn ? "account" : "anonymous" : "account") as "account" | "anonymous",
    bindDN: src?.bind_dn || "", password: "", base: src?.base_dn || "", filter: src?.user_filter || filters[type],
    ca: src?.ca_cert && !containsPrivateKey(src.ca_cert) ? src.ca_cert : "", servers, groups: (src?.default_groups || []).join(", "),
    mappings: Object.entries(src?.group_map || {}).map(([dn, groups]) => dn + " = " + (groups || []).join(", ")).join("\n"),
  };
}

// Unqualified hostnames follow the selected transport. A qualified address always keeps its scheme.
function serverURL(text: string, mode: Transport) {
  const address = text.trim();
  if (!address || address.includes("://")) return address;
  return (mode === "ldaps" ? "ldaps://" : "ldap://") + address;
}

// An explicit change of the primary transport moves standard (including catalog) ports together.
// Alternate addresses and nonstandard ports stay under the administrator's control.
function changePrimary(text: string, mode: Transport) {
  const match = /^(?:(ldaps?):\/\/)?(\[[^\]]+\]|[^:/?#@]+)(?::(\d+))?(\/?)$/i.exec(text.trim());
  if (!match) return text;
  const [, oldScheme, host, oldPort, path] = match;
  const scheme = mode === "ldaps" ? "ldaps" : "ldap";
  const standard: Record<string, string> = mode === "ldaps" ? {"389":"636","3268":"3269"} : {"636":"389","3269":"3268"};
  return (oldScheme ? scheme + "://" : "") + host + (oldPort ? ":" + (standard[oldPort] || oldPort) : "") + path;
}

export function DirectorySourceEditor(props: Props) {
  const {api, editName, english, close} = props;
  const dialog = useModalDialog();
  const [source,setSource] = useState<Directory>();
  const [version,setVersion] = useState<number>();
  const [revision,setRevision] = useState(0);
  const [reloading,setReloading] = useState(false);
  const [loaded,setLoaded] = useState(!editName);
  const [error,setError] = useState("");
  const [retry,setRetry] = useState(0);
  const [busy,setBusy] = useState(false);
  useEffect(() => {
    if (!editName) return;
    let active = true;
    setError("");
    api.get(endpoint).then(response => {
      if (!active) return;
      const found = (response.identity_sources as Directory[]).find(s => s.name === editName && s.type !== "local");
      if (!found) throw Error(english ? "This directory source no longer exists." : "此目录身份源已不存在。");
      if (typeof response.config_version !== "number") throw Error(english ? "The configuration version could not be read." : "无法读取配置版本，请重新读取。");
      setSource(found); setVersion(response.config_version); setRevision(n=>n+1); setLoaded(true);
    }).catch(e => { if (active) setError(message(e)); }).finally(()=>{if(active) setReloading(false);});
    return () => { active = false; };
  },[api,editName,english,retry]);
  return <dialog ref={dialog} className="directory-source-dialog" aria-labelledby="directory-editor-title" onCancel={e => { e.preventDefault(); if (!busy) close(); }}>
    <header className="directory-editor-header">
      <span className="directory-editor-emblem"><Icon name="server" size={23}/></span>
      <div><h2 id="directory-editor-title">{editName ? (english ? "Edit identity source" : "编辑身份源") : (english ? "New identity source" : "创建身份源")}</h2>
        <p>{editName || (english ? "Connect a directory for authentication and group lookup." : "连接用于用户认证和用户组查询的目录。")}</p></div>
      <button type="button" className="icon-button" onClick={close} disabled={busy} aria-label={english ? "Close" : "关闭"}><Icon name="close"/></button>
    </header>
    {loaded && error && <p role="alert" className="directory-reload-error">{error}</p>}
    {loaded ? <DirectoryForm key={revision} {...props} initial={source} version={version} reload={() => {setReloading(true);setRetry(n=>n+1);}} busy={busy || reloading} setBusy={setBusy}/> :
      <div className="directory-loading"><p role={error ? "alert" : "status"}>{error || (english ? "Loading directory…" : "正在读取目录配置…")}</p>
        {error && <button type="button" className="button secondary" onClick={() => setRetry(n => n+1)}>{english ? "Retry" : "重试"}</button>}</div>}
  </dialog>;
}

function DirectoryForm({api,initial,version,reload,english,close,saved,editExisting,busy,setBusy}: Props & {initial?: Directory;version?: number;reload: () => void;busy: boolean;setBusy: (b: boolean) => void}) {
  const tr = (zh: string, en: string) => english ? en : zh;
  const form = useRef<HTMLFormElement>(null);
  const scrollArea = useRef<HTMLDivElement>(null);
  const [activeSection,setActiveSection] = useState("directory");
  const [values,setValues] = useState(() => initialForm(initial));
  const [original] = useState(() => initialForm(initial));
  const [sites,setSites] = useState<string[]>([]);
  const [advanced,setAdvanced] = useState<"servers"|"groups"|"">("");
  const [issue,setIssue] = useState({key:"",text:""});
  const [conflict,setConflict] = useState("");
  const [stale,setStale] = useState(false);
  const [testUser,setTestUser] = useState("");
  const [testPassword,setTestPassword] = useState("");
  const [testing,setTesting] = useState<"tls"|"test"|null>(null);
  const [readingCA,setReadingCA] = useState(false);
  const privateKeyError=tr("这里只接受公开的 CA 证书。检测到私钥，请使用仅含签发 CA 证书的 PEM 文件。","Only public CA certificates are accepted. A private key was detected. Choose a certificate-only PEM file.");
  const invalidCA=tr("请提供 PEM 格式的公开 CA 证书，可按顺序包含多张证书。","Provide public CA certificates in PEM format. Multiple certificates may be included.");
  const [caError,setCAError] = useState(initial?.ca_cert && containsPrivateKey(initial.ca_cert) ? privateKeyError : "");
  const [tlsResult,setTLSResult] = useState<TLSReport | null>(null);
  const [tlsError,setTLSError] = useState("");
  const [steps,setSteps] = useState<Step[] | null>(null);
  const [testError,setTestError] = useState("");
  useEffect(() => {
    let active=true;
    api.get("/v1/sites").then(r => { if (active) setSites((r.sites || []).map((s: {name:string}) => s.name)); }).catch(() => {});
    return () => {active=false;};
  },[api]);
  type Values = typeof values;
  const change = (updates: Partial<Values>) => {
    setValues(v => ({...v,...updates})); if (!stale) setIssue({key:"",text:""}); setConflict(""); setSteps(null); setTestError(""); setTLSResult(null); setTLSError("");
  };
  const updateCA = (pem: string) => {
    if (containsPrivateKey(pem)) { setCAError(privateKeyError); setTLSResult(null); setSteps(null); return; }
    setCAError(""); change({ca:pem});
  };
  const readCA = async (file?: File) => {
    if (!file) return;
    setReadingCA(true); setSteps(null); setTLSResult(null);
    try {
      if (file.size>1024*1024) throw Error(tr("请选择小于 1 MiB 的 PEM 文件。","Choose a PEM file smaller than 1 MiB."));
      const pem=(await file.text()).trim();
      if (containsPrivateKey(pem)) throw Error(privateKeyError);
      if (!pem || !isCertificateBundle(pem)) throw Error(invalidCA);
      updateCA(pem);
    } catch(e) {setCAError(message(e));} finally {setReadingCA(false);}
  };
  const sections = [
    ["directory",tr("目录信息","Directory")], ["connection",tr("连接与信任","Connection")],
    ["lookup",tr("绑定与查询","Bind and search")], ["advanced",tr("高级设置","Advanced")], ["diagnostics",tr("连接测试","Diagnostics")],
  ];
  const jump = (id: string) => {
    const area=scrollArea.current, heading=form.current?.querySelector<HTMLElement>("#directory-section-"+id);
    if (!area || !heading?.parentElement) return;
    heading.focus({preventScroll:true});
    area.scrollTop += heading.parentElement.getBoundingClientRect().top - area.getBoundingClientRect().top;
    setActiveSection(id);
  };
  const syncSection = () => {
    const area=scrollArea.current;
    if (!area) return;
    const top=area.getBoundingClientRect().top+6;
    const headings=area.querySelectorAll<HTMLElement>("section > h3");
    const visible=[...headings].filter(h=>(h.parentElement?.getBoundingClientRect().top ?? Infinity)<=top);
    const current=area.scrollTop + area.clientHeight >= area.scrollHeight-2 ? headings[headings.length-1] : visible[visible.length-1];
    if (current) setActiveSection(current.id.slice("directory-section-".length));
  };
  const updateMode = (mode: Transport) => {
    if (mode === values.mode) return;
    const alternateStartTLS = mode==="ldaps" ? values.mode==="starttls" : mode==="starttls";
    change({mode,url:changePrimary(values.url,mode),alternateStartTLS});
  };
  const updateType = (type: Values["type"]) => change({
    type, filter: !values.filter || values.filter === filters[values.type] ? filters[type] : values.filter,
  });
  const transportLabels: Record<Transport,string> = {ldaps:"LDAPS",starttls:"StartTLS",plain:tr("普通 LDAP","Plain LDAP")};
  const transports: [Transport,string][] = [
    ["ldaps",tr("直接建立 TLS 连接","TLS from the first packet")],
    ["starttls",tr("先连 LDAP，再升级到 TLS","Upgrade LDAP to TLS")],
    ["plain",tr("不加密传输","Unencrypted connection")],
  ];
  const addressHint = values.mode === "ldaps" ? "dc01.example.com:636" : "dc01.example.com:389";
  const alternateURLs=values.servers.map(s=>serverURL(s.url,values.mode));
  const hasLDAPAlternate=alternateURLs.some(url=>/^ldap:\/\//i.test(url));
  const startTLS=values.mode==="starttls" || (values.mode==="ldaps" && values.alternateStartTLS && (hasLDAPAlternate || !!initial?.start_tls));
  const hasPlain=values.mode==="plain" || (hasLDAPAlternate && !startTLS);
  const hasTLS=values.mode!=="plain" || alternateURLs.some(url=>/^ldaps:\/\//i.test(url));
  const setServer = (i: number, patch: Partial<Server>) => change({servers:values.servers.map((s,j)=>i===j ? {...s,...patch} : s)});
  const fail = (key: string, text: string) => {
    setIssue({key,text});
    if (key.startsWith("server-")) setAdvanced("servers");
    if (key==="group_map") setAdvanced("groups");
    requestAnimationFrame(() => form.current?.querySelector<HTMLElement>('[name="'+key+'"]')?.focus());
  };
  const field = (key: string) => ({ name:key, "aria-invalid":issue.key === key, "aria-describedby":issue.key === key ? "directory-form-error" : undefined });
  const busyNow = busy || !!testing || readingCA;
  async function submit(action: "save" | "test" | "tls") {
    if (busyNow || (stale && action==="save")) return;
    setIssue({key:"",text:""}); setConflict(""); setTestError("");
    const name = values.name.trim();
    if (action==="save" && (!name || name==="local")) return fail("name",tr("请填写身份源名称，local 为内置身份源。","Enter a source name. The name local is reserved."));
    const servers = values.servers.map(s=>({...s,name:s.name.trim(),url:serverURL(s.url,values.mode)}));
    const url = serverURL(values.url,values.mode);
    const addresses = [url,...servers.map(s=>s.url)];
    const names = new Set<string>();
    for (const [i,address] of addresses.entries()) {
      const key=i ? "server-url-"+i : "url";
      const label=i ? tr("备用服务器 ","Alternate server ")+i : tr("主服务器","Primary server");
      if (i) {
        const name=servers[i-1].name;
        if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/.test(name) || names.has(name))
          return fail("server-name-"+i,tr("请给每个备用服务器填写唯一名称，可使用字母、数字、短横线和下划线。","Each alternate needs a unique name using letters, digits, hyphens or underscores."));
        names.add(name);
      }
      let u: URL;
      try {
        u=new URL(address);
        const authority = address.slice(address.indexOf("://")+3).split("/")[0];
        if (!u.hostname || u.username || u.password || authority.includes("@") || authority.endsWith(":") ||
            !["ldap:","ldaps:"].includes(u.protocol) || (u.pathname && u.pathname!=="/") || /[?#]/.test(address) ||
            (u.port && (Number(u.port)<1 || Number(u.port)>65535))) throw Error();
      }
      catch { return fail(key,label+" · "+tr("请填写主机与有效端口（1–65535），地址中不要包含账号密码、目录路径、查询参数或片段。","Enter a host and valid port (1–65535), without credentials, a directory path, a query or a fragment.")); }
      if (i===0 && (values.mode==="ldaps") !== (u.protocol==="ldaps:"))
        return fail(key,tr("主服务器地址与连接方式不一致。ldaps:// 使用 LDAPS，ldap:// 可选择 StartTLS 或普通 LDAP。","Match the primary connection method to its address. Use LDAPS for ldaps:// or choose StartTLS or plain LDAP for ldap://."));
    }
    if (caError || (values.ca.trim() && !isCertificateBundle(values.ca))) return fail("ca_cert",caError || invalidCA);
    if (action==="tls") {
      if (!hasTLS) return;
      setTesting("tls"); setTLSResult(null); setTLSError("");
      try {
        const result=await api.post(endpoint+"/test",{transport_only:true,type:values.type,url,servers,start_tls:startTLS,ca_cert:values.ca});
        setTLSResult({steps:result.steps || [],tls:result.tls});
      } catch(e) {setTLSError(message(e));} finally {setTesting(null);}
      return;
    }
    if (values.bindMode==="account" && !values.bindDN.trim()) return fail("bind_dn",tr("请输入用于目录查询的服务账号，或选择匿名查询。","Enter the directory service account or select anonymous search."));
    if (values.bindMode==="account" && !values.password && !initial?.bind_password_set) return fail("bind_password",tr("请输入服务账号的绑定密码。","Enter the service account password."));
    if (values.type==="ad" && !values.base.trim()) {
      const gc=addresses.filter(a=>["3268","3269"].includes(new URL(a).port)).length;
      if (gc && gc!==addresses.length) return fail("base_dn",tr("全林搜索要求所有服务器使用全局编录端口 3268 或 3269。也可填写搜索基准 DN。","Use Global Catalog ports 3268 or 3269 on every server for a forest search, or enter a search base DN."));
    }
    const mapping: Record<string,string[]> = Object.create(null);
    for (const [i,line] of values.mappings.split("\n").entries()) {
      if (!line.trim()) continue;
      const split=line.lastIndexOf("="), dn=line.slice(0,split).trim(), groups=asList(line.slice(split+1));
      if (split<1 || !dn || !groups.length || dn in mapping) return fail("group_map",tr("请检查映射第 "+(i+1)+" 行，每个目录组应唯一，且至少对应一个平台组。","Check mapping line "+(i+1)+". Each directory group needs a unique entry and at least one platform group."));
      mapping[dn]=groups;
    }
    const payload = {
      name:name || "unsaved",type:values.type,url,servers,
      start_tls:startTLS,
      bind_dn:values.bindMode==="account" ? values.bindDN.trim() : "",
      ...(values.bindMode==="account" && values.password ? {bind_password:values.password} : {}),
      base_dn:values.base.trim(),user_filter:values.filter.trim(),ca_cert:values.ca,default_groups:asList(values.groups),group_map:mapping,
    };
    if (action==="test") {
      setSteps(null);
      const unchanged=!!initial && JSON.stringify(values)===JSON.stringify(original);
      if (!unchanged && initial?.bind_password_set && values.bindMode==="account" && !values.password) {
        fail("bind_password",tr("测试未保存的变更需要重新输入绑定密码。也可以先保存，再测试已保存的身份源。","Re-enter the bind password for an unsaved test, or save and test the stored source.")); return;
      }
      setTesting("test");
      try {
        const credentials={test_username:testUser,test_password:testPassword};
        const result = unchanged ? await api.post(endpoint+"/"+encodeURIComponent(initial!.name)+"/test",credentials) :
          await api.post(endpoint+"/test",{...payload,...credentials});
        setSteps(result.steps || []);
      } catch (e) {setTestError(message(e));} finally {setTesting(null);}
      return;
    }
    setBusy(true);
    try {
      if (initial) await api.put(endpoint+"/"+encodeURIComponent(initial.name)+"?intent=update",{...payload,expected_group_map:initial.group_map || {},expected_version:version});
      else await api.post(endpoint+"?intent=create",payload);
      saved();
    } catch(e) {
      if (initial && (e as {status?:number})?.status===409) {
        setStale(true);
        setIssue({key:"save",text:tr("配置已被其他操作修改。已保留当前输入，重新读取会用服务器的最新版本替换这份草稿。","The configuration changed while you were editing. Your entries are preserved. Reloading will replace this draft with the latest server version.")});
      } else setIssue({key:"save",text:message(e)});
      if (!initial && (e as {detail?:string})?.detail==="This identifier already exists. Open the existing object to edit it or choose another identifier.") setConflict(name);
    } finally {setBusy(false);}
  }
  const heading = (id: string, title: string) => <h3 id={"directory-section-"+id} tabIndex={-1}>{title}</h3>;
  return <form ref={form} className="directory-editor-form" noValidate onSubmit={e=>{e.preventDefault(); void submit("save");}}>
    <div className="directory-workbench">
      <nav aria-label={tr("表单导航","Form navigation")}>{sections.map(([id,title])=><button key={id} type="button" aria-current={activeSection===id ? "location" : undefined} onClick={()=>jump(id)}>{title}<Icon name="chevron" size={13}/></button>)}</nav>
      <div className="directory-form-scroll" ref={scrollArea} onScroll={syncSection}>
        <fieldset disabled={busyNow} className="directory-form-fields">
        <section>{heading("directory",sections[0][1])}
          <label className="directory-field">{tr("身份源名称","Source name")}<input {...field("name")} value={values.name} readOnly={!!initial} placeholder="corp-directory" onChange={e=>change({name:e.target.value})}/></label>
          <fieldset className="directory-choice"><legend>{tr("目录类型","Directory type")}</legend><div>
            {(["ldap","ad"] as const).map(type=><label key={type}><input type="radio" name="type" value={type} checked={values.type===type} onChange={()=>updateType(type)}/>
              <span><b>{type==="ad" ? "Active Directory" : tr("标准 LDAP 目录","LDAP directory")}</b><small>{type==="ad" ? tr("Windows 域用户和组","Windows domain users and groups") : tr("OpenLDAP 等兼容目录","OpenLDAP and compatible directories")}</small></span></label>)}
          </div></fieldset>
        </section>
        <section>{heading("connection",sections[1][1])}
          <fieldset className="directory-choice directory-transport-choice"><legend>{tr("主服务器连接方式","Primary connection method")}</legend><div>
            {transports.map(([mode,description])=><label key={mode}><input type="radio" name="transport" value={mode} aria-label={transportLabels[mode]} checked={values.mode===mode} onChange={()=>updateMode(mode)}/><span><b>{transportLabels[mode]}</b><small>{description}</small></span></label>)}
          </div></fieldset>
          <label className="directory-field">{tr("主服务器地址","Primary server address")}<input {...field("url")} value={values.url} spellCheck={false} placeholder={addressHint} onChange={e=>change({url:e.target.value})}/></label>
          <p className="directory-note">{tr("可填写主机与端口或完整 URL。","Enter a host and port or a complete URL.")} {values.mode==="starttls" && tr("所有 ldap:// 地址将升级到 TLS，ldaps:// 地址继续使用直接加密。","All ldap:// endpoints upgrade to TLS. Existing ldaps:// endpoints use direct TLS.")}</p>
          {hasPlain && <aside className="directory-transport-note"><strong><Icon name="warning" size={17}/>{values.mode==="plain" ? tr("主服务器使用普通 LDAP","The primary server uses plain LDAP") : tr("备用服务器使用普通 LDAP","An alternate server uses plain LDAP")}</strong>
            <p>{tr("通过普通 LDAP 发送的服务账号密码和用于绑定验证的用户密码（例如 PAP）可被网络上的其他设备读取。","Network observers could read service account passwords and user passwords verified by a bind, including PAP, on unencrypted LDAP connections.")}</p></aside>}
          {(hasTLS || values.ca || caError) && <details className="directory-disclosure" open={values.ca || caError || issue.key==="ca_cert" ? true : undefined}><summary>{tr("服务器证书信任","Server certificate trust")}</summary>
            <p>{tr("使用单向 TLS 验证目录服务器（AD 域控）的名称和证书。系统已信任签发 CA 时可留空。使用企业 CA 时，请提供 PEM 格式的公开签发证书链；无需客户端证书或私钥。","One-way TLS verifies the directory server or domain controller name and certificate. Leave this blank when the issuing CA is trusted by the system. For an enterprise CA, supply its public issuing chain in PEM format. No client certificate or private key is needed.")}</p>
            <label className="directory-field">{tr("从文件读取 CA 证书","Read CA certificates from file")}<input type="file" accept=".pem,.crt,.cer" onChange={e=>{void readCA(e.target.files?.[0]);e.target.value="";}}/></label>
            <label className="directory-field">{tr("CA 证书（PEM）","CA certificate (PEM)")}<textarea {...field("ca_cert")} value={values.ca} rows={4} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" onChange={e=>updateCA(e.target.value)}/></label>
            {caError && <div role="alert" className="directory-diagnostic-error">{caError} <button type="button" className="link-button" onClick={()=>updateCA("")}>{tr("清空并使用系统信任库","Clear and use system trust")}</button></div>}
          </details>}
          {hasTLS && <div className="directory-tls-check"><button type="button" className="button secondary" onClick={()=>void submit("tls")}><Icon name="shield" size={16}/>{testing==="tls" ? tr("正在验证…","Verifying…") : tr("验证 TLS 连接","Verify TLS connection")}</button>
            <p className="directory-note">{tr("从管理节点验证服务器证书，无需保存或填写密码。","Verify the server certificate from the management node without saving or entering credentials.")}</p>
            {hasPlain && <p className="directory-note">{tr("仅验证此身份源中的加密连接，跳过普通 LDAP 地址。","Only encrypted endpoints in this source are tested. Plain LDAP addresses are skipped.")}</p>}
            {tlsError && <p role="alert" className="directory-diagnostic-error">{tlsError}</p>}
            {tlsResult && <div aria-live="polite"><ul className="directory-step-list">{tlsResult.steps.map((step,i)=><li key={i}><b>{step.ok ? tr("验证通过","Verified") : tr("验证失败","Verification failed")}</b> · {step.ms} ms<small>{step.detail}</small></li>)}</ul>
              {tlsResult.tls && <dl className="directory-tls-facts"><dt>{tr("实际连接服务器","Connected server")}</dt><dd>{tlsResult.tls.endpoint}</dd><dt>{tr("协商协议","Negotiated protocol")}</dt><dd>{tlsResult.tls.transport} · {tlsResult.tls.version}</dd>
                <dt>{tr("证书主体","Certificate subject")}</dt><dd>{tlsResult.tls.subject || "—"}</dd><dt>{tr("证书到期","Certificate expiry")}</dt><dd>{new Date(tlsResult.tls.expires_at).toLocaleString(english ? "en" : "zh-CN")}</dd></dl>}
            </div>}
          </div>}
        </section>
        <section>{heading("lookup",sections[2][1])}
          <label className="directory-field">{tr("目录绑定方式","Directory bind method")}<select name="bind_mode" value={values.bindMode} onChange={e=>change({bindMode:e.target.value as Values["bindMode"]})}>
            <option value="account">{tr("服务账号","Service account")}</option><option value="anonymous">{tr("匿名查询","Anonymous search")}</option></select></label>
          {values.bindMode==="account" && <div className="directory-field-pair">
            <label className="directory-field">{tr("绑定账号","Bind account")}<input {...field("bind_dn")} autoComplete="off" value={values.bindDN} placeholder={values.type==="ad" ? "svc-directory@example.com" : "cn=reader,dc=example,dc=com"} onChange={e=>change({bindDN:e.target.value})}/></label>
            <label className="directory-field">{tr("绑定密码","Bind password")}<input type="password" {...field("bind_password")} value={values.password} autoComplete="new-password" placeholder={initial?.bind_password_set ? tr("留空保留已保存的密码","Leave blank to keep saved password") : ""} onChange={e=>change({password:e.target.value})}/></label>
          </div>}
          <label className="directory-field">{tr("搜索基准 DN","Search base DN")}<input {...field("base_dn")} value={values.base} placeholder="dc=example,dc=com" onChange={e=>change({base:e.target.value})}/></label>
          {values.type==="ad" && <p className="directory-note">{tr("所有域控都使用全局编录端口 3268 或 3269 时，可留空以搜索整个林。","Leave blank to search the forest when all domain controllers use Global Catalog ports 3268 or 3269.")}</p>}
          <label className="directory-field">{tr("用户搜索过滤器","User search filter")}<input name="user_filter" value={values.filter} spellCheck={false} placeholder={filters[values.type]} onChange={e=>change({filter:e.target.value})}/></label>
          <p className="directory-note">{tr("%s 代表登录用户名。","%s represents the login name.")}</p>
        </section>
        <section>{heading("advanced",sections[3][1])}
          <details className="directory-disclosure" open={advanced==="servers"} onToggle={e=>{if(e.currentTarget.open) setAdvanced("servers");else setAdvanced(s=>s==="servers"?"":s);}}><summary>{tr("备用服务器","Alternate servers")} <span>{values.servers.length}</span></summary>
            <p>{tr("同一目录可关联多个站点。站点会优先连接本站服务器，然后尝试主服务器和其他站点。备用服务器保留各自的地址和端口。","A site tries its own servers first, followed by the primary and other sites. Each alternate keeps its address and port.")}</p>
            {values.mode==="ldaps" && hasLDAPAlternate && <label className="directory-field">{tr("ldap:// 备用地址的连接方式","Connection method for ldap:// alternates")}<select name="alternate_transport" value={startTLS ? "starttls" : "plain"} onChange={e=>change({alternateStartTLS:e.target.value==="starttls"})}>
              <option value="starttls">StartTLS</option><option value="plain">{transportLabels.plain}</option>
            </select></label>}
            {values.servers.map((s,i)=><div className="directory-server-row" key={i}>
              <label className="directory-field">{tr("服务器名称","Server name")}<input {...field("server-name-"+(i+1))} value={s.name} onChange={e=>setServer(i,{name:e.target.value})}/></label>
              <label className="directory-field">{tr("服务器地址","Server address")}<input {...field("server-url-"+(i+1))} value={s.url} placeholder={addressHint} onChange={e=>setServer(i,{url:e.target.value})}/>{s.url && <small>{/^ldaps:\/\//i.test(alternateURLs[i]) ? "LDAPS" : startTLS ? "StartTLS" : transportLabels.plain}</small>}</label>
              <label className="directory-field">{tr("站点","Site")}<select value={s.site || ""} onChange={e=>setServer(i,{site:e.target.value})}><option value="">{tr("所有站点","All sites")}</option>{[...new Set([...sites,...(s.site?[s.site]:[])])].map(site=><option key={site}>{site}</option>)}</select></label>
              <button type="button" className="icon-button" aria-label={tr("移除备用服务器 ","Remove alternate ")+(i+1)} onClick={()=>change({servers:values.servers.filter((_,j)=>i!==j)})}><Icon name="trash" size={16}/></button></div>)}
            <button type="button" className="button secondary compact" onClick={()=>change({servers:[...values.servers,{name:"",url:"",site:""}]})}><Icon name="plus" size={15}/>{tr("添加备用服务器","Add alternate server")}</button>
          </details>
          <details className="directory-disclosure" open={advanced==="groups"} onToggle={e=>{if(e.currentTarget.open) setAdvanced("groups");else setAdvanced(s=>s==="groups"?"":s);}}><summary>{tr("用户组映射","Group mapping")}</summary>
            <label className="directory-field">{tr("目录组或 OU 映射","Directory group or OU mappings")}<textarea {...field("group_map")} rows={3} value={values.mappings} placeholder="cn=staff,dc=example,dc=com = employees" spellCheck={false} onChange={e=>change({mappings:e.target.value})}/></label>
            <p>{tr("每行一条，等号右边填写平台组，多个组用逗号分隔。","Enter one mapping per line. List platform groups after the equals sign, separated by commas.")}</p>
            <label className="directory-field">{tr("默认平台组","Default platform groups")}<input name="default_groups" value={values.groups} onChange={e=>change({groups:e.target.value})}/></label>
          </details>
        </section>
        <section>{heading("diagnostics",sections[4][1])}
          <p className="directory-note">{tr("测试从管理节点发起，检查目录连接、绑定和搜索。站点上的 RADIUS 使用该站点的网络和证书信任。填写测试用户和密码可额外核验一次用户登录。","Tests run from the management node and check the connection, bind and directory search. A site's RADIUS service uses that site's network and trust store. Add a username and password to verify a user login.")}</p>
          <div className="directory-field-pair">
            <label className="directory-field">{tr("测试用户（可选）","Test user (optional)")}<input name="test_username" autoComplete="off" value={testUser} onChange={e=>{setTestUser(e.target.value);setSteps(null);}}/></label>
            <label className="directory-field">{tr("测试密码（可选）","Test password (optional)")}<input type="password" name="test_password" value={testPassword} autoComplete="new-password" onChange={e=>{setTestPassword(e.target.value);setSteps(null);}}/></label>
          </div>
          <button type="button" className="button secondary" onClick={()=>void submit("test")}>{testing==="test"?tr("正在测试…","Testing…"):tr("测试连接","Test connection")}</button>
          {testError && <p role="alert" className="directory-diagnostic-error">{testError}</p>}
          {steps && <ul className="directory-step-list" aria-live="polite">{steps.map(step=><li key={step.name}><b>{step.ok?tr("通过","Passed"):tr("失败","Failed")}</b> {({"connect":tr("连接","Connection"),"service bind":tr("服务账号绑定","Service bind"),"directory search":tr("目录查询","Directory search"),"user credentials":tr("用户凭据","User credentials")} as Record<string,string>)[step.name] || step.name} · {step.ms} ms<small>{step.detail}</small></li>)}</ul>}
        </section>
        </fieldset>
      </div>
    </div>
    <footer className="directory-editor-footer">
      {(issue.text || stale) && <div className="directory-form-error" id="directory-form-error" role="alert">{issue.text} {stale && <button type="button" className="link-button" disabled={busyNow} onClick={reload}>{tr("重新读取并替换草稿","Reload and replace draft")}</button>} {conflict && <button type="button" className="link-button" onClick={()=>editExisting(conflict)}>{tr("编辑已有对象","Edit existing source")}</button>}</div>}
      <div><button type="button" className="button secondary" disabled={busy} onClick={close}>{tr("取消","Cancel")}</button>
        <button type="submit" className="button primary" disabled={busyNow || stale}>{busy?tr("正在保存…","Saving…"):initial?tr("保存变更","Save changes"):tr("创建身份源","Create source")}</button></div>
    </footer>
  </form>;
}
