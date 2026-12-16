import { useEffect, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./setup.css";
import { Icon } from "./components/Icon";
import { useFieldValidation } from "./components/FormValidation";
import { guestOrigin, normalizeSystemOrigin } from "./systemOrigins";
import { byteLength, integerInRange, isCertificateBundle, isHostname, isIPAddress, siteIDPattern } from "./validation";

type Endpoint = {mode: "managed" | "external"; host: string; port: number; user: string; password: string; ca: string};
const endpoint = (port: number): Endpoint => ({ mode: "managed", host: "", port, user: "", password: "", ca: "" });
const steps = ["全局站点", "数据服务", "服务域名", "管理员"];
const stepTitles = ["为站点命名", "连接数据服务", "设置服务域名", "创建管理员账号"];
const stepNotes = ["名称与安装令牌", "PostgreSQL 与 Redis", "管理台、SSO 与门户", "账号与配置确认"];
const descriptions = ["站点名称会显示在管理台，方便团队确认当前环境。", "分别选择 PostgreSQL 和 Redis 的部署方式。", "填写用户实际访问的地址。支持域名、域名加端口或完整的 HTTPS 地址，无需填写路径。", "首个账号为本地超级管理员。请妥善保管，供首次配置和登录恢复使用。日常运维请分配相应管理角色。"];

type DomainDefaults = {
  management: URL | null;
  editable: boolean;
  employee: string;
  followsManagement: boolean;
  verifyToken: boolean;
  managementLocal: boolean;
  employeeLocal: boolean;
  employeePort: number;
};

function managementOrigin(input: string, installed: URL): string {
  // A pasted URL may include the installer's port. Never change the listener.
  const raw = input.trim();
  const host = raw.includes(":") && isIPAddress(raw) ? "[" + raw + "]" : raw;
  const port = /:([0-9]+)\/?$/.exec(host)?.[1];
  if (port && port !== (installed.port || "443")) return "";
  const origin = normalizeSystemOrigin(host);
  if (!origin) return "";
  const url = new URL(origin);
  url.port = installed.port;
  return url.origin;
}

function employeeDefault(defaults: DomainDefaults | null, management: string): string {
  if (!defaults?.employee || !defaults.followsManagement) return defaults?.employee || "";
  if (!management) return "";
  const url = new URL(management);
  url.port = new URL(defaults.employee).port;
  return url.origin;
}

function Connection({name, value, set, validation, externalOnly = false}: {
  name: string; value: Endpoint; set: (v: Endpoint) => void; validation: ReturnType<typeof useFieldValidation>; externalOnly?: boolean;
}) {
  const pg = name === "PostgreSQL";
  function update<K extends keyof Endpoint>(key: K, v: Endpoint[K]) {set({...value, [key]:v});}
  return <fieldset className="connection">
    <legend><Icon name={pg ? "server" : "pulse"} size={18}/>{name}</legend>
    <p>{pg ? "保存站点、账号、策略和审计记录。" : "保存会话、登录限流和配置通知。"}</p>
    {!externalOnly && <div className="mode-options">
      {(["managed", "external"] as const).map(mode => <label key={mode}>
        <input type="radio" name={name+"-mode"} value={mode} checked={value.mode===mode} onChange={()=>update("mode", mode)}/>
        <span><strong>{mode==="managed"?"由系统创建":"连接已有服务"}</strong>
          <small>{mode==="managed"?"在部署主机运行":"使用集群入口"}</small></span>
      </label>)}
    </div>}
    {value.mode==="external" && <div className="connect-fields">
      <p className="guide">{pg
        ? <>填写 PostgreSQL 16 高可用集群的可写入口。请先创建独立的空库 <code>halocta</code>，将部署机的 <code>secrets/storage-key</code> 挂载到所有数据库节点的 <code>/run/secrets/halocta-storage-key</code>，并准备可建角色和安装 pgcrypto 的 DBA 账号。</>
        : externalOnly
          ? <>请自备独立的 Redis 服务并启用 TLS。填写管理端容器可访问的可写主节点域名或 IP 和 TLS 端口，地址须与证书匹配。请勿使用 <code>localhost</code> 或回环地址。为 Halocta Auth 创建专用 ACL 用户，授予读写、删除和发布订阅权限，并粘贴签发服务证书的 CA 证书（PEM）。</>
          : <>填写可自动切换到主节点的 TLS 地址，以及专用可读写 ACL 账号。可使用高可用集群提供的 DNS 或虚拟 IP。</>}</p>
      <div className="paired address"><label>主节点入口<input {...validation.field(name+".host")} required maxLength={253} autoComplete="off" value={value.host} placeholder={pg?"pg.example.com":"redis.example.com"} onChange={e=>update("host",e.target.value.trim())}/>{validation.error(name+".host")}</label>
      <label>端口<input {...validation.field(name+".port")} required type="number" min="1" max="65535" value={value.port||""} onChange={e=>update("port",Number(e.target.value))}/>{validation.error(name+".port")}</label></div>
      <div className="paired"><label>连接账号<input {...validation.field(name+".user")} required maxLength={128} autoComplete="off" value={value.user} onChange={e=>update("user",e.target.value)}/>{validation.error(name+".user")}</label>
        <label>连接密码<input {...validation.field(name+".password")} required maxLength={1024} type="password" autoComplete="new-password" value={value.password} onChange={e=>update("password",e.target.value)}/>{validation.error(name+".password")}</label></div>
      <label>服务 CA 证书<textarea {...validation.field(name+".ca")} required maxLength={32768} rows={3} value={value.ca} placeholder="-----BEGIN CERTIFICATE-----" spellCheck={false} onChange={e=>update("ca",e.target.value)}/>{validation.error(name+".ca")}</label>
    </div>}
  </fieldset>;
}

function validRedisAddress(host: string) {
  // Canonicalize IPv6 spellings and reject shorthand IPv4 addresses.
  const origin = normalizeSystemOrigin(host.includes(":") ? "[" + host + "]" : host);
  if (!origin) return false;
  const h = new URL(origin).hostname;
  return h !== "localhost" && !h.endsWith(".localhost") &&
    h !== "0.0.0.0" && !(isIPAddress(h) && h.startsWith("127.")) &&
    h !== "[::]" && h !== "[::1]" && !/^\[::ffff:(?:7f[0-9a-f]{2}:|0:0\])/.test(h);
}

function connectionIssues(name: string, value: Endpoint, externalOnly = false) {
  if (value.mode === "managed") return {};
  return {
    [name+".host"]: !(isHostname(value.host) || isIPAddress(value.host))
      ? "请输入服务的 DNS 名称或 IP 地址。"
      : externalOnly && !validRedisAddress(value.host) && "请填写管理端容器可访问的 Redis 主节点地址，不能使用本机回环或未指定地址。",
    [name+".port"]: !integerInRange(value.port, 1, 65535) && "请输入 1 至 65535 的整数端口。",
    [name+".user"]: (!value.user || byteLength(value.user) > 128 || /[\0\r\n]/.test(value.user)) && "连接账号须为 1 至 128 字节，且不能包含换行或空字符。",
    [name+".password"]: (!value.password || byteLength(value.password) > 1024 || /[\0\r\n]/.test(value.password)) && "连接密码须为 1 至 1024 字节，且不能包含换行或空字符。",
    [name+".ca"]: (byteLength(value.ca) > 32768 || !isCertificateBundle(value.ca)) && "请提供最多 32 KiB 的 PEM 服务 CA 证书。",
  };
}

function setupRequest(path: string, token: string, body?: object) {
  return fetch(path,{method:"POST",mode:"same-origin",credentials:"omit",cache:"no-store",redirect:"error",
    headers:{"Content-Type":"application/json","X-Setup-Token":token.trim()},
    body:JSON.stringify(body??{}),signal:AbortSignal.timeout(35000)});
}

function Setup(){
  const [step,setStep]=useState(0),[token,setToken]=useState(""),[site,setSite]=useState("global"),[description,setDescription]=useState("");
  const [pg,setPG]=useState(endpoint(5432)),[redisDraft,setRedis]=useState(endpoint(6379));
  const [redisExternalOnly,setRedisExternalOnly]=useState(false);
  const redis: Endpoint = redisExternalOnly ? {...redisDraft, mode:"external"} : redisDraft;
  const [defaults,setDefaults]=useState<DomainDefaults|null>(null);
  const [managementHost,setManagementHost]=useState<string>();
  const [employeeInput,setEmployeeInput]=useState(""),[guestInput,setGuestInput]=useState("");
  const installed = defaults?.management;
  const host = managementHost ?? installed?.hostname ?? "";
  const management = installed ? managementOrigin(host, installed) : "";
  const managementPort = installed?.port || "443";
  const defaultEmployee = employeeDefault(defaults, management);
  const employee = employeeInput.trim() ? normalizeSystemOrigin(employeeInput) : defaultEmployee;
  const guest = guestOrigin(guestInput);
  const [admin,setAdmin]=useState("admin"),[password,setPassword]=useState(""),[confirm,setConfirm]=useState("");
  const [clock,setClock]=useState<Date>();
  const [disconnected,setDisconnected]=useState(false),[poll,setPoll]=useState(0);
  const [slow,setSlow]=useState(false);
  const [phase,setPhase]=useState<"edit"|"checking"|"retrying"|"sending"|"applying"|"failed"|"ready">("edit"),[error,setError]=useState("");
  const recovering=phase==="failed"||phase==="retrying";
  const heading=useRef<HTMLHeadingElement>(null);
  const validation = useFieldValidation(() => {
    const tokenIssue = !token.trim() && "请输入安装令牌。";
    if (recovering) return {token: tokenIssue};
    if (step === 0) return {
      description: (!description.trim() || [...description.trim()].length > 80 || /[\u0000-\u001f]/.test(description.trim())) &&
        "全局站点名称须为 1 至 80 个字符，且不能包含控制字符。",
      site: !siteIDPattern.test(site) && "站点标识须为 1 至 63 位小写字母、数字或连字符，以字母或数字开头。",
      token: tokenIssue,
    };
    if (step === 1) return {...connectionIssues("PostgreSQL", pg), ...connectionIssues("Redis", redis, redisExternalOnly)};
    if (step === 2) {
      const issues: Record<string, string> = {};
      if (!installed) return issues;
      if (!management)
        issues.management_origin = "请填写有效域名或 IP，管理端口须保持为 " + managementPort + "。";
      if (employeeInput.trim() && !employee)
        issues.employee_origin = "请填写 HTTPS 域名或 IP，可带 1 至 65535 的端口，不能包含路径、查询或凭据。";
      else if (employee && employee === management)
        issues.employee_origin = "员工登录入口与管理台地址相同，请使用独立域名或不同端口。";
      if (guestInput.trim() && !guest)
        issues.guest_origin = "请填写可供访客访问的域名或单播 IP 地址。仅支持 HTTPS，可带端口，不能包含路径或使用 localhost，完整地址最多 160 个字符。";
      else if (guest && (guest === management || guest === employee))
        issues.guest_origin = "访客入口须与管理台和员工登录入口分开，请填写独立地址。";
      return issues;
    }
    return {
      admin: !/^[A-Za-z0-9._@-]{1,64}$/.test(admin) && "管理员账号须为 1 至 64 位字母、数字或 . _ @ -。",
      password: ([...password].length < 12 || byteLength(password) > 256 || password.includes("\0") || !password.trim()) &&
        "密码至少需要 12 个字符，且不能超过 256 字节、全部为空格或包含空字符。",
      confirm: confirm !== password && "两次输入的管理员密码不一致。",
    };
  });
  const go=(i:number)=>{validation.reset();setError("");setStep(i);};
  const clearSecrets=()=>{setPassword("");setConfirm("");setToken("");setPG(endpoint(5432));setRedis(endpoint(6379));};
  useEffect(()=>{heading.current?.focus();},[step]);
  useEffect(()=>{
    if(phase!=="applying")return;
    const id=window.setTimeout(()=>setSlow(true),90000);
    return ()=>clearTimeout(id);
  },[phase]);
  useEffect(()=>{
    if(phase==="ready"||phase==="checking"||phase==="retrying"||phase==="sending")return;
    let active=true;
    let timer=0;
    const check=async()=>{
      try {
        const r=await fetch("/v1/setup/status",{cache:"no-store",credentials:"omit",redirect:"error",signal:AbortSignal.timeout(7500)});
        if(!active)return;
        if(!r.ok)throw new Error();
        const d=await r.json();
        if(!active)return;
        if(d.phase==="ready"){
          if(phase==="applying")setPhase("ready");
          else location.replace("/");
          return;
        }
        if(!["setup","failed"].includes(d.phase))throw new Error();
        setDisconnected(false);
        setRedisExternalOnly(d.redis_external_only === true);
        // Keep edits intact during polling, including a change of management host.
        setDefaults(current => {
          if (current) return current;
          const origin = normalizeSystemOrigin(d.management_origin || "");
          return {
            management: origin ? new URL(origin) : null,
            editable: d.management_editable === true,
            employee: normalizeSystemOrigin(d.employee_origin || ""),
            followsManagement: d.employee_uses_management_host === true,
            verifyToken: d.verify_token===true,
            managementLocal: d.management_local===true,
            employeeLocal: d.employee_local===true,
            employeePort: Number.isInteger(d.employee_port)?d.employee_port:9443,
          };
        });
        if(d.server_time && !isNaN(Date.parse(d.server_time)))setClock(new Date(d.server_time));
        if(d.phase==="failed"&&phase!=="failed"){
          clearSecrets();setPhase("failed");
          setError("安装未完成。请在部署主机检查安装日志，修复后可使用原配置重试。");
        }
      } catch {
        // During handover, reconnect to this origin without sending the token again.
        if(active)setDisconnected(true);
      }
      if(active)timer=window.setTimeout(check,2500);
    };
    void check();
    return ()=>{active=false;clearTimeout(timer);};
  },[phase,poll]);
  const busy=phase==="sending"||phase==="retrying"||phase==="checking"||phase==="applying";
  const loadingConfig=phase==="edit"&&!defaults;
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault();
    if (busy||loadingConfig||!validation.check(e.currentTarget)) return;
    setError("");
    if(phase==="edit"&&step<steps.length-1){
      if(step===0&&defaults?.verifyToken){
        setPhase("checking");
        try{
          const r=await setupRequest("/v1/setup/verify",token);
          if(r.status!==204){
            setError(r.status===403?"安装令牌无效，请从部署主机重新读取 setup.token。":"无法校验令牌，请检查安装服务状态后重试。");
            return;
          }
        }catch{setError("无法连接安装服务，请检查地址、证书及网络后重试。");return}
        finally{setPhase("edit")}
      }
      go(step+1);return;
    }
    const retry=phase==="failed";
    // A refreshed setup service can require external Redis after the storage step.
    if(!retry && redisExternalOnly && Object.values(connectionIssues("Redis", redis, true)).some(Boolean)){
      go(1);setError("请先填写自备 Redis 的连接信息。");return;
    }
    const selected=(v:Endpoint)=>v.mode==="managed"?{mode:"managed"}:v;
    const domains = installed ? {
      management_origin: defaults?.editable && management !== installed.origin ? management : undefined,
      employee_origin: employeeInput.trim() ? employee : undefined,
      guest_origin: guest || undefined,
    } : {};
    setPhase(retry?"retrying":"sending");
    try{
      const r=await setupRequest("/v1/setup/apply",token,retry?{}:{site,description:description.trim(),admin,password,postgres:selected(pg),redis:selected(redis),...domains});
      if(!r.ok){
        const d=await r.json().catch(()=>({}));
        if(r.status===403 && !retry)go(0);
        if(r.status===422 && d.field==="storage" && !retry)go(1);
        if(r.status===422 && d.field==="domains" && !retry)go(2);
        setError(d.error||"提交失败，请检查连接后重试。");setPhase(retry?"failed":"edit");return;
      }
      clearSecrets();setSlow(false);setPhase("applying");
    }catch{setError("没有收到安装服务的确认。请检查主机日志和服务状态，再决定是否重试。");setPhase(retry?"failed":"edit");}
  }
  const clockSkew=clock&&Math.abs(clock.valueOf()-Date.now())>120000;
  const ssoPort=defaults?.employeePort||9443;
  const proxyRequired=!!employee&&Number(new URL(employee).port||443)!==ssoPort;
  const recheck=<button type="button" className="check-status" onClick={()=>setPoll(n=>n+1)}>重新检查</button>;
  return <div className="setup-page">
    <header className="setup-brand"><img src="/halocta.svg" width="30" height="30" alt=""/><strong>Halocta Auth</strong><span>系统初始化</span></header>
    <main className="setup-window">
      <aside className="step-rail">
        <div className="setup-art"><h1>配置认证中心</h1></div>
        <ol aria-label="初始化步骤">{steps.map((label,i) => <li key={label} aria-current={phase==="edit"&&i===step ? "step" : undefined} data-complete={i<step || phase==="ready" || undefined}>
          <span className="step-indicator" aria-hidden="true">{i<step||phase==="ready" ? <Icon name="check" size={15}/> : i+1}</span>
          <div>{i<step && phase==="edit" ? <button type="button" onClick={()=>go(i)}>{label}</button> : <strong>{label}</strong>}
            <small>{stepNotes[i]}</small></div>
        </li>)}</ol>
      </aside>
      <section className="setup-panel" aria-busy={busy}>
        {phase==="ready"?<div className="apply-message" role="status">
          <h2>管理台已就绪</h2>
          <p>请使用刚刚创建的本地超级管理员账号登录。初始化只启用平台管理。</p>
          <a href="/" className="open-console">登录管理台 <Icon name="arrow" size={17}/></a>
          {management && management !== location.origin && <p>安装入口仍可使用。确认 DNS 解析和证书后，也可使用 <a href={management}>{management}</a>。</p>}
          <h3>登录后按需开通服务</h3>
          <ol className="next-steps">
            <li>在「系统与部署 → 节点管理」检查全局站点，按需启用 RADIUS、TACACS+ 或单点登录。</li>
            <li>在「身份与验证 → 用户目录」添加测试账号，再配置网络设备和访问规则。</li>
            <li>需要访客登录时，先部署门户入口和证书，再在「门户与应用 → 门户管理」配置流程与审批人。</li>
          </ol>
        </div>:phase==="applying"?<div className="apply-message" role="status"><div className="progress-ring"/><h2>正在初始化系统</h2><p>正在创建全局站点、账号和数据服务。切换到管理台时连接会短暂中断，页面将自动检查进度。</p>
          {slow&&<p className="guide">仍在等待管理服务。请在部署主机查看安装日志，无需重复提交。{recheck}</p>}
          {management && management !== location.origin && <p>也可在确认 DNS 和证书生效后打开 <a href={management}>{management}</a>。</p>}
        </div>:
        <form noValidate onSubmit={submit}>
          <fieldset className="setup-fields" disabled={busy}>
          <p className="step-counter">{recovering ? "安装恢复" : "第 " + (step+1) + " 步，共 " + steps.length + " 步"}</p>
          <h2 ref={heading} tabIndex={-1}>{recovering?"重试初始化":stepTitles[step]}</h2>
          <p className="step-description">{recovering?"将重新应用上次提交的站点、地址、账号和数据服务配置。请先在部署主机处理安装错误。":step===1 && redisExternalOnly?"选择 PostgreSQL 的部署方式，再连接自备的 Redis 服务。":descriptions[step]}</p>
          {!recovering&&step===0&&<>
            <label>全局站点名称<input {...validation.field("description")} required maxLength={160} placeholder="例如：上海总部" value={description} onChange={e=>setDescription(e.target.value)}/>{validation.error("description")}</label>
            <label>站点标识<input {...validation.field("site")} required maxLength={63} value={site} onChange={e=>setSite(e.target.value)} spellCheck={false}/>{validation.error("site")}<small>节点使用此标识归属站点。支持小写字母、数字和连字符。</small></label>
            {clock && <div className="clock-check"><Icon name="clock" size={16}/><span>主机时间 <time dateTime={clock.toISOString()}>{clock.toLocaleString("zh-CN",{hour12:false})}</time>（{Intl.DateTimeFormat().resolvedOptions().timeZone}）</span></div>}
            {clockSkew && <p className="guide">主机和浏览器相差超过 2 分钟。请核对两端时间同步，以免影响证书和动态口令。</p>}
          </>}
          {(step===0||recovering)&&<label className="token-field">安装令牌<input {...validation.field("token")} autoComplete="off" spellCheck={false} type="password" required value={token} onChange={e=>setToken(e.target.value)}/>{validation.error("token")}<small>在部署主机的安装目录中读取 <code>setup.token</code>。</small></label>}
          {!recovering&&step===1&&<><Connection name="PostgreSQL" value={pg} set={setPG} validation={validation}/><Connection name="Redis" value={redis} set={setRedis} validation={validation} externalOnly={redisExternalOnly}/></>}
          {!recovering&&step===2&&(
            !defaults ? <p role="status">正在读取部署主机的服务地址…</p> :
            !installed ? <p className="guide">当前安装服务未提供域名设置，将沿用部署配置。登录管理台后，可在“系统与部署 → 通用设置 → 共享访客入口”中补设访客入口。</p> :
            <div className="service-domains">
              <div>
                <label htmlFor="management-host">管理台地址</label>
                <input id="management-host" {...validation.field("management_origin","management-hint")}
                  required={defaults.editable} readOnly={!defaults.editable} autoComplete="off" spellCheck={false}
                  value={host} onChange={e=>setManagementHost(e.target.value)} placeholder="admin.auth.example.org"/>
                {validation.error("management_origin")}
                <small id="management-hint">
                  {management && <>管理入口 <code>{management}</code>。 </>}
                  {defaults.editable ? <>端口固定为 {managementPort}。暂无域名可保留原地址。</> : <>地址由部署配置指定，无法在此修改。</>}
                  {management && new URL(management).hostname === "localhost" && <> localhost 仅限本机访问。</>}
                  {defaults.managementLocal && <> 管理服务仅监听本机，更换域名不会开放端口。</>}
                </small>
              </div>
              <div>
                <label htmlFor="employee-origin">单点登录域名（SSO）<span>可选</span></label>
                <input id="employee-origin" {...validation.field("employee_origin","employee-hint")}
                  autoComplete="off" spellCheck={false} value={employeeInput} onChange={e=>setEmployeeInput(e.target.value)}
                  placeholder={"sso.auth.example.org:"+ssoPort}/>
                {validation.error("employee_origin")}
                <small id="employee-hint">
                  {!employeeInput.trim()&&defaultEmployee && <>留空使用 <code>{defaultEmployee}</code>。 </>}
                  {employeeInput.trim()&&employee&&<>员工登录 <code>{employee}/employee/</code>。 </>}
                  {defaults.employeeLocal?"启用后仅在本机监听":"启用后监听端口"} {ssoPort}。
                  {proxyRequired&&<> 对外端口与监听端口不同，请配置反向代理。</>}
                </small>
              </div>
              <div>
                <label htmlFor="guest-origin">共享门户地址 <span>可稍后设置</span></label>
                <input id="guest-origin" {...validation.field("guest_origin","guest-hint")}
                  autoComplete="off" spellCheck={false} value={guestInput} onChange={e=>setGuestInput(e.target.value)}
                  placeholder="https://portal.auth.example.org"/>
                {validation.error("guest_origin")}
                <small id="guest-hint">{guest&&<>门户地址示例 <code>{guest}/portal/visitors</code>。 </>}访客和 BYOD 可共用入口，也可在各门户设置独立域名。稍后可在「通用设置 → 共享访客入口」补填。</small>
              </div>
              <p className="guide">请分别核对 DNS 和受信任的 HTTPS 证书。同一 IP 上的多个域名共用 443 时，由反向代理按域名分流。填写地址不会启用 SSO 或部署门户入口。</p>
            </div>
          )}
          {!recovering&&step===3&&<>
            <label>管理员账号<input {...validation.field("admin")} required autoComplete="username" value={admin} maxLength={64} onChange={e=>setAdmin(e.target.value)}/>{validation.error("admin")}</label>
            <div className="paired"><label>管理员密码<input {...validation.field("password")} required type="password" minLength={12} maxLength={256} autoComplete="new-password" value={password} onChange={e=>setPassword(e.target.value)}/>{validation.error("password")}</label>
            <label>确认密码<input {...validation.field("confirm")} required type="password" autoComplete="new-password" value={confirm} onChange={e=>setConfirm(e.target.value)}/>{validation.error("confirm")}</label></div>
            <small>至少 12 个字符，最多 256 字节。</small>
            <section className="setup-review"><h3>核对安装配置</h3>
              <dl className="setup-summary"><dt>全局站点</dt><dd>{description} · {site} <button type="button" onClick={()=>go(0)} aria-label="修改全局站点">修改</button></dd>
                {([["PostgreSQL",pg],["Redis",redis]] as const).map(([name,v])=><div key={name}><dt>{name}</dt><dd>{v.mode==="managed"?"由系统创建":v.host+" · "+v.port}
                <button type="button" aria-label={"修改 "+name+" 连接"} onClick={()=>go(1)}>修改</button></dd></div>)}
                {installed ? <>
                  <dt>管理台</dt><dd>{management} <button type="button" aria-label="修改服务域名" onClick={()=>go(2)}>修改</button></dd>
                  <dt>员工单点登录</dt><dd>{employee ? employee+"/employee/" : "沿用部署配置"}{!employeeInput.trim() && employee && "（默认）"}</dd>
                  <dt>共享门户地址</dt><dd>{guest || "暂未设置，可在管理台补设"}</dd>
                </> : <><dt>服务域名</dt><dd>沿用部署配置</dd></>}
              </dl>
              <p className="guide">系统会建立 Guest、Employee、Contractor 和 PortalApprover 四个空用户组。账号、网络访问规则及审批权限需另行配置。</p>
            </section></>}
          </fieldset>
          {disconnected&&<p role="status" className="guide">暂时无法读取安装状态。请核对连接及部署主机上的安装服务。{recheck}</p>}
          {error&&<p role="alert" className="setup-error">{error}</p>}
          <footer>{step>0&&phase==="edit"&&<button type="button" className="back" onClick={()=>go(step-1)}>上一步</button>}
            <button disabled={busy||loadingConfig} type="submit">{phase==="retrying"?"正在重新应用…":phase==="sending"?"正在校验…":phase==="checking"?"正在验证令牌…":recovering?"重新应用":step<steps.length-1?"继续":"初始化系统"}<Icon name="arrow" size={17}/></button></footer>
        </form>}
      </section>
    </main>
  </div>;
}
createRoot(document.getElementById("root")!).render(<Setup/>);
