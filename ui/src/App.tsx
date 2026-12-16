import { TrialLicense } from "./components/TrialLicense";
import {getLang,t} from "./consoleI18n";
import {childRoutes,workspaceHref,workspaces as allWorkspaces} from "./navigation";
import {AccessContext,managementAccess,useAccess,type Administrator} from "./managementAccess";
import {RoleManagement,useRoleCatalog,GrantFields,grantBody,grantForm,roleLabel} from "./components/RoleManagement";
import {ScopedPortals} from "./components/ScopedPortals";
import {GuestSessions,SessionViews} from "./components/GuestSessions";
import {EndpointDetails,endpointHref,sessionSearchItems} from "./components/EndpointDetails";
import {AuthenticationTrace,PolicySimulation} from "./components/AuthenticationTrace";
import {hasHeartbeat,protocolIssue,protocolName} from "./siteHealth";
import "./components/operations.css";
import { GeneralSettings, GuestIngressLink } from "./components/GeneralSettings";
import { DHCPPlatformIcon, dhcpPlatform } from "./components/DHCPPlatform";
import { describeTask, taskKeywords, taskMatches } from "./components/taskCatalog";
import { Icon } from "./components/Icon";
import { Appearance, useAppearance } from "./components/Appearance";
import { ConsoleOverview, dashboardLinks } from "./components/ConsoleOverview";
import { ConsolePageBoundary } from "./components/ConsolePageBoundary";
import { consoleDeadline, SessionClock, SessionExpiryNotice } from "./components/SessionExpiryNotice";
import gatewayArt from "./assets/gateway.webp";
import { consoleFetch, sessionKey, signedIn, signedOut } from "./browserSession";
import { DraftNotice, useFormDraft, clearFormDrafts } from "./components/FormDraft";
import { useModalDialog } from "./components/useModalDialog";
import { useFieldValidation } from "./components/FormValidation";
import { RadiusRuleGrant } from "./components/RadiusRuleGrant";
import { describeSeconds, vendorSetsTimeout } from "./radiusSession";
import { readCSV } from "./csv";
import { byteLength, integerInRange, isCertificateBundle, isDHCPIPv4, isEmailAddress, isHostname, isIPAddress, isTimeZone, siteIDPattern } from "./validation";
import { MonitoringPanels, type FailureGroup } from "./components/MonitoringPanels";
import "./components/monitoring.css";
import "./business.css";
import { ManagementDialog } from "./components/ManagementDialog";
import { SettingsValues } from "./components/SettingsValues";
import { EnrollmentSettings } from "./components/EnrollmentSettings";
import { policyProtocols, projectProtocol } from "./policyProtocols";
import { radiusPolicyMethods, radiusMethodName } from "./radiusMethods";
import { AccessTag, PolicyAccessType, accessOptions, accessType, accessLabel, accessBasis } from "./accessTypes";
import { canonicalEndpointMAC, radiusEndpointLines, sessionEndpointType, sessionMAC, type RadiusEndpoint } from "./radiusEndpoint";
import { NodeUpgradeDownload } from "./components/NodeUpgradeDownload";
import { DeviceAuthorization, devicePlatform, fitsPlatform, type ShellProfile, type CommandChoice } from "./components/DeviceAuthorization";
import { GroupParentPicker, type GroupNode } from "./components/GroupParentPicker";
import { UserGroupEditor, ADSourceGroups, type ADLink } from "./components/UserGroupEditor";
import { UserGroupSelect, type UserGroupCatalog } from "./components/UserGroupSelect";
import { ADMembership } from "./components/ADMembership";
import { DirectorySourceEditor } from "./components/DirectorySourceEditor";
import { RadiusDomains, radiusDomainIssues, type RadiusDomain, type ADSource } from "./components/RadiusDomains";
import { PolicyConditionPicker, usePolicyCatalog } from "./components/PolicyConditionPicker";
import { DeviceDirectory } from "./components/DeviceDirectory";
import { authenticationInstances, authenticationLogs, type LogInstance } from "./authenticationLogs";
import { RadiusAuthorizationLog } from "./components/RadiusAuthorizationLog";
import { mfaLabel, mfaModes } from "./components/MFAProtocolSettings";
import "./components/access-center.css";
import { DeviceAddressRows } from "./components/DeviceAddressRows";
import { VendorConfig } from "./components/VendorConfig";
import "./components/operatorWorkflows.css";
import { addressFaults, addressLabel, addressPayload, addressRows, deviceAddressGroups, newAddressRow, validAddressRange, validRadiusClientSecret,
  type AddressFault, type AddressInput, type AddressProtocol, type AddressRow, type DeviceAddress } from "./deviceAddresses";
import { Fragment, lazy, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { OUIRegistry, vendorName, type Vendor } from "./components/OUIRegistry";
import type { RadiusProfile } from "./api";
import { NodeServiceStatus, type ManagementHost } from "./components/NodeServiceStatus";
import { ManagementSiteDialog, NodeInventory, SiteActions, loginState, type InventoryNode, type LoginRole } from "./components/NodeInventory";
import {ConfigurationBackups} from "./components/ConfigurationBackups";
import {AccountingTargets, type ForwardStatus} from "./components/AccountingTargets";

const CertificateDesign = lazy(() => import("./components/CertificateDesign").then(module => ({ default: module.CertificateDesign })));
const CertificateWorkplace = lazy(() => import("./components/CertificateWorkplace").then(module => ({ default: module.CertificateWorkplace })));
const ServiceDeployment = lazy(() => import("./components/CertificateWorkplace").then(module => ({ default: module.ServiceDeployment })));
const DeploymentPlanner = lazy(() => import("./components/DeploymentPlanner").then(module => ({ default: module.DeploymentPlanner })));
const SiteDHCPPage = lazy(() => import("./components/SiteDHCP").then(module => ({ default: module.SiteDHCPPage })));
const GuestAccess = lazy(() => import("./components/GuestAccess").then(module => ({ default: module.GuestAccess })));
const LegacyPortalPasses = lazy(() => import("./components/PortalPasses").then(module => ({ default: module.LegacyPortalPasses })));
const ProtocolSettings = lazy(() => import("./components/ProtocolSettings").then(module => ({ default: module.ProtocolSettings })));
const UserDirectory = lazy(() => import("./components/UserDirectory").then(module => ({ default: module.UserDirectory })));
const SSOSettings = lazy(() => import("./components/SSOSettings").then(module => ({ default: module.SSOSettings })));
const ADFSSettings = lazy(() => import("./components/ADFSSettings").then(module => ({ default: module.ADFSSettings })));
const ComplianceReports = lazy(() => import("./components/ComplianceReports").then(module => ({ default: module.ComplianceReports })));
const AccessPoints = lazy(() => import("./components/AccessPoints").then(module => ({ default: module.AccessPoints })));
const DeviceGroupSelect = lazy(() => import("antd/es/select"));
const RadiusProfileEditor = lazy(() => import("./components/RadiusProfileEditor"));

type Page = string;

// ─── API helpers (Halocta Auth backend) ───
// sessionExpired reacts to 401 anywhere: clear the stale token and show
// the login screen instead of silently falling back to demo rows.
const sessionExpired = () => {
  clearFormDrafts();
  signedOut();
  window.location.reload();
};

// 204 No Content carries no body; parsing one would fail a request that
// succeeded. Error responses carry {error: "..."}: surface that message,
// it explains what the server rejected.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const parseBody = async (res: Response): Promise<any> => {
  if (res.status === 204) return null;
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    const detail = body && typeof body.error === "string" ? body.error : "";
    throw Object.assign(new Error(detail ? `${res.status} ${t(detail)}` : String(res.status)),
      { status: res.status, detail, address: body?.address });
  }
  return body;
};

async function request(path: string, method = "GET", body?: unknown) {
  const marker = localStorage.getItem(sessionKey);
  const form = body instanceof FormData;
  const res = await consoleFetch(path, {method,
    headers: body !== undefined && !form ? {"Content-Type":"application/json"} : {},
    body: form ? body : body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401 && marker === localStorage.getItem(sessionKey)) sessionExpired();
  return res;
}

const API = {
  async downloadPlan(body: unknown) {
    const res=await request("/v1/portal/deployment","POST",body);
    if(!res.ok)await parseBody(res);
    if(res.headers.get("Content-Type")!=="application/zip")throw new Error(t("Unexpected response"));
    return res.blob();
  },
  async downloadFile(path: string) {
    const res = await request(path);
    if (!res.ok) await parseBody(res);
    return res.blob();
  },
  async upload(path: string, body: FormData) { return parseBody(await request(path, "POST", body)); },
  async get(path: string) { return parseBody(await request(path)); },
  async patch(path: string, body: unknown) { return parseBody(await request(path, "PATCH", body)); },
  async put(path: string, body: unknown) { return parseBody(await request(path, "PUT", body)); },
  async delete(path: string) { return parseBody(await request(path, "DELETE")); },
  async post(path: string, body: unknown) { return parseBody(await request(path, "POST", body)); },
};

function WorkspaceLinks({ group, current, directory }: {
  group: (typeof allWorkspaces)[number]; current?: Page; directory?: boolean;
}) {
  const link = (label: string) => (
    <a key={label} href={workspaceHref(label)} aria-current={childRoutes[label] === current ? "page" : undefined}>
      {t(label)}{directory && <Icon name="chevron" size={14} />}
    </a>
  );
  if (!group.sections) return <>{group.pages.map(link)}</>;
  return <>{group.sections.map(section => (
    <div key={section.label} className="policy-nav-section" role="group" aria-label={t(section.label)}>
      <span className="policy-nav-label" aria-hidden="true">{t(section.label)}</span>
      {section.pages.map(link)}
    </div>
  ))}</>;
}


const pageMeta: Record<Page, { title: string; crumb: string }> = {
  dashboard: { title: t("Overview"), crumb: "Monitoring" },
  reports: { title: "Reports", crumb: "Monitoring" },
  oui: { title: "MAC vendor registry", crumb: "Endpoint management" },
  policy: { title: "Access Rules", crumb: "Policy" },
  backup: { title:"Configuration backups", crumb:t("Administration") },
  devices: { title: "Network Devices", crumb: t("Network Resources") },
  "radius-authorization": { title: "RADIUS Authorization Log", crumb: "Log Center" },
  "authentication-log": {title:"Authentication log",crumb:"Log Center"},
  logs: { title: "RADIUS Authentication Log", crumb: "Log Center" },
  "tacacs-logs": { title: "TACACS+ Authentication Log", crumb: "Log Center" },
  "tacacs-authorization": { title: "TACACS+ Authorization Log", crumb: "Log Center" },
  "tacacs-accounting": { title: "TACACS+ Accounting Log", crumb: "Log Center" },
  "active-sessions": { title: "Active Sessions", crumb: "Monitoring" },
  users: { title: t("User Directory"), crumb: t("Identity Management") },
  deployment: { title: t("Deployment & Nodes"), crumb: t("Administration / System") },
  compliance: { title: t("Security Compliance"), crumb: t("Administration / System") },
};

function menuMatches(search: string,workspaces:typeof allWorkspaces) {
  return workspaces.map(group => ({
    ...group,
    pages:group.pages.filter(label => taskMatches(search,childRoutes[label],label,t(label),group.label,t(group.label))),
  })).filter(group => group.pages.length);
}

function NavigationMenu({page, searchable, onChoose, children}: {
  page: Page; searchable:boolean; onChoose?:()=>void; children:ReactNode;
}) {
  const [query,setQuery] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const nav = useRef<HTMLElement>(null);
  const english = getLang()==="en";
  const {menu:workspaces,custom}=useAccess();
  const filtering = searchable && !!query.trim();
  const matches = filtering ? menuMatches(query,workspaces) : [];
  const count = matches.reduce((n,g)=>n+g.pages.length,0);
  useEffect(()=>{setQuery("");},[page, searchable]);
  const clear = () => { setQuery("");input.current?.focus(); };
  return <>
    {searchable && <div className="menu-filter">
      <Icon name="search" size={20}/>
      <input ref={input} type="search" aria-label={english?"Filter menu":"筛选菜单"}
        placeholder={english?"Filter menu":"筛选菜单"} value={query} onChange={e=>setQuery(e.target.value)}
        onKeyDown={e=>{
          if(e.nativeEvent.isComposing) return;
          if(e.key==="Escape" && query) {e.preventDefault();e.stopPropagation();clear();}
          if(!filtering || !count || (e.key!=="ArrowDown" && e.key!=="Enter")) return;
          e.preventDefault();
          const first=nav.current?.querySelector<HTMLAnchorElement>("a");
          if(e.key==="Enter" && count===1) first?.click();
          else first?.focus();
        }}/>
      {query && <button type="button" aria-label={english?"Clear menu filter":"清除菜单筛选"} onClick={clear}><Icon name="close" size={16}/></button>}
    </div>}
    <nav ref={nav} aria-label={t("Primary navigation")} onClick={e=>{
      if(!(e.target as Element).closest("a") || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey)return;
      if(filtering) {
        setQuery("");
        if(!onChoose)requestAnimationFrame(()=>document.getElementById("main-content")?.focus());
      }
      onChoose?.();
    }}>
      {filtering ? <div className="menu-matches">
        <p role="status">{count ? english ? count+" matches" : "找到 "+count+" 个页面" : english ? "No matching pages" : "没有匹配的页面"}</p>
        {matches.map(group=><section key={group.label}>
          <h2>{t(group.label)}</h2>
          {group.pages.map(label=><a key={label} href={workspaceHref(label,custom?"":query)} aria-current={childRoutes[label]===page?"page":undefined}>{t(label)}<Icon name="chevron" size={16}/></a>)}
        </section>)}
      </div> : children}
    </nav>
  </>;
}

function PageDirectory() {
  const {menu:workspaces,custom}=useAccess();
  const [query,setQuery]=useState("");
  const [section,setSection]=useState(workspaces[0]?.label||"");
  const modern=useAppearance()==="studio";
  const english=getLang()==="en";
  const search=query.trim().toLowerCase();
  if (modern) {
    const visible = search ? menuMatches(search,workspaces) : workspaces.filter(g=>g.label===section);
    const count=visible.reduce((sum,g)=>sum+g.pages.length,0);
    return <div className="task-directory">
      <PageHeader title={t("Page directory")} description={english ? "Find a tool by name or by the task you want to complete." : "按工作内容浏览，或搜索要完成的任务。"}/>
      <label className="task-search"><Icon name="search"/><input type="search" aria-label={english?"Find a page":"查找页面"}
        placeholder={english?"Search tasks, e.g. VLAN":"搜索任务，例如「登录失败」或「VLAN」"} value={query} onChange={e=>setQuery(e.target.value)}/></label>
      <div className="task-browser">
        <label className="task-workspace-picker">
          <span>{english?"Workspace":"工作区"}</span>
          <select aria-label={english?"Workspace":"工作区"} value={search ? "" : section}
            onChange={e=>{setSection(e.target.value);setQuery("");}}>
            {search && <option value="" disabled>{english?"Searching all workspaces":"正在搜索全部工作区"}</option>}
            {workspaces.map(group=><option key={group.label} value={group.label}>{t(group.label)}</option>)}
          </select>
        </label>
        <nav aria-label={english?"Workspaces":"工作区"}>{workspaces.map(group=><button type="button" key={group.label}
          aria-pressed={!search && group.label===section} onClick={()=>{setQuery("");setSection(group.label);}}>
          <Icon name={group.icon} size={17}/><span>{t(group.label)}</span><Icon name="chevron" size={14}/></button>)}</nav>
        <div className="task-results">
          {search && <p role="status">{english ? count+" matching pages" : "找到 "+count+" 个页面"}</p>}
          {visible.map(group=><section key={group.label}><h2>{t(group.label)}</h2><ul>{group.pages.map(label=>
            <li key={label}><a href={workspaceHref(label,custom?"":query)}><span><strong>{t(label)}</strong><small>{describeTask(childRoutes[label],english)}</small></span><Icon name="chevron" size={16}/></a></li>)}</ul></section>)}
          {!count && <button type="button" className="button secondary" onClick={()=>setQuery("")}>{english?"Clear search":"清除搜索"}</button>}
        </div>
      </div></div>;
  }
  const matches=(name:string)=>(t(name)+" "+name).toLowerCase().includes(search);
  const groups=workspaces.map(group=>{
    if(matches(group.label)) return group;
    const pages=group.pages.filter(matches);
    const sections=group.sections?.map(section=>({...section,pages:section.pages.filter(matches)})).filter(section=>section.pages.length);
    return {...group,pages,sections};
  }).filter(group=>group.pages.length);
  return (
    <>
      <PageHeader title={t("Page directory")} description="">
        <input type="search" className="directory-search" aria-label={getLang()==="en"?"Find a page":"查找页面"} placeholder={getLang()==="en"?"Find a page…":"查找页面…"} value={query} onChange={e=>setQuery(e.target.value)}/>
      </PageHeader>
      {!groups.length && <p role="status">{getLang()==="en"?"No matching pages":"没有匹配的页面"}</p>}
      <div className="directory-grid">
        {groups.map(group => (
          <section className="panel directory-group" key={group.label}>
            <h2><Icon name={group.icon} size={18} />{t(group.label)}</h2>
            <WorkspaceLinks group={group} directory />
          </section>
        ))}
      </div>
    </>
  );
}

function LanguageSelect() {
  return <select className="language-select" aria-label={t("Language")} value={getLang()} onChange={event => {
    localStorage.setItem("lang", event.target.value);
    window.location.reload();
  }}>
    <option value="zh">中文</option><option value="en">English</option>
  </select>;
}

function ConsolePreferences({english}: {english: boolean}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const dismiss = (e: PointerEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const escape = (e: KeyboardEvent) => { if (e.key === "Escape") { setOpen(false); trigger.current?.focus(); } };
    document.addEventListener("pointerdown", dismiss);
    document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("pointerdown", dismiss); document.removeEventListener("keydown", escape); };
  }, [open]);
  const [reading,setReading] = useState(()=>localStorage.getItem("halocta.reading-size")==="large"?"large":"standard");
  const name = english ? "Display settings" : "显示设置";
  return <div className="console-preferences" ref={ref} onBlur={e => {
    if (e.relatedTarget && !e.currentTarget.contains(e.relatedTarget)) setOpen(false);
  }}>
    <button className="icon-button display-settings-trigger" ref={trigger} type="button" title={name} aria-label={name} aria-expanded={open}
      onClick={() => setOpen(!open)}><Icon name="sliders" size={18}/><span>{name}</span></button>
    {open && <div className="preferences-menu">
      <label>{t("Language")}<LanguageSelect/></label>
      <label>{english?"Reading size":"阅读字号"}<select value={reading} onChange={e=>{
        const size=e.target.value==="large"?"large":"standard";
        localStorage.setItem("halocta.reading-size",size);document.documentElement.dataset.readingSize=size;setReading(size);
      }}><option value="standard">{english?"Standard":"标准"}</option><option value="large">{english?"Large":"大字"}</option></select></label>
      <div><span>{english ? "Appearance" : "外观"}</span><Appearance english={english}/></div>
    </div>}
  </div>;
}

function MobileNavigation({page, close}: {page: Page; close: () => void}) {
  const {menu:workspaces}=useAccess();
  const dialog = useModalDialog();
  const english = getLang() === "en";
  useEffect(() => {
    const wide = matchMedia("(min-width: 801px)");
    const resized = () => { if (wide.matches) close(); };
    wide.addEventListener("change", resized);
    return () => wide.removeEventListener("change", resized);
  }, [close]);
  return <dialog className="navigation-drawer" ref={dialog} aria-label={t("Primary navigation")}
    onCancel={e => {e.preventDefault(); close();}} onClick={e => { if (e.target === dialog.current) close(); }}>
    <div className="drawer-inner"><header><strong>{english ? "Navigation" : "导航"}</strong>
      <button type="button" className="icon-button" onClick={close} aria-label={t("Close")}><Icon name="close"/></button></header>
      <NavigationMenu page={page} searchable onChoose={close}>
        <a className="drawer-directory" href="#/directory"><Icon name="grid" size={17}/>{english ? "Find a page" : "查找页面"}<Icon name="chevron" size={15}/></a>
        {workspaces.map(g => <details key={g.label} open={g.pages.some(label => childRoutes[label] === page) || undefined}>
          <summary><Icon name={g.icon} size={18}/>{t(g.label)}<Icon name="down" size={15}/></summary>
          <div><WorkspaceLinks group={g} current={page}/></div>
        </details>)}
      </NavigationMenu>
    </div>
  </dialog>;
}

function LoginScreen({ onLogin }: { onLogin: () => void }) {
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const modern = useAppearance() === "studio";
  const english = getLang() === "en";
  const submit = async () => {
    if (pending) return;
    setError("");
    setPending(true);
    try {
      const res = await consoleFetch("/v1/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: user, password: pass }),
      });
      if (res.status === 401) {
        setError(t("Invalid username or password"));
        return;
      }
      if (res.status === 429) { setError(getLang() === "en" ? "Too many attempts. Try again later." : "登录尝试过于频繁，请稍后再试。"); return; }
      if (!res.ok) throw new Error();
      const data = await res.json();
      if (typeof data?.username !== "string") throw new Error();
      signedIn(data.username);
      onLogin();
    } catch {
      setError(t("Sign-in service unavailable. Please try again."));
    } finally {
      setPending(false);
    }
  };
  const preferences = <><Appearance english={english}/><LanguageSelect /></>;
  const form = <form className={modern ? "gateway-form" : "sign-in-panel"} onSubmit={event => { event.preventDefault(); void submit(); }}>
    {!modern && <div className="sign-in-preferences">{preferences}</div>}
    <h1>{t("Administrator sign-in")}</h1>
    {modern && <p className="gateway-intro">{english ? "Use your administrator account to access this site." : "使用管理员账号访问此站点。"}</p>}
    <label htmlFor="login-username">{t("Username")}
      <input id="login-username" name="username" spellCheck={false} autoCapitalize="none" autoComplete="username" required value={user} onChange={e => setUser(e.target.value)}/>
    </label>
    {modern ? <div className="gateway-password"><label htmlFor="login-password">{t("Password")}</label>
      <div><input id="login-password" name="password" type={showPassword ? "text" : "password"} autoComplete="current-password" required value={pass} onChange={e => setPass(e.target.value)}/>
        <button className="password-toggle" type="button" aria-label={english ? "Show password" : "显示密码"} aria-pressed={showPassword} onClick={() => setShowPassword(!showPassword)}><Icon name={showPassword ? "conceal" : "eye"} size={19}/></button>
      </div></div> : <label>{t("Password")}<input name="password" type="password" autoComplete="current-password" required value={pass} onChange={e => setPass(e.target.value)}/></label>}
    {error && <p className="sign-in-error" role="alert">{error}</p>}
    <button className={modern ? "gateway-submit" : "button primary"} type="submit" disabled={pending}>{t(pending ? "Signing in…" : "Sign in")}{modern && <Icon name="arrow" size={19}/>}</button>
  </form>;
  if (modern) return <main className="gateway">
    <section className="gateway-entry">
      <header className="gateway-wordmark"><img src="/halocta.svg" alt="" width="32" height="32"/><strong>Halocta Auth</strong></header>
      <div className="gateway-center">
        <div className="gateway-context"><span aria-hidden="true"/>{english ? "Management console" : "管理控制台"}</div>
        {form}
      </div>
      <footer className="gateway-preferences">{preferences}</footer>
    </section>
    <aside className="gateway-scene">
      <img src={gatewayArt} alt="" width="1536" height="1024" fetchPriority="high"/>
      <div className="gateway-caption"><h2>{t("Authentication Center")}</h2><p>SSO <i/> RADIUS <i/> TACACS+</p></div>
    </aside>
  </main>;
  return <main className="sign-in-page"><div className="sign-in-frame">
    <section className="sign-in-brand">
      <div className="sign-in-art" aria-hidden="true"><span /></div>
      <img className="login-mark" src="/halocta.svg" width="72" height="72" alt="" />
      <div><strong>Halocta Auth</strong><p>{t("Authentication Center")}</p></div>
    </section>
    <section className="sign-in-area">{form}</section>
  </div></main>;
}

function App() {
  const modern = useAppearance() === "studio";
  const [drawer, setDrawer] = useState(false);
  const closeDrawer = useCallback(() => setDrawer(false), []);

  // Hash routing: #/devices style URLs keep back/forward/refresh and
  // deep links working.
  const pageFromHash = (): Page => {
    const h = window.location.hash.replace(/^#\/?/, "").split("?")[0];
    const query = new URLSearchParams(window.location.hash.split("?")[1]);
    if (h === "guest-accounts" || ((h === "guest-access" || h === "portal") && query.get("tab") === "passes")) {
      const site = query.get("site");
      const params = new URLSearchParams({view:"legacy-passes"});
      if (site) params.set("site", site);
      window.history.replaceState(window.history.state, "", "#/users?" + params);
      return "users";
    }
    if (h === "guest-access" || h === "portal") {
      if (query.get("tab") === "domains") {
        window.history.replaceState(window.history.state, "", "#/general-settings?view=guest-ingress");
        return "general-settings";
      }
    }
    if (h === "apps" || ((h === "portal" || h === "guest-access") && query.get("tab") === "apps")) {
      const params = new URLSearchParams({profile: query.get("profile") || "default", section: "apps"});
      if (query.get("site")) params.set("site", query.get("site")!);
      window.history.replaceState(window.history.state, "", "#/portal?" + params);
      return "portal";
    }
    if ((h === "guest-access" || h === "portal") && query.get("tab") === "devices") {
      query.delete("tab");
      query.delete("view");
      window.history.replaceState(window.history.state, "", "#/devices?view=portal" + (query.size ? "&" + query : ""));
      return "devices";
    }
    if (h === "guest-access" || (h === "network-access" && query.get("tab") === "portal")) {
      if (h === "network-access") query.delete("tab");
      window.history.replaceState(window.history.state, "", "#/portal" + (query.size ? "?" + query : ""));
      return "portal";
    }
    if (h === "dhcp") {
      const destination = query.get("tab") === "networks" ? "dhcp-service" : "endpoint-discovery";
      query.delete("tab");
      window.history.replaceState(window.history.state, "", "#/" + destination + (query.size ? "?" + query : ""));
      return destination;
    }
    if (h === "endpoint-profiling" || h === "context-users" || h === "radius-sessions" ||
        (h === "network-access" && query.get("tab") === "sessions")) {
      const route = h === "endpoint-profiling" ? "endpoints" : h === "context-users" ? "users" : "active-sessions";
      if (route === "active-sessions") {
        if (h === "network-access") query.delete("tab");
        query.set("protocol", "radius");
      }
      window.history.replaceState(window.history.state, "", "#/" + route + (query.size ? "?" + query : ""));
      return route;
    }
    if (h === "ca-services" || h === "service-deployment") {
      window.history.replaceState(window.history.state, "", window.location.hash.replace(h, "https-endpoints"));
      return "https-endpoints";
    }
    if (h === "device-administration") {
      window.history.replaceState(window.history.state, "", "#/policy" + (query.size ? "?" + query : ""));
      return "policy";
    }
    if (h === "sso-nodes" || (h === "deployment" && query.get("tab") === "sso")) {
      query.delete("tab");
      if (!query.has("node") && !query.has("domains")) query.set("function", "sso");
      window.history.replaceState(null, "", "#/deployment?" + query.toString());
      return "deployment";
    }
    if (h === "network-access" && query.get("tab") === "auth") {
      const source = query.get("source");
      window.history.replaceState(null, "", "#/logs" + (source === "observed" || source === "local" ? "?source=" + source : ""));
      return "logs";
    }
    if (h === "network-access") {
      const legacyTabs: Record<string, string> = {
        profiles: "authorization-profiles",
        commands: "tacacs-authorization",
        decisions: "radius-authorization",
        authorization: "radius-authorization",
      };
      const route = legacyTabs[query.get("tab") || ""] || "policy";
      const source = query.get("source");
      const search = source === "local" || source === "observed" ? "?source=" + source : "";
      window.history.replaceState(null, "", "#/" + route + search);
      return route;
    }
    const known = new Set<string>([
      "directory",
      ...Object.values(childRoutes),
      "policy",
      "devices",
      "logs",
      "identity-sources",
      "users",
      "deployment",
      "compliance",
    ]);
    return (known.has(h) ? h : "dashboard") as Page;
  };
  const [{page},setRoute]=useState(()=>({page:pageFromHash()}));
  const routeGuard = useRef<((event: HashChangeEvent) => boolean) | null>(null);
  useEffect(() => {
    const onHash = (event: HashChangeEvent) => {
      // Ask the mounted editor before resolving aliases or unmounting it.
      if (routeGuard.current && !routeGuard.current(event)) {
        event.stopImmediatePropagation();
        return;
      }
      setRoute({page:pageFromHash()});
    };
    window.addEventListener("hashchange", onHash, true);
    return () => window.removeEventListener("hashchange", onHash, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const goTo = (p: Page) => {
    window.location.hash = "#/" + p;
  };
  const [sessionState, setSessionState] = useState<"checking" | "login" | "ready" | "unavailable">("checking");
  const [identity,setIdentity]=useState<Administrator>({role:""});
  const {role}=identity;
  const access=useMemo(()=>managementAccess(identity),[identity]);
  const {menu:workspaces}=access;
  const [trialEdition, setTrialEdition] = useState(false);
  const [consoleExpiry, setConsoleExpiry] = useState<number | null>(null);
  const authed = sessionState === "ready";
  useEffect(() => {
    if (sessionState !== "checking") return;
    let active = true;
    localStorage.removeItem("token");
    const marker = localStorage.getItem(sessionKey);
    const current = () => active && marker === localStorage.getItem(sessionKey);
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 12000);
    consoleFetch("/v1/me", {signal: controller.signal}).then(async res => {
      if (!current()) return;
      if (res.status === 401) {
        clearFormDrafts();
        signedOut();
        setSessionState("login");
        return;
      }
      if (!res.ok) throw new Error();
      const me = await res.json();
      if (!current()) return;
      if (!me?.username || !me.role) throw new Error();
      localStorage.setItem("admin", me.username);
      if (!marker) localStorage.setItem(sessionKey, crypto.randomUUID());
      setIdentity(me);
      if(!location.hash||location.hash==="#/"){
        const home=managementAccess(me).home;
        if(home!=="dashboard"){
          window.history.replaceState(null,"","#/"+home);
          setRoute({page:home});
        }
      }
      setTrialEdition(me.trial === true);
      setConsoleExpiry(consoleDeadline(me));
      setSessionState("ready");
    }).catch(() => {
      if (current()) setSessionState("unavailable");
    }).finally(() => window.clearTimeout(timer));
    return () => {
      active = false;
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [sessionState]);
  useEffect(() => {
    const sessionChanged = (e: StorageEvent) => {
      if (e.storageArea === localStorage && (e.key === sessionKey || e.key === null)) {
        clearFormDrafts();
        window.location.reload();
      }
    };
    window.addEventListener("storage", sessionChanged);
    return () => window.removeEventListener("storage", sessionChanged);
  }, []);
  const [globalSite, setGlobalSite] = useState("");
  useEffect(() => {
    if (!authed || access.custom) return;
    let active = true;
    API.get("/v1/sites").then(data => {
      const site = data.sites?.find((item: {global?: boolean}) => item.global);
      if (active && site) setGlobalSite(site.description || site.name);
    }).catch(() => {});
    return () => {active = false;};
  }, [authed,access.custom]);
  const [signingOut, setSigningOut] = useState(false);
  const nodes = usePolledValue(nodeHealth, authed&&!access.custom, 30_000);
  const alerts = usePolledValue(readAlerts, authed&&!access.custom, 30_000);
  const workspace = workspaces.find(group => group.pages.some(label => childRoutes[label] === page));
  const [collapsed, setCollapsed] = useState(false);
  const [expandedGroup,setExpandedGroup] = useState<string | null>(workspace?.label ?? null);
  useEffect(() => {setExpandedGroup(workspace?.label ?? null);},[workspace,page]);
  const [deviceModal, setDeviceModal] = useState(false);
  // The device the editor is open on, with all of its authentication
  // addresses as the list shows them.
  const [deviceEdit, setDeviceEdit] = useState<{ device: Device; addresses: Device[] } | null>(null);
  const [deviceReload, setDeviceReload] = useState(0);
  // A notification and whether it reports a failure.
  const [toast, setToast] = useState<{ text: string; error: boolean } | null>(null);

  const meta = pageMeta[page] ||
    resourcePages[page] || { title: page, crumb: t("AAA Control Center") };
  const routeParams = new URLSearchParams(location.hash.split("?")[1]);
  const guestIngress = page === "general-settings" && routeParams.get("view") === "guest-ingress";
  const devicePortal = page === "devices" && routeParams.get("view") === "portal";
  const guestSessions = page === "active-sessions" && routeParams.get("view") === "guests";
  const routeSearch = routeParams.get("q") || "";
  const lookupMAC = routeParams.get("mac") || "";
  const allowed=access.canOpen(page)&&(!guestSessions || access.guestSessions)&&!(access.custom&&(devicePortal||guestIngress))&&
    !(!access.full && page==="users" && routeParams.get("view")==="legacy-passes");
  const limitedDirectory=(!access.full&&page==="identity-sources")||
    (access.custom&&["users","devices","access-points"].includes(page));
  const pageLabel = workspace?.pages.find(label => childRoutes[label] === page);
  const title = page === "directory" ? "Page directory" : pageLabel || meta.title;

  // auditor/operator cannot write configuration; hide the create affordances.
  const canWrite = ["admin", "super_admin", "policy_admin"].includes(role);
  const notify = (message: string, error = false) => {
    setToast({ text: message, error });
  };
  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), toast.error ? 6000 : 3200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  // Some browsers pause performance.now() during system sleep. A failed
  // background check leaves the current draft and last known deadline alone.
  useEffect(() => {
    if (!authed) return;
    let latest = 0;
    const resume = () => {
      if (document.visibilityState !== "visible") return;
      const requestID = ++latest;
      const marker = localStorage.getItem(sessionKey);
      API.get("/v1/me").then(me => {
        if (requestID !== latest || marker !== localStorage.getItem(sessionKey)) return;
        if(me?.role && (me.role!==role || JSON.stringify(me.permissions)!==JSON.stringify(identity.permissions) ||
          JSON.stringify(me.sites)!==JSON.stringify(identity.sites) || JSON.stringify(me.portals)!==JSON.stringify(identity.portals))){
          clearFormDrafts();window.location.reload();return;
        }
        const deadline = consoleDeadline(me);
        if (deadline !== null) setConsoleExpiry(deadline);
      }).catch(() => {});
    };
    document.addEventListener("visibilitychange", resume);
    return () => {
      latest++;
      document.removeEventListener("visibilitychange", resume);
    };
  }, [authed,role,identity]);

  async function signOut() {
    setSigningOut(true);
    try {
      await API.post("/v1/logout", {});
      sessionExpired();
    } catch {
      notify(t("Could not sign out. Please try again."), true);
    } finally {
      setSigningOut(false);
    }
  }
  if (sessionState === "checking") return <main className="session-loading" role="status">{t("Loading…")}</main>;
  if (sessionState === "unavailable") {
    const english = getLang() === "en";
    return <main className="session-loading">
      <section className="panel session-retry" role="alert">
        <img src="/halocta.svg" width="36" height="36" alt="Halocta Auth" />
        <h1>{english ? "Could not check your sign-in" : "暂时无法确认登录状态"}</h1>
        <p>{english ? "Check your connection and try again to return to this page." : "请检查网络连接。重试后会继续打开当前页面。"}</p>
        <button type="button" className="button primary" onClick={() => setSessionState("checking")}>{t("Retry")}</button>
      </section>
    </main>;
  }
  if (!authed) return <LoginScreen onLogin={() => setSessionState("checking")} />;

  return (
    <AccessContext.Provider value={access}><SessionClock deadline={consoleExpiry}>
    <div className="app-shell">
      <a className="skip-link" href="#main-content" onClick={e => {
        e.preventDefault();
        document.getElementById("main-content")?.focus();
      }}>{t("Skip to content")}</a>
      <aside className={`sidebar ${collapsed ? "collapsed" : ""}`}>
        <div className="brand">
          <div className="brand-mark">
            <img src="/halocta.svg" width="28" height="28" alt={collapsed?"Halocta Auth":""} />
          </div>
          {!collapsed && (
            <div>
              <strong>Halocta Auth</strong>
              <span title={globalSite}>{globalSite || t("Authentication Center")}</span>
            </div>
          )}
          <button
            className="icon-button collapse-btn"
            onClick={() => setCollapsed(!collapsed)}
            aria-label={t(collapsed ? "Expand navigation" : "Collapse navigation")} aria-expanded={!collapsed}
          >
            <Icon name="menu" />
          </button>
        </div>
        <NavigationMenu page={page} searchable={modern && !collapsed}>
          {!collapsed && !modern && <div className="nav-section">{t("Workspace")}</div>}
          {workspaces.map((group, index) => {
            const dashboard = modern && childRoutes[group.pages[0]] === "dashboard";
            const single=modern&&access.custom&&group.pages.length===1;
            const label = t(dashboard||single ? group.pages[0] : group.label);
            return <div key={group.label}>
              {modern && !collapsed && group.area !== workspaces[index - 1]?.area &&
                <div className="nav-section">{t(group.area)}</div>}
              <div className={modern && !collapsed ? "nav-split" : undefined} data-current-group={workspace===group || undefined}>
              <a href={workspaceHref(group.pages[0])}
                onClick={() => { if (modern) setExpandedGroup(group.label); }}
                className={`nav-item ${workspace === group ? "active" : ""}`}
                title={label}
                aria-label={label}
                aria-current={(single||dashboard)&&childRoutes[group.pages[0]]===page ? "page" : undefined}>
                <Icon name={group.icon} size={19} />
                {!collapsed && <><span>{label}</span>{!modern && <Icon name={workspace === group ? "down" : "chevron"} size={13} />}</>}
              </a>
              {modern && !single && !collapsed && <button type="button" className="nav-disclose"
                aria-label={t(group.label)+(getLang()==="en"?" pages":"的页面")} aria-expanded={expandedGroup===group.label}
                aria-controls={expandedGroup===group.label?"workspace-pages-"+index:undefined}
                onClick={()=>setExpandedGroup(expandedGroup===group.label?null:group.label)}>
                <Icon name={expandedGroup===group.label?"down":"chevron"} size={14}/></button>}</div>
              {!single && !collapsed && (modern ? expandedGroup===group.label : workspace===group) && (
                <div className="nav-children" id={"workspace-pages-"+index}>
                  <WorkspaceLinks group={dashboard ? {...group, pages: group.pages.slice(1)} : group} current={page} />
                </div>
              )}
            </div>;
          })}
        </NavigationMenu>
        {!collapsed && !access.custom && <SystemState nodes={nodes.value} />}
      </aside>

      <div className="workspace">
        <header className="topbar">
          {modern ? <button type="button" className="mobile-directory" aria-label={t("Primary navigation")} aria-haspopup="dialog"
            onClick={() => setDrawer(true)}><Icon name="menu" size={21}/></button> :
            <a className="mobile-directory" href="#/directory" aria-label={t("Page directory")}><Icon name="menu" size={21}/><span>{getLang()==="en"?"Menu":"菜单"}</span></a>}
          {modern && drawer && <MobileNavigation page={page} close={closeDrawer}/>}
          {modern && <a href={"#/"+access.home} className="mobile-wordmark"><strong>Halocta Auth</strong>{globalSite && <span>{globalSite}</span>}</a>}
          <div className="breadcrumb">
            {page !== "directory" && <>
              <a href="#/directory">{t("Page directory")}</a>
              <Icon name="chevron" size={13} />
              {workspace && (!modern || childRoutes[workspace.pages[0]] !== page) && <><a href={workspaceHref(workspace.pages[0])}>{t(workspace.label)}</a><Icon name="chevron" size={13} /></>}
            </>}
            <strong>{allowed?t(page === "dashboard" ? "Monitoring overview" : title):getLang()==="en"?"Access restricted":"权限提示"}</strong>
          </div>
          <div className="top-actions">
            <GlobalSearch onNavigate={(p) => goTo(p)} />
            {!access.custom&&<AlertBell feed={alerts.value} />}
            <ConsolePreferences english={getLang() === "en"}/>
            <div className="user-menu">
              <div className="avatar">
                {(localStorage.getItem("admin") || "A").slice(0, 2).toUpperCase()}
              </div>
              <div>
                <strong>{localStorage.getItem("admin") || "admin"}</strong>
                <small>{roleLabel(role,identity.role_name)}</small>
              </div>
            </div>
            <button type="button" className="icon-button sign-out" aria-label={t("Sign out")} title={t("Sign out")} disabled={signingOut} onClick={signOut}><Icon name="sign-out" /></button>
          </div>
        </header>
        <SessionExpiryNotice english={getLang()==="en"}/>
        <main id="main-content" tabIndex={-1} className="main-content" data-page={page}>
          {trialEdition && !access.custom && <TrialLicense api={API} english={getLang()==="en"} admin={role==="admin" || role==="super_admin"}/>}
          {history.state?.fromAlert && <button className="link-button return-alert" onClick={()=>history.back()}>← {t("Return to alert")}</button>}
          {workspace && (
            <nav className="workspace-tabs" aria-label={t(workspace.label)}>
              {workspace.label==="Certificate Management" ? <><div className="certificate-section-links"><WorkspaceLinks group={workspace} current={page}/></div>
                <label className="certificate-section-picker">{getLang()==="en"?"Certificate management":"证书管理"}
                  <select value={page} onChange={event=>goTo(event.target.value)}>{workspace.pages.map(label=><option key={label} value={childRoutes[label]}>{t(label)}</option>)}</select>
                </label></> : workspace.sections ? <label className="policy-nav-select">{t(workspace.label === "Network Resources" ? "Network resource navigation" : workspace.label === "Policy" ? "Policy navigation" : workspace.label)}
                <select value={page} onChange={event => goTo(event.target.value)}>
                  {workspace.sections.map(section => <optgroup key={section.label} label={t(section.label)}>
                    {section.pages.map(label => <option key={label} value={childRoutes[label]}>{t(label)}</option>)}
                  </optgroup>)}
                </select>
              </label> : <WorkspaceLinks group={workspace} current={page} />}
            </nav>
          )}
          {!allowed&&<section className="panel role-denied" role="alert">
            <h1>{getLang()==="en"?"Access restricted":"无权访问此页面"}</h1>
            <p>{getLang()==="en"?"Your management role does not include this page.":"当前管理角色没有此页面的访问权限。"}</p>
            <a className="button secondary" href={"#/"+access.home}>{getLang()==="en"?"Return to available pages":"返回可用页面"}</a>
          </section>}
          {role && allowed && <ConsolePageBoundary page={page} english={getLang()==="en"}>
          <Suspense fallback={<p role="status">{t("Loading…")}</p>}>
          {limitedDirectory && <ResourcePage key={page+":"+routeSearch} page={page} notify={notify} canWrite={false} canOperate={false}/>}
          {page==="rbac"&&access.full&&<RoleManagement api={API} notify={notify}/>}
          {page==="portal"&&access.custom&&<ScopedPortals api={API}/>}
          {page==="ca-workbench" && <CertificateWorkplace english={getLang()==="en"} admin={["admin","super_admin"].includes(role)}/>}
          {page==="https-endpoints" && <ServiceDeployment english={getLang()==="en"} admin={["admin","super_admin"].includes(role)}/>}
          {["ca","ca-templates","ca-requests","ca-inventory"].includes(page) && <CertificateDesign key={page} page={page} english={getLang()==="en"} actor={localStorage.getItem("admin")||""} canReview={["admin","super_admin"].includes(role)} loadPeople={certificateDirectoryUsers} />}
          {page === "enrollment-settings" && (["admin","super_admin"].includes(role) ? <EnrollmentSettings api={API} english={getLang()==="en"}/> : <p>需要管理员权限</p>)}
          {!limitedDirectory && page === "users" && (routeParams.get("view") === "legacy-passes" ?
            <LegacyPortalPasses request={API} canWrite={["admin","super_admin"].includes(role)} english={getLang() === "en"} selectedSite={routeParams.get("site") || ""}/> :
            <UserDirectory key={routeSearch} initialSearch={routeSearch} group={routeParams.get("group") || ""} api={API} english={getLang() === "en"} canWrite={access.full}
            manageMFA={["admin","super_admin"].includes(role)} exportCSV={downloadCSV}
            localEditor={(name, close, saved, groups) => <EditorForm def={localUserEditor(groups, !name && ["admin","super_admin"].includes(role))} title="Local user" editName={name} close={close} saved={saved} />}
          />)}
          {page === "directory" && (workspaces.length?<PageDirectory />:
            <section className="panel" role="alert"><h1>{getLang()==="en"?"No assigned pages":"暂无可访问的页面"}</h1>
            <p>{getLang()==="en"?"Ask an administrator to check your role and scope.":"请联系系统管理员核对角色及授权范围。"}</p></section>)}
          {page === "endpoint-details" && <EndpointDetails key={location.hash} api={API} params={routeParams}/>}
          {page === "deployment-planner" && <DeploymentPlanner api={API} admin={["admin","super_admin"].includes(role)} initialSite={routeParams.get("site") || ""} onRefresh={nodes.refresh}/>}
          {page === "policy-simulation" && <PolicySimulation key={location.hash} api={API} params={routeParams}/>}
          {page === "reports" && <ComplianceReports api={API} english={getLang()==="en"} outcome={(result, protocol)=>authOutcome({result, protocol})}/>}
          {page === "dashboard" && <Dashboard onNavigate={goTo} nodes={nodes} alerts={alerts} />}
          {page === "policy" && <PolicyPage notify={notify} canWrite={canWrite} go={goTo} />}
          {(page === "dhcp-service" || page === "endpoint-discovery") && <SiteDHCPPage key={page} area={page === "dhcp-service" ? "service" : "discovery"} api={API} english={getLang()==="en"} admin={["admin","super_admin"].includes(role)}/> }
          {!limitedDirectory && page === "access-points" && <AccessPoints api={API} canWrite={canWrite} english={getLang()==="en"}/>}
          {!limitedDirectory && page === "devices" && !devicePortal && (
            <DeviceDirectory api={API} english={getLang() === "en"} revision={deviceReload}><DevicesPage
              canWrite={canWrite}
              openCreate={() => {
                setDeviceEdit(null);
                setDeviceModal(true);
              }}
              // The editor needs the whole device: groups, vendor, which
              // secrets are set, and every authentication address.
              onEdit={(d, addresses) => {
                setDeviceEdit({ device: d, addresses });
                setDeviceModal(true);
              }}
              notify={notify}
              reload={deviceReload}
            /></DeviceDirectory>
          )}
          {page === "radius-authorization" && <RadiusAuthorizationLog api={API} english={getLang()==="en"} translate={t} />}
          {page === "authentication-log" && <LogPage kind="all-auth" />}
          {page === "logs" && <LogPage kind="radius-auth" />}
          {page === "tacacs-logs" && <LogPage kind="tacacs-auth" />}
          {page === "tacacs-authorization" && <LogPage kind="tacacs-authz" />}
          {page === "tacacs-accounting" && <LogPage kind="tacacs-acct" />}
          {!limitedDirectory && page === "identity-sources" && (
            <IdentitySourcesPage notify={notify} canWrite={access.full} canJoin={["admin","super_admin"].includes(role)} />
          )}
          {page === "admin-access" && <ManagementAuthPage canWrite={["admin","super_admin"].includes(role)} />}
          {page === "oui" && (
            <OUIRegistry key={lookupMAC} initialMAC={lookupMAC} api={API} english={getLang() === "en"} canWrite={["admin", "super_admin"].includes(role)} />
          )}
          {!access.custom && (devicePortal || guestIngress || page === "portal") && <GuestAccess request={API} routeGuard={routeGuard} canWrite={["admin","super_admin"].includes(role)} english={getLang() === "en"} /> }
          {(page==="radius-settings"||page==="tacacs-settings")&&<ProtocolSettings key={page} protocol={page==="radius-settings"?"radius":"tacacs"} api={API} admin={["admin","super_admin"].includes(role)} english={getLang()==="en"}/>}
          {page==="sso-adfs" && <ADFSSettings api={API} admin={["admin","super_admin"].includes(role)} english={getLang()==="en"}/>}
          {(page === "sso" || page === "sso-endpoints") && <SSOSettings key={page} api={API} admin={["admin","super_admin"].includes(role)} english={getLang()==="en"} endpoints={page==="sso-endpoints"}/>}
          {!modern && page === "general-settings" && !guestIngress && <GuestIngressLink english={getLang()==="en"}/>}
          {modern && page === "general-settings" && !guestIngress && <GeneralSettings api={API} english={getLang()==="en"} canWrite={["admin","super_admin"].includes(role)} siteChanged={setGlobalSite}
            advanced={<ResourcePage key={page} page={page} notify={notify} canWrite={["admin","super_admin"].includes(role)} canOperate={canWrite}/>}/>}
          {page === "backup" && <ConfigurationBackups api={API} admin={["admin","super_admin"].includes(role)} english={getLang()==="en"}/>}
          {page === "deployment" && <NodeManagementPage notify={notify} canJoin={["admin","super_admin"].includes(role)} />}
          {page === "compliance" && <CompliancePage notify={notify} canWrite={["admin","super_admin"].includes(role)} canRun={canWrite} go={goTo} />}
          {guestSessions && <>
            <PageHeader title="Active Sessions" description={getLang()==="en"
              ? "Unexpired guest access reported by nodes. Check the access point to confirm Wi-Fi connectivity. For FortiGate external sign-in, see RADIUS."
              : "这里显示节点近期上报、仍在有效期内的访客放行记录。无线连接状态请在接入设备上确认。FortiGate 外置登录会话请查看 RADIUS。"} />
            <SessionViews guests/>
            <GuestSessions api={API}/>
          </>}
          {!guestSessions && !(page==="rbac"&&access.full) && !guestIngress && !(modern && page==="general-settings") && ![
            "sso","sso-adfs","sso-nodes", "sso-endpoints", "radius-settings", "tacacs-settings", "backup", "enrollment-settings", "users", "portal", "access-points", "ca", "ca-workbench", "https-endpoints", "ca-templates", "ca-requests", "ca-inventory",
            "dhcp-service","endpoint-discovery","directory","endpoint-details","deployment-planner","policy-simulation",
            "dashboard",
            "reports",
            "policy",
            "devices",
            "logs",
            "tacacs-logs",
            "tacacs-authorization",
            "radius-authorization",
            "tacacs-accounting",
            "identity-sources",
            "admin-access",
            "oui",
            "deployment",
            "compliance",
          ].includes(page) && (
            <ResourcePage key={page === "endpoints" ? page + routeSearch : page} page={page} notify={notify} canWrite={["conditions", "command-sets", "shell-profiles", "authorization-profiles", "endpoints"].includes(page) ? canWrite : ["admin","super_admin"].includes(role)} canOperate={access.custom?access.allow(page,"disconnect"):canWrite || role === "operator"} />
          )}
          </Suspense>
          </ConsolePageBoundary>}
        </main>
      </div>
      {deviceModal && (
        <DeviceModal
          initial={deviceEdit?.device ?? null}
          addresses={deviceEdit?.addresses}
          close={() => setDeviceModal(false)}
          save={(payload) => {
            const req = deviceEdit
              ? API.put(`/v1/devices/${encodeURIComponent(deviceEdit.device.name)}`, payload)
              : API.post("/v1/devices", payload);
            return req
              .then(() => {
                setDeviceModal(false);
                notify(deviceEdit ? t("Device updated") : t("Network device added"));
                setDeviceReload((v) => v + 1);
              })
              .catch((e) => {
                notify(
                  (deviceEdit ? t("Save failed") : t("Create failed")) + ` (${payload.name}): ${said(e)}`,
                  true,
                );
                // The editor says it under the address it is about.
                throw e;
              });
          }}
        />
      )}
      {toast && (
        <div
          className={`toast ${toast.error ? "error" : ""}`}
          role={toast.error ? "alert" : "status"}
        >
          <span className="toast-icon">
            <Icon name={toast.error ? "warning" : "check"} size={15} />
          </span>
          <div>
            <strong>{toast.error ? t("Action failed") : t("Success")}</strong>
            <p>{toast.text}</p>
          </div>
          <button onClick={() => setToast(null)} aria-label={t("Close")}>
            <Icon name="close" size={15} />
          </button>
        </div>
      )}
    </div>
    </SessionClock></AccessContext.Provider>
  );
}

function logEventKey(e:LogEvent) {
  return JSON.stringify([e.instance, e.time, e.protocol, e.node, e.site, e.nas_ip, e.port, e.rem_addr, e.username, e.method, e.result, e.reason, e.application, e.source]);
}
function ClientAddress({address,source}: {address?:string;source?:string}) {
  return address ? <><span className="mono">{address}</span>{source && <small className="cell-sub">{t(source)}</small>}</> : <span className="cell-muted">{t("Not recorded")}</span>;
}
function EndpointIdentity({name,mac,platform}: {name?:string;mac?:string;platform?:string}) {
  return <span className="session-endpoint"><DHCPPlatformIcon platform={platform || ""} english={getLang()==="en"}/>
    <span>{name || mac || t("Not recorded")}{name && mac && <small className="cell-sub">{mac}</small>}</span></span>;
}
function authClient(e:LogEvent) {
  const radius=e.protocol==="radius";
  const address=String((radius ? e.client_ip : e.protocol==="tacacs" ? e.rem_addr : "") || "");
  const source=radius && address && e.client_ip_source==="accounting" ? "RADIUS accounting" : "";
  const endpoint=radius ? e.endpoint as RadiusEndpoint | undefined : undefined;
  return {address,source,endpoint,hostname:endpoint?.dhcp?.hostname,platform:dhcpPlatform(endpoint?.dhcp)};
}
function AuthClientCells({event}: {event:LogEvent}) {
  const {address,source,endpoint,hostname,platform}=authClient(event);
  return <><td><AccessTag type={accessType(event)} english={getLang()==="en"}/></td><td><ClientAddress address={address} source={source}/></td>
    <td><EndpointIdentity name={endpoint?.name} mac={endpoint?.mac} platform={platform}/></td>
    <td className={hostname ? undefined : "cell-muted"}>{hostname || t("Not recorded")}</td></>;
}
function MobileAuthClient({event}: {event:LogEvent}) {
  const {address,source,endpoint,hostname,platform}=authClient(event);
  if (!address && !hostname && !endpoint?.name && !endpoint?.mac && !platform) return null;
  return <span className="event-client"><span>{t("Client IP")} · <ClientAddress address={address} source={source}/></span>
    <span>{t("Endpoint")} · <EndpointIdentity name={endpoint?.name} mac={endpoint?.mac} platform={platform}/></span>
    {hostname && <span>{t("Hostname")} · {hostname}</span>}</span>;
}
function EventDetails({ event, close, policy }: { event: LogEvent; close: () => void; policy?: string }) {
  const dialog = useModalDialog();
  const instance = String(event.instance || "local");
  const filters = new URLSearchParams({ source: instance });
  if (event.username) filters.set("q", String(event.username));
  if (event.protocol==="sso") filters.set("protocol","sso");
  const route = event.protocol==="sso"?"authentication-log":event.protocol === "tacacs" ? "tacacs-logs" : "logs";
  const client=authClient(event);
  const entries = [
    [t("Time"), fmtTime(event.time)], [t("Username"), cell(event.username)],
    ...(event.protocol==="radius" ? [[t("Access type"),accessLabel(accessType(event),getLang()==="en")],
      [getLang()==="en"?"Identification evidence":"接入识别依据",accessBasis(event,getLang()==="en")]] : []),
    [t("Protocol"), event.protocol==="sso"?t("Single sign-on"):event.protocol==="tacacs"?"TACACS+":"RADIUS"],
    ...(event.protocol==="sso"?[[t("Application"),cell(event.application)],[t("Identity source"),cell(event.source)]]:[[t("Network device"),cell(event.nas_ip)],[t("Site"),cell(event.site)],[t("Node"),cell(event.node)]]), [t("Authentication method"), cell(event.method)],
    [t("Result"), event.result?t(event.result==="success"?"Success":"Failed")+" · "+String(event.result):"—"], [t("Reason"), authOutcome(event)],
  ];
  return <dialog className="event-dialog" ref={dialog} aria-labelledby="event-title" onCancel={e => { e.preventDefault(); close(); }}>
    <header><h2 id="event-title">{t("Authentication event")}</h2><button type="button" className="icon-button" aria-label={t("Close")} onClick={close}><Icon name="close" /></button></header>
    <dl>{entries.map(([label,value]) => <Fragment key={label}><dt>{label}</dt><dd>{value || "—"}</dd>
      {label===t("Username") && event.protocol==="radius" && <>
        <dt>{t("Client IP")}</dt><dd><ClientAddress address={client.address} source={client.source}/></dd>
        <dt>{t("Endpoint")}</dt><dd><EndpointIdentity name={client.endpoint?.name} mac={client.endpoint?.mac} platform={client.platform}/></dd>
        <dt>{t("Hostname")}</dt><dd>{client.hostname || t("Not recorded")}</dd>
        {client.endpoint && <><dt>{t("Endpoint type")}</dt><dd>{radiusEndpointLines(client.endpoint,getLang()==="en",t).filter(line=>line!==client.endpoint?.mac && line!==client.endpoint?.name).join(" · ")}</dd></>}
      </>}</Fragment>)}
      {policy && <><dt>{t("Policy")}</dt><dd><a href={"#/policy?" + new URLSearchParams({ source: instance, rule: policy })} onClick={e=>{
        if(e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;
        history.replaceState({...history.state,logEvent:logEventKey(event)},"");
        close();
      }}>{policy}</a></dd></>}
    </dl>
    <AuthenticationTrace event={event} policy={policy} close={close}/>
    <footer><a href={`#/${route}?${filters}`} onClick={close}>{t("Related authentication records")}</a><button className="button secondary" onClick={close}>{t("Close")}</button></footer>
  </dialog>;
}

function PageHeader({
  title,
  description,
  children,
}: {
  title: string;
  description: string;
  children?: ReactNode;
}) {
  return (
    <div className="page-header">
      <div>
        <h1>{t(title)}</h1>
        {description && <p>{t(description)}</p>}
      </div>
      <div className="header-actions">{children}</div>
    </div>
  );
}

function DutyBriefing({ feed, nodes, refresh }: {
  feed: AlertFeed | null | undefined; nodes: HealthRow[] | null | undefined; refresh: () => void;
}) {
  const english = getLang() === "en";
  const tr = (zh: string, en: string) => english ? en : zh;
  const [selected, setSelected] = useState<string | null>(()=>history.state?.briefingItem ?? null);
  const items = (feed?.alerts ?? []).map(a => ({
    id:alertId(a), priority:a.severity === "critical" ? 0 : a.severity === "warning" ? 2 : 3,
    title:alertText(a), detail:[t(a.category),a.site].filter(Boolean).join(" · "),
    href:alertDestination(a),
    action:a.nas_ip ? tr("查看失败记录","View failed events") : a.certificate ? tr("查看证书","View certificate") :
      a.code==="radius.eap_ca" || a.code==="node.radius_certificate" ? tr("查看 RADIUS 设置","View RADIUS settings") :
      a.node && !a.device ? tr("查看节点","View node") : tr("查看详情","View details"),
  }));
  for (const n of nodes ?? []) {
    if (n.ok || feed?.alerts.some(a=>a.node === n.id || a.node === n.name)) continue;
    items.push({id:"node:"+n.id, priority:1, title:n.name+" · "+n.state, detail:n.detail,
      href:"#/deployment?"+new URLSearchParams(n.target?{target:n.target}:{node:n.id || n.name}), action:tr("查看节点","View node")});
  }
  items.sort((a,b)=>a.priority-b.priority);
  const index = Math.max(0,items.findIndex(item=>item.id===selected));
  const item = items[index];
  const incomplete = feed === null || nodes === null || !!feed?.partial;
  const pending = feed === undefined || nodes === undefined;
  const tone = item ? item.priority === 0 ? "danger" : item.priority === 3 ? "info" : "warning"
    : incomplete ? "warning" : pending || !nodes?.length ? "info" : "success";
  const labels = {danger:tr("严重","Critical"), warning:tr("需关注","Needs attention"), info:tr("提示","Information"), success:tr("正常","Healthy")};
  const title = item?.title || (incomplete ? tr("监控数据不完整","Monitoring data is incomplete") :
    pending ? tr("正在读取站点状态","Reading site status") :
    nodes?.length ? tr("当前没有待处理告警","No open alerts") : tr("尚无节点上报","No nodes reporting"));
  const notes = [item?.detail];
  if (incomplete) notes.push(tr("部分监控来源暂不可用","Some monitoring sources are unavailable"));
  else if (!item && !pending && nodes?.length) notes.push(english ? nodes.length+" nodes reporting":"已检查 "+nodes.length+" 个节点");
  function move(direction:number) {
    const next=items[index+direction];
    if (next) setSelected(next.id);
  }
  const retry = !item && incomplete;
  const href = item ? item.href : "#/deployment";
  return <section className="duty-briefing" aria-label={tr("值班摘要","Operations brief")}>
    <header><h2><Icon name="pulse" size={19}/>{tr("值班摘要","Operations brief")}</h2>
      <span className="briefing-status" data-tone={tone}>{pending && !item && !incomplete ? tr("读取中","Loading") : labels[tone]}</span></header>
    <div className="briefing-reading" aria-live="polite" aria-atomic="true">
      <h3>{title}</h3>{notes.some(Boolean) && <p>{notes.filter(Boolean).join(" · ")}</p>}
    </div>
    <footer>
      {retry ? <button className="briefing-action" onClick={refresh}>{tr("重新读取","Retry")}<Icon name="refresh" size={16}/></button> :
        href ? <a className="briefing-action" href={href} onClick={e=>{
          if (item && !e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey) history.replaceState({...history.state,briefingItem:item.id},"");
        }}>{item?.action || tr("查看节点","View nodes")}<Icon name="arrow" size={16}/></a> :
        <button className="briefing-action" onClick={()=>document.getElementById("dashboard-alerts")?.focus()}>{tr("查看告警列表","View alerts")}<Icon name="arrow" size={16}/></button>}
      {items.length>1 && <div className="briefing-pager">
        <button type="button" aria-label={tr("上一项","Previous item")} disabled={index===0} onClick={()=>move(-1)}><Icon name="chevron" size={15}/></button>
        <span>{index+1} / {items.length}</span>
        <button type="button" aria-label={tr("下一项","Next item")} disabled={index===items.length-1} onClick={()=>move(1)}><Icon name="chevron" size={15}/></button>
      </div>}
    </footer>
  </section>;
}

function Dashboard({ onNavigate, nodes, alerts }: {
  onNavigate: (p: Page) => void;
  nodes: PolledValue<HealthRow[]>;
  alerts: PolledValue<AlertFeed>;
}) {
  const [visibleSeries, setVisibleSeries] = useState(()=>history.state?.dashboardSeries || "Total");
  const [trend, setTrend] = useState<{ hour: string; tacacs: number; radius: number; sso: number }[]>([]);

  const [metrics, setMetrics] = useState([
    { label: t("Authentications (24h)"), value: "…", change: "", good: true, note: t("Loading") },
    { label: t("Success rate"), value: "…", change: "", good: true, note: "" },
    { label: t("Active sessions"), value: "…", change: "", good: true, note: "" },
    { label: t("Failed authentications"), value: "…", change: "", good: false, note: "" },
  ]);
  const [groups, setGroups] = useState<FailureGroup[] | null>(null);
  const [statsFailed, setStatsFailed] = useState(false);
  const [sessionCount, setSessionCount] = useState<number | null>(null);
  const [updatedAt, setUpdatedAt] = useState("");
  const generation = useRef(0);
  const load = () => {
    const id = ++generation.current;
    API.get("/v1/sessions")
      .then(d => { if (id === generation.current) setSessionCount(Array.isArray(d.sessions) ? d.sessions.length : null); })
      .catch(() => { if (id === generation.current) setSessionCount(null); });
    API.get("/v1/stats")
      .then((d) => {
        if (id !== generation.current) return;
        setStatsFailed(false);
        setGroups(d.failure_breakdown ?? []);
        setMetrics([
          {
            label: t("Authentications (24h)"),
            value: d.authn_24h == null ? "—" : Number(d.authn_24h).toLocaleString(getLang()),
            change: t("Live"),
            good: true,
            note: "SSO · RADIUS · TACACS+",
          },
          {
            label: t("Success rate"),
            value: d.authn_24h > 0 ? new Intl.NumberFormat(getLang(), { style: "percent", maximumFractionDigits: 2 }).format(d.success_rate_24h) : "—",
            change: "",
            good: true,
            note: `${d.authn_24h ?? 0} ${t("authentications")}`,
          },
          {
            label: t("Active sessions"),
            value: "",
            change: "",
            good: true,
            note: "",
          },
          {
            label: t("Failed authentications"),
            value: String(d.failures_24h ?? 0),
            change: "",
            good: false,
            note: t("see auth logs"),
          },
        ]);
        setTrend((d.activity_24h ?? []) as { hour: string; tacacs: number; radius: number; sso: number }[]);
        setUpdatedAt(new Date().toLocaleTimeString(getLang(), { hour12: false }));
      })
      .catch(() => {
        if (id !== generation.current) return;
        setStatsFailed(true); setTrend([]); setGroups(null);
      });
  };
  useEffect(() => {
    load();
    const timer = setInterval(load, 30_000);
    return () => { generation.current++; clearInterval(timer); };
  }, []);
  function refresh() {
    load();
    nodes.refresh();
    alerts.refresh();
  }
  const modern = useAppearance() === "studio";
  function chooseSeries(series: string) {
    setVisibleSeries(series);
    history.replaceState({...history.state, dashboardSeries: series}, "");
  }
  const healthPanel = (<section className="panel health-panel">
          <div className="panel-heading">
            <div>
              <h2>{t("Service health")}</h2>
              <p>{t("Current service availability")}</p>
            </div>
            <button className="text-button" onClick={() => onNavigate("deployment")}>
              {t("View nodes")}
            </button>
          </div>
          {!nodes.value?.length && (
            <div style={{ padding: 24, fontSize: 12, color: "var(--muted)" }}>
              {t(nodes.value === undefined ? "Loading…" : nodes.value === null ? "Unavailable" : "No nodes configured")}
            </div>
          )}
          {nodes.value?.map((n) => (
            <div className="health-row" key={n.target || n.id || n.name}>
              <span className={`service-icon ${n.ok ? "" : "warning"}`}>
                <Icon name="server" size={17} />
              </span>
              <div>
                <strong>{n.name}</strong>
                <small>{n.detail}</small>
              </div>
              <span className={`status-badge ${n.ok ? "active" : "degraded"}`}>
                {n.ok ? t("Healthy") : n.state}
              </span>
            </div>
          ))}
        </section>);
  const alertPanel = (<section className="panel alerts-panel" id="dashboard-alerts" tabIndex={-1}>
          <div className="panel-heading">
            <div>
              <h2>{t("System alerts")}</h2>
              <p>
                {alerts.value && !alerts.value.partial && `${alerts.value.alerts.length} ${t("open alerts")}`}
              </p>
            </div>

          </div>
          <AlertFeedStatus feed={alerts.value} />
          {alerts.value?.alerts.map(a => (
            <div className="alert-row" key={alertId(a)}>
              <span className={a.severity === "critical" ? "alert-icon critical" : "alert-icon"}>
                <Icon name={a.severity === "critical" ? "warning" : "clock"} size={17} />
              </span>
              <div>
                <strong><AlertLink alert={a}/></strong>
                <p>{t(a.category)}</p>
              </div>
            </div>
          ))}
        </section>);
  const breakdown = (<MonitoringPanels groups={groups} english={getLang()==="en"} outcome={result=>authOutcome({result})} />);
  if (modern) return <ConsoleOverview english={getLang() === "en"} t={t}
    briefing={<DutyBriefing feed={alerts.value} nodes={nodes.value} refresh={refresh}/>}
    updatedAt={updatedAt} refresh={refresh} trend={trend} statsFailed={statsFailed}
    series={visibleSeries} chooseSeries={chooseSeries} metrics={metrics.map((m, i) => ({
      label: m.label, value: i === 2 ? String(sessionCount ?? "—") : statsFailed ? "—" : m.value
    }))}
    healthPanel={healthPanel} alertPanel={alertPanel} breakdown={breakdown}
    hasFailures={!!groups?.some(g => g.current > 0)} />;
  const maxV = Math.max(1, ...trend.map((p) => Math.max(p.radius, p.tacacs, p.sso||0)));
  const yStep = Math.ceil(maxV / 4);
  const bucketWidth = 900 / Math.max(1, trend.length);
  return (
    <>
      <PageHeader
        title={t("Monitoring overview")}
        description={getLang()==="en" ? "Authentication activity and site health over the last 24 hours." : "过去 24 小时的认证活动、站点异常和服务状态。"}
      >
        <button className="button primary" onClick={() => onNavigate("authentication-log")}>{t("Authentication log")}</button>
      </PageHeader>
      <div className="time-row">
        <span>{t("Last updated {time}").replace("{time}", updatedAt || "—")} <button className="icon-button" aria-label={t("Refresh")} title={t("Refresh")} onClick={refresh}><Icon name="refresh" size={14}/></button></span>
        <span>{t("Last 24 hours")}</span>
      </div>
      <section className="metric-grid">
        {metrics.map((metric, i) => (
          <a className="metric-card" key={metric.label} href={dashboardLinks[i]}>
            <span className="metric-label">{metric.label}</span>
            <strong className="metric-value" data-neutral={metric.value === "—" || (i === 3 && metric.value === "0") || undefined}>{i === 2 ? sessionCount ?? "—" : statsFailed ? "—" : metric.value}</strong>
            <span className="metric-change">{i === 2 ? t("View online sessions") : statsFailed ? t("Unavailable") : metric.note}</span>
          </a>
        ))}
      </section>
      <div className="dashboard-grid">
        <section className="panel trend-panel">
          <div className="panel-heading">
            <div>
              <h2>{t("Authentication trends")}</h2>
              <p>{getLang()==="en"?"Hourly application and network authentications":"每小时的应用登录和网络认证记录"}</p>
            </div>
            <div className="segmented">
              {["Total", "SSO", "RADIUS", "TACACS+"].map(series =>
                <button key={series} aria-pressed={visibleSeries === series} className={visibleSeries === series ? "active" : ""} onClick={() => chooseSeries(series)}>{t(series)}</button>
              )}
            </div>
          </div>
          <div className="chart-legend">
            <span><i style={{background:"#8054ac"}}/> SSO</span>
            <span>
              <i className="legend-blue" /> RADIUS
            </span>
            <span>
              <i className="legend-red" /> TACACS+
            </span>
          </div>
          {statsFailed ? <p role="status">{t("Unavailable")}</p> : updatedAt && trend.every(p=>!p.radius && !p.tacacs && !p.sso) ?
            <div className="chart-empty"><Icon name="pulse" size={27}/><p>{getLang()==="en"?"No authentications in the last 24 hours":"过去 24 小时暂无认证记录"}</p></div> : <div className="chart">
            <div className="y-labels">
              {[4, 3, 2, 1, 0].map((k) => (
                <span key={k}>{k * yStep}</span>
              ))}
            </div>
            <div className="chart-body">
              <div />
              <div />
              <div />
              <div />
              <svg viewBox="0 0 900 190" preserveAspectRatio="none" role="img" aria-label={t("Authentication trends")}>
                {trend.map((point, i) => {
                  const height = (value: number) => Math.max(0, value) * 190 / (4 * yStep);
                  return <g key={point.hour}>
                    <title>{point.hour} · SSO {point.sso||0} · RADIUS {point.radius} · TACACS+ {point.tacacs}</title>
                    {([["SSO", point.sso||0, "#8054ac"], ["RADIUS", point.radius,"var(--blue)"], ["TACACS+",point.tacacs,"var(--green)"]] as const).map(([label,value,color],j)=>
                      (visibleSeries==="Total"||visibleSeries===label)&&<rect key={label} x={(i+.08+(visibleSeries==="Total"?j*.29:0))*bucketWidth} y={190-height(value)} width={bucketWidth*(visibleSeries==="Total"?.25:.78)} height={height(value)} rx="1" fill={color}/>)}
                  </g>;
                })}
              </svg>
              <div className="x-labels">
                {trend.filter((_, i) => i % Math.max(1, Math.round(trend.length / 4)) === 0 || i === trend.length - 1).map(point => <span key={point.hour}>{point.hour}</span>)}
              </div>
            </div>
          </div>}
        </section>
        {healthPanel}
        {breakdown}
        {alertPanel}
      </div>
    </>
  );
}

// ─── Network devices ───

type Device = DeviceAddress & {
  site: string;
  name: string;
  ip: string; // an address or a CIDR range
  groups: string[];
  vendor: string;
  radius: boolean; // a RADIUS shared secret is set
  tacacs: boolean; // a TACACS+ key is set
  status: "Active" | "Inactive";
  last: string; // RFC3339, "" = never authenticated
  // The TACACS+ key: when it was set ("" when that was not kept track of),
  // a change under way, and how the platform logs in to the device.
  keySetAt: string;
  previousHeld: boolean;
  previousUntil: string;
  keyError: string;
  keyAttempts: number;
  keySavedAt: string;
  keySwitchedAt: string;
  management?: DeviceManagement;
  // How the key stands under the compliance module; only once that is on.
  key?: KeyStatus;
};

type DeviceManagement = {
  address?: string;
  port?: number;
  platform?: string;
  profile?: string;
  host_key_set?: boolean;
  host_key_fingerprint?: string;
  // The TACACS+ servers the device is configured with, in its order: the
  // first is the one it goes to first, the rest its backups. servers_known
  // says the platform has read them (none were found, or some were).
  servers?: DeviceServer[];
  servers_known?: boolean;
};

// One TACACS+ server a device is configured with.
type DeviceServer = {
  address: string;
  // ours: it is the platform's own, and holds the device's key.
  ours: boolean;
  // marked: an administrator said whether it is the platform's. entered:
  // an administrator entered it — the platform read the others off the
  // device. Neither: as the platform found it.
  marked?: boolean;
  entered?: boolean;
};

// What the editor submits: the device once, and each of its
// authentication addresses. Secrets left out keep the stored ones.
type DeviceInput = {
  name: string;
  site?: string;
  vendor: string;
  groups: string[];
  addresses: AddressInput[];
  // Sent when a new key is: the platform writes it into the device itself
  // where it has an account to log in with, unless told not to.
  deploy?: boolean;
  // How the platform logs in; sent once touched, or when the device has
  // one set. servers is sent when an administrator spoke for one of the
  // device's: what is sent as it stands, and nobody spoke for, is left to
  // be found out; one not on record is entered.
  management?: {
    address?: string;
    port?: number;
    platform?: string;
    profile?: string;
    servers?: { address: string; ours: boolean }[];
  };
};

const VENDORS: Record<string, string> = {
  cisco: "Cisco IOS / IOS-XE",
  "cisco-nxos": "Cisco NX-OS",
  "cisco-asa": "Cisco ASA",
  huawei: "Huawei",
  h3c: "H3C",
  juniper: "Juniper",
  fortinet: "FortiGate",
  f5: "F5 BIG-IP",
};
const NETWORK_VENDORS: Record<string,string> = {
  ...VENDORS, "cisco-wlc":"Cisco WLC / AireOS", aruba:"Aruba Instant", unifi:"UniFi Network", ruijie:"Ruijie RG-WS",
};

// downloadCSV saves rows as a UTF-8 CSV file; the byte-order mark makes
// Excel read the headers correctly.
const downloadCSV = (filename: string, header: string[], rows: string[][]) => {
  const quote = (v: string) => {
    const text = /^([\t\r\n]|\s*[=+@-])/.test(v) ? "'" + v : v;
    return `"${text.replace(/"/g, '""')}"`;
  };
  const lines = [header.map(quote).join(","), ...rows.map((r) => r.map(quote).join(","))];
  const url = URL.createObjectURL(
    new Blob(["\ufeff" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
};

function DevicesPage({
  openCreate,
  onEdit,
  notify,
  reload,
  canWrite,
}: {
  openCreate: () => void;
  onEdit: (d: Device, addresses: Device[]) => void;
  notify: (s: string, error?: boolean) => void;
  reload: number;
  canWrite: boolean;
}) {
  const [search, setSearch] = useState("");
  const [nameOrder, setNameOrder] = useState<"ascending" | "descending" | null>(null);
  const [group, setGroup] = useState("");
  const [status, setStatus] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [expanded, setExpanded] = useState("");
  const en = getLang() === "en";
  const [groups, setGroups] = useState<string[]>([]);
  const [keyFilter, setKeyFilter] = useState("");
  const [loadFailed, setLoadFailed] = useState(false);
  const [importing, setImporting] = useState(false);
  // A device's key is being seen to: one at a time.
  const [keyBusy, setKeyBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const load = () => {
    API.get("/v1/devices")
      .then((d) => {
        setDevices(
          ((d.devices ?? []) as Record<string, unknown>[]).map((dev) => ({
            name: String(dev.name),
            parent_device: String(dev.parent_device || ""),
            vdom: String(dev.vdom || ""),
            address_description: String(dev.address_description || ""),
            auth_protocols: Array.isArray(dev.auth_protocols) ? dev.auth_protocols as AddressProtocol[] : undefined,
            ip: String(dev.ip),
            site: String(dev.site ?? ""),
            groups: Array.isArray(dev.groups) ? (dev.groups as string[]) : [],
            vendor: String(dev.vendor || ""),
            // Secrets are never returned, only whether one is set.
            radius: !!dev.radius_secret_set,
            tacacs: !!dev.tacacs_key_set,
            status: dev.status === "Active" ? ("Active" as const) : ("Inactive" as const),
            last: String(dev.last_auth ?? ""),
            keySetAt: String(dev.tacacs_key_set_at ?? ""),
            previousHeld: !!dev.tacacs_key_previous_held,
            previousUntil: String(dev.tacacs_previous_until ?? ""),
            keyError: String(dev.tacacs_error ?? ""),
            keyAttempts: Number(dev.tacacs_attempts ?? 0),
            keySavedAt: String(dev.tacacs_saved_at ?? ""),
            keySwitchedAt: String(dev.tacacs_switched_at ?? ""),
            management: (dev.management as DeviceManagement | undefined) ?? undefined,
            key: (dev.key as KeyStatus | undefined) ?? undefined,
          })),
        );
        setLoadFailed(false);
      })
      .catch(() => setLoadFailed(true));
  };
  useEffect(() => {
    load();
    API.get("/v1/groups/device")
      .then((d) => setGroups(((d.groups ?? []) as { name: string }[]).map((g) => g.name)))
      .catch(() => {});
  }, [reload]);

  const needle = search.trim().toLowerCase();
  // Apply status and key filters to the same device-level values as the table.
  // A second, idle source address does not make an active device inactive.
  const rows = deviceAddressGroups(devices).map(row => ({
    ...row, active: row.addresses.some(d => d.status === "Active"), keyed: keyedEntry(row.addresses),
  })).filter(({ addresses, active, keyed }) =>
    (!status || active === (status === "Active")) &&
    (!keyFilter || (keyFilter === "attention" ? keyed?.key?.attention : keyed?.key?.state === keyFilter)) &&
    (!group || addresses.some(d => d.groups.includes(group))) &&
    (!needle || addresses.some(d => [
      d.name, d.parent_device, d.vdom, d.address_description, d.ip, d.vendor, NETWORK_VENDORS[d.vendor],
      d.site || t("Unassigned"), ...d.groups,
    ].join(" ").toLowerCase().includes(needle))));
  if (nameOrder) rows.sort((a,b) => a.root.name.localeCompare(b.root.name, undefined, {numeric:true}) * (nameOrder === "ascending" ? 1 : -1));
  const keysOn = devices.some((d) => d.key);
  const keyLabel = (state: string) =>
    state === "attention" ? t("Needs attention") : t(KEY_STATE[state]?.label ?? state);
  // A selection only counts the rows the filters still show.
  const chosen = selected.filter((n) => rows.some(({root}) => root.name === n));

  const enabled = (d: Device, protocol: AddressProtocol) => d.auth_protocols?.includes(protocol) ?? d[protocol];
  const clearFilters = () => {
    setGroup("");
    setStatus("");
    setSearch("");
    setKeyFilter("");
  };
  const exportCSV = () =>
    downloadCSV(
      "halocta-devices.csv",
      ["name", "ip", "groups", "vendor", "site", "parent_device", "vdom", "address_description", "auth_protocols", ...(keysOn ? ["tacacs_key_set_at", "tacacs_key_state"] : [])],
      rows.flatMap(({addresses}) => addresses.map(d => [d.name, d.ip, d.groups.join(";"), d.vendor, d.site, d.parent_device || "", d.vdom || "", d.address_description || "", d.auth_protocols?.join(";") || "",
        ...(keysOn ? [d.keySetAt, d.key ? (KEY_STATE[d.key.state]?.label ?? d.key.state) : ""] : [])])),
    );
  // What is asked of a device's key. What the platform answers is how the
  // device stands after — or why not, which it keeps with the device.
  const keyWork = (d: Device, what: "rotate" | "deploy", message: string) => {
    setKeyBusy(true);
    API.post(`/v1/devices/${encodeURIComponent(d.name)}/keys/tacacs/${what}`, {})
      .then((res) => {
        const after = (res as { status?: KeyStatus }).status;
        if (after?.error) notify(`${d.name}: ${keyWhyText(after.error)}`, true);
        else notify(message);
        load();
      })
      .catch((e) => notify(`${d.name}: ${said(e)}`, true))
      .finally(() => setKeyBusy(false));
  };
  const keyRun = (d: Device, what: "rotate" | "deploy" | "date" | "withdraw") => {
    const path = `/v1/devices/${encodeURIComponent(d.name)}/keys/tacacs`;
    if (what === "rotate")
      keyWork(d, "rotate", t("{device}: a new key was made for it.").replace("{device}", d.name));
    else if (what === "deploy")
      keyWork(d, "deploy", t("{device}: its key was written into it.").replace("{device}", d.name));
    else if (what === "date")
      API.post(`${path}/date`, {})
        .then(() => {
          notify(t("{device}: its key is dated from today.").replace("{device}", d.name));
          load();
        })
        .catch((e) => notify(`${d.name}: ${said(e)}`, true));
    else if (
      window.confirm(
        t("Withdraw the key before {device}'s current one? Devices still sending with it are refused from then on.").replace(
          "{device}",
          d.name,
        ),
      )
    )
      API.delete(`${path}/previous`)
        .then(() => {
          notify(t("{device}: the old key is withdrawn.").replace("{device}", d.name));
          load();
        })
        .catch((e) => notify(`${d.name}: ${said(e)}`, true));
  };
  // Import creates devices that do not exist yet. Existing names are left
  // alone, so importing a file again never overwrites an edited device or
  // replaces its keys. Groups are separated by ";".
  const importCSV = async (file: File) => {
    if (importing || !canWrite) return;
    setImporting(true);
    try {
      const {rows, errorLine} = readCSV((await file.text()).replace(/\r\n?/g, "\n"));
      if (errorLine) {
        notify(en ? `Invalid CSV quoting on line ${errorLine}.` : `CSV 第 ${errorLine} 行引号格式无效。`, true);
        return;
      }
      const [header, ...body] = rows.filter(row => row.fields.some(field => field.trim()));
      const keys = header?.fields.map(value => value.trim().toLowerCase()) ?? [];
      if (!body.length || !keys.includes("name") || !keys.includes("ip") || new Set(keys).size !== keys.length) {
        notify(en ? "Use unique CSV column names including name and ip, and add at least one device." : "请使用不重复的 CSV 表头，包含 name、ip 列，并填写至少一条设备记录。", true);
        return;
      }
      const records = body.map(({line, fields}) => ({
        line, extra: fields.length > keys.length,
        value: Object.fromEntries(keys.map((key, index) => [key, fields[index]?.trim() ?? ""])),
      }));
      let created = 0, skipped = 0;
      const failed: string[] = [];
      const seen = new Set(devices.map(device => device.name));
      for (const {value: r, line, extra} of records.sort((a,b) => Number(!!a.value.parent_device) - Number(!!b.value.parent_device))) {
        const name = r.name ?? "";
        if (seen.has(name)) { skipped++; continue; }
        const protocols = r.auth_protocols ? r.auth_protocols.split(";").map(protocol => protocol.trim()) : undefined;
        const issue = extra ? (en ? "too many columns" : "字段列数超过表头")
          : !name ? (en ? "missing name" : "缺少设备名称")
          : !r.ip || !validAddressRange(r.ip) ? (en ? "invalid IP address or CIDR" : "IP 地址或网段无效")
          : !r.parent_device && !r.site ? (en ? "missing site" : "缺少设备站点")
          : [...(r.address_description ?? "")].length > 256 ? (en ? "address description exceeds 256 characters" : "地址描述超过 256 字符")
          : protocols && (protocols.some(p => !["radius", "tacacs"].includes(p)) || new Set(protocols).size !== protocols.length)
            ? (en ? "invalid or repeated protocol" : "认证协议无效或重复")
          : protocols?.includes("radius") && (!r.radius_secret || !validRadiusClientSecret(r.radius_secret))
            ? (en ? "missing or invalid RADIUS shared secret" : "RADIUS 共享密钥缺失或无效")
          : protocols?.includes("tacacs") && !r.tacacs_key ? (en ? "missing TACACS+ shared key" : "缺少 TACACS+ 共享密钥") : "";
        const location = en ? `Line ${line}` : `第 ${line} 行`;
        if (issue) {
          failed.push(location + " · " + issue);
          continue;
        }
        try {
          await API.post("/v1/devices", {
            name,
            ip: r.ip,
            parent_device: r.parent_device || undefined,
            vdom: r.vdom || undefined,
            address_description: r.address_description || undefined,
            auth_protocols: protocols,
            site: r.site,
            vendor: r.vendor || undefined,
            groups: (r.groups ?? "").split(";").map(group => group.trim()).filter(Boolean),
            radius_secret: r.radius_secret || undefined,
            tacacs_key: r.tacacs_key || undefined,
          });
          seen.add(name);
          created++;
        } catch (error) {
          if (error instanceof Error && "status" in error && error.status === 409) skipped++;
          else failed.push(location + " · " + (en ? "device could not be saved" : "设备保存失败"));
        }
      }
      load();
      notify(
        `${t("Imported")} ${created} · ${t("Skipped existing")} ${skipped} · ${t("Failed")} ${failed.length}` +
          (failed.length ? " · " + failed.slice(0, 3).join(" / ") : ""),
        failed.length > 0,
      );
    } catch {
      notify(en ? "Unable to read the CSV file." : "无法读取 CSV 文件。", true);
    } finally {
      setImporting(false);
    }
  };
  const removeDevices = async (names: string[]) => {
    const prompt = names.length === 1 ? t("Delete") + " " + names[0] + "?" : t("Delete {n} devices?").replace("{n}", String(names.length));
    if (!canWrite || !window.confirm(prompt)) return;
    const results = await Promise.allSettled(names.map(n => API.delete("/v1/devices/" + encodeURIComponent(n))));
    const removed = new Set(names.filter((_, index) => results[index].status === "fulfilled"));
    setSelected(previous => previous.filter(n => !removed.has(n)));
    const failed = removed.size !== names.length;
    const error = results.find(result => result.status === "rejected");
    notify(error?.status === "rejected" ? t("Delete failed") + " · " + said(error.reason) : t("Selected devices deleted"), failed);
    load();
  };

  return (
    <>
      <PageHeader
        title={t("Network Devices")}
        description={t(
          "Manage RADIUS and TACACS+ clients authorized to communicate with AAA services.",
        )}
      >
        <a className="button secondary" href="#/devices?view=portal">
          {en ? "Portal redirect settings" : "Portal 跳转配置"}
        </a>
        {canWrite && (
          <>
            <input
              ref={fileRef}
              type="file"
              accept=".csv,text/csv"
              style={{ display: "none" }}
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) importCSV(file);
                e.target.value = "";
              }}
            />
            <button className="button secondary" disabled={importing} onClick={() => fileRef.current?.click()}>
              {t("Import")}
            </button>
          </>
        )}
        <button className="button secondary" onClick={exportCSV}>
          {t("Export")}
        </button>
        {canWrite && (
          <button className="button primary" onClick={openCreate}>
            <Icon name="plus" size={16} /> {t("Add network device")}
          </button>
        )}
      </PageHeader>
      <div className="panel table-panel">
        <div className="table-toolbar">
          <div className="table-search">
            <Icon name="search" size={16} />
            <input
              aria-label={t("Search device, IP, group or site")} type="search" value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("Search device, IP, group or site")}
            />
          </div>
          <select
            className="toolbar-select"
            aria-label={t("Device group")} value={group}
            onChange={(e) => setGroup(e.target.value)}
          >
            <option value="">
              {t("Device group")}: {t("All")}
            </option>
            {groups.map((g) => (
              <option key={g} value={g}>
                {g}
              </option>
            ))}
          </select>
          <select
            className="toolbar-select"
            aria-label={t("Status")} value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="">
              {t("Status")}: {t("All")}
            </option>
            <option value="Active">{t("Seen recently")}</option>
            <option value="Inactive">{t("No recent authentication")}</option>
          </select>
          {keysOn && (
            <select className="toolbar-select" aria-label={t("Key state")} value={keyFilter} onChange={(e) => setKeyFilter(e.target.value)}>
              <option value="">
                {t("Key state")}: {t("All")}
              </option>
              <option value="attention">{t("Needs attention")}</option>
              {(["due", "rotating", "failed", "overdue", "stranded", "ok", "unknown"] as const).map((id) => (
                <option key={id} value={id}>
                  {t(KEY_STATE[id].label)}
                </option>
              ))}
            </select>
          )}
          <div className="toolbar-spacer" />
          {loadFailed && <span className="cell-muted">{t("Load failed")}</span>}
          {canWrite && chosen.length > 0 && (
            <>
              <span className="selection-count">
                {chosen.length} {t("selected")}
              </span>
              <button className="button danger compact" onClick={() => removeDevices(chosen)}>
                {t("Delete")}
              </button>
            </>
          )}
          <button className="icon-button bordered" aria-label={t("Refresh")} onClick={load}>
            <Icon name="refresh" size={16} />
          </button>
        </div>
        {(group || status || needle || keyFilter) && (
          <div className="active-filters">
            {group && (
              <span>
                {t("Device group")}: <strong>{group}</strong>
                <button aria-label={t("Clear all") + " · " + t("Device group")} onClick={() => setGroup("")}>×</button>
              </span>
            )}
            {status && (
              <span>
                {t("Status")}:{" "}
                <strong>
                  {status === "Active" ? t("Seen recently") : t("No recent authentication")}
                </strong>
                <button aria-label={t("Clear all") + " · " + t("Status")} onClick={() => setStatus("")}>×</button>
              </span>
            )}
            {needle && (
              <span>
                {t("Search")}: <strong>{search.trim()}</strong>
                <button aria-label={t("Clear all") + " · " + t("Search")} onClick={() => setSearch("")}>×</button>
              </span>
            )}
            {keyFilter && (
              <span>
                {t("Key state")}: <strong>{keyLabel(keyFilter)}</strong>
                <button aria-label={t("Clear all") + " · " + t("Key state")} onClick={() => setKeyFilter("")}>×</button>
              </span>
            )}
            <button onClick={clearFilters}>{t("Clear all")}</button>
          </div>
        )}
        <div className="table-scroll">
          <table className="data-table device-table">
            {/* Each column as wide as what it holds (index.css, .device-table);
                the name, the groups and the vendor share what is left. */}
            <colgroup>
              <col />
              <col />
              <col className="c-ip" />
              <col />
              <col />
              <col />
              <col className="c-radius" />
              <col className="c-tacacs" />
              {keysOn && <col className="c-key" />}
              <col className="c-status" />
              <col className="c-last" />
              <col className="device-action-col" />
            </colgroup>
            <thead>
              <tr>
                <th>
                  <label className="table-choice">
                    <input
                      type="checkbox"
                      aria-label={t("Select all")}
                      disabled={!rows.length}
                      ref={el => { if (el) el.indeterminate = chosen.length > 0 && chosen.length < rows.length; }}
                      checked={rows.length > 0 && chosen.length === rows.length}
                      onChange={(e) => setSelected(e.target.checked ? rows.map(({root}) => root.name) : [])}
                    />
                  </label>
                </th>
                <th aria-sort={nameOrder || undefined}><button className="business-sort" onClick={() => setNameOrder(nameOrder === "ascending" ? "descending" : "ascending")}>{t("Device name")} <span aria-hidden="true">{nameOrder === "ascending" ? "↑" : nameOrder === "descending" ? "↓" : "↕"}</span></button></th>
                <th>{t("IP address or network")}</th>
                <th>{t("Inventory site")}</th>
                <th>{t("Device Groups")}</th>
                <th>{t("Vendor")}</th>
                <th>RADIUS</th>
                <th>TACACS+</th>
                {keysOn && <th>{t("TACACS+ key")}</th>}
                <th>{t("Status")}</th>
                <th>{t("Last authentication")}</th>
                <th className="device-row-actions">{t("Actions")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({root: d, addresses, active, keyed}) => {
                const last = addresses.map(a => a.last).sort().pop();
                return <Fragment key={d.name}><tr>
                  <td>
                    <label className="table-choice">
                      <input
                        type="checkbox"
                        aria-label={(getLang() === "en" ? "Select device " : "选择设备 ") + d.name}
                        checked={selected.includes(d.name)}
                        onChange={(e) =>
                          setSelected((v) =>
                            e.target.checked ? [...v, d.name] : v.filter((x) => x !== d.name),
                          )
                        }
                      />
                    </label>
                  </td>
                  <td>
                    <button className="link-button" aria-expanded={expanded === d.name}
                      onClick={() => setExpanded(expanded === d.name ? "" : d.name)}>{d.name}</button>
                  </td>
                  <td><button className="link-button mono" aria-expanded={expanded === d.name} onClick={() => setExpanded(expanded === d.name ? "" : d.name)}>
                    {addresses.length === 1 ? d.ip : en ? addresses.length + " addresses" : addresses.length + " 个认证地址"}</button></td>
                  <td>{d.site || t("Unassigned")}</td>
                  <td>{[...new Set(addresses.flatMap(a => a.groups))].join(" / ") || "—"}</td>
                  <td>{NETWORK_VENDORS[d.vendor] || d.vendor || (en ? "Unspecified" : "未指定")}</td>
                  <td>
                    <ServiceCheck enabled={addresses.some(a => enabled(a, "radius"))} />
                  </td>
                  <td>
                    <ServiceCheck enabled={addresses.some(a => enabled(a, "tacacs"))} />
                  </td>
                  {keysOn && <td>{keyed?.key && <KeyCell s={keyed.key} />}</td>}
                  <td>
                    <span
                      className={`status-badge ${active ? "active" : "inactive"}`}
                    >
                      {t(active ? "Seen recently" : "No recent authentication")}
                    </span>
                  </td>
                  <td className="mono last-auth">
                    {last ? fmtTime(last) : <span className="cell-muted">{t("Never")}</span>}
                  </td>
                  <td className="device-row-actions">
                    <a href={"#/devices?" + new URLSearchParams({source: "local", device: d.name})}>{t("View")}</a>
                    {canWrite && <>
                      <button className="link-button" onClick={() => onEdit(d, addresses)}>{t("Edit")}</button>
                      <button className="link-button delete-action" onClick={() => removeDevices([d.name])}>{t("Delete")}</button>
                      {keysOn && keyed && <KeyActions d={keyed} busy={keyBusy} run={(what) => keyRun(keyed, what)} />}
                    </>}
                  </td>
                </tr>{expanded === d.name && <tr><td colSpan={keysOn ? 12 : 11}>
                  {/* What the device sends its requests from; each address is kept in the editor, with the device. */}
                  <section className="device-address-panel">
                    <header><strong>{en ? "Authentication addresses" : "认证地址"}</strong>
                      {canWrite && <button className="button secondary compact" onClick={() => onEdit(d, addresses)}>{t("Edit device")}</button>}</header>
                    <table><thead><tr><th>{en ? "Address" : "地址"}</th><th>{en ? "Authentication protocols" : "认证协议"}</th>
                      <th>{en ? "Description" : "描述"}</th>{keysOn && <th>{t("TACACS+ key")}</th>}</tr></thead>
                      <tbody>{addresses.map(a => <tr key={a.name}><td className="mono">{a.ip}
                        {a.vdom && <small className="cell-sub address-vdom">VDOM · {a.vdom}</small>}</td>
                        <td>{[enabled(a, "radius") && "RADIUS", enabled(a, "tacacs") && "TACACS+"].filter(Boolean).join(" · ") || "—"}
                          {enabled(a, "radius") && a.radius && isDHCPIPv4(a.ip.replace(/\/32$/, "")) && (
                            <a className="link-button" href={"#/devices?" + new URLSearchParams({view:"portal", device:a.name})}
                              aria-label={(en ? "Portal redirect settings" : "Portal 跳转配置") + " · " + a.name}>
                              {en ? "Portal redirect" : "Portal 跳转"}
                            </a>
                          )}
                        </td>
                        <td className="address-description">{a.address_description || "—"}</td>
                        {keysOn && <td>{a.key && a.key.state !== "none" && <KeyCell s={a.key} />}</td>}
                      </tr>)}</tbody>
                    </table>
                  </section></td></tr>}</Fragment>;
              })}
            </tbody>
          </table>
        </div>
        {rows.length === 0 && (
          <div className="empty-state">
            <span>
              <Icon name="search" size={24} />
            </span>
            <h3>{t("No devices found")}</h3>
            <p>{t("Try changing your search or filter criteria.")}</p>
            <button className="button secondary" onClick={clearFilters}>
              {t("Clear search")}
            </button>
          </div>
        )}
        <div className="pagination">
          <span>
            {t("Showing")} {rows.length ? 1 : 0}–{rows.length} / {rows.length}
          </span>
        </div>
      </div>
    </>
  );
}

// fmtDay is a date without its time, for the narrow columns.
const fmtDay = (v: string): string => fmtTime(v).slice(0, 10);

// What is going on with a key, in sentences: under the pointer of the
// key column, which has room for the state alone.
function keyStandText(s: KeyStatus): string {
  const bits: string[] = [];
  if (s.error) {
    bits.push(keyWhyText(s.error));
    if (s.attempts) bits.push(t("{n} tries").replace("{n}", String(s.attempts)));
    if (s.next_try) bits.push(t("next try {when}").replace("{when}", fmtTime(s.next_try)));
  } else if (s.previous_held) {
    bits.push(
      t("A change is under way: the old key is accepted until {when}.").replace(
        "{when}",
        s.previous_until ? fmtTime(s.previous_until) : t("the device has moved over"),
      ),
    );
    if (s.saved_at) bits.push(t("The new key is written into the device."));
    if (s.switched_at) bits.push(t("The device sends with it."));
  } else if (s.state === "due") {
    bits.push(
      s.managed
        ? t("Due: the next run replaces it and writes it into the device.")
        : t("Due: the next run replaces it here; a person has to put it into the device."),
    );
  } else if (s.state === "stranded") {
    bits.push(
      t("The old key is withdrawn and the device never took the new one: give it the key by hand, or replace it again."),
    );
  } else if (s.state === "overdue") {
    bits.push(t("The device still sends with the old key after the time it was given."));
  }
  if (s.hand && s.previous_held && !s.switched_at) bits.push(t("Needs a person on the device."));
  return bits.join(" ");
}

// How a device's key stands, for the device list: its state and when it
// was set — and, said out loud, why it was not written into the device.
function KeyCell({ s }: { s: KeyStatus }) {
  if (s.state === "none") return <span className="cell-muted">—</span>;
  const dated = s.set_at
    ? t("set {when}").replace("{when}", fmtDay(s.set_at)) +
      ((s.state === "ok" || s.state === "due") && s.due_at
        ? ` · ${t("due {when}").replace("{when}", fmtDay(s.due_at))}`
        : "")
    : t("Not kept track of");
  return (
    <div className="key-cell" title={keyStandText(s) || undefined}>
      <KeyStateBadge s={s} />
      <small className="cell-sub">{dated}</small>
      {s.error && <span className="warning-text key-why">{keyWhyText(s.error)}</span>}
    </div>
  );
}

// What can be done to a device's key, behind one button. Which there are
// depends on how it stands. The menu is placed by the screen, not by the
// table: it opens under the button and is not cut off by the table's
// edges; it closes on a click elsewhere, on a scroll, on a resize.
function KeyActions({
  d,
  busy,
  run,
}: {
  d: Device;
  busy: boolean;
  run: (what: "rotate" | "deploy" | "date" | "withdraw") => void;
}) {
  const [at, setAt] = useState<{ top: number; right: number } | null>(null);
  const button = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const s = d.key;
  const items: ["rotate" | "deploy" | "date" | "withdraw", string][] = [];
  if (s) {
    // A key with a date can be replaced any time, unless a change is under
    // way; while one is, the new key can be written into the device where
    // the platform can log in, and the old one withdrawn.
    if (s.state !== "unknown" && s.state !== "none" && !s.previous_held) items.push(["rotate", "Replace now"]);
    if (s.previous_held && s.managed && !s.saved_at) items.push(["deploy", "Write into the device"]);
    if (s.state === "unknown") items.push(["date", "Date it from today"]);
    if (s.previous_held) items.push(["withdraw", "Withdraw the old key"]);
  }
  useEffect(() => {
    if (!at) return;
    const escape = (e: KeyboardEvent) => {
      if (e.key === "Escape") setAt(null);
    };
    const elsewhere = (e: Event) => {
      if (e.target instanceof Node && !button.current?.contains(e.target) && !menu.current?.contains(e.target))
        setAt(null);
    };
    const close = () => setAt(null);
    document.addEventListener("pointerdown", elsewhere);
    document.addEventListener("click", elsewhere);
    document.addEventListener("keydown", escape);
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    return () => {
      document.removeEventListener("pointerdown", elsewhere);
      document.removeEventListener("click", elsewhere);
      document.removeEventListener("keydown", escape);
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
    };
  }, [at]);
  if (items.length === 0) return null;
  return (
    <>
      <button
        ref={button}
        className="icon-button"
        aria-label={t("Key actions")}
        aria-expanded={!!at}
        onClick={() => {
          if (at) return setAt(null);
          const r = button.current?.getBoundingClientRect();
          if (r) setAt({ top: r.bottom + 4, right: window.innerWidth - r.right });
        }}
      >
        <Icon name="more" size={16} />
      </button>
      {at && (
        <div ref={menu} className="row-menu-pop" style={at} role="menu">
          {items.map(([what, label]) => (
            <button
              key={what}
              role="menuitem"
              className={what === "withdraw" ? "danger" : ""}
              disabled={busy}
              onClick={() => {
                setAt(null);
                run(what);
              }}
            >
              {t(label)}
            </button>
          ))}
        </div>
      )}
    </>
  );
}

// A device's key, for the list's column, is the one among its addresses'
// that asks for attention most — it is the one acted on there. How much
// each state asks: the most first.
const KEY_URGENCY = ["failed", "stranded", "overdue", "rotating", "due", "unknown", "ok"];

function keyedEntry(addresses: Device[]): Device | undefined {
  return addresses
    .filter((a): a is Device & { key: KeyStatus } => !!a.key && a.key.state !== "none")
    .sort((x, y) => KEY_URGENCY.indexOf(x.key.state) - KEY_URGENCY.indexOf(y.key.state))[0];
}

function ServiceCheck({ enabled }: { enabled: boolean }) {
  return enabled ? (
    <span className="service-enabled">
      <Icon name="check" size={13} /> {t("Enabled")}
    </span>
  ) : (
    <span className="service-disabled">—</span>
  );
}

function DeviceModal({
  initial,
  addresses,
  close,
  save,
}: {
  // initial is the device being edited, with what is known about its
  // secrets; addresses are all of its authentication addresses as the list
  // shows them, its own first. null creates a new device, which starts
  // with one address to fill in.
  initial: Device | null;
  addresses?: Device[];
  close: () => void;
  save: (payload: DeviceInput) => Promise<void>;
}) {
  const [tab, setTab] = useState("General");
  const nameInput = useRef<HTMLInputElement>(null);
  const siteSelect = useRef<HTMLSelectElement>(null);
  const [saving, setSaving] = useState(false);
  const [name, setName] = useState(initial?.name ?? "");
  const [site, setSite] = useState(initial?.site ?? "");
  const [siteOptions, setSiteOptions] = useState<string[]>([]);
  const [siteState, setSiteState] = useState<"loading" | "ready" | "failed">("loading");
  useEffect(() => {
    API.get("/v1/sites").then(data => {
      setSiteOptions(((data.sites ?? []) as { name: string }[]).map(s => s.name));
      setSiteState("ready");
    }).catch(() => setSiteState("failed"));
  }, []);
  const en = getLang() === "en";
  const [vendor, setVendor] = useState(initial?.vendor || "");
  const [groups, setGroups] = useState<string[]>(initial?.groups ?? []);
  const [attempted, setAttempted] = useState(false);
  const [available, setAvailable] = useState<string[]>([]);
  // A group of the device that no longer exists stays listed, so saving
  // cannot drop it silently.
  const groupOptions = Array.from(new Set([...available, ...groups]));
  // The device's authentication addresses as they are being edited. None
  // of it is kept until the device is saved — all of it at once — and
  // cancelling keeps none of it.
  const [rows, setRows] = useState<AddressRow[]>(() =>
    initial && addresses?.length ? addressRows(addresses) : [newAddressRow()],
  );
  // What cannot be saved, said under the address it is about — or under
  // them all, for the device — and the address gone to.
  const [faults, setFaults] = useState<AddressFault[]>([]);
  const [focus, setFocus] = useState<{ index: number; attempt: number } | null>(null);
  const go = (index: number) => setFocus({ index, attempt: (focus?.attempt ?? 0) + 1 });
  // What the vendor configuration is written for: each address that has an
  // address and a protocol to serve, and whether a key is on record for it.
  const vendorTargets = useMemo(
    () =>
      rows.flatMap((row) => {
        const served: AddressProtocol[] = (["radius", "tacacs"] as const).filter((protocol) => row[protocol]);
        return row.ip.trim() && served.length
          ? [{
              ip: row.ip,
              description: row.description,
              vdom: row.vdom,
              protocols: served,
              radiusKey: row.radiusSet || !!row.radiusSecret,
              tacacsKey: row.tacacsSet || !!row.tacacsKey,
            }]
          : [];
      }),
    [rows],
  );
  const [vendorServer, setVendorServer] = useState("");
  const portalSources = addresses?.filter(a =>
    a.radius && (a.auth_protocols?.includes("radius") ?? true) && isDHCPIPv4(a.ip.replace(/\/32$/, "")));
  // How the platform logs in to the device: by another address than it
  // authenticates from, as a rule.
  const [profile, setProfile] = useState(initial?.management?.profile ?? "");
  const [platform, setPlatform] = useState(initial?.management?.platform ?? "");
  const [mgmtAddress, setMgmtAddress] = useState(initial?.management?.address ?? "");
  const [mgmtPort, setMgmtPort] = useState(
    initial?.management?.port ? String(initial.management.port) : "",
  );
  const [mgmtTouched, setMgmtTouched] = useState(false);
  const [mgmtChecked, setMgmtChecked] = useState(false);
  const mgmtAddressInput = useRef<HTMLInputElement>(null);
  const mgmtPortInput = useRef<HTMLInputElement>(null);
  const addressInvalid = !!mgmtAddress.trim() && !isIPAddress(mgmtAddress.trim());
  const portInvalid = !!mgmtPort.trim() &&
    (!/^\d+$/.test(mgmtPort.trim()) || !integerInRange(Number(mgmtPort), 1, 65535));
  const checkManagement = () => {
    setMgmtChecked(true);
    if (!addressInvalid && !portInvalid) return true;
    setTab("Device Management");
    requestAnimationFrame(() => (addressInvalid ? mgmtAddressInput : mgmtPortInput).current?.focus());
    return false;
  };
  const [profiles, setProfiles] = useState<{ name: string; username: string }[]>([]);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<Record<string, unknown> | null>(null);
  useEffect(() => { setTest(null); }, [profile, platform, mgmtAddress, mgmtPort]);
  // The TACACS+ servers the device is configured with: as the platform
  // read them off it, or as they are entered here for a device it cannot
  // read. Speaking for one of them is kept on saving; leaving them as
  // shown says nothing, and what is found out stands.
  const [servers, setServers] = useState<DeviceServer[]>(initial?.management?.servers ?? []);
  const [serversSpoken, setServersSpoken] = useState(false);
  const [serverAddress, setServerAddress] = useState("");
  const [serverAddressBad, setServerAddressBad] = useState(false);
  const tabs = ["General", "Vendor CLI", "Device Management"];

  useEffect(() => {
    API.get("/v1/groups/device")
      .then((d) => setAvailable(((d.groups ?? []) as { name: string }[]).map((g) => g.name)))
      .catch(() => {});
    API.get("/v1/management-profiles")
      .then((d) =>
        setProfiles(
          ((d.profiles ?? []) as { name: string; username: string }[]).map((p) => ({
            name: p.name,
            username: p.username,
          })),
        ),
      )
      .catch(() => {});
  }, []);

  // Logs in and looks, changing nothing on the device: whether the account
  // may do what a change of key does. What is typed here is tried.
  const testLogin = (acceptHostKey = false) => {
    if (!initial || !checkManagement()) return;
    setTesting(true);
    setTest(null);
    API.post(`/v1/devices/${encodeURIComponent(initial.name)}/management/test`, {
      profile: profile || undefined,
      platform: platform || undefined,
      address: mgmtAddress.trim() || undefined,
      port: Number(mgmtPort) || undefined,
      accept_host_key: acceptHostKey,
    })
      .then((d) => {
        const found = d as Record<string, unknown>;
        setTest(found);
        // The servers the device has, now that it said: shown as its
        // record has them, an administrator's earlier word included.
        if (Array.isArray(found.servers)) {
          const read = found.servers as DeviceServer[];
          setServers((had) => {
            const now = read.map((f) => {
              const old = had.find((h) => h.address === f.address);
              return { address: f.address, ours: f.ours, marked: old?.marked, entered: old?.entered };
            });
            // One entered by hand that the device did not show stays.
            return [...now, ...had.filter((h) => h.entered && !read.some((f) => f.address === h.address))];
          });
        }
      })
      .catch((e) => setTest({ unreachable: String((e as { message?: string })?.message ?? e) }))
      .finally(() => setTesting(false));
  };
  const testLines = (() => {
    if (!test) return [];
    const refused = Array.isArray(test.refused) ? (test.refused as string[]) : [];
    const lines: string[] = [];
    if (test.unreachable)
      lines.push(t("Could not reach the device: {why}").replace("{why}", String(test.unreachable)));
    if (test.login_refused)
      lines.push(t("The device refused the account: wrong password, or no login right for it."));
    if (test.host_key_changed)
      lines.push(
        t(
          "The device's SSH host key is not the one accepted before ({fp}). Accept it only if the device was replaced or reinstalled.",
        ).replace("{fp}", String(test.host_key_fingerprint ?? "")),
      );
    if (refused.length > 0)
      lines.push(
        t("The account was not allowed these commands: {what}").replace(
          "{what}",
          refused.join(", "),
        ),
      );
    // Nowhere to put the key: the device has no server, or none that is
    // known to be the platform's — the servers it has are listed below,
    // for the administrator to say.
    if (lines.length === 0 && Number(test.entries ?? 0) === 0) {
      const found = Array.isArray(test.servers) ? test.servers.length : 0;
      lines.push(
        found === 0
          ? t("The device has no TACACS+ server configured: nowhere to put a key.")
          : t("None of its {n} servers is known to be the platform's: say which are below, then save.").replace(
              "{n}",
              String(found),
            ),
      );
    }
    if (lines.length === 0)
      lines.push(t("All is well: the platform can log in and change the key."));
    return lines;
  })();
  // An address is entered for a server the platform could not read off the
  // device; the platform says for certain when the form is saved.
  const addServer = () => {
    const address = serverAddress.trim();
    if (!isAddress(address) || servers.some((sv) => sv.address === address)) {
      setServerAddressBad(true);
      return;
    }
    setServers((v) => [...v, { address, ours: true, marked: true, entered: true }]);
    setServersSpoken(true);
    setServerAddress("");
  };
  // A read server's place among them says which it is to the device; one
  // entered by hand has none.
  const readServers = servers.filter((sv) => !sv.entered);

  const submit = async () => {
    if (saving || testing) return;
    setAttempted(true);
    // Bring the administrator to what still needs attention: the device
    // itself, or the first address that cannot be saved — the others keep
    // what was typed in them.
    if (!name.trim() || (!initial && !site)) {
      setTab("General");
      requestAnimationFrame(() => (name.trim() ? siteSelect.current : nameInput.current)?.focus());
      return;
    }
    const found: AddressFault[] = rows.length
      ? addressFaults(rows, getLang() === "en")
      : [{ index: -1, field: "ip", message: t("A device needs at least one authentication address.") }];
    setFaults(found);
    if (found.length) {
      setTab("General");
      if (found[0].index >= 0) go(found[0].index);
      return;
    }
    if (!checkManagement()) return;
    setSaving(true);
    try {
      await save({
        name: name.trim(),
        site: site || undefined,
        vendor,
        groups,
        addresses: rows.map(addressPayload),
        management:
          mgmtTouched || serversSpoken || initial?.management
            ? {
                profile,
                platform,
                address: mgmtAddress.trim() || undefined,
                port: Number(mgmtPort) || undefined,
                servers: serversSpoken
                  ? servers.map(({ address, ours }) => ({ address, ours }))
                  : undefined,
              }
            : undefined,
      });
    } catch (e) {
      // The service refused the device. What it says of one address is
      // said under that address, which is gone to.
      const address = (e as { address?: string })?.address;
      const index = address ? rows.findIndex((row) => row.ip.trim() === address) : -1;
      setFaults([{ index, field: "ip", message: said(e) }]);
      setTab("General");
      if (index >= 0) go(index);
    } finally {
      setSaving(false);
    }
  };

  return (
    <ManagementDialog title={initial ? t("Edit device") : t("Add network device")} close={close} busy={saving}>
      <div className="modal device-modal">
        <div className="modal-header">
          <div>
            <h2>{initial ? t("Edit device") : t("Add network device")}</h2>
            <p>{en
              ? "Save after completing General. Device commands and SSH management are optional."
              : "填写基本信息即可保存。厂商配置用于预览命令，设备管理仅在需要 SSH 运维时填写。"}</p>
          </div>
          <button className="icon-button" disabled={saving} onClick={close} aria-label={t("Close")}>
            <Icon name="close" />
          </button>
        </div>
        <div className="modal-body split-form">
          <aside>
            {tabs.map(tb => (
              <button aria-pressed={tab === tb} className={tab === tb ? "active" : ""} onClick={() => setTab(tb)} key={tb}>
                {t(tb)}
                {((tb === "General" && attempted && (!name.trim() || (!initial && !site) || faults.length > 0)) ||
                  (tb === "Device Management" && mgmtChecked && (addressInvalid || portInvalid))) &&
                  <Icon name="warning" size={14} />}
              </button>
            ))}
          </aside>
          <section>
            {tab === "General" && (
              <>
                <h3>{t("General information")}</h3>
                <p className="section-help">
                  {t(
                    "The device is named once. Its authentication addresses are where it sends its RADIUS and TACACS+ requests from.",
                  )}
                </p>
                <div className="field-grid">
                  <label className={attempted && !name.trim() ? "invalid" : ""}>
                    <span>
                      {t("Device name")} <b>*</b>
                    </span>
                    <input
                      ref={nameInput} aria-required={true} aria-invalid={attempted && !name.trim()} value={name}
                      readOnly={!!initial}
                      onChange={(e) => setName(e.target.value)}
                      placeholder={t("e.g. SH-Access-SW-01")}
                    />
                    {attempted && !name.trim() && <small>{t("Device name is required.")}</small>}
                  </label>
                  <label>
                    <span>{t("Vendor")}</span>
                    <select value={vendor} onChange={(e) => setVendor(e.target.value)}>
                      {!initial?.vendor && <option value="">{en ? "Unspecified" : "未指定"}</option>}
                      {vendor && !Object.prototype.hasOwnProperty.call(NETWORK_VENDORS, vendor) && <option value={vendor}>{VENDORS[devicePlatform(vendor)] ?? vendor} ({vendor})</option>}
                      {Object.entries(NETWORK_VENDORS).map(([v, label]) => (
                        <option key={v} value={v}>
                          {label}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
                <label className={attempted && !initial && !site ? "invalid" : ""}>
                  <span>{t("Inventory site")} {(!initial || initial.site) && <b>*</b>}</span>
                  <select ref={siteSelect} aria-invalid={attempted && !initial && !site} value={site} required={!initial || !!initial.site} onChange={e => {setSite(e.target.value); setVendorServer("");}}>
                    <option value="" disabled={!initial || !!initial.site}>{t(initial ? "Unassigned" : "Select a site")}</option>
                    {initial?.site && !siteOptions.includes(initial.site) && <option>{initial.site}</option>}
                    {siteOptions.map(name => <option key={name}>{name}</option>)}
                  </select>
                  {siteState === "failed" && <small role="alert">{t("Could not load sites.")}</small>}
                  {siteState === "ready" && !siteOptions.length && <small>{t("Create a site in Site management first.")}</small>}
                  {attempted && !initial && !site && <small>{t("Select a site")}</small>}
                  <small>{t("All synchronized AAA nodes can serve this device.")}</small>
                </label>
                <div className="field-grid device-groups-inline">
                  <div>
                    <label id="device-group-label">{t("Device groups")}</label>
                    <Suspense fallback={<small>{t("Loading…")}</small>}>
                      <DeviceGroupSelect aria-labelledby="device-group-label" mode="multiple" showSearch allowClear getPopupContainer={trigger => trigger.parentElement!}
                        style={{width:"100%"}} value={groups} onChange={next => { if (Array.isArray(next)) setGroups(next); }}
                        options={groupOptions.map(value => ({value, label:value}))}
                        placeholder={getLang()==="en" ? "Select device groups" : "选择设备组"}
                        notFoundContent={t("No device groups yet. Create one under Network Resources.")}/>
                    </Suspense>
                  </div>
                </div>
                <section className="device-addresses" aria-labelledby="device-addresses-title">
                  <h4 id="device-addresses-title">{t("Authentication addresses")}</h4>
                  <DeviceAddressRows
                    rows={rows}
                    faults={faults}
                    focus={focus}
                    english={getLang() === "en"}
                    generateKey={async () => String((await API.post("/v1/keys/generate", {})).key)}
                    keyWhy={keyWhyText}
                    day={(when) => fmtTime(when).slice(0, 10)}
                    onChange={(index, row) => {
                      setRows((current) => current.map((was, at) => (at === index ? row : was)));
                      // Typed in again: whether it can be saved is said when it is saved.
                      setFaults((current) => current.filter((fault) => fault.index !== index));
                    }}
                    onRemove={(index) => {
                      // One address goes, and nothing of the others with it.
                      setRows((current) => current.filter((_, at) => at !== index));
                      setFaults((current) => current
                        .filter((fault) => fault.index !== index)
                        .map((fault) => ({ ...fault, index: fault.index > index ? fault.index - 1 : fault.index })));
                    }}
                    onAdd={() => {
                      setRows((current) => [...current, newAddressRow()]);
                      setFaults(current => current.filter(f => f.index >= 0));
                    }}
                  />
                  {faults.filter((fault) => fault.index < 0).map((fault, at) => (
                    <p key={at} role="alert" className="address-error">{fault.message}</p>
                  ))}
                  <div className="info-banner">
                    <Icon name="help" size={17} />
                    <p>
                      {t(
                        "Requests are matched to an address by their source, and an address serves only the protocols selected for it. The address the platform logs in to the device by is set under Device Management.",
                      )}
                    </p>
                  </div>
                </section>
              </>
            )}
            {tab === "Device Management" && (
              <>
                <h3>{t("Device Management")}</h3>
                <p className="section-help">
                  {t(
                    "With an account on record, the platform changes this device's TACACS+ key itself when it is due — and when you ask it to.",
                  )}
                </p>
                <div className="field-grid">
                  <label>
                    <span>{t("Account")}</span>
                    <select
                      disabled={testing}
                      value={profile}
                      onChange={(e) => {
                        setProfile(e.target.value);
                        setMgmtTouched(true);
                      }}
                    >
                      <option value="">{t("None: keys are changed by hand")}</option>
                      {profiles.map((p) => (
                        <option key={p.name} value={p.name}>
                          {p.name} ({p.username})
                        </option>
                      ))}
                    </select>
                    <small>
                      {t(
                        "A management profile, kept under Security Compliance. The account needs the rights a change of key uses: give it the built-in TACACS+ login permissions named “key-rotation” (key-rotation-nxos on NX-OS).",
                      )}
                    </small>
                  </label>
                  <label>
                    <span>{t("Platform")}</span>
                    <select
                      disabled={testing}
                      value={platform}
                      onChange={(e) => {
                        setPlatform(e.target.value);
                        setMgmtTouched(true);
                      }}
                    >
                      <option value="">{t("Found out at the first login")}</option>
                      <option value="ios">Cisco IOS / IOS-XE</option>
                      <option value="nxos">Cisco NX-OS</option>
                      <option value="asa">Cisco ASA</option>
                      <option value="huawei">Huawei</option>
                    </select>
                  </label>
                  <label className={mgmtChecked && addressInvalid ? "invalid" : ""}>
                    <span>{t("Management address")}</span>
                    <input
                      ref={mgmtAddressInput} disabled={testing} aria-label={t("Management address")}
                      aria-invalid={mgmtChecked && addressInvalid} aria-describedby="mgmt-address-hint"
                      value={mgmtAddress}
                      placeholder={t("The device's first authentication address")}
                      onChange={(e) => {
                        setMgmtAddress(e.target.value);
                        setMgmtTouched(true);
                      }}
                    />
                    <small id="mgmt-address-hint" role={mgmtChecked && addressInvalid ? "alert" : undefined}>
                      {mgmtChecked && addressInvalid
                        ? en ? "Enter an IPv4 or IPv6 address, or leave blank." : "请填写 IPv4 或 IPv6 地址，也可留空。"
                        : t(
                        "Where the platform reaches the device to log in. It need not be an address the device authenticates from.",
                      )}
                    </small>
                  </label>
                  <label className={mgmtChecked && portInvalid ? "invalid" : ""}>
                    <span>{t("SSH port")}</span>
                    <input
                      ref={mgmtPortInput} disabled={testing} aria-label={t("SSH port")} inputMode="numeric"
                      aria-invalid={mgmtChecked && portInvalid} aria-describedby="mgmt-port-hint"
                      value={mgmtPort}
                      placeholder="22"
                      onChange={(e) => {
                        setMgmtPort(e.target.value);
                        setMgmtTouched(true);
                      }}
                    />
                    <small id="mgmt-port-hint" role={mgmtChecked && portInvalid ? "alert" : undefined}>
                      {en ? "Enter a port from 1 to 65535 or leave blank for 22." : "请输入 1 到 65535 的整数，留空使用 22。"}
                    </small>
                  </label>
                </div>
                {initial?.management?.host_key_set && (
                  <p className="section-help">
                    {t("SSH host key on record: {fp}").replace(
                      "{fp}",
                      String(initial.management.host_key_fingerprint ?? ""),
                    )}
                  </p>
                )}
                {!initial && (
                  <p className="section-help">{t("Save the device first, then test its login.")}</p>
                )}
                {initial && (
                  <div className="key-tools">
                    <button
                      className="button secondary"
                      disabled={testing || !profile}
                      onClick={() => testLogin()}
                    >
                      {testing ? t("Testing…") : t("Test login")}
                    </button>
                    {!!test?.host_key_changed && (
                      <button
                        className="button secondary"
                        disabled={testing}
                        onClick={() => testLogin(true)}
                      >
                        {t("Accept the new host key")}
                      </button>
                    )}
                  </div>
                )}
                {test && testLines.length > 0 && (
                  <div className={test.ok ? "info-banner" : "warning-banner"}>
                    <Icon name={test.ok ? "check" : "warning"} size={17} />
                    <div>
                      {testLines.map((line) => (
                        <p key={line}>{line}</p>
                      ))}
                    </div>
                  </div>
                )}
                <div className="device-servers">
                  <h4>{t("TACACS+ servers on the device")}</h4>
                  <p className="section-help">
                    {t(
                      "Read off the device when the platform logs in to it — the test above reads them now. The first is the one the device goes to first, the rest are its backups, and the key goes into each that is the platform's.",
                    )}
                  </p>
                  {servers.length === 0 ? (
                    <p className="section-help">
                      {initial?.management?.servers_known
                        ? t("None found on the device.")
                        : t("None on record yet.")}
                    </p>
                  ) : (
                    <table className="data-table servers-table">
                      <colgroup>
                        <col style={{ width: 104 }} />
                        <col style={{ width: 160 }} />
                        <col style={{ width: 110 }} />
                        <col />
                        <col style={{ width: 44 }} />
                      </colgroup>
                      <thead>
                        <tr>
                          <th>{t("Order")}</th>
                          <th>{t("Address")}</th>
                          <th>{t("The platform's")}</th>
                          <th>{t("Found by")}</th>
                          <th className="row-menu" />
                        </tr>
                      </thead>
                      <tbody>
                        {servers.map((sv) => {
                          const place = readServers.indexOf(sv);
                          return (
                            <tr key={sv.address}>
                              <td>
                                {place < 0 ? "—" : place === 0 ? t("Primary server") : t("Backup server")}
                              </td>
                              <td className="mono">{sv.address}</td>
                              <td>
                                <label className="table-choice">
                                  <input
                                    type="checkbox"
                                    aria-label={`${t("The platform's")}: ${sv.address}`}
                                    checked={sv.ours}
                                    onChange={(e) => {
                                      setServers((v) =>
                                        v.map((x) => (x.address === sv.address ? { ...x, ours: e.target.checked } : x)),
                                      );
                                      setServersSpoken(true);
                                    }}
                                  />
                                </label>
                              </td>
                              <td className="cell-muted">
                                {sv.entered
                                  ? t("Entered by hand")
                                  : sv.marked
                                    ? t("An administrator")
                                    : sv.ours
                                      ? t("Found out")
                                      : t("Not recognized")}
                              </td>
                              <td className="row-menu">
                                {sv.entered && (
                                  <button
                                    className="icon-button"
                                    aria-label={`${t("Remove")}: ${sv.address}`}
                                    onClick={() => {
                                      setServers((v) => v.filter((x) => x.address !== sv.address));
                                      setServersSpoken(true);
                                    }}
                                  >
                                    <Icon name="close" size={14} />
                                  </button>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                  <div className="key-tools">
                    <input
                      className={serverAddressBad ? "invalid" : ""}
                      value={serverAddress}
                      placeholder="192.0.2.10"
                      aria-label={t("Add an address")}
                      onChange={(e) => {
                        setServerAddress(e.target.value);
                        setServerAddressBad(false);
                      }}
                    />
                    <button className="button secondary compact" onClick={addServer}>
                      {t("Add an address")}
                    </button>
                    <small className="cell-sub">
                      {t("For a device whose configuration the platform cannot read.")}
                    </small>
                  </div>
                </div>
              </>
            )}
            {tab === "Vendor CLI" && (
              <VendorConfig
                vendor={vendor}
                portalDevice={portalSources?.length === 1 ? portalSources[0].name : undefined}
                targets={vendorTargets}
                server={vendorServer}
                onServer={setVendorServer}
                editGeneral={() => setTab("General")}
                english={getLang() === "en"}
                t={t}
              />
            )}
          </section>
        </div>
        <div className="modal-footer">
          <span>
            <b>*</b> {t("Required fields")}
          </span>
          <div>
            <button className="button secondary" disabled={saving} onClick={close}>
              {t("Cancel")}
            </button>
            <button className="button primary" disabled={saving || testing} onClick={submit}>
              {initial ? t("Save changes") : t("Create device")}
            </button>
          </div>
        </div>
      </div>
    </ManagementDialog>
  );
}

// isAddress: an IPv4 address, or what looks like an IPv6 one.
const isAddress = isIPAddress;

type PolicyPageProps = {
  notify: (s: string, error?: boolean) => void;
  canWrite: boolean;
  go: (p: Page) => void;
};
type PolicySource = { id: string; name: string };
type StoredPolicy = Record<string, any> & { name: string; priority: number };
type CatalogRule = {
  key: string;
  source: PolicySource;
  stored: StoredPolicy;
  display: StoredPolicy;
  order: number;
  skipReason?: string;
};
type PolicyConfig = {
  policies?: StoredPolicy[];
  radius_profiles?: RadiusProfile[];
  tacacs_profiles?: {name:string; priv_lvl?:number; args?:string[]; command_set?:string}[];
  skipped?: string[];
};

async function readPolicySource(source: PolicySource): Promise<CatalogRule[]> {
  const config: PolicyConfig = await API.get("/v1/access/" + encodeURIComponent(source.id) + "/configuration");
  const profiles = new Map((config.radius_profiles || []).map(p => [p.name, p]));
  const skipped = new Map((config.skipped || []).map(message => {
    const boundary = message.indexOf(": ");
    return boundary < 0 ? [message, ""] : [message.slice(0, boundary), message.slice(boundary + 2)];
  }));
  return (config.policies || []).map((stored, i) => {
    const profile = profiles.get(stored.outputs?.radius_profile);
    const shell = config.tacacs_profiles?.find(p => p.name === stored.outputs?.tacacs_profile);
    const outputs = {...stored.outputs};
    if (stored.outputs?.radius_profile) outputs.radius = profile;
    if (shell) {
      outputs.priv_lvl = shell.priv_lvl ?? outputs.priv_lvl;
      outputs.args = shell.args;
      outputs.command_set ||= shell.command_set;
      if (outputs.command_set) {delete outputs.cmd_allow; delete outputs.cmd_deny;}
    } else if (profile) delete outputs.args;
    return {
      key: JSON.stringify([source.id, stored.name]), source, stored, order: i + 1,
      skipReason: skipped.get(stored.name),
      display: {...stored, outputs},
    };
  });
}

const localPolicySource = { id: "local", name: "" };
const policySourceName = (source: PolicySource) => source.name || t("Current platform");
const policyPageSize = 40;

function PolicyPage({ notify, canWrite, go }: PolicyPageProps) {
  const readQuery = () => new URLSearchParams(window.location.hash.split("?")[1]);
  const [query, setQuery] = useState(readQuery);
  const [sources, setSources] = useState<PolicySource[]>([localPolicySource]);
  const [failed, setFailed] = useState(false);
  // Missing entries are loading; null is a failed source and an empty array is a successful, empty source.
  const [inventory, setInventory] = useState<Record<string, CatalogRule[] | null>>({});
  const [revision, setRevision] = useState(0);
  const [defaults, setDefaults] = useState<ProtocolDefaults | null>(null);
  const [term, setTerm] = useState("");
  const [pageOverride, setPageOverride] = useState<number | null>(null);
  const [modal, setModal] = useState<StoredPolicy | "new" | null>(null);
  const [openingPolicy, setOpeningPolicy] = useState("");
  useEffect(() => {
    if (!openingPolicy) return;
    let active = true;
    // Another administrator can edit the policy while this list stays open.
    // Compare a retained draft against the current stored record on every edit.
    API.get("/v1/policies").then(data => {
      if (!active) return;
      const latest = (data.policies as StoredPolicy[]).find(p => p.name === openingPolicy);
      if (!latest) throw new Error(t("Object could not be loaded"));
      setModal(latest);
    }).catch(error => { if (active) notify(said(error), true); })
      .finally(() => { if (active) setOpeningPolicy(""); });
    return () => { active = false; };
  }, [openingPolicy]);
  type SiteHit = { policy: string; site: string; count: number };
  const [activity, setActivity] = useState<Record<string, SiteHit[] | null>>({});
  const [site, setSite] = useState("");
  const [expandedKey, setExpandedKey] = useState<string | null | undefined>();
  const [draft, setDraft] = useState<CatalogRule[] | null>(null);
  const [draftPage, setDraftPage] = useState(0);
  const [saving, setSaving] = useState(false);
  const [dragging, setDragging] = useState<number | null>(null);
  const [changeTitle, setChangeTitle] = useState("");
  const workbenchRef = useRef<HTMLDivElement>(null);
  const load = () => setRevision(n => n + 1);

  useEffect(() => {
    let active = true;
    API.get("/v1/access/sources").then(d => {
      if (active) setSources(d.sources);
    }).catch(() => { if (active) setFailed(true); });
    const changed = () => {
      const next = readQuery();
      setQuery(next);
      setPageOverride(null);
      setExpandedKey(undefined);
      setDraft(null);
      setSite("");
      if (next.has("rule")) setTerm("");
    };
    window.addEventListener("hashchange", changed);
    return () => { active = false; window.removeEventListener("hashchange", changed); };
  }, []);
  useEffect(() => {
    let active = true;
    for (const source of sources.filter(s => s.id !== "local")) {
      readPolicySource(source).catch(() => null).then(rows => {
        if (active) setInventory(prev => ({ ...prev, [source.id]: rows }));
      });
    }
    return () => { active = false; };
  }, [sources]);
  useEffect(() => {
    let active = true;
    API.get("/v1/settings/mfa-protocols").then(d => {
      if (active) setDefaults(d.value ?? {});
    }).catch(() => { if (active) setDefaults(null); });
    readPolicySource(localPolicySource).catch(() => null).then(rows => {
      if (active) setInventory(prev => ({ ...prev, local: rows }));
    });
    API.get("/v1/config/summary").then(d => {
      if (active && d.changed_at) setChangeTitle([t("Last change"), ago(d.changed_at), d.changelog].filter(Boolean).join(" · "));
    }).catch(() => {});
    return () => { active = false; };
  }, [revision]);

  useEffect(() => {
    let active = true;
    const read = () => {
      for (const source of sources) {
        API.get("/v1/access/" + encodeURIComponent(source.id) + "/policy-activity")
          .then(data => data.hits || [], () => null)
          .then(rows => { if (active) setActivity(prev => ({ ...prev, [source.id]: rows })); });
      }
    };
    read();
    const timer = window.setInterval(read, 60000);
    return () => { active = false; clearInterval(timer); };
  }, [sources, revision]);
  const selected = draft ? "local" : query.get("source") || "all";
  const rule = query.get("rule");
  const combined = selected === "all" && sources.length > 1;
  const local = selected === "local" || (selected === "all" && !combined);
  const canManage = canWrite && (local || combined) && !!inventory.local;
  // Reordering always uses the full local rule set. Leave the browsing
  // filters and page intact so that cancel and save restore that view.
  const terms = draft ? [] : term.trim().toLocaleLowerCase().split(/\s+/).filter(Boolean);
  const reportSite = draft ? "" : site;
  const scopedSources = sources.filter(s => selected === "all" || s.id === selected);
  const loading = scopedSources.some(s => inventory[s.id] === undefined);
  const failures = scopedSources.filter(s => inventory[s.id] === null);
  const language = getLang();
  const catalog = useMemo(() => {
    const rows = sources.filter(s => selected === "all" || s.id === selected).flatMap(s => inventory[s.id] || []);
    if (combined) rows.sort((a, b) => a.stored.name.localeCompare(b.stored.name, language) ||
      policySourceName(a.source).localeCompare(policySourceName(b.source), language) || a.source.id.localeCompare(b.source.id));
    return rows.map(row => {
      const p = row.display;
      const fields = [p.name, policySourceName(row.source), matchSummary(p.match || {}),
        t(p.allow === false ? "Deny Access" : "Permit Access"),
        t(row.skipReason != null ? "Skipped" : p.enabled === false ? "Disabled" : "Enabled")];
      const {conditions, expression} = policyDisplayConditions(p.match || {});
      for (const rule of conditions) {
        if (rule.field === "access_type") fields.push(...(rule.values || []).map(v=>accessLabel(v,getLang()==="en")));
        if (rule.field === "access_scenario") fields.push(...(rule.values || []).map(scenarioLabel));
      }
      const authType = policyAuthenticationType(conditions, expression, p.outputs?.access_type);
      fields.push(authType ? accessLabel(authType,language==="en") : language==="en" ? "Automatic" : "自动识别");
      if (p.allow !== false && p.outputs?.mfa) fields.push(mfaLabel(p.outputs.mfa,language==="en"));
      for (const rule of matchRules(p.match || {})) {
        if (rule.field === "radius_method") fields.push(...(rule.values || []).map(radiusMethodName));
      }
      if (p.allow !== false) {
        for (const [label, values] of policyGrantDetails(p.outputs || {})) fields.push(label, ...values);
      }
      return { row, search: fields.join(" ").toLocaleLowerCase() };
    });
  }, [sources, selected, combined, inventory, language]);
  const hitIndex = useMemo(() => {
    const index = new Map<string, SiteHit[]>();
    for (const [id, stats] of Object.entries(activity)) {
      for (const hit of stats || []) {
        const key = JSON.stringify([id, hit.policy]);
        if (!index.has(key)) index.set(key, []);
        index.get(key)!.push(hit);
      }
    }
    return index;
  }, [activity]);
  const siteOptions = [...new Set(scopedSources.flatMap(s => (activity[s.id] || []).map(h => h.site || "-")))].sort();
  const matches = draft || catalog.filter(item => terms.every(word => item.search.includes(word))
      && (!reportSite || hitIndex.get(item.row.key)?.some(h => (h.site || "-") === reportSite))).map(item => item.row);
  const target = !draft && rule ? matches.findIndex(row => row.source.id === (selected === "all" ? "local" : selected) && row.stored.name === rule) : -1;
  const pages = Math.max(1, Math.ceil(matches.length / policyPageSize));
  const page = Math.min(draft ? draftPage : pageOverride ?? Math.max(0, Math.floor(target / policyPageSize)), pages - 1);
  const setPage = draft ? setDraftPage : setPageOverride;
  const visible = matches.slice(page * policyPageSize, (page + 1) * policyPageSize);
  const linkedRule = target >= 0 && pageOverride == null ? matches[target].key : null;
  useEffect(() => {
    if (linkedRule) workbenchRef.current?.querySelector(".policy-set.expanded")?.scrollIntoView({ block: "nearest" });
  }, [linkedRule]);
  const open = draft ? null : expandedKey === undefined ? linkedRule : expandedKey;
  const skippedCount = catalog.filter(x => x.row.skipReason != null).length;
  const move = (index: number, delta: number) => {
    if (!draft || saving || !draft[index + delta]) return;
    const next = draft.slice();
    const [moved] = next.splice(index, 1);
    next.splice(index + delta, 0, moved);
    setDraft(next);
    setDraftPage(Math.floor((index + delta) / policyPageSize));
  };
  const saveOrder = async () => {
    if (!draft || saving) return;
    setSaving(true);
    try {
      await API.put("/v1/policies", { order: draft.map(({ stored }) => ({name: stored.name, priority: stored.priority})) });
      setDraft(null);
      notify(t("Policy order saved"));
      load();
    } catch (error) {
      if (String(error).includes("409")) {
        setDraft(null);
        load();
        notify(t("Order changed; review the latest list."), true);
      } else notify(t("Save failed"), true);
    } finally { setSaving(false); }
  };
  const remove = (p: Record<string, any>) => {
    if (!window.confirm(`${t("Delete")} ${p.name}?`)) return;
    API.delete(`/v1/policies/${encodeURIComponent(String(p.name))}`)
      .then(() => {
        notify(t("Policy deleted"));
        load();
      })
      .catch(() => notify(t("Delete failed"), true));
  };
  return (
    <div className="policy-page">
      <PageHeader title={t("Access Rules")} description={draft
        ? language === "en" ? "Reorder all local rules. The first match wins. Save to apply changes."
          : "当前调整本机全部规则的匹配顺序。系统采用首条匹配的规则，保存后生效。"
        : combined
          ? language === "en" ? "Sorted by name. Each instance evaluates its own rules in priority order."
            : "列表按名称排列。各管理实例按各自的优先级匹配规则。"
          : t("Each instance applies its first matching policy.")}>
        {draft ? <>
          <button className="button secondary compact" disabled={saving} onClick={() => setDraft(null)}>{t("Cancel")}</button>
          <button className="button primary compact" disabled={saving || draft.every((row,i) => i + 1 === row.order)} onClick={saveOrder}>{t("Save order")}</button>
        </> : canManage && <>
          <button className="button secondary compact" disabled={(inventory.local?.length || 0) < 2} onClick={() => {
            setOpeningPolicy(""); setDragging(null); setDraft(inventory.local!.slice()); setDraftPage(0);
          }}>{combined ? language === "en" ? "Reorder local rules" : "调整本机顺序" : t("Reorder policies")}</button>
          <button className="button primary compact" onClick={() => {setOpeningPolicy(""); setModal("new");}}><Icon name="plus" size={15} />{t(combined ? "Local access rule" : "Add access rule")}</button>
        </>}
      </PageHeader>
      {openingPolicy && <p role="status">{t("Loading…")} {openingPolicy}</p>}
      <section className={`policy-instance${combined ? " policy-directory" : ""}${draft ? " policy-ordering" : ""}`}>
        <div className="instance-toolbar">
          {!draft && <div className="policy-filters">
            <label className="policy-search">
              <Icon name="search" size={16} />
              <input type="search" aria-label={t("Search policies")}
                placeholder={t("Name, instance, condition or authorization attribute")} value={term}
                onChange={e => { setTerm(e.target.value); setExpandedKey(undefined); setPageOverride(0); }} />
            </label>
            {sources.length > 1 && <label className="policy-source">
              {t("Management instance")}
              <select value={selected} onChange={e => {
                window.location.hash = e.target.value === "all" ? "#/policy" : "#/policy?source=" + encodeURIComponent(e.target.value);
              }}>
                <option value="all">{t("All available instances")}</option>
                {sources.map(s => <option key={s.id} value={s.id}>{policySourceName(s)}</option>)}
              </select>
            </label>}
            <label className="policy-source">{t("Reporting site (24h)")}
              <select value={site} onChange={e => {setSite(e.target.value); setPageOverride(0); setExpandedKey(undefined);}}>
                <option value="">{t("All reporting sites")}</option>
                {[...new Set([...siteOptions, ...(site ? [site] : [])])].map(id => <option key={id} value={id}>{id === "-" ? t("Unreported site") : id}</option>)}
              </select>
            </label>
          </div>}
          {draft && <strong>{t("Current platform")} · {language === "en" ? "Drag a rule or use the arrows" : "拖动规则或使用上下箭头排序"}</strong>}
          <div className="instance-actions">
            {!combined && !local && <span>{t("Read only")}</span>}
            <span role="status">{matches.length} {t("access rules")}</span>
            {!draft && !!(term || site) && <button className="policy-expand-all" onClick={() => {
              setTerm(""); setSite(""); setPageOverride(0); setExpandedKey(undefined);
            }}>{t("Clear all")}</button>}
            {!draft && visible.some(r => r.key === open) && <button className="policy-expand-all" onClick={() => setExpandedKey(null)}>{t("Collapse details")}</button>}
          </div>
        </div>
        {scopedSources.filter(s => activity[s.id] === null).map(s => <p key={s.id} className="policy-message" role="alert">{policySourceName(s)} · {t("Activity unavailable")}</p>)}
        {failed && <p className="policy-message" role="alert">{t("Management instance")} · {t("Load failed")}</p>}
        {failures.map(source => <p key={source.id} className="policy-message" role="alert">{policySourceName(source)} · {t("Load failed")}</p>)}
        {loading && <p className="policy-message" role="status">{t("Loading")}</p>}
        {skippedCount > 0 && (
          <div className="policy-notice warning">
            <Icon name="warning" size={18} />
            <div>
              <strong>
                {skippedCount}{" "}
                {t("access rules are skipped and do not evaluate")}
              </strong>
              <p>
                {t(
                  "Their references are broken (missing profile, command rule group or time range). Fix or delete them.",
                )}
              </p>
            </div>
          </div>
        )}
        <div ref={workbenchRef} className="policy-workbench">
          <div className="policy-columns" aria-hidden="true">
            <span>{draft ? t("Order") : t("Priority")}</span><span>{t("Access Rules")} / {t("Management instance")}</span>
            <span>{t("Authentication type")}</span><span>{t("Access conditions")}</span><span>{t("Method condition")}</span><span>{t("Authorization result")}</span><span>{t("Hits")} · 24h</span><span>{draft ? "" : t("Actions")}</span>
          </div>
          {!loading && !matches.length && (failures.length < scopedSources.length || !scopedSources.length) &&
            <div className="policy-message"><p>{t(site || terms.length || !scopedSources.length ? "No matching policy" : "No access rules")}</p>
            </div>}
          {visible.map((row,i) => {
            const position = page * policyPageSize + i;
            const stats = hitIndex.get(row.key) || [];
            const hits = activity[row.source.id] ? stats.filter(h => !reportSite || (h.site || "-") === reportSite).reduce((sum,h) => sum + h.count, 0) : null;
            return <div key={row.key} draggable={!!draft && !saving}
              className={draft ? "policy-reorder-row" : undefined}
              onDragStart={e => {e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", row.key); setDragging(position);}}
              onDragOver={e => {if (draft && dragging != null) e.preventDefault();}}
              onDrop={e => {e.preventDefault(); if (draft && dragging != null) move(dragging, position - dragging); setDragging(null);}}
              onDragEnd={() => setDragging(null)}>
              <PolicySet row={row} hits={hits} defaults={row.source.id === "local" ? defaults : null} expanded={open === row.key}
              onToggle={() => setExpandedKey(open === row.key ? null : row.key)} canWrite={canManage && row.source.id === "local"}
              onEdit={() => setOpeningPolicy(row.stored.name)} onDelete={() => remove(row.stored)}
              orderButtons={draft && <div className="policy-move">
                {[-1,1].map(delta => <button key={delta} className="icon-button" aria-label={t(delta < 0 ? "Move up" : "Move down") + " " + row.stored.name}
                  disabled={saving || !draft[position + delta]} onClick={() => move(position,delta)}>{delta < 0 ? "↑" : "↓"}</button>)}
              </div>} /></div>;
          })}
          {pages > 1 && <nav className="policy-pager">
            <button className="button secondary compact" disabled={page === 0} onClick={() => setPage(page - 1)}>{t("Previous page")}</button>
            <span>{page + 1} / {pages}</span>
            <button className="button secondary compact" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>{t("Next page")}</button>
          </nav>}
          {!combined && !loading && !failures.length && scopedSources.length > 0 && !terms.length && !reportSite &&
          <div className="policy-fallback">
            <Icon name="shield" size={15} />
            <strong>{t("Default Access Rule")}</strong>
            <span>{t("Applies when no access rule matches")}</span>
            <b>{t("Deny Access")}</b>
          </div>
          }
          <footer className="policy-foot"><a href="#/authorization-profiles">{t("RADIUS Access Permissions")} ›</a>
            {(local || combined) && <button className="policy-expand-all" onClick={() => go("audit-logs")} title={changeTitle}>{t("View change history")}</button>}
          </footer>
        </div>
      </section>
      {modal && (
        <PolicyModal defaults={defaults}
          close={() => setModal(null)}
          initial={modal === "new" ? null : modal}
          priority={modal === "new" ? Math.max(0, ...(inventory.local || []).map(r => r.stored.priority)) + 10 : undefined}
          save={async (payload) => {
            const editing = modal !== "new";
            if (editing) await API.put("/v1/policies/" + encodeURIComponent(String(payload.name)) + "?intent=update", payload);
            else await API.post("/v1/policies?intent=create", payload);
            setModal(null);
            notify(editing ? t("Policy saved") : t("Policy created"));
            load();
          }}
        />
      )}
    </div>
  );
}

function policyGrantDetails(o: Record<string, any>) {
  const details: [string, string[]][] = [];
  const add = (label: string, value?: string | number | string[]) => {
    if (value != null && value !== "" && (!Array.isArray(value) || value.length)) {
      details.push([label, Array.isArray(value) ? value : [String(value)]]);
    }
  };

  add(t("TACACS+ Login Permissions"), o.tacacs_profile);
  add(t("Command Rules"), o.command_set);
  add(t("RADIUS Access Permissions"), o.radius_profile);
  if(o.max_wireless_devices) add(getLang()==="en"?"Devices per account":"每账号同时在线终端数",String(o.max_wireless_devices));
  add(t("Privilege level"), o.priv_lvl);
  add(t("Command deny list"), o.cmd_deny);
  add(t("Command allow list"), o.cmd_allow);
  add(t("Extra attributes"), o.args);
  const radius: RadiusProfile | undefined = o.radius;
  if (radius) {
    add("VLAN", radius.vlan);
    add("Filter-Id", radius.filter_id);
    add("Session-Timeout", radius.session_timeout);
    add("Idle-Timeout", radius.idle_timeout);
    add("Service-Type", radius.service_type);
    add("Acct-Interim-Interval", radius.acct_interim_interval);
    add("Framed-IP-Address", radius.framed_ip_address);
    add("Framed-Pool", radius.framed_pool);
    add("Class", radius.accounting_group);
    if (radius.acl) add(radiusACLLabel(radius.acl.format), radius.acl.rules);
    for (const [vendor, attrs] of Object.entries(radius.vendor_attributes ?? {})) {
      for (const [attr, values] of Object.entries(attrs)) add(vendor + " · " + attr, values);
    }
  }
  return details;
}

function PolicySet({row, hits, defaults, expanded, onToggle, canWrite, onEdit, onDelete, orderButtons}: {
  row: CatalogRule; hits: number | null; defaults: ProtocolDefaults | null; expanded: boolean; onToggle: () => void;
  canWrite: boolean; onEdit: () => void; onDelete: () => void; orderButtons: ReactNode;
}) {
  const [tab, setTab] = useState("path");
  const p = row.display;
  const {conditions:rules,expression:logic} = policyDisplayConditions(p.match || {});
  const identity = ["radius_source", "radius_method", "usernames", "user_groups", "ad_groups", "endpoint_groups"];
  const values = (field: string) => rules.filter(r => r.field === field).flatMap(r => r.values || []);
  const methods = [...new Set([...values("radius_method"), ...values("access_scenario").flatMap(key =>
    accessScenarios.find(s=>s.key===key)?.methods || [])])].map(radiusMethodName).join(" / ");
  const protocols = values("protocol").map(v => v.toUpperCase());
  const o = p.outputs || {};
  const authType = policyAuthenticationType(rules, logic, o.access_type);
  const authTypeLabel = authType ? accessLabel(authType, getLang()==="en") : getLang()==="en" ? "Automatic" : "自动识别";
  const verdict = t(p.allow === false ? "Deny Access" : "Permit Access");
  const grants = p.allow === false ? [] : policyGrantDetails(o);
  const status = row.skipReason != null ? "Skipped" : p.enabled === false ? "Disabled" : "Enabled";
  const en = getLang() === "en";
  const scenarioNames = [...values("access_scenario").map(scenarioLabel),...values("access_type").map(v=>accessLabel(v,en))];
  const protocol = protocols.length === 1 ? protocols[0].toLowerCase() : "";
  const mfaSummary = formatPolicyMFA(o.mfa, defaults, protocol, en);
  const duration = describeSeconds(o.radius?.session_timeout ?? "", en);
  const timeHint = vendorSetsTimeout(o.radius?.vendor_attributes)
    ? (en ? "Duration varies by vendor" : "时长按厂商配置")
    : duration && (en ? "Session limit " : "会话上限 ") + duration;
  const primaryGrant = grants.find(([key]) => !timeHint || key !== "Session-Timeout");
  const hint = [o.radius_profile, o.tacacs_profile, o.command_set].filter(Boolean).join(" · ")
    || (primaryGrant ? primaryGrant[0] + " " + primaryGrant[1].join(", ") : "");
  const platformLabel = p.match?.tacacs_platform === "any" ? (getLang()==="en" ? "Cross-platform" : "跨平台通用") : VENDORS[p.match?.tacacs_platform] || p.match?.tacacs_platform;
  const endpointIdentity = values("endpoint_groups").map(name => t("Endpoint Group") + " · " + name).join(" / ");
  const device = [platformLabel,...(p.match?.tacacs_devices ?? []),...["devices","device_ips","device_groups","nas_port_type","ssid","access_point","access_site"].flatMap(values)].filter(Boolean).join(" / ");
  const conditionCells = (id: boolean) => rules.map((r,i) => {
    if (identity.includes(r.field) !== id) return null;
    return <div key={i}><dt><span className="condition-number">{i+1}</span>{t(r.field==="access_type" ? "Detected access type" : fieldAttr(r.field))}</dt>
      <dd>{r.field === "devices" ? r.values?.map(name => <a className="policy-device-link" key={name} href={"#/devices?" + new URLSearchParams({source:row.source.id,device:name})}>{name}</a>)
        : r.field === "radius_method" ? r.values?.map(radiusMethodName).join(" / ") : ruleText(ruleToForm(r))}</dd></div>;
  });
  const stage = (label: string, icon: string, children: ReactNode) => <section className="decision-stage"><h3><Icon name={icon} size={15}/>{t(label)}</h3><dl>{children}</dl></section>;
  return <article className={"policy-set" + (expanded ? " expanded" : "") + (row.skipReason != null ? " broken" : "")}>
    <div className="policy-line">
      <div className="policy-order">{orderButtons || p.priority}</div>
      <div className="policy-identity">
        {orderButtons ? <strong>{p.name}</strong> : <button className="policy-disclosure" aria-label={(getLang()==="en"?"Policy details":"查看策略详情")+" · "+p.name} aria-expanded={expanded} onClick={() => {setTab("path"); onToggle();}}>
          <Icon name={expanded ? "down" : "chevron"} size={14}/><strong>{p.name}</strong><span className="policy-details-label">{en ? "Details" : "详情"}</span>
        </button>}
        {endpointIdentity && <small>{endpointIdentity}</small>}
        <small className={"policy-state " + status.toLowerCase()}>{t(status)} · {policySourceName(row.source)}{row.source.id !== "local" && " · " + t("Read only")}</small>
      </div>
      <div className="policy-auth-type">
        <span className="policy-auth-label">{t("Authentication type")}</span>
        {authType ? <AccessTag type={authType} english={en}/> : <span>{authTypeLabel}</span>}
      </div>
      <div className="policy-summary">{scenarioNames.length ? [...new Set(scenarioNames)].join(" / ") : device || protocols.join(" / ") || (rules.length ? ruleText(ruleToForm(rules[0])) : t("Any request"))}
        <small>{device ? protocols.join(" / ") : ""}</small></div>
      <div className="policy-method">{methods || (protocols.length && !protocols.includes("RADIUS") ? "—" : t("Unrestricted"))}</div>
      <div className="policy-outcome"><strong className={p.allow === false ? "deny" : "permit"}>{verdict}</strong>
        {p.allow !== false && <>
          <small>{en?"2FA":"二次认证"} · {mfaSummary}</small>
          {timeHint && <small>{timeHint}</small>}
          {hint && <small>{hint}</small>}
        </>}
      </div>
      <span className="policy-hit" title={t("Last 24h")}>{hits ?? "—"}</span>
      <div className="policy-edit-cell">{canWrite && !orderButtons && <button type="button" className="policy-edit-button" onClick={onEdit} aria-label={t("Edit")+" · "+p.name}><Icon name="edit" size={14}/>{t("Edit")}</button>}</div>
    </div>
    {expanded && <div className="decision-detail">
      <div className="decision-tabs" role="group" aria-label={p.name}>
        {[["path","Decision path"],["attrs","Policy reply attributes"]].map(([key,label]) =>
          <button key={key} aria-pressed={tab === key} onClick={() => setTab(key)}>{t(label)}</button>)}

      </div>
      <nav className="policy-evidence" aria-label={t("Log Center")}>
        {(!protocol || protocol === "radius") && <a href={"#/radius-authorization?" + new URLSearchParams({ source: row.source.id, policy: p.name })}>{t("RADIUS Authorization Log")}</a>}
        {(!protocol || protocol === "tacacs") && <a href={"#/tacacs-authorization?" + new URLSearchParams({ source: row.source.id, policy: p.name })}>{t("TACACS+ Authorization Log")}</a>}
      </nav>
      {row.skipReason && <p className="policy-skip">{row.skipReason}</p>}
      {tab === "path" && <>
        <div className="decision-stages">
          {stage("Match request","server", <>{platformLabel && <div><dt>{t("Device platform")}</dt><dd>{platformLabel}</dd></div>}{!!p.match?.tacacs_devices?.length && <div><dt>{t("Target devices")}</dt><dd>{p.match.tacacs_devices.join(", ")}</dd></div>}{conditionCells(false)}{!device && !rules.some(r => !identity.includes(r.field)) && <div><dt>{t("Access conditions")}</dt><dd>{t("Unrestricted")}</dd></div>}</>)}
          <span className="decision-arrow" aria-hidden="true">→</span>
          {stage("Verify identity","key", <>{p.allow !== false && <div><dt>{en?"Two-factor authentication":"二次认证"}</dt><dd>{mfaSummary}</dd></div>}{conditionCells(true)}{!rules.some(r => identity.includes(r.field)) && <div><dt>{t("Method condition")}</dt><dd>{methods || t("Unrestricted")}</dd></div>}</>)}
          <span className="decision-arrow" aria-hidden="true">→</span>
          {stage("Apply authorization","shield", <><div><dt>{t("Access verdict")}</dt><dd>{verdict}</dd></div>
            <div><dt>{t("Authentication type")}</dt><dd>{authTypeLabel}</dd></div>
            {grants.slice(0,3).map(([k,v]) => <div key={k}><dt>{k}</dt><dd>{v.join(" · ")}</dd></div>)}</>)}
        </div>
        {rules.length > 1 && <p className="decision-logic">{t("Rule logic")} <b>{logic ? logicText(logic) : defaultLogic(rules.length)}</b></p>}
      </>}
      {tab === "attrs" && <dl className="decision-attributes"><div><dt>{t("Access verdict")}</dt><dd>{verdict}</dd></div>
        {p.allow !== false && o.radius?.vlan && [["Tunnel-Type","VLAN"],["Tunnel-Medium-Type","IEEE-802"],["Tunnel-Private-Group-ID",o.radius.vlan]].map(([k,v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
        {grants.filter(([k]) => k !== "VLAN").map(([k,v]) => <div key={k}><dt>{k}</dt><dd>{v.map((value,i) => <span key={i}>{value}</span>)}</dd></div>)}
        {!grants.length && <div><dt>{t("Reply attributes")}</dt><dd>{t("No additional attributes")}</dd></div>}
      </dl>}
      {canWrite && !orderButtons && <div className="policy-detail-actions"><button type="button" onClick={onDelete}><Icon name="trash" size={14}/>{getLang()==="en"?"Delete policy":"删除策略"}</button></div>}
    </div>}
  </article>;
}



// One numbered rule of the form. A rule this form cannot edit — an inline
// time window written through the API — is `fixed`: shown in place so the
// numbering holds, and carried through as stored.
type FormRule = { attr: string; values: string[]; adGroups?: ADLink[]; fixed?: StoredRule };

// A rule as stored: `field` is the match field and any one of `values`
// satisfies it; an inline time window is in `time`.
type StoredRule = { field: string; ad_groups?: ADLink[]; values?: string[]; time?: Record<string, any> };

// A parsed rule-logic expression: a rule number, or two parts joined by
// and / or.
type LogicNode = { rule: number } | { and: boolean; left: LogicNode; right: LogicNode };

// Plain matches store some fields as a scalar; numbered rules store arrays.
const CONDITION_FIELDS: Record<string, { key: string; many: boolean; inline?: boolean }> = {
  "RADIUS identity source": {key: "radius_source", many: true},
  SSID: {key: "ssid", many: true},
  "Registered AP":{key:"access_point",many:true},
  "Access site":{key:"access_site",many:true},
  "Access type": {key:"access_type", many:true},
  "Access scenario": {key:"access_scenario", many:false},
  "NAS-Port-Type": {key:"nas_port_type",many:true},
  "RADIUS authentication method": {key: "radius_method", many: true},
  "Authentication Protocol": { key: "protocol", many: false },
  Username: { key: "usernames", many: true },
  "AD group": { key: "ad_groups", many: true },
  "User Group": { key: "user_groups", many: true },
  Device: { key: "devices", many: true },
  "Device IP": { key: "device_ips", many: true },
  "Network Device Group": { key: "device_groups", many: true },
  "Endpoint Group": { key: "endpoint_groups", many: true },
  "Time range": { key: "time_range", many: false },
  "Time window": { key: "time", many: false, inline: true },
};

// The fields of a match stored the plain way, in the order the engine
// numbers them.
const PLAIN_FIELDS = [
  "usernames",
  "user_groups",
  "devices",
  "device_groups",
  "device_ips",
  "protocol",
  "time_range",
  "endpoint_groups",
];

// matchRules lists a stored match's rules in order. A plain match — one
// field per kind, all required — is one rule per set field; numbered
// rules stored beside it (rules) come after, as the engine numbers them.
const matchRules = (m: Record<string, any>): StoredRule[] => {
  const out: StoredRule[] = [];
  for (const key of PLAIN_FIELDS) {
    // Inline windows precede endpoint groups in the engine's numbering.
    if (key === "endpoint_groups" && m?.time) out.push({ field: "time", time: m.time });
    const raw = m?.[key];
    if (Array.isArray(raw) ? raw.length : raw) {
      out.push({ field: key, values: (Array.isArray(raw) ? raw : [raw]).map(String) });
    }
  }
  return [...out, ...((m?.rules as StoredRule[] | undefined) ?? [])];
};

const fieldAttr = (field: string): string =>
  Object.entries(CONDITION_FIELDS).find(([, f]) => f.key === field)?.[0] ?? field;

const inlineTimeText = (w: Record<string, any>): string =>
  `${w.weekdays?.length ? w.weekdays.join(", ").toUpperCase() : t("Any day")} ${w.start}-${w.end}${
    w.tz ? ` (${w.tz})` : ""
  }`;

const ruleToForm = (r: StoredRule): FormRule => ({
  attr: fieldAttr(r.field),
  adGroups: r.ad_groups,
  values: (r.values ?? []).map(v => r.field === "protocol" ? v.toLowerCase() : v),
  fixed: r.field === "time" || !CONDITION_FIELDS[fieldAttr(r.field)] ? r : undefined,
});

const ruleText = (r: FormRule) => r.fixed?.field === "time" ? inlineTimeText(r.fixed.time ?? {})
  : r.attr === "AD group" ? (r.adGroups ?? []).map(g => g.source + " / " + (g.name || g.dn) + ((r.adGroups ?? []).some(other => other.source === g.source && other.name === g.name && other.dn !== g.dn) ? " (" + (g.path || g.dn) + ")" : "")).join(", ")
  : r.attr === "Access type" ? r.values.map(v=>accessLabel(v,getLang()==="en")).join(", ")
  : r.attr === "Access scenario" ? r.values.map(scenarioLabel).join(", ")
  : r.values.map(v => r.attr === "Authentication Protocol" ? v.toUpperCase() : v).join(", ");

// defaultLogic is the logic of a policy that states none: every rule.
const defaultLogic = (n: number) =>
  n > 1 ? Array.from({ length: n }, (_, i) => i + 1).join(" and ") : "";

// filterLogic keeps what a rule-logic expression is written with and drops
// the rest as it is typed: rule numbers, parentheses, and the words and /
// or (also typed 且 / 或, &&, ||) — including a word still being typed, so
// "a", "an" and "and" all survive. Filtering by single letters would not
// do: the letters of and / or are common ones, and "drop" would leave
// "dro a" behind. A number and a word run together are spaced apart.
const filterLogic = (text: string): string =>
  // A Chinese IME writes full-width parentheses and spaces; they mean the
  // same and must not be dropped — losing a pair silently changes what
  // the expression says.
  text
    .replace(/（/g, "(")
    .replace(/）/g, ")")
    .replace(/\u3000/g, " ")
    .split(/(\(|\))/)
    .map((part) =>
      part === "(" || part === ")"
        ? part
        : (part.match(/\d+|[a-z&|且或]+/gi) ?? [])
            .filter((w) => /^\d+$/.test(w) || /^(a|an|and|o|or|&|&&|\||\|\||且|或)$/i.test(w))
            .join(" "),
    )
    .join("");

// logicExamples are ready-made expressions for the rules there are, shown
// by the help: each labels a way rules are commonly combined.
const logicExamples = (n: number): { label: string; expr: string }[] => {
  const out: { label: string; expr: string }[] = [];
  if (n < 2) return out;
  out.push(
    { label: t("Every rule has to hold"), expr: defaultLogic(n) },
    {
      label: t("Any one rule is enough"),
      expr: Array.from({ length: n }, (_, i) => i + 1).join(" or "),
    },
  );
  if (n >= 3) out.push({ label: t("Either of two, and one more"), expr: `(1 or 2) and ${n}` });
  if (n >= 4) out.push({ label: t("Nested"), expr: `1 and (2 or (3 and ${n}))` });
  return out;
};

// parseLogic reads a rule-logic expression over the rules 1..n as the
// engine does — and / or (also &&, ||, 且, 或) join rule numbers, and binds
// tighter than or, parentheses group — and says why when it does not read.
// An empty expression is null: every rule.
const parseLogic = (expr: string, n: number): { node: LogicNode | null; error?: string } => {
  // What stood where a rule number should: a join word, a stray bracket, or
  // whatever else was written.
  const found = (k: string) =>
    t("Expected a rule number, found {found}.").replace(
      "{found}",
      k === "a" ? "and" : k === "o" ? "or" : k,
    );
  const words = expr
    .replace(/&&/g, " and ")
    .replace(/\|\|/g, " or ")
    .replace(/且/g, " and ")
    .replace(/或/g, " or ")
    .split(/(\(|\))/);
  const tokens: { kind: "n" | "a" | "o" | "(" | ")"; rule?: number }[] = [];
  for (const part of words) {
    for (const tok of part.split(/\s+/)) {
      if (!tok) continue;
      if (tok === "(" || tok === ")") tokens.push({ kind: tok });
      else if (/^\d+$/.test(tok)) {
        if (Number(tok) < 1 || Number(tok) > n) {
          return {
            node: null,
            error: t("Rule {k} does not exist (there are {n}).")
              .replace("{k}", tok)
              .replace("{n}", String(n)),
          };
        }
        tokens.push({ kind: "n", rule: Number(tok) });
      } else if (tok.toLowerCase() === "and") tokens.push({ kind: "a" });
      else if (tok.toLowerCase() === "or") tokens.push({ kind: "o" });
      else return { node: null, error: found(tok) };
    }
  }
  let pos = 0;
  const or = (): LogicNode => {
    let left = and();
    while (tokens[pos]?.kind === "o") {
      pos++;
      left = { and: false, left, right: and() };
    }
    return left;
  };
  const and = (): LogicNode => {
    let left = factor();
    while (tokens[pos]?.kind === "a") {
      pos++;
      left = { and: true, left, right: factor() };
    }
    return left;
  };
  const factor = (): LogicNode => {
    const tok = tokens[pos];
    if (!tok) throw new Error(t("The expression ends early."));
    if (tok.kind === "n") {
      pos++;
      return { rule: tok.rule as number };
    }
    if (tok.kind === "(") {
      pos++;
      const inner = or();
      if (tokens[pos]?.kind !== ")") throw new Error(t("An opening parenthesis is not closed."));
      pos++;
      return inner;
    }
    throw new Error(found(tok.kind));
  };
  if (!tokens.length) return { node: null };
  try {
    const node = or();
    if (pos !== tokens.length) {
      const left = tokens[pos];
      throw new Error(
        left.kind === "n"
          ? t("Rule {k} needs and or or before it.").replace("{k}", String(left.rule))
          : left.kind === ")"
            ? t("There is an extra closing parenthesis.")
            : found(left.kind),
      );
    }
    return { node };
  } catch (e) {
    return { node: null, error: (e as Error).message };
  }
};

// logicText writes an expression in its canonical form: a part joined by
// the other operator gets parentheses, a run of one operator stays flat.
const logicText = (n: LogicNode): string => {
  if ("rule" in n) return String(n.rule);
  const side = (c: LogicNode) =>
    "rule" in c || c.and === n.and ? logicText(c) : `(${logicText(c)})`;
  return `${side(n.left)} ${n.and ? "and" : "or"} ${side(n.right)}`;
};

// logicReads says what an expression means, with the rules written out.
// Without an expression every rule has to hold.
const logicReads = (n: LogicNode | null, items: FormRule[]): string => {
  if (!items.length) return t("Any request");
  const one = (i: number) => `${t(items[i].attr)} ${t("EQUALS")} ${ruleText(items[i]) || "…"}`;
  if (!n) return items.map((_, i) => one(i)).join(`  ${t("AND")}  `);
  const walk = (x: LogicNode): string =>
    "rule" in x
      ? one(x.rule - 1)
      : `${side(x, x.left)}  ${x.and ? t("AND") : t("OR")}  ${side(x, x.right)}`;
  const side = (parent: { and: boolean }, c: LogicNode) =>
    "rule" in c || c.and === parent.and ? walk(c) : `(${walk(c)})`;
  return walk(n);
};

// withoutRule takes rule k out of an expression and renumbers the rest. A
// join that loses one side is replaced by the other side; an expression
// that named nothing else is gone (null).
const withoutRule = (n: LogicNode, k: number): LogicNode | null => {
  if ("rule" in n) return n.rule === k ? null : { rule: n.rule > k ? n.rule - 1 : n.rule };
  const left = withoutRule(n.left, k);
  const right = withoutRule(n.right, k);
  if (left && right) return { and: n.and, left, right };
  return left ?? right;
};

// matchSummary reads a stored match: its rules, combined as its logic says.
const matchSummary = (m: Record<string, any>): string => {
  const items = matchRules(m).map(ruleToForm);
  return logicReads(parseLogic(String(m?.logic ?? ""), items.length).node, items);
};

type ProtocolDefaults = Record<string, string>;
function formatPolicyMFA(mode: string | undefined, defaults: ProtocolDefaults | null, protocol: string, en: boolean) {
  if (mode) return mfaLabel(mode,en);
  if (!defaults || !["radius","tacacs"].includes(protocol)) return mfaLabel("",en);
  return (en ? "Inherited · " : "继承 · ") + mfaLabel(defaults[protocol] || "enrolled",en);
}

const dot1xMethods = ["peap-mschapv2", "eap-tls", "ttls-pap"];
const accessScenarios = [
  {key:"wired", zh:"有线 802.1X", en:"Wired 802.1X", port:"Ethernet", methods:dot1xMethods},
  {key:"wireless", zh:"无线 802.1X", en:"Wireless 802.1X", port:"Wireless-802.11", methods:dot1xMethods},
  {key:"vpn", zh:"虚拟端口 + PAP（旧条件）", en:"Virtual port + PAP (legacy)", port:"Virtual", methods:["pap"]},
  {key:"mab", zh:"MAC 认证（MAB）", en:"MAC authentication (MAB)", port:"", methods:["mab"]},
];

function scenarioRules(scenario: typeof accessScenarios[number]): StoredRule[] {
  const conditions: StoredRule[] = [{field:"radius_method", values:scenario.methods}];
  if (scenario.port) conditions.unshift({field:"nas_port_type", values:[scenario.port]});
  return conditions;
}

function scenarioLabel(key: string) {
  const scenario = accessScenarios.find(s => s.key === key);
  return scenario ? scenario[getLang() === "en" ? "en" : "zh"] : key;
}

// Two tests can form one scenario only when they occur together in every OR branch.
function foldScenarioConditions(conditions: StoredRule[], expression: LogicNode | null) {
  const branches = conditions.map(() => new Set<number>());
  let nextBranch = 0;
  function visit(node: LogicNode, branch: number) {
    if ("rule" in node) branches[node.rule-1].add(branch);
    else {
      visit(node.left, node.and ? branch : ++nextBranch);
      visit(node.right, node.and ? branch : ++nextBranch);
    }
  }
  if (expression) visit(expression,0);
  else branches.forEach(set => set.add(0));
  const rows = conditions.slice();
  const remove = new Set<number>();
  const sameValues = (a: string[] | undefined,b: string[]) => a?.length === b.length && b.every(v => a.includes(v));
  for (const [i,rule] of conditions.entries()) {
    if (rule.field !== "radius_method" || !branches[i].size) continue;
    for (const scenario of accessScenarios) {
      if (!sameValues(rule.values,scenario.methods)) continue;
      if (scenario.port) {
        const port = conditions.findIndex((r,j) => !remove.has(j) && r.field === "nas_port_type" &&
          sameValues(r.values,[scenario.port]) && branches[i].size === branches[j].size &&
          [...branches[i]].every(branch => branches[j].has(branch)));
        if (port < 0) continue;
        remove.add(port);
      }
      rows[i] = {field:"access_scenario", values:[scenario.key]};
      break;
    }
  }
  let reduced = expression;
  for (const index of [...remove].sort((a,b)=>b-a)) if (reduced) reduced=withoutRule(reduced,index+1);
  return {conditions:rows.filter((_,i)=>!remove.has(i)), expression:reduced};
}

function policyDisplayConditions(match: Record<string,any>) {
  const raw = matchRules(match);
  const parsed = parseLogic(String(match.logic || ""),raw.length);
  return parsed.error ? {conditions:raw, expression:null} : foldScenarioConditions(raw,parsed.node);
}

function policyAuthenticationType(conditions: StoredRule[], expression: LogicNode | null, assigned?: string) {
  const scope = policyProtocols(conditions, expression);
  return scope.tacacs && !scope.radius ? "management" : assigned || "";
}

const policyConditionGroups = [
  { title: "Who · Identity", fields: ["User Group", "Endpoint Group", "AD group", "Username", "RADIUS identity source", "RADIUS authentication method"], action: "Add identity condition" },
  { title: "Where · Device", fields: ["Network Device Group", "Access type", "Access scenario", "Device", "Device IP", "NAS-Port-Type", "SSID", "Registered AP", "Access site"], action: "Add device condition" },
  { title: "Time conditions", fields: ["Time range", "Time window"], action: "Add time condition" },
];

function PolicyModal({
  defaults,
  close,
  save,
  initial,
  priority,
}: {
  close: () => void;
  save: (payload: Record<string, unknown>) => Promise<void>;
  defaults: ProtocolDefaults | null;
  // The stored policy being edited; null creates a new one.
  initial: Record<string, any> | null;
  priority?: number;
}) {
  const dialog = useModalDialog();
  const editing = !!initial;
  const [saving, setSaving] = useState(false);
  const catalog = usePolicyCatalog(API);
  const [name, setName] = useState(editing ? String(initial.name) : "");
  const [enabled, setEnabled] = useState(editing ? initial.enabled !== false : true);
  const [allow, setAllow] = useState(editing ? initial.allow !== false : true);
  const [original] = useState(() => {
    const stored = matchRules(initial?.match ?? {});
    const parsed = parseLogic(String(initial?.match?.logic || ""), stored.length);
    const supported = policyProtocols(stored, parsed.node);
    const preset = editing && !parsed.error && supported.radius !== supported.tacacs ? (supported.radius ? "radius" : "tacacs") : "";
    return {stored, parsed, preset};
  });
  const [protocol, setProtocol] = useState(editing ? original.preset : "radius");
  const [initialDraft] = useState(() => {
    const draft = projectProtocol(original.stored, original.parsed.node, original.preset);
    return original.preset === "radius" ? foldScenarioConditions(draft.conditions,draft.expression) : draft;
  });
  const [rules, setRules] = useState<FormRule[]>(initialDraft.conditions.map(ruleToForm));
  const [customLogic, setLogic] = useState(initialDraft.expression ? logicText(initialDraft.expression) : "");
  const [needsReview, setNeedsReview] = useState(false);
  const changeProtocol = (next: string) => {
    if (editing && !protocol) {
      const projected = projectProtocol(original.stored, original.parsed.node, next);
      const draft = next === "radius" ? {...projected,...foldScenarioConditions(projected.conditions,projected.expression)} : projected;
      const expr = draft.expression ? logicText(draft.expression) : "";
      setRules(draft.conditions.map(ruleToForm));
      setLogic(expr);
      setLogicMode(expr && expr !== defaultLogic(draft.conditions.length) ? "custom" : "all");
      setNeedsReview(draft.impossible || !!original.parsed.error);
    }
    setProtocol(next);
  };
  const anyLogic = rules.map((_, i) => String(i + 1)).join(" or ");
  const [logicMode, setLogicMode] = useState(() => {
    const parsed = parseLogic(customLogic, rules.length).node;
    const expression = parsed ? logicText(parsed) : customLogic;
    if (!expression || expression === defaultLogic(rules.length)) return "all";
    return expression === anyLogic ? "any" : "custom";
  });
  const logic = logicMode === "custom" ? customLogic : logicMode === "any" && rules.length > 1 ? anyLogic : "";
  const [logicHelp, setLogicHelp] = useState(false);
  // Leaving the field writes the expression the canonical way: "1 AND 3"
  // and "1 且 3" become "1 and 3", and a mix of and / or gets the
  // parentheses that show how it reads.
  const tidyLogic = () => {
    if (parsedLogic.node) setLogic(logicText(parsedLogic.node));
  };
  // Typing "(" opens a pair and leaves the caret inside it; a ")" typed
  // before a closing one already there steps over it; Backspace inside an
  // empty pair removes both.
  const onLogicKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.nativeEvent.isComposing) return;
    const el = e.currentTarget;
    const from = el.selectionStart ?? logic.length;
    const to = el.selectionEnd ?? from;
    const place = (caret: number) =>
      requestAnimationFrame(() => el.setSelectionRange(caret, caret));
    if (e.key === "(" || e.key === "（") {
      e.preventDefault();
      setLogic(filterLogic(logic.slice(0, from) + "()" + logic.slice(to)));
      place(from + 1);
    } else if (e.key === ")" && from === to && logic[from] === ")") {
      e.preventDefault();
      place(from + 1);
    } else if (
      e.key === "Backspace" &&
      from === to &&
      logic[from - 1] === "(" &&
      logic[from] === ")"
    ) {
      e.preventDefault();
      setLogic(logic.slice(0, from - 1) + logic.slice(from + 1));
      place(from - 1);
    }
  };
  const parsedLogic = parseLogic(logic, rules.length);
  const scope = { radius: protocol === "radius", tacacs: protocol === "tacacs" };
  const radiusOnlyField = (attr: string) => ["Endpoint Group", "Access type", "Access scenario", "RADIUS identity source", "RADIUS authentication method", "NAS-Port-Type", "SSID","Registered AP","Access site"].includes(attr);
  const incompatible = rules.some(r => radiusOnlyField(r.attr)) && !scope.radius;
  // Why the form refused to save; any edit clears it.
  const [formError, setFormError] = useState("");
  useEffect(() => setFormError(""), [rules, logic, protocol, needsReview]);
  const editRule = (i: number, patch: Partial<FormRule>) =>
    setRules((v) => v.map((r, x) => (x === i ? { ...r, ...patch } : r)));
  const addRule = (attr: string) => {
    setRules((v) => [...v, { attr, values: [] }]);
    // A written logic does not cover the new rule yet: join it with "and"
    // (for the default logic that is just the next number).
    if (logicMode === "custom" && parsedLogic.node)
      setLogic(logicText({ and: true, left: parsedLogic.node, right: { rule: rules.length + 1 } }));
  };
  const removeRule = (i: number) => {
    const next = rules.filter((_, x) => x !== i);
    setRules(next);
    // Keep the numbers in the logic pointing at the same rules.
    if (logicMode === "custom" && parsedLogic.node) {
      const kept = withoutRule(parsedLogic.node, i + 1);
      setLogic(kept ? logicText(kept) : defaultLogic(next.length));
    } else if (parsedLogic.error) {
      setLogic(defaultLogic(next.length));
    }
  };
  const outputs: Record<string, any> = editing ? (initial.outputs ?? {}) : {};
  const [assignedAccess,setAssignedAccess]=useState(String(outputs.access_type || ""));
  const [mfa,setMFA]=useState(String(outputs.mfa||""));
  const [tacacsProfile, setTacacsProfile] = useState(String(outputs.tacacs_profile ?? ""));
  const [commandSet, setCommandSet] = useState(String(outputs.command_set ?? ""));
  const [maxWirelessDevices,setMaxWirelessDevices]=useState(String(outputs.max_wireless_devices || ""));
  const [radiusProfile, setRadiusProfile] = useState(String(outputs.radius_profile ?? ""));
  const [radiusProfiles, setRadiusProfiles] = useState<RadiusProfile[] | null>(null);
  const [radiusLoadFailed, setRadiusLoadFailed] = useState(false);
  const [radiusRevision, setRadiusRevision] = useState(0);
  const [replaceRadius, setReplaceRadius] = useState(false);
  const inlineRadius = outputs.radius && Object.keys(outputs.radius).length ? outputs.radius : undefined;
  const changingProfile = radiusProfile !== (outputs.radius_profile || "");
  const replacingRadius = scope.radius && allow && !!inlineRadius && changingProfile;
  const policyValidation = useFieldValidation(() => ({
    "policy-name": !name.trim() && (getLang()==="en" ? "Enter an access rule name." : "请输入访问规则名称。"),
    "policy-protocol": (!protocol || needsReview) && t("Choose one protocol and review the conditions."),
    ...Object.fromEntries(rules.map((rule, index) => {
      const issue = rule.fixed ? "" : !(rule.attr === "AD group" ? rule.adGroups?.length : rule.values.length)
        ? t("Rule {n} has no value yet. Fill it in or remove it.").replace("{n}", String(index+1))
        : rule.attr === "Device IP" && rule.values.some(value => !validAddressRange(value))
          ? t("Enter a valid IPv4/IPv6 address or CIDR network.")
          : rule.attr === "SSID" && rule.values.some(value => byteLength(value) > 32 || /\p{Cc}/u.test(value))
            ? t("SSID must contain 1–32 bytes of text.") : "";
      return [`condition-${index}`, issue];
    })),
    "policy-logic": !!parsedLogic.error && t("The rule logic does not read: {why}").replace("{why}", parsedLogic.error || ""),
    "wireless-limit": scope.radius && allow &&
      (!integerInRange(Number(maxWirelessDevices), 0, 1024) || !!dialog.current?.querySelector<HTMLInputElement>("#wireless-limit")?.validity.badInput) &&
      (getLang()==="en" ? "Enter a whole number from 0 to 1024. Use 0 for unlimited." : "请输入 0 至 1024 的整数，0 表示不限。"),
    "rule-radius-profile": scope.radius && allow && !!radiusProfile &&
      !radiusProfiles?.some(profile => profile.name === radiusProfile) &&
      (getLang()==="en" ? "Refresh the list and select an available profile." : "请刷新列表，选择可用的接入权限档案。"),
    "replace-radius-attrs": replacingRadius && !replaceRadius &&
      (getLang()==="en" ? "Review the change to the legacy attributes." : "请核对并确认旧版下发属性的变更。"),
  }));
  const legacyScope = editing && !initial?.match?.tacacs_platform;
  const [platform, setPlatform] = useState<string>(initial?.match?.tacacs_platform || (legacyScope ? "legacy" : ""));
  const [selectedDevices,setSelectedDevices]=useState<string[]>(initial?.match?.tacacs_devices ?? []);
  const [specific,setSpecific]=useState(!!initial?.match?.tacacs_devices?.length);
  const [platformCounts,setPlatformCounts]=useState<Record<string,number>>({});
  const [grantError,setGrantError]=useState("");
  const [grantRevision,setGrantRevision]=useState(0);
  const [grantReady,setGrantReady]=useState(false);
  const [tacacsProfiles, setTacacsProfiles] = useState<ShellProfile[]>([]);
  const [commandSets, setCommandSets] = useState<CommandChoice[]>([]);
  const [sessionLevel,setSessionLevel]=useState(outputs.priv_lvl == null ? "" : String(outputs.priv_lvl));
  const [replaceLegacyGrant, setReplaceLegacyGrant] = useState(false);
  const legacyGrant = outputs.priv_lvl != null || !!outputs.cmd_allow?.length || !!outputs.cmd_deny?.length;
  const inlineFortiArg = (outputs.args as string[] | undefined)?.find(arg => arg.startsWith("admin_prof="));
  const [customForti,setCustomForti] = useState<string|null>(
    !outputs.tacacs_profile && inlineFortiArg ? inlineFortiArg.slice(11) : null
  );
  const [fortiScopeArgs,setFortiScopeArgs] = useState<string[]>((outputs.args || []).filter((arg:string)=>/^(memberof|vdom)=/.test(arg)));
  const [chosenSource,setChosenSource] = useState<"builtin"|"custom"|null>(null);
  const draft=useFormDraft("policy",initial?.name ?? null,{
    name, enabled, allow, protocol, rules, customLogic, needsReview, logicMode, mfa, assignedAccess, tacacsProfile, commandSet, maxWirelessDevices, radiusProfile, platform, selectedDevices, specific, sessionLevel, replaceLegacyGrant, customForti, fortiScopeArgs, chosenSource
  },true,v=>{
    setName(v.name);
    setEnabled(v.enabled);
    setAllow(v.allow);
    setProtocol(v.protocol);
    setRules(v.rules);
    setLogic(v.customLogic);
    setNeedsReview(v.needsReview);
    setLogicMode(v.logicMode);
    setMFA(v.mfa);
    setAssignedAccess(v.assignedAccess ?? "");
    setTacacsProfile(v.tacacsProfile);
    setCommandSet(v.commandSet);
    setMaxWirelessDevices(v.maxWirelessDevices);
    setRadiusProfile(v.radiusProfile);
    setReplaceRadius(false);
    setPlatform(v.platform);
    setSelectedDevices(v.selectedDevices);
    setSpecific(v.specific);
    setSessionLevel(v.sessionLevel);
    setReplaceLegacyGrant(v.replaceLegacyGrant);
    setCustomForti(v.customForti);
    setFortiScopeArgs(v.fortiScopeArgs);
    setChosenSource(v.chosenSource);
  },JSON.stringify(initial));
  const requestClose=()=>draft.requestClose(close);
  const activeProfile=tacacsProfiles.find(pr=>pr.name===tacacsProfile);
  const shellSource=chosenSource ?? (activeProfile ? (activeProfile.builtin ? "builtin" : "custom") :
    !editing && platform==="fortinet" && customForti===null ? "builtin" : "custom");
  const fortiProfile = customForti?.trim() || tacacsProfiles.find(p => p.name === tacacsProfile)?.args?.find(a=>a.startsWith("admin_prof="))?.slice(11);
  useEffect(() => {
    let active = true;
    setGrantError("");setGrantReady(false);
    Promise.all([API.get("/v1/tacacs-profiles?authorization=1"),API.get("/v1/command-sets")]).then(([grants,sets])=>{
      if (!active) return;
      setTacacsProfiles(grants.tacacs_profiles ?? []);
      setPlatformCounts(grants.device_platforms ?? {});
      setCommandSets(sets.command_sets ?? []);setGrantReady(true);
    }).catch(e=>{if(active) setGrantError(String(e.message || e));});
    return () => {active=false;};
  }, [grantRevision]);
  useEffect(() => {
    let active = true;
    setRadiusLoadFailed(false);
    setRadiusProfiles(null);
    API.get("/v1/radius-profiles")
      .then(d => { if (active) setRadiusProfiles(d.radius_profiles ?? []); })
      .catch(() => { if (active) setRadiusLoadFailed(true); });
    return () => {active=false;};
  }, [radiusRevision]);
  const submit = async () => {
    if (saving || draft.blocked) return;
    setFormError("");
    if (!dialog.current || !policyValidation.check(dialog.current)) return;
    const en = getLang()==="en";
    if (scope.tacacs) {
      if (!platform) {setFormError(en?"Select a device platform.":"请选择设备平台。");return;}
      if (!grantReady) {setFormError(en?"Load the authorization options before saving.":"请先载入设备授权选项。");return;}
      if (specific && (!selectedDevices.length || !selectedDevices.every(name=>catalog?.devices.some(d=>d.name===name && (["legacy","any"].includes(platform) || devicePlatform(d.vendor)===platform))))) {
        setFormError(en?"Select devices within this platform.":"请在当前平台内选择适用设备。");return;
      }
      if (allow && shellSource==="builtin" && !tacacsProfile) {
        setFormError(en ? "Choose built-in TACACS+ login permissions." : "请选择内置的 TACACS+ 登录权限。");return;
      }
      if (allow && customForti !== null && (!customForti.trim() || new TextEncoder().encode("admin_prof="+customForti.trim()).length > 255 || /[\r\n\x00]/.test(customForti))) {
        setFormError(en ? "Enter a valid FortiGate profile name." : "请填写有效的 FortiGate 设备档案名称。");return;
      }
      if (platform!=="legacy" && allow) {
        const profile=tacacsProfiles.find(pr=>pr.name===tacacsProfile);
        const cmd=commandSets.find(cs=>cs.name===commandSet);
        if ((tacacsProfile && (!profile || !fitsPlatform(platform,profile.platform))) || (platform==="fortinet" && !fortiProfile)) {
          setFormError(en?"Choose login permissions for this platform.":"请选择与当前平台匹配的登录权限。");return;
        }
        if (commandSet && (!cmd || !fitsPlatform(platform,devicePlatform(cmd.platform)))) {
          setFormError(en?"Choose a command rule group for this platform.":"请选择与当前平台匹配的命令规则。");return;
        }
      }
    }
    if (incompatible) { setFormError(t("Replace or remove the RADIUS-only conditions before saving.")); return; }
    if (scope.tacacs && allow && fortiProfile && legacyGrant && !replaceLegacyGrant) { setFormError(getLang()==="en" ? "Review the existing privilege and command rules." : "请确认是否用 FortiGate 管理档案替换原有级别与命令限制。"); return; }
    if (scope.tacacs && allow && fortiProfile && commandSet) { setFormError(getLang()==="en" ? "Clear the command rule group to use a FortiGate access profile." : "使用 FortiGate 管理档案前，请将命令规则设为「无」。"); return; }
    if (rules.some(r => r.attr === "Access scenario" && !accessScenarios.some(s => s.key === r.values[0]))) {
      setFormError(t("Select a scenario")); return;
    }
    const stored: StoredRule[] = [];
    const expandedNumbers = rules.map(r => {
      const first = stored.length + 2; // The protocol occupies rule 1 in the node's expression.
      if (r.attr === "Access scenario") {
        const scenario = accessScenarios.find(s => s.key === r.values[0])!;
        const conditions = scenarioRules(scenario);
        stored.push(...conditions);
        return conditions.length === 1 ? String(first) : "(" + first + " and " + (first+1) + ")";
      }
      stored.push(toStoredCondition(r));
      return String(first);
    });
    function toStoredCondition(r: FormRule): StoredRule {
      if (r.fixed) return r.fixed;
      if (r.attr === "AD group") return {field:"ad_groups", ad_groups:r.adGroups};
      const f = CONDITION_FIELDS[r.attr];
      return { field: f.key, values: r.values };
    }
    const match: Record<string, unknown> = { protocol };
    if (scope.tacacs && platform !== "legacy") match.tacacs_platform=platform;
    if (scope.tacacs && specific) match.tacacs_devices=selectedDevices;
    const allRequired = !parsedLogic.node || logicText(parsedLogic.node) === defaultLogic(rules.length);
    const plain = allRequired && stored.every((r, i) => PLAIN_FIELDS.includes(r.field) &&
      stored.findIndex(other => other.field === r.field) === i &&
      (CONDITION_FIELDS[fieldAttr(r.field)].many || r.values?.length === 1));
    if (plain) {
      for (const r of stored) match[r.field] = CONDITION_FIELDS[fieldAttr(r.field)].many ? r.values : r.values?.[0];
    } else if (stored.length) match.rules = stored;
    // The engine counts the scalar protocol as rule 1. Guard the entire
    // expression so an OR between ordinary conditions cannot bypass it.
    if (parsedLogic.node && !allRequired) {
      const numbered = logicText(parsedLogic.node).replace(/\d+/g, n => expandedNumbers[Number(n)-1]);
      match.logic = "1 and (" + numbered + ")";
    }
    const nextOutputs = { ...outputs };
    if (scope.radius && assignedAccess) nextOutputs.access_type=assignedAccess;
    else delete nextOutputs.access_type;
    if (allow && mfa) nextOutputs.mfa=mfa; else delete nextOutputs.mfa;
    if (scope.tacacs && !tacacsProfile && ["cisco","cisco-asa","huawei"].includes(platform)) {
      if (sessionLevel==="") delete nextOutputs.priv_lvl;
      else nextOutputs.priv_lvl=Number(sessionLevel);
    }
    if (scope.tacacs && fortiProfile && replaceLegacyGrant) {delete nextOutputs.priv_lvl; delete nextOutputs.cmd_allow; delete nextOutputs.cmd_deny;}
    if (scope.tacacs && (customForti !== null || inlineFortiArg)) {
      const args = ((outputs.args || []) as string[]).filter(arg =>
        !/^(admin_prof|memberof|vdom)=/.test(arg));
      if (customForti?.trim()) args.push("admin_prof="+customForti.trim(), ...fortiScopeArgs);
      if (args.length) nextOutputs.args = args; else delete nextOutputs.args;
    }
    if (scope.tacacs && tacacsProfile) nextOutputs.tacacs_profile = tacacsProfile;
    else delete nextOutputs.tacacs_profile;
    if (scope.tacacs && commandSet) nextOutputs.command_set = commandSet;
    else delete nextOutputs.command_set;
    if(allow && scope.radius && maxWirelessDevices && Number(maxWirelessDevices)!==0) {
      nextOutputs.max_wireless_devices=Number(maxWirelessDevices);
    } else delete nextOutputs.max_wireless_devices;
    if (!scope.radius || (allow && !radiusProfile)) delete nextOutputs.radius_profile;
    else if (allow) nextOutputs.radius_profile = radiusProfile;
    // Changing a profile replaces the entire RADIUS grant. Never expose
    // dormant attributes on detach or retain them as a second grant.
    if (!scope.radius || (allow && changingProfile)) delete nextOutputs.radius;
    if (!scope.tacacs) for (const k of ["priv_lvl","cmd_allow","cmd_deny","args"]) delete nextOutputs[k];
    setSaving(true);
    try {
      await save({
      ...(initial ?? {}),
      name: editing ? name : name.trim(),
      priority: editing ? initial.priority : (priority ?? 10),
      enabled,
      allow,
      match,
      outputs: nextOutputs,
      });
      draft.forget();
    } catch (error) {
      setFormError(said(error));
    } finally {
      setSaving(false);
    }
  };
  return (
      <dialog ref={dialog} aria-labelledby="PolicyModal-title" onCancel={e => { e.preventDefault(); if (!saving) requestClose(); }} className="modal resource-dialog policy-modal">
        <div className="modal-header">
          <div>
            <h2 id="PolicyModal-title">{editing ? t("Edit access rule") : t("Create access rule")}</h2>
            <p>{editing ? name : (getLang()==="en" ? "Choose which requests match, then set the access decision." : "先选择匹配范围，再设置访问权限。")}</p>
          </div>
          <button className="icon-button" aria-label={t("Close")} disabled={saving} onClick={requestClose}>
            <Icon name="close" />
          </button>
        </div>
        <DraftNotice state={draft.controls} english={getLang()==="en"} close={close}/>
        <div className="modal-body">
        <fieldset className="draft-fields" disabled={saving || draft.blocked}>
          <div className="field-grid">
            <label>
              <span>
                {t("Access rule name")} <b>*</b>
              </span>
              <input
                {...policyValidation.field("policy-name")} aria-required="true"
                value={name}
                onChange={(e) => setName(e.target.value)}
                readOnly={editing}
                placeholder="—"
              />
              {policyValidation.error("policy-name")}
              {editing && <small>{t("Name cannot be renamed; create a new set to copy.")}</small>}
            </label>
            <label>
              <span>{t("Status")}</span>
              <button
                className={`switch ${enabled ? "on" : ""}`}
                role="switch" aria-checked={enabled} aria-label={t("Status")}
                onClick={() => setEnabled(!enabled)}
              >
                <i />
              </button>
              <small>{enabled ? t("Enabled") : t("Disabled")}</small>
            </label>
          </div>
          <div className="policy-access-row">
          <fieldset className="policy-protocol"><legend>{t("Authentication Protocol")} *</legend>
            {["radius","tacacs"].map(v => <label key={v}><input {...policyValidation.field("policy-protocol")} type="radio" value={v}
              checked={protocol === v} onChange={() => changeProtocol(v)} />{v === "radius" ? "RADIUS" : "TACACS+"}</label>)}
          </fieldset>
          <PolicyAccessType protocol={protocol} value={assignedAccess} onChange={setAssignedAccess} english={getLang()==="en"}/>
          </div>
          {policyValidation.error("policy-protocol")}
          {editing && !original.preset && <p className="section-help">{t("Original match")}: {matchSummary(initial?.match ?? {})}</p>}
          {needsReview && <label className="form-choice"><input type="checkbox" onChange={() => setNeedsReview(false)} />{t("Use these revised conditions for the selected protocol")}</label>}
          <fieldset className="policy-condition-fields" disabled={!protocol}>
          {catalog?.failed.length ? <p role="alert">{t("Some choices could not be loaded")} · {catalog.failed.join(", ")}</p> : null}
          {policyConditionGroups.map(group => (
            <section className="policy-dimension" key={group.title}>
              <h3>{t(group.title)}</h3>
              {group.title === "Who · Identity" && <p>{scope.radius
                ? (getLang() === "en" ? "User groups match accounts. Endpoint groups match registered MAB devices or temporary Portal grants."
                  : "用户组匹配账号。终端组匹配 MAC 认证（MAB）登记的终端或门户临时授权的终端。")
                : t("Each site uses its authentication source order. Add an actual source condition only to restrict which sources qualify.")}</p>}
              {group.title === "Where · Device" && <p>{scope.radius ? (getLang()==="en" ? "Match by device, IP, or attributes detected before the policy runs." : "按设备、IP 或上报属性匹配。“识别到的接入类型”只使用策略匹配前的识别结果。") : t("Match devices by name, device group or IP range.")}</p>}
              {rules.map((c, i) => (group.fields.includes(c.attr) || (c.fixed && group.title === "Time conditions" && !policyConditionGroups.some(g => g.fields.includes(c.attr)))) && (
              <div className="condition-row" key={i}>
                <span className="rule-no">{i + 1}</span>
                {c.fixed ? (
                  <>
                    <span className="fixed-rule">{t(c.attr)}</span>
                    <span className="fixed-rule">{t("EQUALS")}</span>
                    <span className="fixed-rule">{ruleText(c)}</span>
                    <span />
                  </>
                ) : (
                  <>
                    <select {...policyValidation.field(`condition-${i}`)} aria-label={t("Condition")} value={c.attr} onChange={(e) => editRule(i, { attr: e.target.value, values: [], adGroups: [] })}>
                      {group.fields.filter(attr => attr !== "Time window" && (!radiusOnlyField(attr) || scope.radius || attr === c.attr)).map(attr =>
                        <option key={attr} value={attr} disabled={radiusOnlyField(attr) && !scope.radius}>{t(attr === "RADIUS identity source" ? "Actual authentication source" : attr === "Access type" ? "Detected access type" : attr)}{attr === "Device IP" ? " (CIDR)" : ""}</option>
                      )}
                    </select>
                    <span className="condition-operator">{t(CONDITION_FIELDS[c.attr].many ? "Any of" : "Equals")}</span>
                    {!scope.radius && radiusOnlyField(c.attr) ? <span role="alert">{ruleText(c)} · {t("RADIUS only. Replace or remove this condition.")}</span> : c.attr === "Access scenario" ?
                      <select aria-label={t("Access scenario")} value={c.values[0] || ""} onChange={e=>editRule(i,{values:e.target.value ? [e.target.value] : []})}>
                        <option value="">{t("Select a scenario")}</option>
                        {accessScenarios.filter(s=>s.key!=="vpn" || c.values[0]==="vpn").map(s=><option key={s.key} value={s.key}>{scenarioLabel(s.key)}</option>)}
                      </select> : c.attr === "AD group" ? <div className="policy-ad-picker">
                      {!catalog ? t("Loading…") : !catalog.adSources.length && !c.adGroups?.length ? (getLang()==="en" ? "No AD source configured" : "尚未配置 AD 身份源") :
                        <ADSourceGroups api={API} english={getLang()==="en"} sources={catalog.adSources} links={c.adGroups ?? []}
                          onAdd={link => editRule(i,{adGroups:[...(c.adGroups ?? []),link]})}
                          onRemove={link => editRule(i,{adGroups:c.adGroups?.filter(g => g.source!==link.source || g.dn!==link.dn)})} />}
                    </div> : <PolicyConditionPicker key={i + c.attr} api={API} catalog={catalog} field={CONDITION_FIELDS[c.attr].key}
                      label={t(c.attr)} values={c.values} onChange={values => editRule(i, { values })} english={getLang() === "en"} />}
                    <button
                      className="icon-button"
                      title={t("Remove condition")}
                      onClick={() => removeRule(i)}
                    >
                      <Icon name="close" size={15} />
                    </button>
                    {policyValidation.error(`condition-${i}`)}
                  </>
                )}
              </div>
            ))}
              <button className="add-condition" onClick={() => addRule(group.fields[0])}>
                <Icon name="plus" size={15} /> {t(group.action)}
              </button>
            </section>
          ))}
          <div className="condition-group">
            <div className="rule-logic">
              <label>
                <span>
                  {t("Rule logic")}
                  {logicMode === "custom" && <i
                    className="help-hint"
                    role="button"
                    tabIndex={0}
                    aria-label={t("How to write the rule logic")}
                    title={t("How to write the rule logic")}
                    onClick={() => setLogicHelp((o) => !o)}
                    onKeyDown={(e) =>
                      (e.key === "Enter" || e.key === " ") && setLogicHelp((o) => !o)
                    }
                  >
                    ?
                  </i>}
                </span>
                <select aria-label={t("Rule logic")} value={logicMode} onChange={e => {
                  if (e.target.value === "custom") setLogic(logic || defaultLogic(rules.length));
                  setLogicMode(e.target.value);
                }}>
                  <option value="all">{t("Match all conditions")}</option>
                  <option value="any">{t("Match any condition")}</option>
                  <option value="custom">{t("Custom expression")}</option>
                </select>
              </label>
              {logicMode === "custom" && <label>
                <span>{t("Custom expression")}</span>
                <input
                  {...policyValidation.field("policy-logic")}
                  className={parsedLogic.error ? "invalid" : undefined}
                  value={logic}
                  onChange={(e) => setLogic(filterLogic(e.target.value))}
                  onKeyDown={onLogicKey}
                  onBlur={tidyLogic}
                  placeholder={defaultLogic(rules.length)}
                  spellCheck={false}
                  autoComplete="off"
                />
                {policyValidation.error("policy-logic")}
              </label>}
              {logicMode === "custom" && logicHelp && (
                <div className="logic-help">
                  <p>
                    {t(
                      "Write rule numbers joined by and or or, with parentheses to group them; and binds tighter than or. Left empty, every rule has to hold.",
                    )}
                  </p>
                  {logicExamples(rules.length).length === 0 ? (
                    <p>{t("Add at least two rules to combine them.")}</p>
                  ) : (
                    <ul>
                      {logicExamples(rules.length).map((x) => (
                        <li key={x.expr}>
                          <button className="link-button" onClick={() => setLogic(x.expr)}>
                            {x.label}
                          </button>
                          <code>{x.expr}</code>
                        </li>
                      ))}
                    </ul>
                  )}
                  {rules.length >= 3 && (
                    <p>
                      {t("Parentheses come in pairs and can nest. and binds tighter than or, so")}
                      <code>1 or 2 and 3</code>
                      {t("reads as")}
                      <code>1 or (2 and 3)</code>
                      {t("; to OR first and AND after, write")}
                      <code>(1 or 2) and 3</code>.
                    </p>
                  )}
                </div>
              )}
              {parsedLogic.error ? (
                <p className="condition-error">
                  {t("The rule logic does not read: {why}").replace("{why}", parsedLogic.error)}
                </p>
              ) : (
                <p className="condition-reads">
                  {t("Reads as")}: <strong>{logicReads(parsedLogic.node, rules)}</strong>
                </p>
              )}
            </div>

          </div>
          </fieldset>
          {/* The result block mirrors the condition block: one row per
              applied item, so form and detail view read the same way. */}
          <div className="builder-header">
            <div>
              <h3>{t("What · Authorization")}</h3>
            </div>
          </div>
          <div className="condition-group policy-grants">
            <div className="result-row">
              <label className="result-label" htmlFor="rule-verdict">{t("Access verdict")}</label>
              <select id="rule-verdict" value={allow?"allow":"deny"} onChange={e=>setAllow(e.target.value==="allow")}>
                <option value="allow">{t("Permit Access")}</option><option value="deny">{t("Deny Access")}</option>
              </select>
            </div>
            {allow && protocol && <div className="result-row">
              <label className="result-label" htmlFor="rule-mfa">{getLang()==="en"?"Two-factor authentication (2FA)":"二次认证（2FA）"}</label>
              <select id="rule-mfa" value={mfa} onChange={e=>setMFA(e.target.value)}>
                <option value="">{formatPolicyMFA("",defaults,protocol,getLang()==="en")}</option>
                {mfaModes.map(([v])=><option key={v} value={v}>{mfaLabel(v,getLang()==="en")}</option>)}
              </select>
              {!mfa && !defaults && <small className="result-mfa-note">{getLang()==="en"?"Protocol default unavailable":"暂时无法读取协议默认值"}</small>}
              {rules.some(r=>(r.attr==="Access scenario" && ["wired","wireless","mab"].includes(r.values[0])) || (r.attr==="RADIUS authentication method" && r.values.includes("mab"))) &&
                (mfa || (defaults && (defaults[protocol] || "enrolled"))) && (mfa || defaults?.[protocol])!=="off" &&
                <small className="result-mfa-note">{getLang()==="en"?"802.1X and MAB cannot prompt for a code. Access is denied when a code is required.":"802.1X 和 MAB 无法交互输入动态码。需要验证动态码的请求会被拒绝。"}</small>}
            </div>}
            {scope.tacacs && <DeviceAuthorization english={getLang()==="en"} vendors={VENDORS} platforms={platformCounts} platform={platform}
              setPlatform={value=>{
                setPlatform(value);setChosenSource(null);
                if (value !== "fortinet" && value !== "legacy") setCustomForti(null);
                if (value !== "legacy") {
                  const profile = tacacsProfiles.find(pr=>pr.name===tacacsProfile);
                  const command = commandSets.find(cs=>cs.name===commandSet);
                  if (profile && !fitsPlatform(value,profile.platform)) setTacacsProfile("");
                  if (command && !fitsPlatform(value,devicePlatform(command.platform))) setCommandSet("");
                  if (catalog && value!=="any") setSelectedDevices(names=>names.filter(name=>catalog.devices.some(d=>d.name===name && devicePlatform(d.vendor)===value)));
                }
                setFormError("");
              }} devices={catalog?.devices ?? []} selected={selectedDevices} setSelected={setSelectedDevices}
              specific={specific} setSpecific={setSpecific} profiles={tacacsProfiles} profile={tacacsProfile}
              source={shellSource} setSource={source=>{
                setChosenSource(source);setTacacsProfile("");setReplaceLegacyGrant(false);setFormError("");
                const forti = platform==="fortinet" || (platform==="legacy" && activeProfile?.platform==="fortinet");
                setCustomForti(source==="custom" && forti ? "" : null);
                setFortiScopeArgs(source==="custom" && forti ? (activeProfile?.args ?? []).filter(arg=>/^(memberof|vdom)=/.test(arg)) : []);
              }}
              customForti={customForti} fortiScopeArgs={fortiScopeArgs} setCustomForti={value=>{
                if (value !== null && customForti === null) {
                  const previous = tacacsProfiles.find(pr=>pr.name===tacacsProfile);
                  setFortiScopeArgs((previous?.args ?? []).filter(arg=>/^(memberof|vdom)=/.test(arg)));
                }
                setCustomForti(value);setTacacsProfile("");setReplaceLegacyGrant(false);setFormError("");
              }}
              setProfile={value=>{setCustomForti(null);setTacacsProfile(value);setReplaceLegacyGrant(false);}} commands={commandSets} command={commandSet} setCommand={setCommandSet}
              level={sessionLevel} setLevel={setSessionLevel} allow={allow} legacy={legacyScope} hasInline={legacyGrant && !replaceLegacyGrant} error={grantError} retry={()=>setGrantRevision(n=>n+1)} />}
            {scope.radius && allow && <RadiusRuleGrant profile={radiusProfile} profiles={radiusProfiles}
              loadFailed={radiusLoadFailed} retry={() => setRadiusRevision(n => n+1)}
              onProfile={value => {setRadiusProfile(value); setReplaceRadius(false);}}
              legacy={!outputs.radius_profile ? inlineRadius : undefined}
              replacing={replacingRadius} confirmed={replaceRadius} onConfirm={setReplaceRadius} validation={policyValidation}/>}
            {scope.radius && allow && <div className="result-row">
              <label className="result-label" htmlFor="wireless-limit">{getLang()==="en"?"Devices per account":"每账号同时在线终端数"}</label>
              <input {...policyValidation.field("wireless-limit")} id="wireless-limit" type="number" min="0" max="1024" value={maxWirelessDevices} placeholder={getLang()==="en"?"Unlimited":"不限"} onChange={e=>setMaxWirelessDevices(e.target.value)}/>
              {policyValidation.error("wireless-limit")}
              <small>{getLang()==="en" ? "Counts wireless devices across sites. Requires a connection to management." : "跨站点统计无线终端数。启用限制后，认证节点需能连接管理端。"}</small>
            </div>}
            <div className="result-hints">
              {!allow && scope.radius && <small>{getLang()==="en" ? "Denied requests receive no network permissions." : "拒绝接入时，不下发网络权限。"}</small>}
              {scope.tacacs && allow && fortiProfile && legacyGrant && <label className="form-choice"><input type="checkbox" checked={replaceLegacyGrant} onChange={e => setReplaceLegacyGrant(e.target.checked)} />{getLang()==="en" ? "Replace the existing privilege level and inline command rules with the FortiGate access profile." : "用 FortiGate 管理档案替换原有数值级别和内联命令限制。"}</label>}


              {Boolean(!scope.radius && (radiusProfile || outputs.radius) || !scope.tacacs && (tacacsProfile || commandSet || outputs.priv_lvl != null || outputs.args?.length || outputs.cmd_allow?.length || outputs.cmd_deny?.length)) && <small>{t("Saving removes results for the excluded protocol.")}</small>}
            </div>
          </div>
        </fieldset>
        </div>
        {formError && (
          <div role="alert" className="warning-banner" style={{ margin: "0 0 14px" }}>
            <Icon name="warning" size={17} />
            <p>{formError}</p>
          </div>
        )}
        <div className="modal-footer">
          <span>{t("New settings apply after node synchronization.")}</span>
          <div>
            <button className="button secondary" disabled={saving} onClick={requestClose}>
              {t("Cancel")}
            </button>
            <button className="button primary" disabled={saving || draft.blocked} onClick={submit}>
              {editing ? t("Save changes") : t("Create access rule")}
            </button>
          </div>
        </div>
      </dialog>
  );
}

// ─── Protocol logs ───
// ─── Log pages: RADIUS and TACACS+ authentication, TACACS+ authorization
// and accounting. Labels avoid protocol jargon — the wire name of an
// authentication method lives in a hint — and every filter runs on the
// server, so a search covers the whole log, not just the newest rows.

type LogKind = "all-auth" | "radius-auth" | "tacacs-auth" | "tacacs-authz" | "tacacs-acct";
type LogEvent = Record<string, unknown>;

const LOG_PAGES: Record<LogKind, { title: string; description: string; note?: string }> = {
  "all-auth": {title:"Authentication log",description:"Application sign-in and network authentication outcomes."},
  "radius-auth": {
    title: "RADIUS Authentication Log",
    description: "Every RADIUS network-access attempt and its outcome.",
  },
  "tacacs-auth": {
    title: "TACACS+ Authentication Log",
    description: "Every device login attempt and its outcome.",
    note:
      "“Password” means the device hands the password the user typed to Halocta Auth for checking. " +
      "IOS, Huawei and NX-OS report it under different protocol names (ASCII or PAP); the meaning is the same.",
  },
  "tacacs-authz": {
    title: "TACACS+ Authorization Log",
    description:
      "What each login was allowed to do, and every command the device asked about before running it.",
  },
  "tacacs-acct": {
    title: "TACACS+ Accounting Log",
    description: "Session start and end on each device, and the commands devices reported.",
  },
};

// Authentication methods as an operator reads them: every password method
// says 密码; the hint names the protocol and what it means.
const AUTH_METHODS: Record<string, { label: string; hint: string }> = {
  ascii: {
    label: "Password",
    hint: "Password check (TACACS+ ASCII): the device prompts for the password and passes what the user typed to Halocta Auth. IOS and Huawei logins are reported this way.",
  },
  pap: {
    label: "Password",
    hint: "Password check (PAP): the device sends the password together with the request. NX-OS logins and RADIUS PAP access are reported this way.",
  },
  mschapv2: {
    label: "MS-CHAPv2",
    hint: "Challenge-response: the password itself never travels over the network.",
  },
  mab: {
    label: "MAC Authentication (MAB)",
    hint: "The device is identified by its MAC address instead of a password: printers, cameras, IP phones.",
  },
  enable: {
    label: "Enable mode",
    hint: "Password check when a user runs enable to enter privileged mode.",
  },
  author: {
    label: "Session authorization",
    hint: "An older version recorded session authorization here; it is now written to the TACACS+ Authorization Log.",
  },
};

const methodLabels: Record<string,string> = {...radiusPolicyMethods, chap:"CHAP", mschapv1:"MS-CHAPv1", mab:"MAC Authentication (MAB)", portal:"Portal", "portal-password":"Portal password","portal-sponsor":"Staff approval","portal-email":"Email code","portal-teams":"Teams","portal-wecom":"WeCom"};
function AuthMethod({ method }: { method: unknown }) {
  const known = AUTH_METHODS[String(method ?? "").toLowerCase()];
  if (!known) return <>{t(methodLabels[String(method)] || cell(method))}</>;
  return (
    <span className="with-hint" title={t(known.hint)}>
      {t(known.label)}
      <Icon name="help" size={13} />
    </span>
  );
}

// authOutcome explains an outcome in plain words. Success rows stay empty
// unless there is something worth knowing (how the password was checked,
// which policy matched).
function authOutcome(e: LogEvent): string {
  if(e.protocol==="sso")return t(e.result==="success"?(e.method==="saml"?"Assertion issued":"Tokens issued"):"Application access denied");
  const reason = String(e.reason ?? "");
  if (e.method === "author") {
    // Legacy row: the session grant of an older server version.
    return reason ? `${t("Matched policy")}: ${reason}` : "";
  }
  switch (e.result) {
    case "success": {
      // Which identity source let the user in — and so whether a site's
      // chain switched to a backup source.
      const source = String(e.source || (e.protocol === "radius" && e.method === "mab" ? t("Endpoint inventory") : ""));
      if (reason === "mfa") return t("MFA verified");
      if (reason === "profile secret") return t("Enable password from the TACACS+ profile");
      if (reason === "user password") return t("Checked against the user's own password");
      if (source) {
        const origin = `${t("Identity source")}: ${source === "local" ? t("Local users") : source}`;
        return e.protocol === "radius" && reason && source !== reason ? reason + " · " + origin : origin;
      }
      return reason ? `${t("Matched policy")}: ${reason}` : "";
    }
    case "invalid":
      if (e.protocol === "radius" && e.method === "mab") return getLang() === "en" ? "Endpoint unregistered or disabled" : "终端未登记或已停用";
      return t("Wrong password");
    case "locked":
      return t("Account locked");
    case "mfa_fail":
      return t("MFA failed");
    case "error":
      // Not the user's failure: no identity source could be asked, so
      // nothing was checked. It does not count towards a lockout.
      if (reason === "no identity source could be asked")
        return t("Could not be checked: no identity source could be asked");
      if (reason === "AD directory unavailable") return t("AD directory lookup unavailable");
      if (reason.startsWith("AD join point unavailable: ")) return t("AD domain verification unavailable (winbind)");
      if (reason === "AD directory lookup unavailable" || reason === "AD domain verification unavailable (winbind)")
        return t(reason);
      return t("Server error");
    default: {
      if (reason === "MFA enrollment required") return getLang()==="en" ? "Authenticator enrollment required" : "策略要求双因素验证，该账号尚未绑定验证器";
      if (reason === "TOTP requires a PAP Access-Challenge exchange") return getLang()==="en" ? reason : "此认证方式无法完成策略要求的动态码交互";
      if (reason === "user not found") return t("Unknown user");
      if (reason === "no matching policy") return t("No matching policy");
      if (reason === "终端未注册") return t("Endpoint not registered");
      if (reason === "Append the six-digit verification code to the password") return getLang()==="en" ? reason : "请在密码末尾直接追加 6 位验证码";
      if (reason === "MFA 用户需交互式登录") return t("MFA users must log in interactively");
      // The RADIUS bridge reports policy denials as "policy: <name>".
      const byPolicy = /^policy: (.+)$/.exec(reason);
      if (!byPolicy) return reason;
      return byPolicy[1] === "默认拒绝"
        ? t("No matching policy")
        : `${t("Rejected by policy")}: ${byPolicy[1]}`;
    }
  }
}

// authzBasis names the policy behind a decision, or the reason for a denial.
function authzBasis(e: LogEvent): string {
  const policy = String(e.policy ?? "");
  if (e.result === "permit") return policy ? `${t("Matched policy")}: ${policy}` : "";
  switch (e.reason) {
    case "command not permitted":
      return policy
        ? `${t("Not allowed by policy")}: ${policy}`
        : t("Command not allowed by the command rule group");
    case "no matching policy":
      return t("No matching policy");
    case "service not permitted":
      return t("Service not permitted");
    default:
      return e.reason ? String(e.reason) : "";
  }
}

// grantText says what a session grant gave the user, from the attribute
// pairs the server sent back to the device.
function grantText(e: LogEvent): string {
  const detail = String(e.detail ?? "");
  const level = /priv-lvl=(\d+)/.exec(detail);
  const role = /shell:roles="?([\w-]+)"?/.exec(detail);
  const parts: string[] = [];
  if (level) parts.push(`${t("Privilege level")} ${level[1]}`);
  if (role) parts.push(`${t("Role")} ${role[1]}`);
  return parts.join(" · ") || detail || t("Command-line session granted");
}

const ipv4ToInt = (s: string): number | undefined => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return undefined;
  const n = m.slice(1).map(Number);
  if (n.some((x) => x > 255)) return undefined;
  return ((n[0] << 24) | (n[1] << 16) | (n[2] << 8) | n[3]) >>> 0;
};

// A device registered as a single address may carry a host prefix
// ("192.0.2.1/32"); strip it for address comparisons.
const hostAddress = (ip: string): string => ip.replace(/\/(32|128)$/, "");

// deviceName resolves a device address to the name it is registered under:
// an exact match first, then the most specific registered range.
function deviceName(devices: DeviceAddress[], ip: unknown): string {
  const addr = String(ip ?? "");
  const n = ipv4ToInt(addr);
  let best = "";
  let bestLen = -1;
  for (const d of devices) {
    const base = hostAddress(d.ip);
    if (base === addr || d.name === addr) return addressLabel(d);
    if (n === undefined || !base.includes("/")) continue;
    const [net, bitsRaw] = base.split("/");
    const bits = Number(bitsRaw);
    const b = ipv4ToInt(net);
    if (b === undefined || !Number.isInteger(bits) || bits < 1 || bits > 32) continue;
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    if ((n & mask) >>> 0 === (b & mask) >>> 0 && bits > bestLen) {
      best = addressLabel(d);
      bestLen = bits;
    }
  }
  return best;
}

const ACCT_EVENTS: Record<string, string> = {
  command: "Command",
  "config-change": "Configuration change",
  "session-start": "Session start",
  "session-end": "Session end",
  "session-update": "Session update",
};

// Time range options: select value, label, length in hours.
const TIME_RANGES: [string, string, number][] = [
  ["2160", "90 days", 2160],
  ["720", "30 days", 720],
  ["168", "7 days", 168],
  ["24", "24 hours", 24],
  ["6", "6 hours", 6],
  ["1", "1 hour", 1],
  ["0.5", "30 minutes", 0.5],
];

function LogPage({ kind }: { kind: LogKind }) {
  const rights=useAccess();
  const modern = useAppearance() === "studio";
  const en = getLang() === "en";
  const isAuthz = kind === "tacacs-authz";
  const isAcct = kind === "tacacs-acct";
  const isAuthentication = !isAuthz && !isAcct;
  const [narrow, setNarrow] = useState(() => matchMedia("(max-width: 640px)").matches);
  const [filterPreference, setFilterPreference] = useState<boolean | null>(null);
  const [fullTable, setFullTable] = useState(false);
  useEffect(() => {
    const media = matchMedia("(max-width: 640px)");
    const change = () => setNarrow(media.matches);
    change();
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  }, []);
  const logParam = (key: string) => new URLSearchParams(location.hash.split("?")[1]).get(key) || "";
  const changeParam=(key:string,value:string)=>{
    const params=new URLSearchParams(location.hash.split("?")[1]);
    if (key==="hours" || key==="before") params.delete("from");
    if(value)params.set(key,value);else params.delete(key);
    history.replaceState(history.state,"",location.hash.split("?")[0]+(params.size?"?"+params:""));
  };
  const dateFilter=()=>{
    if (isAcct) return "";
    const value=logParam("before");
    const dt=new Date(value);
    if(!value || !Number.isFinite(dt.getTime()) || dt.getFullYear() < 1 || dt.getFullYear() > 9999)return "";
    return new Date(dt.getTime()-dt.getTimezoneOffset()*60000).toISOString().slice(0,-1);
  };
  const [nasIP,setNasIP]=useState(()=>logParam("nas_ip"));
  const [endpointMAC,setEndpointMAC]=useState(()=>logParam("endpoint_mac"));
  const [event, setEvent] = useState<LogEvent | null>(null);
  const lastEventButton = useRef("");
  useLayoutEffect(() => {
    if (event) {
      lastEventButton.current = logEventKey(event);
    } else if (lastEventButton.current) {
      const selector = '.event-opener[data-event-key="' + CSS.escape(lastEventButton.current) + '"]';
      document.querySelector<HTMLButtonElement>(selector)?.focus();
      lastEventButton.current = "";
    }
  }, [event]);
  const meta = LOG_PAGES[kind];
  const readProtocol = () => {
    if (!isAuthentication) return "tacacs";
    const value=new URLSearchParams(window.location.hash.split("?")[1]).get("protocol");
    if(value && ["radius","tacacs","sso"].includes(value)) return value;
    return kind==="radius-auth"?"radius":kind==="tacacs-auth"?"tacacs":"all";
  };
  const [protocol,setProtocol]=useState(readProtocol);
  const isRadius = protocol==="radius";
  const overview=kind==="all-auth" && (protocol==="all"||protocol==="sso");
  const sourceFromHash = () => new URLSearchParams(window.location.hash.split("?")[1]).get("source") || "all";
  const [instance, setInstance] = useState(sourceFromHash);
  const [instances, setInstances] = useState<LogInstance[]>([]);
  const [instanceError, setInstanceError] = useState(false);
  const [sourceAttempt, setSourceAttempt] = useState(0);
  const [discovering, setDiscovering] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastRead, setLastRead] = useState("");
  const retryLogs = useRef<(() => void) | null>(null);
  const [failedSources, setFailedSources] = useState<string[]>([]);
  const [method, setMethod] = useState(()=>logParam("method"));
  const [access, setAccess] = useState(()=>logParam("access_type"));
  const [before, setBefore] = useState(dateFilter);
  const [loading, setLoading] = useState(true);
  const multi = instances.length > 1;
  const instanceFor = (e: LogEvent) => instances.find(s => s.id === e.instance);
  const instanceLabel = (id: unknown) => instances.find(s => s.id === id)?.name || t("Current platform");
  const [rows, setRows] = useState<LogEvent[]>([]);
  useEffect(()=>{
    const target=history.state?.logEvent;
    if(!target)return;
    const found=rows.find(e=>logEventKey(e)===target);
    if(found){
      history.replaceState({...history.state,logEvent:undefined},"");
      setEvent(found);
    }
  },[rows]);
  const [paused, setPaused] = useState(() => history.state?.logPaused === true);
  const pausePolling = useRef(paused);
  const [loadFailed, setLoadFailed] = useState(false);
  const resultFromHash = () => {
    const result = new URLSearchParams(window.location.hash.split("?")[1]).get("result");
    return result === "failure" ? "bad" : result === "success" ? "ok" : "all";
  };
  const [outcome, setOutcome] = useState(resultFromHash);
  const [category, setCategory] = useState(()=>logParam("category") || "all");
  const hoursFromHash = () => TIME_RANGES.find(([value])=>value===new URLSearchParams(window.location.hash.split("?")[1]).get("hours"))?.[0] || "all";
  const [hours, setHours] = useState(hoursFromHash);
  const termFromHash = () => new URLSearchParams(window.location.hash.split("?")[1]).get("q") || "";
  const [typed, setTyped] = useState(termFromHash);
  const [query, setQuery] = useState(termFromHash);
  // Sites only matter in a distributed deployment: with none, the page
  // looks and behaves exactly as before.
  const [sites, setSites] = useState<string[]>([]);
  const [excludeProbes, setExcludeProbes] = useState(() => logParam("exclude_probes") === "1");
  const [policy, setPolicy] = useState(() => logParam("policy"));
  const [site, setSite] = useState(() => logParam("site"));
  const siteOptions = [...new Set([...sites, ...rows.flatMap(e => e.site ? [String(e.site)] : []), ...(site && site !== "-" ? [site] : [])])].sort();
  const bySite = siteOptions.length > 0 || multi;
  // Only the newest request may write state: filters change while an
  // older request is still in flight.
  const latest = useRef(0);

  useEffect(() => {
    let active = true;
    setDiscovering(true);
    authenticationInstances(API,!rights.custom).then(sources => {
      if (active) {
        setInstances(sources);
        setInstanceError(false);
        if (!sources.length) {
          setRows([]);
          setLoading(false);
          setRefreshing(false);
          setFailedSources([]);
          setLoadFailed(true);
        }
      }
    }).catch(() => {
      if (active) {
        setInstanceError(true);
        setInstances(previous => previous.length ? previous : [{id:"local", name:"", devices:[], policies:[]}]);
      }
    }).finally(() => {
      if (active) setDiscovering(false);
    });
    return () => { active = false; };
  }, [sourceAttempt]);
  useEffect(() => {
    let active = true;
    API.get("/v1/sites")
      .then((d) => { if(active) setSites(((d.sites ?? []) as { name: string }[]).map((x) => x.name)); })
      .catch(() => {});
    return () => { active = false; };
  }, []);

  useEffect(() => {
    const read = () => {
      pausePolling.current = history.state?.logPaused === true;
      setPaused(pausePolling.current);
      setExcludeProbes(logParam("exclude_probes") === "1");
      setNasIP(logParam("nas_ip"));
      setEndpointMAC(logParam("endpoint_mac"));
      setProtocol(readProtocol());
      setBefore(dateFilter());
      setMethod(logParam("method"));
      setAccess(logParam("access_type"));
      setCategory(logParam("category") || "all");
      setEvent(null);
      setHours(hoursFromHash());
      setOutcome(resultFromHash());
      setPolicy(logParam("policy"));
      setSite(logParam("site"));
      setInstance(sourceFromHash());
      setTyped(termFromHash());
      setQuery(termFromHash());
    };
    window.addEventListener("hashchange", read);
    return () => window.removeEventListener("hashchange", read);
  }, []);
  function chooseInstance(id: string) {
    setInstance(id);
    setSite(""); setNasIP(""); setEndpointMAC("");
    setPolicy("");
    const params=new URLSearchParams(window.location.hash.split("?")[1]);
    params.delete("site");params.delete("policy");params.delete("nas_ip");params.delete("endpoint_mac");
    if(id==="all")params.delete("source");else params.set("source",id);
    window.history.replaceState(history.state,"",window.location.hash.split("?")[0]+(params.size?"?"+params:""));
  }

  // The search box queries after a pause in typing.
  useEffect(() => {
    const timer = setTimeout(() => setQuery(typed.trim()), 300);
    return () => clearTimeout(timer);
  }, [typed]);

  useEffect(() => {
    if (!instances.length) return;
    const sources = instances.filter(s => instance === "all" || instance === s.id);
    setRows([]);
    setLastRead("");
    setLoading(true);
    setFailedSources([]);
    setLoadFailed(false);
    const q = new URLSearchParams({ limit: "200" });
    if (before) q.set("to", new Date(before).toISOString());
    if (site) q.set("site", site);
    if (nasIP) q.set("nas_ip",nasIP);
    const resource = isAcct ? "acct" : isAuthz ? "authzlog" : "authlog";
    if (isAcct) {
      q.set("protocol", "tacacs");
      if (category !== "all") q.set("event", category);

    } else if (isAuthz) {
      if (policy) q.set("policy",policy);
      if (category !== "all") q.set("kind", category);
      if (outcome !== "all") q.set("result", outcome === "ok" ? "permit" : "deny");
      q.set("protocol", "tacacs");
    } else {
      if (endpointMAC) q.set("endpoint_mac", endpointMAC);
      if (excludeProbes) q.set("exclude_probes", "1");
      if (method) q.set("method", method);
      if (access && (protocol==="all" || isRadius)) q.set("access_type",access);
      q.set("protocol", protocol);
      if (outcome !== "all") q.set("result", outcome === "ok" ? "success" : "failure");

    }
    const load = () => {
      const id = ++latest.current;
      setRefreshing(true);
      // Recompute the start of a rolling time window on each request. Only
      // an explicit upper bound fixes it to a historical point in time.
      const params = new URLSearchParams(q);
      if (hours !== "all") {
        const end = before ? new Date(before).getTime() : Date.now();
        const start = end - Number(hours) * 3_600_000;
        // A report link carries both PostgreSQL timestamps. Round-tripping them
        // through a datetime-local field would drop their sub-millisecond part.
        const from = logParam("from"), to = logParam("before");
        if (before && Date.parse(from) === start && Date.parse(to) === end) {
          params.set("from", from);
          params.set("to", to);
        } else {
          params.set("from", new Date(start).toISOString());
        }
      }
      const request = authenticationLogs(API, sources, params, query, resource);
      request.then((d) => {
          if (id !== latest.current) return;
          if (d.available) {
            setRows(d.events as LogEvent[]);
            setLastRead(new Date().toLocaleTimeString(en ? "en-GB" : "zh-CN", { hour12: false }));
          }
          setFailedSources(d.failed);
          setLoadFailed(!d.available);
        })
        .catch(() => {
          if (id === latest.current) setLoadFailed(true);
        }).finally(() => {
          if (id === latest.current) { setLoading(false); setRefreshing(false); }
        });
    };
    retryLogs.current = load;
    load();
    const timer = setInterval(() => { if (!pausePolling.current) load(); }, 10_000);
    return () => { ++latest.current; retryLogs.current = null; clearInterval(timer); };
  }, [
    kind, protocol, nasIP, endpointMAC, excludeProbes,
    hours,
    query,
    outcome,
    category,
    isAuthz,
    isAcct,
    isRadius,
    site,
    policy, instance, instances, method, access, before, isAuthentication,
  ]);

  const isOk = (e: LogEvent) => e.result === "success" || e.result === "permit";
  // Devices terminate the argument list with "<cr>"; it is framing, not
  // part of the command.
  const cmdText = (e: LogEvent) => {
    const text = String(e.cmd ?? "").replace(/ <cr>$/, "");
    return isAcct ? text : text.replace(/\s+/g, " ").trim();
  };
  const acctEvent = (e: LogEvent) => ACCT_EVENTS[String(e.event)] ?? String(e.event ?? "");
  // What a session record says beyond its event: the line used and how
  // long the session lasted.
  const acctDetail = (e: LogEvent): string[] => {
    const out: string[] = [];
    if (e.detail) out.push(String(e.detail));
    if (e.port) out.push(`${t("Line")} ${e.port}`);
    if (e.elapsed) out.push(`${t("Online for")} ${e.elapsed} ${t("seconds")}`);
    return out;
  };
  const device = (ip: unknown, name?: unknown) => {
    const label = String(name ?? "");
    const addr = cell(ip);
    if (!label || label === addr) return <>{addr}</>;
    return (
      <>
        <strong>{label}</strong>
        {addr !== "—" && <small className="cell-sub">({addr})</small>}
      </>
    );
  };
  // Where an event came from: the site and its node. An engine that writes
  // to the database directly has no site, only its node name.
  const originText = (e: LogEvent) =>
    e.site ? `${String(e.site)} · ${cell(e.node)}` : cell(e.node);
  const originCell = (e: LogEvent) =>
    e.site ? (
      <>
        <strong>{String(e.site)}</strong>
        <small className="cell-sub">{cell(e.node)}</small>
      </>
    ) : (
      <span className="cell-muted">{cell(e.node)}</span>
    );
  // Each row as the table shows it, so export matches the screen.
  const endpointLines = (event: LogEvent) => {
    const endpoint=event.endpoint as RadiusEndpoint | undefined;
    return radiusEndpointLines(endpoint,getLang()==="en",t).filter(line=>line!==endpoint?.name && line!==endpoint?.mac);
  };
  const clientExport = (e:LogEvent) => {
    const {address,endpoint,hostname,platform}=authClient(e);
    return [accessLabel(accessType(e),en), address || t("Not recorded"), [endpoint?.name,endpoint?.mac,platform].filter(Boolean).join(" · ") || t("Not recorded"), hostname || t("Not recorded")];
  };
  const protocolLabel=(e:LogEvent)=>e.protocol==="sso"?t("Single sign-on"):e.protocol==="tacacs"?"TACACS+":String(e.protocol||"").toUpperCase();
  const overviewClients=overview && protocol!=="sso";
  const columns: string[] = overview ? ["Result","Timestamp","Protocol","Username",...(overviewClients?["Access type","Client IP","Endpoint","Hostname"]:[]),...(multi?["Management instance"]:[]),"Application or device","Authentication method","Reason"] : isAcct
    ? [
        "Timestamp",
        "Event",
        "Username",
        ...(multi ? ["Management instance"] : []),
        ...(bySite ? ["Site / node"] : []),
        "Network device",
        "Source IP",
        "Privilege level",
        "Command / details",
      ]
    : isAuthz
      ? [
          "Decision",
          "Timestamp",
          "Username",
          ...(multi ? ["Management instance"] : []),
          ...(bySite ? ["Site / node"] : []),
          "Network device",
          "Type",
          "Command / privilege",
          "Policy / reason",
        ]
      : // Only TACACS+ devices report where the user connected from.
        [
          "Result",
          "Timestamp",
          "Username",
          ...(isRadius ? ["Access type","Client IP","Endpoint","Hostname"] : []),
          ...(multi ? ["Management instance"] : []),
          ...(isRadius ? [] : ["Source IP"]),
          ...(bySite ? ["Site / node"] : []),
          "Authentication method",
          ...(isRadius ? ["Endpoint type"] : []),
          "Network device",
          "Reason",
        ];
  // Fixed widths for the short columns (px); the one long-text column of
  // each table gets no width and takes whatever is left.
  const colWidths: (number | undefined)[] = overview ? [80,158,100,152,...(overviewClients?[136,152,176,148]:[]),...(multi?[130]:[]),180,125,undefined] : isAcct
    ? [148, 84, 100, ...(multi ? [146] : []), ...(bySite ? [140] : []), 190, 112, 76, undefined]
    : isAuthz
      ? [68, 148, 100, ...(multi ? [146] : []), ...(bySite ? [140] : []), 190, 92, undefined, 196]
      : [
          68,
          148,
          128,
          ...(isRadius ? [136,152,176,148] : []),
          ...(multi ? [146] : []),
          ...(isRadius ? [] : [168]),
          ...(bySite ? [140] : []),
          118,
          ...(isRadius ? [150] : []),
          190,
          undefined,
        ];
  const logTableMinWidth = colWidths.reduce<number>((total, width) => total + (width ?? 155), 0);
  const deviceText = (ip: unknown, name?: unknown) => {
    const label = String(name ?? "");
    return label && label !== cell(ip) ? `${label} (${cell(ip)})` : cell(ip);
  };
  const sourceIP = (e: LogEvent): string => {
    const addr = cell(e.rem_addr);
    return addr === "—" ? "" : addr;
  };
  const sourceText = (e: LogEvent): string =>
    [sourceIP(e), String(e.port ?? "")].filter(Boolean).join(" · ") || t("Not recorded");
  const logDevice = (e: LogEvent) => deviceName(instanceFor(e)?.devices || [], isAcct ? e.device : e.nas_ip);
  const plain = (e: LogEvent): string[] =>
    overview ? [t(isOk(e)?"Success":"Failed"),fmtTime(e.time),protocolLabel(e),cell(e.username),...(overviewClients?clientExport(e):[]),...(multi?[instanceLabel(e.instance)]:[]),e.protocol==="sso"?cell(e.application):deviceText(e.nas_ip,logDevice(e)),String(e.method||"—").toUpperCase(),authOutcome(e)] : isAcct
      ? [
          fmtTime(e.time),
          t(acctEvent(e)),
          cell(e.username),
          ...(multi ? [instanceLabel(e.instance)] : []),
          ...(bySite ? [originText(e)] : []),
          e.device ? deviceText(e.device, logDevice(e)) : t("Not recorded"),
          cell(e.source),
          e.event === "command" ? cell(e.priv_lvl) : "",
          e.event === "command" ? cmdText(e) : acctDetail(e).join(" · "),
        ]
      : isAuthz
        ? [
            t(e.result === "permit" ? "Permit" : "Deny"),
            fmtTime(e.time),
            cell(e.username),
            ...(multi ? [instanceLabel(e.instance)] : []),
            ...(bySite ? [originText(e)] : []),
            deviceText(e.nas_ip, logDevice(e) || e.device),
            t(e.kind === "exec" ? "Login session" : "Command"),
            e.kind === "exec" ? grantText(e) : cmdText(e),
            authzBasis(e),
          ]
        : [
            isOk(e) ? t("Success") : t("Failed"),
            fmtTime(e.time),
            cell(e.username),
            ...(isRadius ? clientExport(e) : []),
            ...(multi ? [instanceLabel(e.instance)] : []),
            ...(isRadius ? [] : [sourceText(e)]),
            ...(bySite ? [originText(e)] : []),
            t(AUTH_METHODS[String(e.method ?? "").toLowerCase()]?.label ?? methodLabels[String(e.method)] ?? cell(e.method)),
            ...(isRadius ? [endpointLines(e).join(" · ")] : []),
            logDevice(e) ? logDevice(e) + " (" + cell(e.nas_ip) + ")" : cell(e.nas_ip),
            authOutcome(e),
          ];
  const exportCSV = () => {
    const headers=columns.map(t), ipColumn=columns.indexOf("Client IP");
    if (ipColumn>=0) headers.splice(ipColumn+1,0,t("IP source"));
    const values=rows.map(e=>{
      const fields=plain(e).map(value=>String(value??""));
      if (ipColumn>=0) fields.splice(ipColumn+1,0,t(authClient(e).source));
      return fields;
    });
    downloadCSV(`halocta-${kind}.csv`,headers,values);
  };
  const reset = () => {
    setOutcome("all");
    setCategory("all");
    setHours("all");
    setMethod(""); setAccess(""); setBefore("");
    setInstance("all");
    setExcludeProbes(false);
    const params = new URLSearchParams();
    if (kind === "all-auth") setProtocol("all");
    window.history.replaceState(history.state, "", window.location.hash.split("?")[0] + (params.size ? "?" + params : ""));
    setTyped(""); setQuery(""); setNasIP(""); setEndpointMAC("");
    setSite("");
    setPolicy("");
  };

  const stream = modern && isAuthentication;
  const compact = stream && !narrow && !fullTable && (overviewClients || isRadius);
  // Keep a legible overview on laptops. CSV and the full table retain the
  // individual protocol, method, site and node columns for investigation.
  const displayedColumns = compact
    ? ["Result", "Username", "Access type", "Client IP", "Endpoint", "Hostname", "Application or device", "Reason"]
    : columns;
  const reason = (e: LogEvent) => instanceFor(e)?.policies.includes(String(e.reason))
    ? <a href={"#/policy?" + new URLSearchParams({source:String(e.instance),rule:String(e.reason)})}>{authOutcome(e)}</a>
    : authOutcome(e);
  const incomplete = loadFailed || instanceError || failedSources.length > 0;
  const emptyLabel = loading ? t("Loading records…") : incomplete ? "" : t("No records");
  const statusLabel = loading ? t("Loading records…") : loadFailed ? t("Load failed") :
    incomplete ? t("Partial data") : paused ? t("Refresh paused") : before ? (en ? "Historical" : "历史记录") : t("Live");
  const missingSource = instances.length > 0 && instance !== "all" && !instances.some(s=>s.id===instance);
  const failureLabel = !discovering && !instances.length ? t("No log sources are available.") :
    missingSource ? t("The selected log source is unavailable.") : loadFailed
    ? rows.length ? t("Refresh failed. Showing the last successful result.") : t("Authentication records could not be read.")
    : failedSources.length ? t("Some log sources are unavailable.") : "";
  const filtersOpen = !stream || (filterPreference ?? !narrow);
  const appliedFilters = [instance !== "all", protocol !== "all", outcome !== "all", hours !== "all",
    !!before, !!method, !!access, !!nasIP, !!endpointMAC, !!site, excludeProbes].filter(Boolean).length;
  const searchField = (<label className="grow">
            <span>{t(isAuthentication?"Search user, application or device":"Search user, command, or device…")}</span>
            <div className="table-search">
              <Icon name="search" size={15} />
              <input value={typed} placeholder={isAuthentication && (isRadius || overviewClients) ? t("Client IP") : undefined}
                onChange={e=>{const v=e.target.value;setTyped(v);changeParam("q",v);}} />
            </div>
          </label>);
  const badge = (ok: boolean, yes: string, no: string) => (
    <span className={`status-badge ${ok ? "active" : "failed"}`}>{ok ? t(yes) : t(no)}</span>
  );

  return (
    <>
      <PageHeader title={t(isAuthentication?"Authentication log":meta.title)} description={t(isAuthentication?LOG_PAGES["all-auth"].description:meta.description)}>
        {isRadius && rights.canOpen("active-sessions") && <a className="button secondary" href={"#/active-sessions?protocol=radius"+(access?"&access_type="+encodeURIComponent(access):"")}>{t("RADIUS Online Sessions")}</a>}
        <span className={`live-indicator ${paused || loading || incomplete ? "paused" : ""}`}
          data-tone={loading || (paused && !incomplete) ? "neutral" : loadFailed ? "danger" : incomplete ? "warning" : "success"}>
          <i />
          {statusLabel}
        </span>
        <button className="button secondary" onClick={() => {
          pausePolling.current = !paused;
          history.replaceState({...history.state, logPaused: !paused}, "");
          setPaused(!paused);
          if (paused && !refreshing) retryLogs.current?.();
        }}>
          <Icon name={paused ? "refresh" : "pause"} size={15} />
          {paused ? t("Resume") : t("Pause")}
        </button>
        {(!rights.custom || rights.allow(isAuthentication?"authentication-log":isAcct?"tacacs-accounting":"tacacs-authorization","export"))&&
          <button className="button secondary" disabled={!rows.length || typed.trim() !== query} onClick={exportCSV}>
            {t("Export")}
          </button>}
      </PageHeader>
      {meta.note && (
        <div className="log-note">
          <Icon name="help" size={14} />
          <span>{t(meta.note)}</span>
        </div>
      )}
      <div className={stream ? "log-filter panel stream-filter" : "log-filter panel"}>
        {stream && <div className="stream-searchbar">{searchField}
          <button type="button" className="button secondary" aria-controls="stream-filters" aria-expanded={filtersOpen}
            onClick={() => setFilterPreference(!filtersOpen)}><Icon name="filter" size={16}/>
            {getLang()==="en" ? "Filters" : "筛选条件"}{appliedFilters > 0 && <span className="filter-count">{appliedFilters}</span>}</button>
          {(appliedFilters > 0 || typed) && <button type="button" className="text-button" onClick={reset}>{t("Reset")}</button>}
        </div>}
        <div id={stream ? "stream-filters" : undefined} className="filter-row" hidden={!filtersOpen}>
          {isAuthentication && endpointMAC && <button type="button" className="button secondary compact" onClick={()=>{setEndpointMAC("");changeParam("endpoint_mac","");}}>
            {getLang()==="en" ? "Endpoint MAC" : "终端 MAC"} · {endpointMAC} ×</button>}
          {nasIP && <button className="button secondary compact" onClick={()=>{setNasIP("");changeParam("nas_ip","");}}>NAS · {nasIP} ×</button>}
          {isAuthentication && excludeProbes && <button className="button secondary compact" onClick={() => {
            const params = new URLSearchParams(window.location.hash.split("?")[1]);
            params.delete("exclude_probes");
            window.history.replaceState(history.state, "", window.location.hash.split("?")[0] + (params.size ? "?" + params : ""));
            setExcludeProbes(false);
          }}>{getLang() === "en" ? "Probe events excluded" : "已排除探测事件"} ×</button>}
          {isAuthz && policy && <button className="button secondary compact" onClick={() => {setPolicy("");changeParam("policy","");}}>{t("Policy name")} · {policy} ×</button>}
          {isAuthentication && protocol === "all" && method && <button className="button secondary compact" onClick={() => {setMethod("");changeParam("method","");}}>{t("Authentication method")} · {method} ×</button>}
          {multi && <label><span>{t("Management instance")}</span>
            <select value={instance} onChange={e => chooseInstance(e.target.value)}>
              <option value="all">{t("All available instances")}</option>
              {instances.map(s => <option key={s.id} value={s.id}>{instanceLabel(s.id)}</option>)}
            </select></label>}
          {isAuthentication && <label><span>{t("Protocol")}</span><select aria-label={t("Protocol")} value={protocol} onChange={e=>{
            const params=new URLSearchParams(window.location.hash.split("?")[1]);
            if(e.target.value==="all")params.delete("protocol");else params.set("protocol",e.target.value);
            if(e.target.value!=="radius"){params.delete("endpoint_mac");setEndpointMAC("");}
            if(site && e.target.value==="sso")params.delete("site");
            if(!["all","radius"].includes(e.target.value)){params.delete("access_type");setAccess("");}
            params.delete("method");if(e.target.value==="sso"){params.delete("nas_ip");setNasIP("");}
            setProtocol(e.target.value);setMethod("");setEvent(null);
            if(e.target.value==="sso")setSite("");
            if(kind==="all-auth"){window.history.replaceState(history.state,"","#/authentication-log"+(params.size?"?"+params:""));return}
            if(outcome!=="all")params.set("result",outcome==="ok"?"success":"failure");
            if(hours!=="all")params.set("hours",hours);
            if(typed)params.set("q",typed);
            window.location.hash="/authentication-log"+(params.size?"?"+params:"");
          }}><option value="all">{t("All protocols")}</option><option value="sso">{t("Single sign-on")}</option><option value="radius">RADIUS</option><option value="tacacs">TACACS+</option></select></label>}
          {isAuthentication && (isRadius || protocol==="all") && <label><span>{t("Access type")}</span>
            <select aria-label={t("Access type")} value={access} onChange={e=>{setAccess(e.target.value);changeParam("access_type",e.target.value)}}>
              <option value="">{en?"All access types":"全部接入类型"}</option>
              {accessOptions(en)}
            </select></label>}
          {isAuthentication && protocol!=="all" && <label><span>{t("Authentication method")}</span>
            <select value={method} onChange={e=>{const v=e.target.value;setMethod(v);changeParam("method",v);}}>
              <option value="">{t("All authentication methods")}</option>
              {(protocol==="sso"?["saml","oidc"]:isRadius ? ["ad-machine-tls","eap-tls","ttls-pap","mschapv2","pap","chap","mschapv1","mab","portal","portal-password","portal-sponsor","portal-email","portal-teams","portal-wecom"] : ["ascii","pap","enable","author"]).map(m =>
                <option value={m} key={m}>{t(methodLabels[m] || m.toUpperCase())}</option>)}
            </select></label>}
          {!isAcct && (
            <label>
              <span>{isAuthz ? t("Decision") : t("Result")}</span>
              <select value={outcome} onChange={e=>{const v=e.target.value;setOutcome(v);changeParam("result",v==="all"?"":v==="ok"?"success":"failure");}}>
                <option value="all">{t("All results")}</option>
                <option value="ok">{isAuthz ? t("Permit") : t("Success")}</option>
                <option value="bad">{isAuthz ? t("Deny") : t("Failed")}</option>
              </select>
            </label>
          )}
          {(isAuthz || isAcct) && (
            <label>
              <span>{isAuthz ? t("Type") : t("Event")}</span>
              <select value={category} onChange={e=>{const v=e.target.value;setCategory(v);changeParam("category",v==="all"?"":v);}}>
                <option value="all">{isAcct ? t("All events") : t("All types")}</option>
                {isAcct ? (
                  <>
                    <option value="command">{t("Command")}</option>
                    <option value="config-change">{t("Configuration change")}</option>
                    <option value="session-start">{t("Session start")}</option>
                    <option value="session-end">{t("Session end")}</option>
                  </>
                ) : (
                  <>
                    <option value="exec">{t("Login session")}</option>
                    <option value="command">{t("Command")}</option>
                  </>
                )}
              </select>
            </label>
          )}
          {bySite && protocol!=="sso" && (
            <label>
              <span>{t("Site")}</span>
              <select value={site} onChange={e=>{const v=e.target.value;setSite(v);changeParam("site",v);}}>
                <option value="">{t("All sites")}</option>
                {siteOptions.map((x) => (
                  <option key={x} value={x}>
                    {x}
                  </option>
                ))}
                <option value="-">{t("Written directly to the database")}</option>
              </select>
            </label>
          )}
          <label>
            <span>{t("Time range")}</span>
            <select value={hours} onChange={e=>{const v=e.target.value;setHours(v);changeParam("hours",v==="all"?"":v);}}>
              <option value="all">{t("All time")}</option>
              {TIME_RANGES.map(([v, label]) => (
                <option key={v} value={v}>
                  {t(label)}
                </option>
              ))}
            </select>
          </label>
          {!isAcct && <label><span>{t("Before")}</span><input type="datetime-local" step="any" max="9999-12-31T23:59:59" value={before} onChange={e=>{
            const v=e.target.value;
            if (v && (!Number.isFinite(new Date(v).getTime()) || new Date(v).getFullYear() > 9999)) return;
            setBefore(v);changeParam("before",v ? new Date(v).toISOString() : "");
          }} /></label>}
          {!stream && searchField}
          {!stream && <button className="button secondary" onClick={reset}>{t("Reset")}</button>}
        </div>
      </div>
      <div className={"panel table-panel logs-table" + (stream ? " stream-table" : "")}>
        <div className="log-summary">
          {!loading && (!incomplete || rows.length > 0) && <span>
            <strong>{rows.length}</strong> {t("events shown")}
          </span>}
          {rows.length >= 200 && (
            <span className="log-cap">
              {t("Newest 200 shown; narrow the filters to see other events.")}
            </span>
          )}
          <span className="toolbar-spacer" />
          {stream && (narrow || overviewClients || isRadius) && <button className="text-button" type="button" onClick={() => setFullTable(!fullTable)}>
            {fullTable ? narrow ? (en ? "Event list" : "事件列表") : (en ? "Summary table" : "精简表格")
              : (en ? "Full table" : "完整表格")}</button>}
          {lastRead && <small>{en ? "Updated" : "更新于"} {lastRead}</small>}
          {!paused && <small>{t("Auto-refresh every 10 seconds")}</small>}
          <button className="text-button" type="button" disabled={refreshing || discovering || !instances.length}
            onClick={() => retryLogs.current?.()}>{t("Refresh")}</button>
        </div>
        {incomplete && <div className="warning-banner log-fetch-error" data-tone={loadFailed ? "danger" : "warning"} role="alert">
            <Icon name="warning" size={17} />
            <p>{failureLabel}{failedSources.length ? " · " + failedSources.map(instanceLabel).join(", ") : ""}
              {instanceError && <span>{t("Could not read the list of log sources.")}</span>}</p>
            {missingSource && <button type="button" className="button secondary" onClick={()=>chooseInstance("all")}>{t("All available instances")}</button>}
            <button type="button" className="button secondary" disabled={refreshing || discovering} onClick={()=>{
              if (instanceError || !instances.some(s=>instance==="all" || s.id===instance)) setSourceAttempt(value=>value+1);
              retryLogs.current?.();
            }}>{t("Retry")}</button>
          </div>}
        {stream && narrow && !fullTable ? <div className="event-stream">
          {!rows.length && emptyLabel && <p className="monitor-empty">{emptyLabel}</p>}
          {rows.map((e,i) => <button key={i} className="event-opener stream-event" type="button" data-event-key={logEventKey(e)} onClick={() => setEvent(e)}>
            <span className="event-person">{cell(e.username)}</span>{badge(isOk(e),"Success","Failed")}
            {e.protocol==="radius" && <MobileAuthClient event={e}/>}
            {e.protocol!=="sso" && <span className="event-access"><AccessTag type={accessType(e)} english={en}/></span>}
            <span className="event-origin">{protocolLabel(e) || (isRadius ? "RADIUS" : "TACACS+")} · {e.protocol==="sso" ? cell(e.application) : deviceText(e.nas_ip,logDevice(e))}</span>
            <time className="event-time">{fmtTime(e.time)}</time>
            {!isOk(e) && <span className="event-reason">{authOutcome(e)}</span>}
          </button>)}
        </div> : <div className="table-scroll" role="region" aria-label={t(meta.title)} tabIndex={0}>
          <table className={"data-table log-table" + (compact ? " log-compact" : "")} style={{ minWidth: compact ? 940 : logTableMinWidth }}>
            <colgroup>
              {compact ? [12, 13, 12, 13, 13, 10, 14, 13].map((w, i) => <col key={i} style={{width: w + "%"}}/>) : colWidths.map((w, i) =>
                w ? <col key={i} style={{ width: w }} /> : <col key={i} />,
              )}
            </colgroup>
            <thead>
              <tr>
                {displayedColumns.map((c) => (
                  <th key={c}>{t(c)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 && emptyLabel && (
                <tr>
                  <td colSpan={displayedColumns.length} className="empty-cell">
                    {emptyLabel}
                  </td>
                </tr>
              )}
              {rows.map((e, i) => (
                <tr key={i}>
                  {compact ? <>
                    <td>{badge(isOk(e), "Success", "Failed")}
                      <small className="cell-sub">{fmtTime(e.time)}</small></td>
                    <td><button className="event-opener" data-event-key={logEventKey(e)} onClick={() => setEvent(e)}>{cell(e.username)}</button>
                      {e.username === PROBE_USER && <small className="cell-sub">{t("platform probe")}</small>}
                      <small className="cell-sub">{!isRadius && protocolLabel(e) + " · "}<AuthMethod method={e.method}/></small>
                    </td>
                    <AuthClientCells event={e}/>
                    <td>{e.protocol === "sso" ? cell(e.application) : device(e.nas_ip, logDevice(e))}
                      {multi && <small className="cell-sub">{instanceLabel(e.instance)}</small>}
                      {!!e.site && <small className="cell-sub">{String(e.site)}</small>}
                    </td>
                    <td className={isOk(e) ? "" : "failure-text"}>{reason(e) || "—"}</td>
                  </> : overview ? <>
                    <td>{badge(isOk(e),"Success","Failed")}</td><td className="mono time">{fmtTime(e.time)}</td><td>{protocolLabel(e)}</td>
                    <td><button className="event-opener" data-event-key={logEventKey(e)} onClick={()=>setEvent(e)}>{cell(e.username)}</button></td>
                    {overviewClients && <AuthClientCells event={e}/>}
                    {multi&&<td>{instanceLabel(e.instance)}</td>}
                    <td>{e.protocol==="sso"?cell(e.application):device(e.nas_ip,logDevice(e))}</td>
                    <td>{e.protocol==="sso"?String(e.method).toUpperCase():<AuthMethod method={e.method}/>}</td>
                    <td className={isOk(e)?"":"failure-text"}>{authOutcome(e)}</td>
                  </> : isAcct ? (
                    <>
                      <td className="mono time">{fmtTime(e.time)}</td>
                      <td>
                        <span className={`kind-tag dotted ${String(e.event)}`}>
                          {t(acctEvent(e))}
                        </span>
                      </td>
                      <td>
                        <strong>{cell(e.username)}</strong>
                      </td>
                      {multi && <td>{instanceLabel(e.instance)}</td>}
                      {bySite && <td>{originCell(e)}</td>}
                      <td>
                        {e.device ? (
                          device(e.device, logDevice(e))
                        ) : (
                          <span className="cell-muted">{t("Not recorded")}</span>
                        )}
                      </td>
                      <td className="mono">{cell(e.source)}</td>
                      {/* Not every device reports the level a command ran at. */}
                      <td className="mono">
                        {e.event === "command" && e.priv_lvl != null ? String(e.priv_lvl) : ""}
                      </td>
                      <td>
                        {e.event === "command" ? (
                          <span className="mono" style={{ whiteSpace: "pre-wrap" }}>{cmdText(e) || "—"}</span>
                        ) : (
                          <span className="cell-muted">{acctDetail(e).join(" · ")}</span>
                        )}
                      </td>
                    </>
                  ) : isAuthz ? (
                    <>
                      <td>{badge(isOk(e), "Permit", "Deny")}</td>
                      <td className="mono time">{fmtTime(e.time)}</td>
                      <td>
                        <strong>{cell(e.username)}</strong>
                      </td>
                      {multi && <td>{instanceLabel(e.instance)}</td>}
                      {bySite && <td>{originCell(e)}</td>}
                      <td>{device(e.nas_ip, logDevice(e) || e.device)}</td>
                      <td>
                        <span className="kind-tag">
                          {t(e.kind === "exec" ? "Login session" : "Command")}
                        </span>
                      </td>
                      <td>
                        {e.kind === "exec" ? (
                          grantText(e)
                        ) : (
                          <span className="mono">{cmdText(e) || "—"}</span>
                        )}
                      </td>
                      <td className={isOk(e) ? "" : "failure-text"}>{authzBasis(e)}</td>
                    </>
                  ) : (
                    <>
                      <td>{badge(isOk(e), "Success", "Failed")}</td>
                      <td className="mono time">{fmtTime(e.time)}</td>
                      <td>
                        <button className="event-opener" data-event-key={logEventKey(e)} onClick={() => setEvent(e)}>{cell(e.username)}</button>
                        {/* What the platform made the device send to see
                            which key it is on: bound to be refused. */}
                        {e.username === PROBE_USER && <small className="cell-sub">{t("platform probe")}</small>}
                      </td>
                      {isRadius && <AuthClientCells event={e}/>}
                      {multi && <td>{instanceLabel(e.instance)}</td>}
                      {!isRadius && (
                        <td>
                          {sourceIP(e) ? (
                            <>
                              <span className="mono">{sourceIP(e)}</span>
                              {e.port ? <small className="cell-sub">{String(e.port)}</small> : null}
                            </>
                          ) : (
                            <span className="cell-muted">{t("Not recorded")}</span>
                          )}
                        </td>
                      )}
                      {bySite && <td>{originCell(e)}</td>}
                      <td>
                        <AuthMethod method={e.method} />
                      </td>
                      {isRadius && <td>{endpointLines(e).map((v,i) => i===0 ? <strong key={i}>{v}</strong> : <small className="cell-sub" key={i}>{v}</small>)}</td>}
                      <td>{device(e.nas_ip, logDevice(e))}</td>
                      <td className={isOk(e) ? "" : "failure-text"}>{reason(e)}</td>
                    </>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>}
      </div>
      {event && <EventDetails event={event} close={() => setEvent(null)} policy={instanceFor(event)?.policies.find(name => name === event.reason)} />}
    </>
  );
}

type EditorPreset = { label: string; values: Record<string, string> };

type EditorField = {
  key: string;
  label: string; // dict key
  type?: "text" | "email" | "password" | "number" | "select" | "textarea" | "timezone" | "datetime-local";
  options?: string[];
  optionLabels?: Readonly<Record<string, string>>;
  userGroups?: UserGroupCatalog;
  visible?: (values: Record<string, string>) => boolean;
  wide?: boolean;
  // Loads the choices for a select from the API (merged with options).
  optionsFrom?: () => Promise<string[]>;
  required?: boolean;
  requiredOnCreate?: boolean;
  min?: number;
  max?: number;
  validate?: (value: string, values: Record<string, string>) => string;
  readOnlyOnEdit?: boolean;
  placeholder?: string;
  list?: boolean; // comma-separated input → string[]
  // timezone fields: userZone also offers "the signing-in user's zone"
  // (USER_ZONE) as a choice; help is a dict key shown under the field.
  userZone?: boolean;
  help?: string;
};

const radiusACLFormats: Record<NonNullable<RadiusProfile["acl"]>["format"], string> = {
  "nas-filter-rule": "RFC 4849 NAS-Filter-Rule",
  "cisco-ingress": "Cisco inline ingress",
  "cisco-egress": "Cisco inline egress",
};

const radiusACLLabel = (format: string) =>
  t(radiusACLFormats[format as keyof typeof radiusACLFormats] ?? format);

const radiusProfileAPI = "/v1/radius-profiles";
const loadRadiusProfile = async (name: string) => {
  const response = await API.get(radiusProfileAPI);
  return ((response.radius_profiles ?? []) as RadiusProfile[]).find((profile) => profile.name === name);
};
const persistRadiusProfile = (name: string | null, payload: object) =>
  name === null
    ? API.post(radiusProfileAPI + "?intent=create", payload)
    : API.put(`${radiusProfileAPI}/${encodeURIComponent(name)}?intent=update`, payload);

// USER_ZONE in a time range's tz means "evaluate in the signing-in user's
// time zone" — the zone set on the user, else on their user group.
const USER_ZONE = "@user";

// ConfigSummary is GET /v1/config/summary: the newest configuration
// change and the rules the engine skips, each with its reason.
type ConfigSummary = {
  version?: number;
  changed_at?: string | null;
  changelog?: string;
  issues?: string[];
};

// ago names how far back an instant is: just now, minutes, hours, days,
// and the full date beyond that. An absent or unreadable instant is "—".
const ago = (iso?: string | null): string => {
  if (!iso) return "—";
  const ms = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(ms)) return "—";
  const minutes = Math.floor(ms / 60000);
  if (minutes < 1) return t("Just now");
  if (minutes < 60) return t("{n} minutes ago").replace("{n}", String(minutes));
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return t("{n} hours ago").replace("{n}", String(hours));
  return t("{n} days ago").replace("{n}", String(Math.floor(hours / 24)));
};

// Suggestions for time zone fields; any IANA name can be typed as well.
const COMMON_TIME_ZONES = [
  "UTC",
  "Asia/Shanghai",
  "Asia/Hong_Kong",
  "Asia/Taipei",
  "Asia/Singapore",
  "Asia/Tokyo",
  "Asia/Seoul",
  "Asia/Kolkata",
  "Asia/Dubai",
  "Europe/London",
  "Europe/Paris",
  "Europe/Berlin",
  "Europe/Moscow",
  "America/New_York",
  "America/Chicago",
  "America/Denver",
  "America/Los_Angeles",
  "America/Sao_Paulo",
  "Australia/Sydney",
  "Pacific/Auckland",
];

// zoneText names a stored zone for the lists: the user's own zone reads as
// a sentence, and blank means unset (a time range's blank is UTC).
const zoneText = (tz: unknown, blank = "—"): string => {
  const v = String(tz ?? "");
  return v === USER_ZONE ? t("The signing-in user's time zone") : v || blank;
};

type EditorDef = {
  endpoint: string; // POST target
  guardedWrite?: boolean;
  method?: "POST" | "PUT";
  fields?: EditorField[];
  // json mode (settings sections): one textarea PUT as raw JSON.
  json?: boolean;
  // build receives the form values; editing marks an update of an
  // existing entity (PUT) where blank secrets mean "keep current".
  build?: (v: Record<string, string>, editing: boolean) => unknown;
  deletePath?: (row: string[]) => string;
  // when the response carries one-time material (generated keys), show it
  // instead of closing.
  showResult?: (res: Record<string, unknown>) => boolean;
  // Edit support: load the full entity by name and map it back to the
  // form; submit then targets editPath with PUT.
  fetchEntity?: (name: string) => Promise<Record<string, unknown> | null>;
  toForm?: (e: Record<string, unknown>) => Record<string, string>;
  editPath?: (name: string) => string;
  presets?: EditorPreset[];
  // isLocked marks rows that must not open the editor or delete action
  // (e.g. the builtin local source).
  isLocked?: (row: string[]) => boolean;
  // customSubmit replaces the default POST/PUT (the certificate form
  // routes between self-signed generation and CA signing).
  customSubmit?: (v: Record<string, string>) => Promise<Record<string, unknown>>;
  // defaults applied when another field changes (e.g. the AD preset).
  onFieldChange?: (key: string, value: string, previous: Record<string, string>) => Record<string, string>;
};

type TestStep = { name: string; ok: boolean; detail: string; ms: number };

type ResourceDefinition = {
  title: string;
  crumb: string;
  description: string;
  action: string;
  columns: string[];
  rows: string[][];
  // Live adapter: when set the table loads from the backend API and the
  // static rows above only act as the pre-load placeholder.
  fetchRows?: (references?:boolean) => Promise<string[][]>;
  // editor, when set, turns the generic modal into a real create form
  // (and arms the per-row delete action).
  editor?: EditorDef;
  // toolbarExtra injects a page-specific control into the table toolbar
  // (receives the row-reload callback).
  toolbarExtra?: (reload: () => void) => ReactNode;
  // pageExtra renders a block between the page header and the table
  // (full-width panels like directory admin access).
  pageExtra?: (reload: () => void) => ReactNode;
  kind?: "policy" | "settings" | "operations" | "planned";
  note?: string;
  // The last column renders as a status badge by default; pages whose last
  // column is plain data (a time zone) turn that off.
  statusColumn?: boolean;
};

// ─── Real create/delete wiring per resource page ───
const list = (v: string): string[] =>
  v
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

// entityFrom loads one full entity by name from a list endpoint.
const entityFrom =
  (endpoint: string, listKey: string, key?: string) =>
  (name: string): Promise<Record<string, unknown> | null> =>
    API.get(endpoint).then(
      (d) =>
        ((d[listKey] ?? []) as Record<string, unknown>[]).find(
          (x) => String(key ? x[key] : x.name ?? x.username) === name,
        ) ?? null,
    );
const joinList = (v: unknown): string => (Array.isArray(v) ? v.join(", ") : v ? String(v) : "");
const en = (b: boolean): string => (b ? "Enabled" : "Disabled");

const clockError = (value: string) =>
  /^([01]?\d|2[0-3]):[0-5]?\d$/.test(value) ? "" : t("Use an hour and minute, for example 09:30.");

const passwordLengthError = (value: string) =>
  byteLength(value) < 8 ? t("Use at least 8 UTF-8 bytes.") : "";

// EditorForm stores strings. Preserve group names containing commas across the round trip.
function selectedUserGroups(value?: string): string[] {
  if (!value) return [];
  try {
    const names: unknown = JSON.parse(value);
    if (Array.isArray(names) && names.every(name => typeof name === "string")) return names;
  } catch { /* Older forms kept comma-separated text. */ }
  return list(value);
}

function localUserEditor(groups: UserGroupCatalog, allowExpiry: boolean): EditorDef {
  const def = EDITORS.users!;
  const fields = def.fields!.map(field => field.key === "groups"
    ? {...field, userGroups: groups} : field);
  if (allowExpiry) fields.push({
    key: "expires_at", type: "datetime-local", label: "Expires at (optional)",
    help: "Leave blank for no expiry. Browser time zone",
    validate: value => {
      const date = new Date(value);
      // Reject missing local times during a daylight saving transition.
      const valid = date.getTime() > Date.now() &&
        new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0,16) === value;
      return valid ? "" : t("Choose a valid future date and time.");
    },
  });
  return {...def, fields};
}

const EDITORS: Partial<Record<string, EditorDef>> = {
  "identity-sequences": {
    endpoint: "/v1/identity-sequences",
    fetchEntity: entityFrom("/v1/identity-sequences", "identity_sequences"),
    deletePath: row => "/v1/identity-sequences/" + encodeURIComponent(row[0]),
  },
  endpoints: {
    endpoint: "/v1/endpoints",
    guardedWrite: true,
    fields: [
      { key: "mac", label: "MAC", required: true, readOnlyOnEdit: true, placeholder: "aa:bb:cc:dd:ee:ff",
        validate: value => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(value.trim()) ? "" : t("Use six hexadecimal pairs separated by colons.") },
      { key: "name", label: "Name" },
      { key:"device_type",label:"Endpoint type",type:"select",options:["Unspecified","Mac","Laptop","Desktop","Phone","Tablet","Printer","IP phone","IoT"] },
      { key: "groups", label: "Endpoint Groups", list: true, placeholder: "printers, lobby" },
      { key: "description", label: "Description" },
      { key: "enabled", label: "Status", type: "select", options: ["Enabled", "Disabled"] },
    ],
    build: (v) => ({
      mac: v.mac, device_type: v.device_type === "Unspecified" ? "" : v.device_type,
      name: v.name || v.mac,
      groups: list(v.groups || ""),
      description: v.description,
      enabled: v.enabled !== "Disabled",
    }),
    deletePath: (row) => `/v1/endpoints/${encodeURIComponent(row[0])}`,
    fetchEntity: entityFrom("/v1/endpoints", "endpoints", "mac"),
    editPath: (name) => `/v1/endpoints/${encodeURIComponent(name)}`,
    toForm: (e) => ({
      mac: String(e.mac ?? ""), device_type:String(e.device_type || "Unspecified"),
      name: String(e.name ?? ""),
      groups: joinList(e.groups),
      description: String(e.description ?? ""),
      enabled: en(e.enabled !== false),
    }),
  },
  users: {
    endpoint: "/v1/users",
    fields: [
      { key: "username", label: "Username", required: true, readOnlyOnEdit: true,
        validate: value => /^[a-zA-Z0-9_.@-]{1,64}$/.test(value) ? "" : t("Use 1–64 letters, digits, or . _ @ -") },
      { key: "password", label: "Password", type: "password", requiredOnCreate: true, validate: passwordLengthError, placeholder: "≥ 8" },
      { key: "full_name", label: "Display name" },
      { key: "email", label: "Email address", type: "email" },
      { key: "status", label: "Status", type: "select", options: ["Enabled", "Disabled"] },
      { key: "groups", label: "Groups" },
      {
        key: "tz",
        label: "Time zone",
        type: "timezone",
        placeholder: "Asia/Shanghai",
        help: "User time zone hint",
      },
    ],
    build: (v, editing) => ({
      username: v.username,
      // PUT with a blank password keeps the stored hash.
      ...(editing && !v.password ? {} : { password: v.password }),
      full_name: v.full_name, email: v.email?.trim() ?? "",
      disabled: v.status === "Disabled",
      groups: selectedUserGroups(v.groups),
      tz: v.tz,
      ...(!editing && v.expires_at ? {expires_at: new Date(v.expires_at).toISOString()} : {}),
    }),
    deletePath: (row) => `/v1/users/${encodeURIComponent(row[0])}`,
    fetchEntity: entityFrom("/v1/users", "users"),
    editPath: (name) => `/v1/users/${encodeURIComponent(name)}`,
    toForm: (e) => ({
      username: String(e.username ?? ""),
      status: en(!e.disabled),
      full_name: String(e.full_name ?? ""), email: String(e.email ?? ""),
      groups: JSON.stringify(e.groups ?? []),
      tz: String(e.tz ?? ""),
    }),
  },
  conditions: {
    endpoint: "/v1/time-ranges",
    guardedWrite: true,
    fields: [
      { key: "name", label: "Name", required: true, readOnlyOnEdit: true },
      { key: "start", label: "Start", required: true, validate: clockError, placeholder: "09:00" },
      { key: "end", label: "End", required: true, validate: clockError, placeholder: "18:00" },
      { key: "weekdays", label: "Weekdays", list: true,
        validate: v => v.split(",").every(d => /^(sun|mon|tue|wed|thu|fri|sat)$/i.test(d.trim())) ? "" : t("Use mon, tue, wed, thu, fri, sat or sun."), placeholder: "mon, tue, ..." },
      {
        key: "tz",
        label: "Time zone",
        type: "timezone",
        placeholder: "UTC",
        userZone: true,
        help: "Time zone hint",
      },
    ],
    build: (v) => ({
      name: v.name,
      start: v.start,
      end: v.end,
      weekdays: list(v.weekdays || ""),
      tz: v.tz,
    }),
    deletePath: (row) => `/v1/time-ranges/${encodeURIComponent(row[0])}`,
    fetchEntity: entityFrom("/v1/time-ranges", "time_ranges"),
    editPath: (name) => `/v1/time-ranges/${encodeURIComponent(name)}`,
    toForm: (e) => ({
      name: String(e.name ?? ""),
      start: String(e.start ?? ""),
      end: String(e.end ?? ""),
      weekdays: joinList(e.weekdays),
      tz: String(e.tz ?? ""),
    }),
  },
  "authorization-profiles": {
    endpoint: radiusProfileAPI,
    deletePath: (row) => `${radiusProfileAPI}/${encodeURIComponent(row[0])}`,
    fetchEntity: entityFrom(radiusProfileAPI, "radius_profiles"),
  },
  "command-sets": {
    endpoint: "/v1/command-sets",
    guardedWrite: true,
    presets: [
      {
        label: "Read-only preset",
        values: {
          default_action: "deny",
          entries: "permit show .*\npermit ping .*\npermit traceroute .*",
        },
      },
      {
        label: "Operations preset",
        values: {
          default_action: "deny",
          entries:
            "permit show .*\npermit conf t.*\npermit interface .*\npermit ping .*\npermit traceroute .*\ndeny write .*\ndeny reload.*\ndeny erase.*",
        },
      },
      {
        label: "Admin preset",
        values: {
          default_action: "permit",
          entries: "deny write erase.*\ndeny reload.*\ndeny format.*",
        },
      },
    ],
    fields: [
      {
        key: "platform",
        label: "Platform",
        type: "select",
        options: ["—", "cisco-ios", "cisco-nxos", "cisco-asa", "huawei-vrp"],
      },
      { key: "name", label: "Command rule group", required: true, readOnlyOnEdit: true },
      { key: "description", label: "Description" },
      {
        key: "default_action",
        label: "Default action",
        type: "select",
        options: ["", "deny", "permit"],
        optionLabels: {"":"Choose the unmatched action"},
        required: true,
        help: "An unmatched command follows this action.",
      },
      {
        key: "entries",
        label: "Command entries",
        type: "textarea",
        validate: value => {
          const bad = value.split("\n").findIndex(line => line.trim() && !/^(permit|deny)\s+\S/.test(line.trim()));
          return bad < 0 ? "" : t("Line {n} needs permit or deny followed by a command pattern.").replace("{n}", String(bad + 1));
        },
        placeholder: "permit show.*\ndeny conf.*\n(one per line: permit|deny regex)",
      },
    ],
    build: (v) => ({
      name: v.name,
      description: v.description,
      default_action: v.default_action,
      platform: v.platform && v.platform !== "—" ? v.platform : undefined,
      entries: (v.entries || "")
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => {
          const [action, ...rest] = l.split(/\s+/);
          return { action, pattern: rest.join(" ") };
        }),
    }),
    deletePath: (row) => `/v1/command-sets/${encodeURIComponent(row[0])}`,
    // Built-in rows ship with the binary and are read-only reference
    // templates — the backend rejects edits and deletes alike.
    isLocked: (row) => builtinCommandSets.has(String(row[0])),
    fetchEntity: entityFrom("/v1/command-sets", "command_sets"),
    editPath: (name) => `/v1/command-sets/${encodeURIComponent(name)}`,
    toForm: (e) => ({
      name: String(e.name ?? ""),
      description: String(e.description ?? ""),
      default_action: String(e.default_action || "deny"),
      platform: String(e.platform ?? "—"),
      entries: ((e.entries as { action: string; pattern: string }[]) ?? [])
        .map((r) => `${r.action} ${r.pattern}`)
        .join("\n"),
    }),
  },
  "shell-profiles": {
    endpoint: "/v1/tacacs-profiles",
    guardedWrite: true,
    // Per-vendor admin profiles ship as built-in rows seeded at startup
    // (see store.BuiltinTacacsProfiles) — they carry the privilege level
    // each platform actually honours, so users pick one instead of
    // assembling privilege/command-set combinations by hand.
    fields: [
      { key: "name", label: "Permission name", required: true, readOnlyOnEdit: true },
      { key: "description", label: "Description" },
      { key: "grant_mode", label: "Session authorization", type: "select", options: ["level","nxos","fortigate"],
        optionLabels: {level:"EXEC privilege (0–15)", nxos:"NX-OS role", fortigate:"FortiGate admin profile"} },
      { key: "priv_lvl", label: "EXEC privilege (0–15)", type: "select",
        options: ["", ...Array.from({length:16}, (_,n) => String(n))], optionLabels: {"":"Default level 1"},
        visible: v => !v.grant_mode || v.grant_mode === "level" },
      { key: "nxos_role", label: "NX-OS role", type: "select", options:["network-operator","network-admin"],
        visible: v => v.grant_mode === "nxos" },
      { key: "forti_source", label:"Profile source", type:"select", options:["custom","builtin"],
        optionLabels:{builtin:"Built-in",custom:"Custom"}, visible:v=>v.grant_mode==="fortigate" },
      { key: "forti_builtin", label:"Built-in FortiGate profile", type:"select", options:["","super_admin_readonly","super_admin"],
        optionLabels:{"":"—"}, required:true, visible:v=>v.grant_mode==="fortigate" && v.forti_source==="builtin" },
      { key: "admin_prof", label: "FortiGate admin profile", required:true, placeholder:"noc_readonly",
        help:"Use a profile name configured on the FortiGate.", visible: v => v.grant_mode === "fortigate" && v.forti_source !== "builtin" },
      { key: "memberof", label: "FortiGate remote group", visible: v => v.grant_mode === "fortigate" },
      { key: "enable_password", label: "Password", type: "password" },
    ],
    build: (v, editing) => {
      const mode = v.grant_mode || "level";
      const existingArgs: string[] = JSON.parse(v.other_args || "[]");
      const args = v.original_mode === "fortigate" && mode !== "fortigate"
        ? existingArgs.filter(a => !a.startsWith("vdom=")) : existingArgs;
      if (v.memberof?.trim() && (mode === "fortigate" || v.original_mode === mode)) {
        args.push("memberof=" + v.memberof.trim());
      }
      if (mode === "fortigate") {
        args.push("admin_prof=" + (v.forti_source==="builtin" ? v.forti_builtin : v.admin_prof.trim()));
      } else if (mode === "nxos") {
        args.push("nxos-role=" + (v.nxos_role || "network-operator"));
      }
      return {
        name:v.name, description:v.description, ...JSON.parse(v.stored_properties || "{}"), args,
        priv_lvl: (mode === "level" || mode === "nxos" && v.original_mode === mode) && v.priv_lvl ? Number(v.priv_lvl) : undefined,
        enable_password: editing ? (v.enable_password ?? "") : v.enable_password,
      };
    },
    deletePath: (row) => `/v1/tacacs-profiles/${encodeURIComponent(row[0])}`,
    // Built-in rows ship with the binary and are read-only reference
    // templates — the backend rejects edits and deletes alike.
    isLocked: (row) => builtinShellProfiles.has(String(row[0])),
    fetchEntity: entityFrom("/v1/tacacs-profiles", "tacacs_profiles"),
    editPath: (name) => `/v1/tacacs-profiles/${encodeURIComponent(name)}`,
    toForm: (e) => {
      const args = (e.args ?? []) as string[];
      const adminProfile = args.find(a => a.startsWith("admin_prof="));
      const nxosRole = args.find(a => a.startsWith("nxos-role="));
      const mode = adminProfile ? "fortigate" : nxosRole ? "nxos" : "level";
      return {
        name: String(e.name ?? ""),
        description: String(e.description ?? ""),
        grant_mode: mode, original_mode: mode,
        nxos_role: nxosRole?.slice(10) ?? "network-operator",
        forti_source: ["admin_prof=super_admin","admin_prof=super_admin_readonly"].includes(adminProfile ?? "") ? "builtin" : "custom",
        forti_builtin: adminProfile?.slice(11) ?? "",
        admin_prof: adminProfile?.slice(11) ?? "",
        memberof: args.find(a => a.startsWith("memberof="))?.slice(9) ?? "",
        other_args: JSON.stringify(args.filter(a => !a.startsWith("admin_prof=") && !a.startsWith("memberof=") && !a.startsWith("nxos-role="))),
        stored_properties: JSON.stringify({command_set:e.command_set,session_timeout:e.session_timeout,idle_timeout:e.idle_timeout}),
        priv_lvl: e.priv_lvl != null ? String(e.priv_lvl) : "",
        enable_password: "",
      };
    },
  },
  "device-groups": {
    endpoint: "/v1/groups/device",
    guardedWrite: true,
    fields: [
      { key: "name", label: "Group", required: true, readOnlyOnEdit: true },
      { key: "parent", label: "Parent group" },
      { key: "description", label: "Description" },
    ],
    build: (v) => ({ name: v.name, parent: v.parent, description: v.description }),
    deletePath: (row) => `/v1/groups/device/${encodeURIComponent(row[0])}`,
    fetchEntity: entityFrom("/v1/groups/device", "groups"),
    editPath: (name) => `/v1/groups/device/${encodeURIComponent(name)}`,
    toForm: (e) => ({
      name: String(e.name ?? ""),
      parent: String(e.parent ?? ""),
      description: String(e.description ?? ""),
    }),
  },
  "user-groups": {
    endpoint: "/v1/groups/user",
    fields: [
      { key: "name", label: "Group", required: true, readOnlyOnEdit: true },
      { key: "parent", label: "Parent group" },
      { key: "description", label: "Description" },
      {
        key: "tz",
        label: "Time zone",
        type: "timezone",
        placeholder: "Asia/Shanghai",
        help: "Group time zone hint",
      },
    ],
    build: (v) => ({ name: v.name, parent: v.parent, description: v.description, tz: v.tz }),
    deletePath: (row) => `/v1/groups/user/${encodeURIComponent(row[0])}`,
    fetchEntity: entityFrom("/v1/groups/user", "groups"),
    editPath: (name) => `/v1/groups/user/${encodeURIComponent(name)}`,
    toForm: (e) => ({
      name: String(e.name ?? ""),
      parent: String(e.parent ?? ""),
      description: String(e.description ?? ""),
      tz: String(e.tz ?? ""),
    }),
  },
  "endpoint-groups": {
    endpoint: "/v1/groups/endpoint",
    guardedWrite: true,
    fields: [
      { key: "name", label: "Group name", required: true, readOnlyOnEdit: true },
      { key: "parent", label: "Parent group" },
      { key: "description", label: "Description" },
    ],
    build: (v) => ({ name: v.name, parent: v.parent, description: v.description }),
    deletePath: (row) => `/v1/groups/endpoint/${encodeURIComponent(row[0])}`,
    fetchEntity: entityFrom("/v1/groups/endpoint", "groups"),
    editPath: (name) => `/v1/groups/endpoint/${encodeURIComponent(name)}`,
    toForm: (e) => ({
      name: String(e.name ?? ""),
      parent: String(e.parent ?? ""),
      description: String(e.description ?? ""),
    }),
  },
  admins: {
    endpoint: "/v1/admins",
    guardedWrite: true,
    fields: [
      { key: "username", label: "Administrator", required: true, readOnlyOnEdit: true },
      { key: "password", label: "Password", type: "password", requiredOnCreate: true, validate: passwordLengthError, placeholder: "≥ 8" },
      {
        key: "role",
        label: "Role",
        type: "select",
        required: true,
        options: ["", "auditor", "operator", "policy_admin", "super_admin"], optionLabels: {"": "Choose a role"},
      },
    ],
    build: (v, editing) => ({
      username: v.username,
      // PUT without a password keeps the current hash (role-only edit).
      ...(editing && !v.password ? {} : { password: v.password }),
      role: v.role,
      ...grantBody(v),
    }),
    onFieldChange:(key,v,prev)=>key==="role"&&v!==prev.role ? grantForm({}) : {},
    deletePath: (row) => `/v1/admins/${encodeURIComponent(row[0])}`,
    fetchEntity: entityFrom("/v1/admins", "admins"),
    editPath: (name) => `/v1/admins/${encodeURIComponent(name)}`,
    toForm: (e) => ({ username: String(e.username ?? ""), role: String(e.role ?? ""),...grantForm(e) }),
  },
  logging: {
    endpoint: "/v1/log-targets",
    guardedWrite: true,
    fields: [
      { key: "name", label: "Name", required: true, readOnlyOnEdit: true },
      { key: "host", label: "Host", required: true,
        validate: value => isIPAddress(value.trim()) || isHostname(value.trim().replace(/\.$/, "")) ? ""
          : getLang()==="en" ? "Enter a hostname or IP address." : "请输入主机名或 IP 地址。" },
      { key: "port", label: "Port", type: "number", min: 1, max: 65535, placeholder: "514" },
      { key: "transport", label: "Transport", type: "select", options: ["udp", "tcp"] },
      {
        key: "severity",
        label: "Severity",
        type: "select",
        options: ["info", "notice", "warning", "err", "crit", "alert", "emerg", "debug"],
      },
      { key: "enabled", label: "Status", type: "select", options: ["Enabled", "Disabled"] },
    ],
    build: (v) => ({
      name: v.name,
      type: "syslog",
      host: v.host.trim(),
      port: Number(v.port) || 514,
      transport: v.transport || "udp",
      severity: v.severity || "info",
      enabled: v.enabled !== "Disabled",
    }),
    deletePath: (row) => `/v1/log-targets/${encodeURIComponent(row[0])}`,
    fetchEntity: entityFrom("/v1/log-targets", "log_targets"),
    editPath: (name) => `/v1/log-targets/${encodeURIComponent(name)}`,
    toForm: (e) => ({
      name: String(e.name ?? ""),
      host: String(e.host ?? ""),
      port: String(e.port ?? ""),
      transport: String(e.transport ?? "udp"),
      severity: String(e.severity ?? "info"),
      enabled: en(e.enabled !== false),
    }),
  },
  pki: {
    endpoint: "/v1/certificates/generate",
    fields: [
      { key: "mode", label: "Mode", type: "select", options: ["self", "signed"] },
      { key: "ca", label: "Issuing CA", required: true, visible: v => v.mode === "signed", placeholder: "halocta-ca" },
      { key: "name", label: "Name", required: true, readOnlyOnEdit: true },
      { key: "cn", label: "Subject", required: true, placeholder: "halocta.example.org" },
      {
        key: "type",
        label: "Type",
        type: "select",
        options: ["eap", "admin", "portal", "node", "ca"],
      },
      { key: "hosts", label: "SAN", list: true, visible: v => v.type !== "ca", placeholder: "radius.example.org, 192.0.2.10" },
      { key: "days", label: "Validity (days)", type: "number", min: 1, max: 3650, placeholder: "825" },
      { key: "deploy", label: "Deploy to service", type: "select", options: ["No", "Yes"] },
    ],
    build: (v) => ({
      name: v.name,
      cn: v.cn,
      type: v.type || "eap",
      days: Number(v.days) || 825,
      deploy: v.deploy === "Yes",
    }),
    customSubmit: (v) => {
      const days = Number(v.days) || 825;
      if (v.mode === "signed") {
        return API.post("/v1/certificates/sign?intent=create", {
          ca: v.ca,
          name: v.name,
          cn: v.cn,
          type: v.type || "eap",
          hosts: list(v.hosts || ""),
          days,
          deploy: v.deploy === "Yes",
        });
      }
      return API.post("/v1/certificates/generate?intent=create", {
        name: v.name,
        cn: v.cn,
        type: v.type || "eap",
        hosts: list(v.hosts || ""),
        days,
        deploy: v.deploy === "Yes",
      });
    },
    onFieldChange: (key, value): Record<string, string> => {
      if (key === "type" && value === "ca") return { mode: "self", days: "3650" };
      if (key === "mode" && value === "signed") return { type: "eap" };
      return {};
    },
    deletePath: (row) => `/v1/certificates/${encodeURIComponent(row[0])}`,
    showResult: (res) => typeof res.key_pem === "string",
  },
};

// ─── Live API adapters: backend JSON → table rows. Cell values pass
// through t() at render time; keys without a translation fall through. ───
// The platform's own test login (docs/design.md, section 3.3): in the
// log, named as what it is.
const PROBE_USER = "hc-probe";
const cell = (v: unknown): string => (v === undefined || v === null || v === "" ? "—" : String(v));
const fmtTime = (v: unknown): string => {
  if (!v) return "—";
  const d = new Date(String(v));
  if (Number.isNaN(d.getTime())) return "—";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
};
const fetchEndpoints = () =>
  API.get("/v1/endpoints").then((d) =>
    ((d.endpoints ?? []) as Record<string, unknown>[]).map((e) => [
      cell(e.mac),
      cell(e.name),
      vendorName(e.vendor as Vendor | undefined, getLang() === "en"),
      t(String(e.device_type || "Unspecified")),
      (e.groups as string[])?.join(", ") || "—",
      cell(e.description),
      e.enabled ? "Enabled" : "Disabled",
    ]),
  );

async function certificateDirectoryUsers() {
  const result = await API.get("/v1/users");
  return ((result.users ?? []) as {username:string;full_name?:string;disabled?:boolean;email?:string;upn?:string}[])
    .filter(user => user.username && !user.disabled)
    .map(user => ({account:user.username,label:user.full_name || user.username,email:user.email,upn:user.upn}));
}

const fetchUsers = () =>
  API.get("/v1/users").then((d) =>
    ((d.users ?? []) as Record<string, unknown>[]).map((u) => [
      cell(u.username),
      cell(u.full_name),
      (u.groups as string[])?.join(", ") || "—",
      u.mfa_enabled ? "MFA" : "Password",
      u.disabled ? "Disabled" : "Active",
    ]),
  );

const fetchSessions = () =>
  API.get("/v1/sessions").then((d) => {
    const english = getLang() === "en";
    return ((d.sessions ?? []) as Record<string, unknown>[]).map((s) => {
      const endpoint = s.protocol === "radius" ? s.endpoint as RadiusEndpoint | undefined : undefined;
      const dhcp = endpoint?.dhcp;
      return [
        cell(s.id),
        cell(s.username),
        sessionMAC(endpoint, english),
        s.protocol === "radius" ? sessionEndpointType(endpoint, english) : "—",
        cell(s.nas),
        cell(s.port),
        cell(s.protocol),
        fmtTime(s.started_at),
        cell(s.site),
        cell(s.node),
        cell(s.acct_session_id),
        cell(s.disconnect_status),
        dhcp?.network || "",
        dhcp?.os_family || "",
        dhcp?.evidence || "",
        dhcpPlatform(dhcp),
        dhcp?.assigned_ip || "",
        s.protocol==="radius" ? String(s.framed_ip || dhcp?.assigned_ip || "") : "",
        s.protocol==="radius" ? s.framed_ip ? "RADIUS accounting" : dhcp?.assigned_ip ? "DHCP lease" : "" : "",
        endpoint?.name || "",
        accessType(s), accessBasis(s,english), accessLabel(accessType(s),english),
      ];
    });
  });

const fetchAudit = () =>
  API.get("/v1/audit?limit=200").then((d) =>
    ((d.entries ?? []) as Record<string, unknown>[]).map((a) => [
      fmtTime(a.time),
      cell(a.username),
      cell(a.action),
      typeof a.detail === "object" && a.detail !== null ? JSON.stringify(a.detail) : cell(a.detail),
    ]),
  );

// referenceMap builds "object name → who references it" from the live
// policies (and, for command rules, the shell profiles that carry them), so
// the object pages can show their callers instead of a bare description.
async function referenceMaps(include=true) {
  if(!include)return {byProfile:{} as Record<string,string>,byRadius:{} as Record<string,string>,byCommandSet:{} as Record<string,string>};
  const [pol, prof] = await Promise.all([
    API.get("/v1/policies").then((d) => (d.policies ?? []) as Record<string, any>[]),
    API.get("/v1/tacacs-profiles")
      .then((d) => (d.tacacs_profiles ?? []) as Record<string, any>[])
      .catch(() => []),
  ]);
  const byProfile: Record<string, string[]> = {}; // tacacs profile name → policies
  const byRadius: Record<string, string[]> = {}; // radius profile name → policies
  for (const p of pol) {
    const o = p.outputs ?? {};
    if (o.tacacs_profile) (byProfile[o.tacacs_profile] ??= []).push(String(p.name));
    if (o.radius_profile) (byRadius[o.radius_profile] ??= []).push(String(p.name));
  }
  const byCommandSet: Record<string, string[]> = {}; // command rule group → shell profiles → policies
  for (const pr of prof) {
    const users = byProfile[pr.name] ?? [];
    for (const cs of [pr.command_set].flat()) {
      if (!cs) continue;
      (byCommandSet[cs] ??= []).push(...users);
    }
  }
  const fmt = (m: Record<string, string[]>) =>
    Object.fromEntries(Object.entries(m).map(([k, v]) => [k, Array.from(new Set(v)).join(", ")]));
  return { byCommandSet: fmt(byCommandSet), byProfile: fmt(byProfile), byRadius: fmt(byRadius) };
}

const PLATFORM_LABELS: Record<string, string> = {
  "cisco-ios": "Cisco IOS/IOS-XE",
  "cisco-nxos": "Cisco NX-OS",
  "cisco-asa": "Cisco ASA",
  "huawei-vrp": "Huawei VRP",
};

// Names of the rows the backend ships as built-ins, updated on every
// fetch; the editors use them to lock those rows read-only.
const builtinCommandSets = new Set<string>();
const builtinShellProfiles = new Set<string>();

const fetchCommandSets = () =>
  API.get("/v1/command-sets").then((d) =>
    ((d.command_sets ?? []) as Record<string, unknown>[]).map((c) => {
      if (c.builtin) builtinCommandSets.add(String(c.name));
      else builtinCommandSets.delete(String(c.name));
      return [
        cell(c.name),
        c.builtin ? `${t("Built-in")} · ${cell(c.description)}` : cell(c.description),
        c.platform ? (PLATFORM_LABELS[String(c.platform)] ?? String(c.platform)) : "通用",
        String(((c.entries as unknown[]) ?? []).length),
        c.default_action === "deny" ? "Deny any unmatched" : "Permit any unmatched",
      ];
    }),
  );

const fetchShellProfiles = () =>
  API.get("/v1/tacacs-profiles").then((d) =>
    ((d.tacacs_profiles ?? []) as Record<string, unknown>[]).map((p) => {
      if (p.builtin) builtinShellProfiles.add(String(p.name));
      else builtinShellProfiles.delete(String(p.name));
      const grant = ((p.args ?? []) as string[]).find(a => a.startsWith("admin_prof=") || a.startsWith("nxos-role="));
      return [
        cell(p.name),
        `${t(p.builtin ? "Built-in" : "Custom")} · ${cell(p.description)}`,
        grant ? grant.slice(grant.indexOf("=") + 1) : cell(p.priv_lvl),
        cell(p.session_timeout),
      ];
    }),
  );

const fetchRadiusProfiles = () =>
  API.get("/v1/radius-profiles").then((d) =>
    ((d.radius_profiles ?? []) as Record<string, unknown>[]).map((p) => [
      cell(p.name),
      cell(p.description),
      cell(p.vlan),
      describeSeconds(String(p.session_timeout ?? ""), getLang()==="en") || cell(p.session_timeout),
      p.acl
        ? `${radiusACLLabel(String((p.acl as { format?: string }).format ?? ""))} · ${t("{count} ACL rules").replace(
            "{count}",
            String((p.acl as { rules?: string[] }).rules?.length ?? 0),
          )}`
        : cell(p.filter_id),
    ]).sort(([left], [right]) => left.localeCompare(right)),
  );

const fetchIdentitySources = () =>
  API.get("/v1/identity-sources").then((d) =>
    ((d.identity_sources ?? []) as Record<string, unknown>[]).map((i) =>
      i.builtin
        ? [cell(i.name), t("Builtin"), `${i.users ?? 0} ${t("users")}`, "—", "—"]
        : [
            cell(i.name),
            cell(i.type),
            cell(i.url),
            cell(i.base_dn),
            i.start_tls ? "StartTLS" : "—",
          ],
    ),
  );

// ManagementAuthPage is the dedicated Admin Access page: how directory
// users authenticate to the management plane and what roles they get.
function ManagementAuthPage({canWrite}: {canWrite: boolean}) {
  return (
    <section className="management-auth-page">
      <PageHeader
        title={t("Management Authentication")}
        description={t(
          "How administrators authenticate: local accounts always work; directory users log in through the identity chain with groups or explicit assignments mapping to admin roles.",
        )}
      />
      <AdminAccessPanel canWrite={canWrite} />
    </section>
  );
}

// AdminAccessPanel configures directory authentication for the management
// plane, styled like the rest of the form system (editor-section blocks).
const AdminAccessPanel = ({ canWrite }: { canWrite: boolean }) => {
  const [enabled, setEnabled] = useState(false);
  const [defaultRole, setDefaultRole] = useState("");
  const [rows, setRows] = useState<{ group: string; role: string }[]>([]);
  const [userRows, setUserRows] = useState<{ username: string; role: string }[]>([]);
  const [knownGroups, setKnownGroups] = useState<string[]>([]);
  const [sources, setSources] = useState<{ name: string; type: string }[]>([]);
  const [pickSrc, setPickSrc] = useState("");
  const [pickQ, setPickQ] = useState("");
  const [pickRes, setPickRes] = useState<{ username: string; dn: string }[] | null>(null);
  const [pickErr, setPickErr] = useState("");
  const [probeU, setProbeU] = useState("");
  const [probeP, setProbeP] = useState("");
  const [probeOut, setProbeOut] = useState<Record<string, unknown> | null>(null);
  const [saved, setSaved] = useState("");
  const [busy, setBusy] = useState(false);

  const [loaded, setLoaded] = useState(false);
  const [problem, setProblem] = useState("");
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    let active = true;
    setLoaded(false); setProblem("");
    API.get("/v1/settings/admin")
      .then((d) => {
        if (!active) return;
        setLoaded(true);
        const v = (d.value ?? {}) as {
          enabled?: boolean;
          group_roles?: Record<string, string>;
          user_roles?: Record<string, string>;
          default_role?: string;
        };
        setEnabled(!!v.enabled);
        setDefaultRole(v.default_role ?? "");
        setRows(Object.entries(v.group_roles ?? {}).map(([group, role]) => ({ group, role })));
        setUserRows(
          Object.entries(v.user_roles ?? {}).map(([username, role]) => ({ username, role })),
        );
      })
      .catch(e => { if (active) setProblem(said(e)); });
    API.get("/v1/identity-sources")
      .then((d) => {
        if (!active) return;
        const groups = new Set<string>();
        const list = ((d.identity_sources ?? []) as Record<string, unknown>[]).filter(
          (s) => !s.builtin,
        );
        setSources(list.map((s) => ({ name: String(s.name), type: String(s.type) })));
        setPickSrc((prev) => prev || (list.length ? String(list[0].name) : ""));
        for (const s of list) {
          const gm = (s.group_map ?? {}) as Record<string, string[]>;
          for (const gs of Object.values(gm)) gs.forEach((g) => groups.add(g));
          ((s.default_groups as string[]) ?? []).forEach((g) => groups.add(g));
        }
        setKnownGroups([...groups].sort());
      })
      .catch(() => {});
    return () => { active = false; };
  }, [revision]);

  const save = () => {
    if (!canWrite || !loaded || busy) return;
    setSaved(""); setProblem("");
    const groupRoles: Record<string, string> = Object.create(null);
    for (const row of rows) {
      const name = row.group.trim();
      if (!name || !row.role || name in groupRoles) { setProblem(t("Each mapping needs a unique name and a role.")); return; }
      groupRoles[name] = row.role;
    }
    const userRoles: Record<string, string> = Object.create(null);
    for (const row of userRows) {
      const name = row.username.trim();
      if (!name || !row.role || name in userRoles) { setProblem(t("Each mapping needs a unique name and a role.")); return; }
      userRoles[name] = row.role;
    }
    setBusy(true);
    API.put("/v1/settings/admin", {
      enabled,
      group_roles: groupRoles,
      user_roles: userRoles,
      default_role: defaultRole,
    })
      .then(() => {
        setSaved(t("Saved"));
        window.setTimeout(() => setSaved(""), 1500);
        setBusy(false);

      })
      .catch(e => {
        setProblem(said(e));
        setBusy(false);
      });
  };

  const search = () => {
    setPickRes(null);
    setPickErr("");
    if (!pickSrc) return;
    API.post(`/v1/identity-sources/${encodeURIComponent(pickSrc)}/search`, { query: pickQ })
      .then((d) => {
        if (d.error) setPickErr(String(d.error));
        else setPickRes((d.users ?? []) as { username: string; dn: string }[]);
      })
      .catch((e) => setPickErr(String(e?.message ?? e)));
  };

  const probe = () => {
    setProbeOut(null);
    API.post("/v1/admin-access/probe", { username: probeU, password: probeP })
      .then(setProbeOut)
      .catch((e) => setProbeOut({ error: String(e?.message ?? e) }));
  };

  const roleOpts = ["auditor", "operator", "policy_admin", "super_admin"];
  return (
    <div className="panel admin-auth-panel">
      {problem && <p role="alert">{problem} {!loaded && <button className="link-button" onClick={() => setRevision(n=>n+1)}>{t("Retry")}</button>}</p>}
      <fieldset className="admin-auth-fields" disabled={!canWrite || !loaded || busy}>
      {/* ── 启用 ── */}
      <div className="editor-section">
        <h3>{t("Management-plane login")}</h3>
        <label className="toggle-row">
          <div>
            <strong>{t("Allow directory users to log in")}</strong>
            <small>
              {t(
                "Directory users log in through the identity chain; local administrators always take precedence.",
              )}
            </small>
          </div>
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        </label>
      </div>

      {enabled && (
        <>
          {/* ── 组映射 ── */}
          <div className="editor-section">
            <h3>{t("Group mapping")}</h3>
            <p className="section-help">
              {t(
                "Platform groups from the identity sources' group mapping; the strongest role wins.",
              )}
            </p>
            {rows.length === 0 && knownGroups.length === 0 && (
              <p className="section-help">
                {t("No platform groups yet — configure group mapping on an identity source first.")}
              </p>
            )}
            {rows.map((r, i) => (
              <div key={i} className="admin-mapping-row">
                <select
                  aria-label={t("Group")} value={r.group}
                  onChange={(e) =>
                    setRows((v) => v.map((x, j) => (j === i ? { ...x, group: e.target.value } : x)))
                  }

                >
                  <option value="">{t("Select group…")}</option>
                  {(r.group && !knownGroups.includes(r.group) ? [r.group,...knownGroups] : knownGroups).map((g) => (
                    <option key={g} value={g}>
                      {g}
                    </option>
                  ))}
                </select>
                <span className="admin-map-arrow" aria-hidden="true">→</span>
                <select
                  aria-label={t("Role") + " · " + (r.group || String(i+1))} value={r.role}
                  onChange={(e) =>
                    setRows((v) => v.map((x, j) => (j === i ? { ...x, role: e.target.value } : x)))
                  }

                >
                  {roleOpts.map((ro) => (
                    <option key={ro} value={ro}>
                      {ro}
                    </option>
                  ))}
                </select>
                <button
                  className="icon-button bordered" aria-label={t("Remove") + " · " + (r.group || String(i+1))}
                  onClick={() => setRows((v) => v.filter((_, j) => j !== i))}
                >
                  <Icon name="close" size={13} />
                </button>
              </div>
            ))}
            <button
              className="add-condition"
              onClick={() => setRows((v) => [...v, { group: "", role: "auditor" }])}
              disabled={knownGroups.length === 0}
            >
              <Icon name="plus" size={14} /> {t("Add mapping")}
            </button>
          </div>

          {/* ── 授权用户 ── */}
          <div className="editor-section">
            <h3>{t("Authorized users")}</h3>
            <p className="section-help">{t("Explicit per-user roles win over group mapping.")}</p>
            {userRows.map((r, i) => (
              <div key={i} className="admin-mapping-row">
                <strong className="admin-account-name">{r.username}</strong>
                <span className="admin-map-arrow" aria-hidden="true">→</span>
                <select
                  aria-label={t("Role") + " · " + r.username} value={r.role}
                  onChange={(e) =>
                    setUserRows((v) =>
                      v.map((x, j) => (j === i ? { ...x, role: e.target.value } : x)),
                    )
                  }

                >
                  {roleOpts.map((ro) => (
                    <option key={ro} value={ro}>
                      {ro}
                    </option>
                  ))}
                </select>
                <button
                  className="icon-button bordered" aria-label={t("Remove") + " · " + r.username}
                  onClick={() => setUserRows((v) => v.filter((_, j) => j !== i))}
                >
                  <Icon name="close" size={13} />
                </button>
              </div>
            ))}
            <div className="admin-input-row"><label>{t("Identity source")}
              <select
                value={pickSrc}
                onChange={(e) => setPickSrc(e.target.value)}

              >
                {sources.map((s) => (
                  <option key={s.name} value={s.name}>
                    {s.name}
                  </option>
                ))}
              </select>
              </label><label>{t("Username")}<input
                value={pickQ}
                onChange={(e) => setPickQ(e.target.value)}
                placeholder={t("Search users…")}
              /></label>
              <button className="button secondary compact" onClick={search} disabled={!pickSrc}>
                <Icon name="search" size={13} /> {t("Search")}
              </button>
            </div>
            {pickErr && (
              <p className="section-help" style={{ color: "var(--red)" }}>
                {pickErr}
              </p>
            )}
            {pickRes && pickRes.length === 0 && (
              <p className="section-help">{t("No matching objects")}</p>
            )}
            {pickRes && pickRes.length > 0 && (
              <div className="admin-search-results">
                {pickRes.map((u) => (
                  <button
                    key={u.dn}
                    className="button secondary compact"
                    onClick={() => {
                      if (!userRows.some((x) => x.username === u.username))
                        setUserRows((v) => [...v, { username: u.username, role: "auditor" }]);
                      setPickRes(null);
                      setPickQ("");
                    }}
                  >
                    <Icon name="plus" size={13} /> {u.username}
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* ── 默认角色 ── */}
          <div className="editor-section">
            <h3>{t("Default role")}</h3>
            <p className="section-help">
              {t(
                "Granted to directory users with neither an explicit assignment nor a mapped group.",
              )}
            </p>
            <div className="admin-default-role">
              <select aria-label={t("Default role")}
                value={defaultRole}
                onChange={(e) => setDefaultRole(e.target.value)}
              >
                <option value="">{t("Denied")}</option>
                {roleOpts.map((ro) => (
                  <option key={ro} value={ro}>
                    {ro}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </>
      )}

      {/* ── 登录测试 ── */}
      <div className="editor-section">
        <h3>{t("Login test")}</h3>
        <p className="section-help">
          {t("Test the saved login settings without starting a session.")}
        </p>
        <form className="admin-input-row" onSubmit={e=>{e.preventDefault();if(probeU.trim() && probeP)probe()}}><label>{t("Username")}
          <input
            value={probeU}
            onChange={(e) => setProbeU(e.target.value)}
            autoComplete="off"
          /></label><label>{t("Password")}
          <input
            type="password"
            value={probeP}
            onChange={(e) => setProbeP(e.target.value)}
            autoComplete="off"
          /></label>
          <button
            className="button secondary compact"
            type="submit"
            disabled={!probeU.trim() || !probeP}
          >
            {t("Test connection")}
          </button>
        </form>
        {probeOut &&
          (probeOut.error ? (
            <p className="section-help" style={{ color: "var(--red)" }}>
              {String(probeOut.error)}
            </p>
          ) : probeOut.authenticated ? (
            <div className="validation-banner">
              <Icon name={probeOut.role ? "check" : "warning"} size={16} />
              <div>
                <strong>
                  {probeU} — {String(probeOut.source)}
                  {probeOut.role ? ` · ${String(probeOut.role)}` : ""}
                </strong>
                <p>
                  {probeOut.role ? t("Granted") : t("Denied")} · {String(probeOut.reason)}
                  {Array.isArray(probeOut.groups) && probeOut.groups.length > 0
                    ? ` · ${probeOut.groups.join(", ")}`
                    : ""}
                </p>
              </div>
            </div>
          ) : (
            <div className="warning-banner">
              <Icon name="warning" size={16} />
              <p>{String(probeOut.reason)}</p>
            </div>
          ))}
      </div>

      {/* ── 保存 ── */}
      <div className="admin-auth-footer">
        <div>
          {saved && <small role="status">{saved}</small>}
          <button className="button primary" onClick={save} disabled={busy}>
            {t("Save settings")}
          </button>
        </div>
      </div>
      </fieldset>
    </div>
  );
};

const fetchAdmins = () =>
  API.get("/v1/admins").then((d) =>
    ((d.admins ?? []) as Record<string, unknown>[]).map((a) => [
      cell(a.username),
      a.source === "external" ? t("Directory") : t("Local"),
      roleLabel(String(a.role),String(a.role_name||"")),
      a.role && String(a.role).startsWith("custom_") ?
        [a.global_access ? (getLang()==="en"?"Instance":"实例共享"):"",...(a.sites as string[]||[]),
          (a.portals as string[])?.length ? (a.portals as string[]).length+(getLang()==="en"?" portals":" 个门户"):""].filter(Boolean).join(" · ")||"—" :
        (getLang()==="en"?"Built-in":"内置范围"),
      fmtTime(a.valid_until),
    ]),
  );

const fetchRoles = () =>
  API.get("/v1/roles").then((d) =>
    Object.entries((d.roles ?? {}) as Record<string, Record<string, boolean>>).map(
      ([role, perms]) => [
        role,
        Object.entries(perms)
          .filter(([, v]) => v)
          .map(([k]) => k)
          .join(" / "),
      ],
    ),
  );

const fetchCerts = () =>
  API.get("/v1/certificates").then((d) =>
    ((d.certificates ?? []) as Record<string, unknown>[]).map((c) => [
      cell(c.name),
      cell(c.type),
      cell(c.subject),
      cell(c.issuer),
      cell(c.not_after),
      cell(c.status),
    ]),
  );

const fetchGroups = (kind: string) => () =>
  API.get(`/v1/groups/${kind}`).then((d) =>
    ((d.groups ?? []) as Record<string, unknown>[]).map((g) => {
      const row = [cell(g.name), cell(g.parent), cell(g.description)];
      // Only user groups carry a time zone (members inherit it).
      if (kind === "user") {
        const links = (g.ad_groups ?? []) as ADLink[];
        row.push(zoneText(g.tz), links.map(l => l.name + " · " + l.source + (l.path ? " / " + l.path : "")).join("\n"));
      }
      return row;
    }),
  );

const fetchLogTargets = () =>
  API.get("/v1/log-targets").then((d) =>
    ((d.log_targets ?? []) as Record<string, unknown>[]).map((l) => [
      cell(l.name),
      `${cell(l.host)}:${cell(l.port)}`,
      cell(l.transport),
      cell(l.severity),
      l.enabled ? "Enabled" : "Disabled",
    ]),
  );

const fetchSettings = (section: string) => () =>
  API.get(`/v1/settings/${section}`).then((d) => {
    const v = (d.value ?? {}) as Record<string, unknown>;
    const entries = Object.entries(v);
    return entries.map(([k, val]) => [k, typeof val === "object" ? JSON.stringify(val) : String(val)]);
  });

const fetchTimeRanges = () =>
  API.get("/v1/time-ranges").then((d) =>
    ((d.time_ranges ?? []) as Record<string, unknown>[]).map((tr) => [
      cell(tr.name),
      ((tr.weekdays as string[]) ?? []).join(", ") || "—",
      cell(tr.start),
      cell(tr.end),
      zoneText(tr.tz, "UTC"),
    ]),
  );

const fetchSequences = () =>
  API.get("/v1/identity-sequences").then((d) =>
    ((d.identity_sequences ?? []) as Record<string, unknown>[]).map((q) => [
      cell(q.name),
      ((q.sources as string[]) ?? []).join(" → ") || "—",
      cell(q.description),
    ]),
  );

// ─── The distributed deployment as the API answers it ───
type NodeStatus = {
  config_version?: number;
  snapshot_age_s?: number;
  version?: string;
  services?: string[];
  queue?: Record<string, number>; // events waiting, per kind
  disk_used_pct?: number; // -1 when unknown
  details?: Record<string, unknown>;
  // How each protocol service said it was doing when the agent last asked.
  service_status?: Record<
    string,
    {
      reporting?: boolean;
      accounting_forward?: Record<string,ForwardStatus>;
      reported_s_ago?: number;
      sources?: { name: string; state: string; consecutive_failures?: number }[];
    }
  >;
};
type NodeRow = {
  id: string;
  service_revision?: number;
  name?: string;
  site: string;
  services?: string[];
  version?: string;
  enrolled?: boolean;
  pending?: boolean;
  disabled?: boolean;
  config_version?: number;
  last_seen?: string;
  status?: NodeStatus;
};
type SiteRow = {
  name: string;
  previous_names?:string[];
  global?: boolean;
  description?: string;
  nodes?: number;
  // The site's settings as the management node shows them. No secret is
  // among them: a key is each device's own.
  settings?: Record<string, unknown>;
};
type ManagementRow = { host?:ManagementHost; site?: string; native_release?: string; software_updates?: Record<string, {state:string;digest:string}>; native_installer?: boolean; name?: string; version?: string; config_version?: number };
type Deployment = { serviceRoles?:LoginRole[]; nodes: NodeRow[]; sites: SiteRow[]; management: ManagementRow };
type Enrollment = { id: string; token: string; site: string; services: string[] };
// A kind the management node refuses because events before it are missing:
// it acknowledged `acked`, and the node's oldest event is `next`.
type EventGap = { acked: number; next: number };

// fetchDeployment reads the sites and the nodes under them, and the
// management node itself.
const fetchDeployment = async (): Promise<Deployment> => {
  const [n, s] = await Promise.all([API.get("/v1/nodes"), API.get("/v1/sites")]);
  return {
    nodes: (n.nodes ?? []) as NodeRow[],
    management: (n.management ?? {}) as ManagementRow,
    serviceRoles: (n.service_roles ?? []) as LoginRole[],
    sites: (s.sites ?? []) as SiteRow[],
  };
};

// AlertRow is one line of the alert feed. A node alert carries what it is
// about — its code, node, site and numbers — so that it is worded here;
// its message from the API is English.
type AlertRow = {
  nas_ip?:string; certificate?:string; observed_at?:string; expires_on?:string; attempts?:number;
  severity: string;
  category: string;
  message: string;
  code?: string;
  node?: string;
  site?: string;
  kind?: string;
  // An alert about a device's key names the device.
  device?: string;
  acked?: number;
  next?: number;
  lost?: number;
  minutes?: number;
  pct?: number;
  source?: string;
  failures?: number;
};
function alertDestination(a:AlertRow) {
  if(a.nas_ip)return "#/authentication-log?"+new URLSearchParams({source:"local",nas_ip:a.nas_ip,result:"failure",hours:"24",exclude_probes:"1",...(a.observed_at?{before:a.observed_at}:{})});
  if(a.certificate)return "#/ca-inventory?"+new URLSearchParams({certificate:a.certificate});
  if(a.code==="radius.eap_ca" || a.code==="node.radius_certificate")return "#/radius-settings";
  if(a.code?.startsWith("key.") && a.device)return "#/devices?"+new URLSearchParams({source:"local",device:a.device});
  if(a.node)return "#/deployment?"+new URLSearchParams({node:a.node,site:a.site || ""});
  return "";
}
function alertId(a:AlertRow) {
  return JSON.stringify([a.category,a.code,a.node,a.site,a.kind,a.source,a.device,a.nas_ip,a.certificate,alertDestination(a)?"":a.message]);
}
function AlertLink({alert,bell=false,onFollow}:{alert:AlertRow;bell?:boolean;onFollow?():void}) {
  const href=alertDestination(alert);
  const id=alertId(alert);
  const ref=useRef<HTMLAnchorElement>(null);
  useEffect(()=>{
    const focus=()=>{const origin=history.state?.alertOrigin;if(origin?.id===id && origin.bell===bell)ref.current?.focus();};
    focus();
    window.addEventListener("popstate",focus);
    return ()=>window.removeEventListener("popstate",focus);
  },[id,bell]);
  if(!href)return <>{alertText(alert)}</>;
  return <a href={href} ref={ref} onClick={e=>{
    if(e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||e.button!==0)return;
    e.preventDefault();
    history.replaceState({...history.state,alertOrigin:{id,bell}},"");
    history.pushState({fromAlert:true},"",href);
    onFollow?.();
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  }}>{alertText(alert)}</a>;
}
function alertText(a: AlertRow) {
  if (a.code === "radius.eap_ca" || a.code === "node.radius_certificate") {
    if (getLang()!=="zh") return a.message;
    if (a.code==="radius.eap_ca" && a.message==="RADIUS 802.1X: configure eap_ca in RADIUS settings")
      return "802.1X 尚未指定证书颁发机构，请在 RADIUS 设置中选择 EAP 使用的 CA。";
    return "RADIUS 证书异常 · "+a.message;
  }
  if (a.code?.startsWith("key.")) return keyAlertText(a);
  if (a.code?.startsWith("node.") && a.node) return nodeAlertText(a);
  if (getLang()==="zh") {
    if (a.nas_ip && a.attempts && a.pct!=null) return `${a.nas_ip} 近 24 小时认证 ${a.attempts} 次，失败率 ${a.pct}%`;
    if (a.certificate && a.expires_on) return a.certificate+(a.severity==="critical"?" 已于 ":" 将于 ")+a.expires_on+" 到期";
  }
  return a.message;
}
// keyAlertText words an alert about a device's key.
function keyAlertText(a: AlertRow): string {
  const who = a.device ?? a.node ?? "";
  if (a.code === "key.due")
    return t("{device}: its key is due for replacement.").replace("{device}", who);
  if (a.code === "key.failed")
    return t(
      "{device}: a change of key is under way and the last try to write the device failed.",
    ).replace("{device}", who);
  if (a.code === "key.overdue")
    return t("{device}: still on the old key after the time it was given.").replace(
      "{device}",
      who,
    );
  return t("{device}: the old key is withdrawn and it never took the new one.").replace(
    "{device}",
    who,
  );
}

// A node is online while it reports at least once every two minutes.
const ONLINE_WITHIN_MS = 2 * 60 * 1000;
const nodeOnline = (n: NodeRow) =>
  !!n.enrolled &&
  !n.disabled &&
  !!n.last_seen &&
  Date.now() - new Date(n.last_seen).getTime() < ONLINE_WITHIN_MS;

// HealthRow is one line of the health lists: the management node first,
// then the enrolled nodes. state says what is wrong with a node that is
// not healthy.
type HealthRow = { id?: string; target?:string; name: string; detail: string; ok: boolean; state: string };
const nodeHealth = async (): Promise<HealthRow[]> => {
  const d = (await API.get("/v1/nodes")) as { nodes?: NodeRow[]; management?: ManagementRow; service_roles?:LoginRole[] };
  const m = d.management ?? {};
  const en=getLang()==="en";
  const agents=d.nodes ?? [];
  const roles=d.service_roles ?? [];
  const host=m.host;
  const local=agents.find(n=>n.id===host?.agent_node);
  const ssoProblem=(target:string)=> {
    const role=roles.find(r=>(r.host||r.target)===target && r.enabled &&
      (r.node_disabled || !r.last_seen || !r.key_matches || !(Date.now()-Date.parse(r.last_seen)<=60000)));
    return role ? "SSO · "+loginState(role,en) : "";
  };
  function issue(n:NodeRow) {
    if (!n.enrolled) return t("Awaiting enrollment");
    if (n.disabled) return t("Revoked");
    if (!hasHeartbeat(n)) return t("Offline");
    return protocolIssue(n,en) || (nodeGaps(n).length ? t("Events held back") : "") ||
      (m.config_version!=null && n.config_version!=null && n.config_version!==m.config_version ?
        (en?"Configuration out of sync":"配置未同步") : "");
  }
  const health:HealthRow[] = [];
  if(m.config_version!=null) {
    const protocols=host?.protocols ?? [];
    const state = host?.apply_error ? (en?"Protocol configuration failed":"协议配置失败") :
      host && host.revision!==host.applied ? (en?"Protocol changes pending":"协议待应用") :
      (protocols.length ? local ? issue({...local,services:protocols}) : (en?"Awaiting agent":"等待代理上报") : "") ||
      ssoProblem("management");
    health.push({ id:local?.id || "management", target:"management", name:String(m.name??"management"),
      detail:[t("Management node"),...protocols.map(protocolName),m.version].filter(Boolean).join(" · "),ok:!state,state });
  }
  for(const n of agents) {
    if(!n.enrolled || n.disabled || (n===local && m.config_version!=null)) continue;
    const state=issue(n) || ssoProblem("site/"+n.id);
    health.push({id:n.id,name:n.name||n.id,detail:[n.site,n.services?.map(protocolName).join(", "),n.version].filter(Boolean).join(" · "),ok:!state,state});
  }
  for (const r of roles.filter(r=>r.enabled && r.target.startsWith("sso/") && r.host!=="management")) {
    const state=ssoProblem(r.host||r.target);
    health.push({id:r.target.slice(4),target:r.target,name:r.target.slice(4),detail:"SSO",ok:!state,state});
  }
  return health;
};

const resourcePages: Record<string, ResourceDefinition> = {
  devices:{
    title:"Network Devices",crumb:"Network Resources",description:getLang()==="en"?"Registered devices in this instance.":"当前管理实例登记的网络设备。",
    action:"",columns:[t("Name"),"IP",t("Site"),t("Vendor"),t("Description")],statusColumn:false,rows:[],
    fetchRows:async()=>((await API.get("/v1/devices")).devices||[]).map((d:Record<string,unknown>)=>[d.name,d.ip,d.site,d.vendor,d.description].map(cell))
  },
  "access-points":{
    title:"Wireless APs",crumb:"Network Resources",description:getLang()==="en"?"Registered wireless access points.":"当前管理实例登记的无线接入点。",
    action:"",columns:[t("Name"),t("Site"),getLang()==="en"?"Controller":"控制器","BSSID"],statusColumn:false,rows:[],
    fetchRows:async()=>((await API.get("/v1/access-points")).access_points||[]).map((d:Record<string,unknown>)=>[d.name,d.site,d.controller,(d.bssids as string[]||[]).join(", ")].map(cell))
  },
  endpoints: {
    title: "Endpoint inventory",
    crumb: t("Network Resources"),
    description: getLang() === "en" ? "Register MAC addresses and assign endpoint groups for network access policies." : "登记终端 MAC 地址和类型，并分配接入策略使用的终端组。",
    action: t("Add endpoint"),
    columns: ["MAC", t("Name"), t("Registered organization"), t("Endpoint type"), t("Endpoint Groups"), t("Description"), t("Status")],
    fetchRows: fetchEndpoints,
    rows: [],
  },
  // Internal users are a managed resource: added, edited and removed here
  // through the users editor, like the other identity objects.
  users: {
    title: "User Directory",
    crumb: t("Identity Management"),
    description: t("Manage local user identities and group membership."),
    action: t("Add user"),
    columns: [t("Username"), t("Display name"), t("User groups"), t("Authentication"), t("Status")],
    fetchRows: fetchUsers,
    rows: [],
  },
  "active-sessions": {
    title: "Active Sessions",
    crumb: "Monitoring",
    description: getLang() === "en" ? "Find who is connected, which device reported the connection and when it started. Open a session to investigate its authentication history." : "查看谁在连接、经由哪台设备接入，以及连接开始的时间。打开会话可追查该用户的认证记录。",
    action: t("Refresh"),
    columns: ["Session ID", t("Username"), "MAC", t("Endpoint type"), "NAS", t("Port"), t("Protocol"), t("Started"), t("Site"), t("Node"), "Acct-Session-Id", t("Disconnect status")],
    fetchRows: fetchSessions,
    rows: [],
    kind: "operations",
    statusColumn: false,
  },
  "audit-logs": {
    title: "Audit Logs",
    crumb: "Log Center",
    description: t("Administrative configuration changes, access events, and change history."),
    action: t("Export audit log"),
    columns: [t("Timestamp"), t("Administrator"), t("Action"), t("Detail")],
    fetchRows: fetchAudit,
    rows: [],
  },
  conditions: {
    title: "Time Ranges",
    crumb: "Policy",
    description: t("Recurring time windows a policy can match on, for example maintenance hours."),
    action: t("Add time range"),
    columns: [t("Name"), t("Weekdays"), t("Start"), t("End"), t("Time zone")],
    fetchRows: fetchTimeRanges,
    rows: [],
    kind: "policy",
    statusColumn: false,
  },
  "authorization-profiles": {
    title: "RADIUS Access Permissions",
    crumb: "Policy",
    description: t("Set the VLAN, access rules, address assignment and session parameters returned when the policy matches."),
    action: t("Add access permissions"),
    columns: [
      t("Permission name"),
      t("Description"),
      "VLAN",
      getLang()==="en" ? "Session limit" : "会话时长上限",
      t("Referenced by"),
      "ACL",
    ],
    fetchRows: (references) =>
      Promise.all([fetchRadiusProfiles(), referenceMaps(references)]).then(([rows, refs]) =>
        rows.map((r) => {
          const [name, desc, vlan, timeout, filter] = r;
          return [name, desc, vlan, timeout, refs.byRadius[String(name)] ?? "—", filter];
        }),
      ),
    rows: [],
    statusColumn: false,
    kind: "policy",
  },
  "command-sets": {
    title: t("TACACS+ Command Rules"),
    crumb: "Policy",
    description:
      "Define which device commands are allowed or denied. An access rule can select a command group directly or inherit it from login permissions.",
    action: t("Add command rule group"),
    columns: [
      t("Command rule group"),
      t("Description"),
      t("Platform"),
      t("Command entries"),
      t("Referenced by"),
      t("Default action"),
    ],
    fetchRows: (references) =>
      Promise.all([fetchCommandSets(), referenceMaps(references)]).then(([rows, refs]) =>
        rows.map((r) => {
          const [name, desc, platform, count, def] = r;
          return [name, desc, platform, count, refs.byCommandSet[String(name)] ?? "—", def];
        }),
      ),
    rows: [],
    kind: "policy",
  },
  "shell-profiles": {
    title: t("TACACS+ Login Permissions"),
    crumb: "Policy",
    description:
      "Set the privilege level, device role and session limits granted when a user signs in to a network device.",
    action: t("Create custom login permissions"),
    columns: [
      t("Permission name"),
      t("Description"),
      t("Session authorization"),
      t("Referenced by"),
      t("Session timeout"),
    ],
    fetchRows: (references) =>
      Promise.all([fetchShellProfiles(), referenceMaps(references)]).then(([rows, refs]) =>
        rows.map((r) => {
          const [name, desc, priv, timeout] = r;
          return [name, desc, priv, refs.byProfile[String(name)] ?? "—", timeout];
        }),
      ),
    rows: [],
    kind: "policy",
  },
  "identity-sequences": {
    title: "Identity Source Sequences",
    crumb: "Identity Management",
    description: t("Ordered identity lookup and authentication sequences with fallback behavior."),
    action: t("Add identity sequence"),
    columns: [t("Sequence name"), t("Search order"), t("Description")],
    fetchRows: fetchSequences,
    rows: [],
    statusColumn: false,
  },
  "user-groups": {
    title: "用户组",
    crumb: t("Identity Management"),
    description: getLang() === "en" ? "Group accounts for network policies and portal approvals. Groups do not grant console roles." : "按用户组配置访问规则和门户审批。管理台角色单独分配。",
    action: "新建用户组",
    columns: [t("Group"), t("Parent"), t("Description"), t("Time zone"), t("Linked AD groups")],
    fetchRows: fetchGroups("user"),
    rows: [],
    statusColumn: false,
  },
  "endpoint-groups": {
    title: "Endpoint Groups",
    crumb: t("Network Resources"),
    description: t(
      "Hierarchical groups used to classify endpoints for MAB and authorization policy.",
    ),
    action: t("Add endpoint group"),
    columns: [t("Group name"), t("Parent"), t("Description")],
    fetchRows: fetchGroups("endpoint"),
    rows: [],
  },
  "identity-sources": {
    title: "Identity Sources",
    crumb: t("Identity Management"),
    description:
      "Connected directories and local stores available for policy authentication and lookup.",
    action: t("Add identity source"),
    columns: [t("Name"), t("Type"), "URL", "Base DN", t("Encryption")],
    fetchRows: fetchIdentitySources,
    rows: [],
  },
  "device-groups": {
    title: "Network Device Groups",
    crumb: t("Network Resources"),
    description: t(
      "Hierarchies for location, device type, and business ownership used in policy conditions.",
    ),
    action: t("Add group"),
    columns: [t("Group"), t("Parent"), t("Description")],
    fetchRows: fetchGroups("device"),
    rows: [],
  },
  pki: {
    title: t("Certificates"),
    crumb: t("Administration / System"),
    description:
      "Certificate signing requests, trusted CAs, OCSP services, and certificate templates.",
    action: t("Generate certificate"),
    columns: [t("Name"), t("Type"), t("Subject"), t("Issuer"), t("Expires"), "Status"],
    fetchRows: fetchCerts,
    rows: [],
  },
  admins: {
    title: "Administrator Accounts",
    crumb: t("Administration / System"),
    description:
      "Administrative identities, authentication methods, account status, and assigned roles.",
    action: t("Add administrator"),
    columns: [t("Administrator"), t("Source"), t("Role"),getLang()==="en"?"Scope":"范围", t("Expires")], statusColumn: false,
    fetchRows: fetchAdmins,
    rows: [],
  },
  rbac: {
    title: t("Role-Based Access Control"),
    crumb: t("Administration / System"),
    description: t(
      "Administrative roles and data scopes controlling platform configuration access.",
    ),
    action: t("Create role"),
    columns: [t("Role"), t("Permissions")],
    fetchRows: fetchRoles,
    rows: [],
  },
  logging: {
    title: "Logging",
    crumb: t("Administration / System"),
    description: t("Configure remote syslog collectors, transport protocols and severity levels."),
    action: t("Add remote target"),
    columns: [t("Name"), "Host", t("Transport"), t("Severity"), "Status"],
    fetchRows: fetchLogTargets,
    rows: [],
  },
  "general-settings": {
    title: "General Settings",
    crumb: t("Administration / System"),
    description: getLang() === "en" ? "View and edit configuration values saved in the general settings section." : "查看和编辑已保存在常规设置中的配置项。",
    action: t("Edit"),
    columns: [t("Setting"), t("Current value")],
    fetchRows: fetchSettings("general"),
    rows: [],
    kind: "settings",
  },
};

resourcePages["general-settings"].editor = {endpoint:"/v1/settings/general",method:"PUT",json:true};
for (const [key_, def] of Object.entries(EDITORS)) {
  if (resourcePages[key_]) resourcePages[key_].editor = def;
}

// LDAP / AD pages reuse the identity-source editor.

function ResourcePage({
  page,
  notify,
  canWrite,
  canOperate,
}: {
  page: string;
  notify: (s: string, error?: boolean) => void;
  canWrite: boolean;
  canOperate: boolean;
}) {
  const access=useAccess();
  const createAllowed=access.custom?access.allow(page,"create"):canWrite;
  const editAllowed=access.custom?access.allow(page,"edit"):canWrite;
  const deleteAllowed=access.custom?access.allow(page,"delete"):canWrite;
  const config = resourcePages[page];
  const studio = useAppearance() === "studio";
  const english = getLang() === "en";
  const sessionList = page === "active-sessions";
  const requestedProtocol = sessionList ? new URLSearchParams(location.hash.split("?")[1]).get("protocol") : null;
  const protocol = requestedProtocol === "radius" || requestedProtocol === "tacacs" ? requestedProtocol : "all";
  const [paused,setPaused]=useState(false);
  const [sort, setSort] = useState<{column: number; ascending: boolean} | null>(null);
  const searchInput = useRef<HTMLInputElement>(null);
  const [search, setSearch] = useState(() => new URLSearchParams(location.hash.split("?")[1]).get("q") || "");
  const [shellFilter,setShellFilter]=useState("all");
  const [sessionAccess,setSessionAccess]=useState(()=>new URLSearchParams(location.hash.split("?")[1]).get("access_type") || "");
  const [editor, setEditor] = useState(false);
  const [details, setDetails] = useState<string[] | null>(null);
  const detailDialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (details) detailDialog.current?.showModal();
  }, [details]);
  const [editName, setEditName] = useState<string | null>(null);
  const [rows, setRows] = useState<string[][]>(config?.rows ?? []);
  const [loadError, setLoadError] = useState("");
  const [loading, setLoading] = useState(!!config?.fetchRows);
  const [lastRead, setLastRead] = useState<Date | null>(null);
  const generation = useRef(0);
  const [pageNumber, setPageNumber] = useState(1);
  useEffect(() => {
    if (!sessionList) return;
    const readSessionRoute = () => {
      setSessionAccess(new URLSearchParams(location.hash.split("?")[1]).get("access_type") || "");
      setSearch(new URLSearchParams(location.hash.split("?")[1]).get("q") || "");
      setPageNumber(1);
      setDetails(null);
    };
    window.addEventListener("hashchange", readSessionRoute);
    return () => window.removeEventListener("hashchange", readSessionRoute);
  }, [sessionList]);
  function sessionHref(nextProtocol: string, query: string, access = sessionAccess) {
    const params = new URLSearchParams(location.hash.split("?")[1]);
    if (access && nextProtocol!=="tacacs") params.set("access_type",access);
    else params.delete("access_type");
    if (nextProtocol === "all") params.delete("protocol");
    else params.set("protocol", nextProtocol);
    if (query) params.set("q", query);
    else params.delete("q");
    return "#/active-sessions" + (params.size ? "?" + params : "");
  }
  const pageSize = config?.kind === "operations" ? 50 : 25;
  const reload = useCallback(async () => {
    if (!config?.fetchRows) return;
    const request = ++generation.current;
    setLoading(true);
    try {
      const next = await config.fetchRows(!access.custom);
      if (request !== generation.current) return;
      setRows(next);
      setLastRead(new Date());
      setLoadError("");
    } catch (error) {
      if (request === generation.current) setLoadError(said(error));
    } finally {
      if (request === generation.current) setLoading(false);
    }
  }, [config,access.custom]);
  useEffect(() => {
    void reload();
    const timer = sessionList && !paused ? window.setInterval(reload, 10000) : undefined;
    return () => { ++generation.current; window.clearInterval(timer); };
  }, [page, reload, sessionList, paused]);
  // Policy pages' header: the engine's verdict on the saved rules and the
  // newest change. A save is applied as written — there is no deploy step.
  const [summary, setSummary] = useState<ConfigSummary | null>(null);
  useEffect(() => {
    setSummary(null);
    if (config?.kind === "policy"&&!access.custom)
      API.get("/v1/config/summary")
        .then(setSummary)
        .catch(() => {});
  }, [page]);
  // Log/accounting tables export what is on screen as CSV.
  const exportRows = () => {
    const headers = config.columns.map(t);
    if (sessionList) headers.push(...(english
      ? ["DHCP network", "OS", "DHCP evidence", "Platform family", "DHCP lease IP", "Client IP", "IP source", "Endpoint name", "Access type ID", "Access evidence", "Access type"]
      : ["DHCP 网络", "操作系统", "识别依据", "平台系列", "DHCP 租约 IP", "客户端 IP", "IP 来源", "终端名称", "接入类型编号", "接入识别依据", "接入类型"]));
    downloadCSV(`halocta-${page}.csv`, headers, shown.map(row => row.map(t)));
  };
  const terminateLabel = (protocol:string) => protocol==="tacacs"
    ? (english ? "Remove session record" : "移除会话记录") : t("Terminate sessions");
  const disconnect = async (protocol: string, id: string) => {
    try {
      const request = await API.delete(`/v1/sessions/${protocol}/${encodeURIComponent(id)}`);
      if (!request.command_id) {
        if (request.coa_error) notify(String(request.coa_error), true);
        else notify(protocol==="tacacs" ? (english ? "Session record removed" : "会话记录已移除") : (english ? "Session record closed" : "会话记录已关闭"));
        return;
      }
      notify(t("Disconnect requested"));
      reload();
      for (let attempt = 0; attempt < 32; attempt++) {
        await new Promise((resolve) => window.setTimeout(resolve, 2000));
        const result = await API.get(`/v1/session-disconnects/${request.command_id}`);
        if (result.status === "acked") {
          notify(t("Session terminated"));
          return;
        }
        if (result.status === "failed") {
          notify(String(result.error || t("Delete failed")), true);
          return;
        }
        if (result.status === "expired") break;
      }
      notify(t("Disconnect expired"), true);
    } catch (error) {
      notify(error instanceof Error ? error.message : t("Delete failed"), true);
    } finally {
      reload();
    }
  };
  if (!config) return null;
  const needle = search.trim().toLocaleLowerCase();
  const endpointMAC = page === "endpoints" ? canonicalEndpointMAC(search) : null;
  const filtered = rows.filter(row => (row.join(" ").toLocaleLowerCase().includes(needle) ||
    (endpointMAC !== null && canonicalEndpointMAC(row[0]) === endpointMAC)) &&
    (!sessionList || protocol === "all" || row[6] === protocol) &&
    (!sessionList || protocol==="tacacs" || !sessionAccess || row[20]===sessionAccess || (sessionAccess==="vpn" && row[20].startsWith("vpn-"))) &&
    (page!=="shell-profiles" || shellFilter==="all" || builtinShellProfiles.has(row[0])===(shellFilter==="builtin")));
  const sortValue = (row: string[], column: number) => row[column] || "";
  const shown = studio && sort ? filtered.sort((a, b) =>
    sortValue(a, sort.column).localeCompare(sortValue(b, sort.column), english ? "en" : "zh-CN", {numeric: true}) * (sort.ascending ? 1 : -1)) : filtered;
  const hasFilters = !!needle || shellFilter !== "all" || (sessionList && !!sessionAccess);
  const resetFilters = () => {
    if (sessionList) { setSessionAccess(""); history.replaceState(history.state, "", sessionHref(protocol, "", "")); }
    setSearch(""); setShellFilter("all"); setPageNumber(1); searchInput.current?.focus();
  };
  const columnIndexes = sessionList ? studio ? [1,20,17,2,6,4,7,8,11] : [0,1,20,17,2,3,4,5,6,7,8,9,10,11] : config.columns.map((_, i) => i);
  const columnLabel = (index: number) => sessionList && index===20 ? t("Access type") : sessionList && index===17 ? t("Client IP") : sessionList && index===2 ? t("Endpoint") : t(config.columns[index]);
  const pageCount = Math.max(1, Math.ceil(shown.length / pageSize));
  const safePage = Math.min(pageNumber, pageCount);
  const visibleRows = shown.slice((safePage - 1) * pageSize, safePage * pageSize);
  const isPolicy = config.kind === "policy";
  const issues = summary?.issues?.length ?? 0;
  const confirmDisconnect = (row:string[]) => {
    const method=row[6];
    if(!window.confirm(terminateLabel(method) + " · " + row[1] + " · " + row[8] + " · " + row[0] + "?")) return;
    setDetails(null);
    void disconnect(method,row[0]);
  };
  const openEdit = (row: string[]) => { setEditName(row[0]); setEditor(true); };
  const canEdit = (row: string[]) => editAllowed && config.kind !== "operations" && !!config.editor?.fetchEntity &&
    !config.editor.isLocked?.(row) && !(page === "admins" && row[1] === t("Directory"));
  const recordLabel = (row: string[]) => sessionList && row[1] !== "—" ? row[1] : row[0];
  const sessionMACAddress = sessionList && details?.[6] === "radius"
    ? canonicalEndpointMAC(details[2].split(" · ", 1)[0]) : null;
  return (
    <>
      <PageHeader title={t(config.title)} description={t(config.description)}>
        {page==="admins"&&access.full&&<a href="#/rbac" className="button secondary">{english?"Roles and permissions":"角色与权限"}</a>}
        {(!access.custom||access.allow(page,"export"))&&<button className="button secondary" onClick={exportRows} disabled={!lastRead || !!loadError}>{t(page === "audit-logs" ? "Export audit log" : "Export")}</button>}
        {config.editor && createAllowed && <button className="button primary" onClick={() => { setEditName(null); setEditor(true); }}>
            {config.kind !== "settings" && <Icon name="plus" size={16} />}{t(config.action)}
          </button>}
      </PageHeader>
      {sessionList && access.guestSessions && <SessionViews/>}
      {config.pageExtra?.(reload)}
      {config.note && (
        <div className="resource-note"><Icon name="help" size={17} />
          <span>{t(config.note)}</span>
        </div>
      )}
      {isPolicy && !access.custom && (
        <div className="resource-stats">
          <div>
            <span>{t("Active objects")}</span>
            <strong>{shown.length}</strong>
          </div>
          {/* A rule the engine skips (a dangling reference, a bad expression)
              is stored and looks enabled, but never matches. */}
          <div title={(summary?.issues ?? []).join("\n") || undefined}>
            <span>{t("Validation")}</span>
            <strong className={issues > 0 ? "warning-text" : "success-text"}>
              {summary === null
                ? "…"
                : issues > 0
                  ? t("{n} policies inactive").replace("{n}", String(issues))
                  : t("No conflicts")}
            </strong>
          </div>
          <div title={summary?.changelog || undefined}>
            <span>{t("Last change")}</span>
            <strong>{summary === null ? "…" : ago(summary.changed_at)}</strong>
          </div>
        </div>
      )}
      <div className="panel table-panel business-inventory">
        {sessionList && <nav className={studio ? "business-segment" : "segmented"} aria-label={t("Protocol")}>
          {([["all", t("All")], ["radius", "RADIUS"], ["tacacs", "TACACS+"]] as const).map(([id,label]) =>
            <button key={id} type="button" className={protocol === id ? "active" : undefined} aria-pressed={protocol === id} onClick={() => {location.hash = sessionHref(id, search);}}>
              {label} <span>{lastRead ? rows.filter(row => id === "all" || row[6] === id).length : "—"}</span>
            </button>)}
        </nav>}
        <div className="table-toolbar">
          <div className="table-search">
            <Icon name="search" size={16} />
            <input
              ref={searchInput} type="search" aria-label={t("Search")} value={search}
              onChange={(e) => {
                if (sessionList) history.replaceState(history.state, "", sessionHref(protocol, e.target.value));
                setSearch(e.target.value);
                setPageNumber(1);
              }}
              placeholder={
                config.kind === "operations"
                  ? sessionList ? (english ? "Username, IP, MAC, NAS or session ID" : "搜索用户、IP、MAC 或会话编号") : t("Search username, command, IP…")
                  : page === "endpoints" ? (english ? "MAC, endpoint name, vendor or group" : "搜索 MAC、终端名称、厂商或组") : `${t("Search")} ${t(config.title).toLowerCase()}`
              }
            />
          </div>
          {sessionList && protocol!=="tacacs" && <label className="session-access-filter">{t("Access type")}
            <select aria-label={t("Access type")} value={sessionAccess} onChange={e=>{
              setSessionAccess(e.target.value);setPageNumber(1);
              history.replaceState(history.state,"",sessionHref(protocol,search,e.target.value));
            }}>
              <option value="">{english?"All access types":"全部接入类型"}</option>{accessOptions(english)}
            </select>
          </label>}
          {endpointMAC && <a className="button secondary compact" href={"#/oui?" + new URLSearchParams({mac: endpointMAC})}
            onClick={() => {
              const params = new URLSearchParams(location.hash.split("?")[1]);
              params.set("q", search);
              history.replaceState(history.state, "", "#/endpoints?" + params);
            }}>{english ? "Look up MAC vendor" : "查询 MAC 厂商"}</a>}
          {config.toolbarExtra?.(reload)}
          {page==="shell-profiles" ? <select aria-label={t("Profile source")} value={shellFilter} onChange={e=>{setShellFilter(e.target.value);setPageNumber(1);}}>
            <option value="all">{t("All")}</option><option value="builtin">{t("Built-in")}</option><option value="custom">{t("Custom")}</option>
          </select> : null}
          <span className="toolbar-spacer" />
          {studio && <select className="business-mobile-sort" aria-label={english?"Sort records":"记录排序"} value={sort ? sort.column+":"+String(sort.ascending) : ""}
            onChange={e=>{const [column,direction]=e.target.value.split(":");setSort(column?{column:Number(column),ascending:direction==="true"}:null);setPageNumber(1);}}>
            <option value="">{english?"Default order":"默认顺序"}</option>
            {columnIndexes.map(j=><Fragment key={j}><option value={j+":true"}>{columnLabel(j)} ↑</option><option value={j+":false"}>{columnLabel(j)} ↓</option></Fragment>)}
          </select>}
          {sessionList && <button className="button secondary compact" aria-pressed={paused} onClick={()=>setPaused(!paused)}>
            {paused ? (english ? "Resume updates" : "恢复自动刷新") : (english ? "Pause updates" : "暂停自动刷新")}</button>}
          <span className="table-updated">{loading ? t("Loading…") : lastRead ? t("Last successful refresh") + " " + lastRead.toLocaleTimeString() : ""}</span>
          <button className="icon-button bordered" aria-label={t("Refresh")} title={t("Refresh")} disabled={loading} onClick={reload}>
            <Icon name="refresh" size={16} />
          </button>
        </div>
        <div className="table-scroll" role="region" aria-label={t(config.title)} tabIndex={0}>
          <table
            className={`data-table resource-table ${config.kind === "operations" ? "log-table" : ""}`}
          >
            <thead>
              <tr>
                {columnIndexes.map(j => (
                  <th key={j} scope="col" aria-sort={studio && sort?.column === j ? sort.ascending ? "ascending" : "descending" : undefined}>
                    {studio ? <button className="business-sort" onClick={() => {
                      setSort(previous => previous?.column !== j ? {column:j,ascending:true} : previous.ascending ? {column:j,ascending:false} : null);
                      setPageNumber(1);
                    }}>{columnLabel(j)}<span aria-hidden="true">{sort?.column === j ? sort.ascending ? "↑" : "↓" : "↕"}</span></button> : columnLabel(j)}
                  </th>
                ))}
                <th className="resource-actions">{t("Actions")}</th>
              </tr>
            </thead>
            <tbody>
              {visibleRows.map((row, i) => (
                <tr key={page === "authorization-profiles" ? row[0] : i}>
                  {columnIndexes.map((j, position) => {
                    const value = row[j];
                    return <td key={j} data-label={columnLabel(j)} className={position === 0 ? "record-name" : undefined}>
                      {position === 0 ? (
                        <button className="link-button" onClick={() => {
                          if (page === "user-groups" && canWrite) { setEditName(row[0]); setEditor(true); }
                          else setDetails(row);
                        }}>{t(sessionList && studio ? recordLabel(row) : value)}</button>
                      ) : sessionList && j===20 ? <AccessTag type={row[20]} english={english}/> : sessionList && j===17 ? (
                        <ClientAddress address={row[17]} source={row[18]}/>
                      ) : sessionList && j === 2 ? (
                        <EndpointIdentity name={row[19]} mac={row[2] === "—" ? "" : row[2].split(" · ",1)[0]} platform={row[15]}/>
                      ) : sessionList && j === 7 ? <span className="session-start">{value.split(" ").map((part,i)=><span key={i}>{part}</span>)}</span>
                      : sessionList && j === 6 ? (value === "radius" ? "RADIUS" : value === "tacacs" ? "TACACS+" : value)
                      : page === "user-groups" && j === row.length-1 ? (
                        <span title={value}>{value ? value.split("\n").map(v => v.split(" · ")[0]).join(", ") : "—"}</span>
                      ) : j === row.length - 1 && config.statusColumn !== false ? (
                        <ResourceStatus value={value} />
                      ) : j === 2 && isPolicy ? (
                        <code className="inline-condition">{value}</code>
                      ) : (
                        t(value)
                      )}
                    </td>;
                  })}
                  <td className="resource-actions">
                    <button className="link-button" onClick={() => setDetails(row)}>{t("View")}</button>
                    {editAllowed && config.kind !== "operations" && config.editor?.fetchEntity && (
                      <button className="link-button" disabled={!!config.editor.isLocked?.(row) || (page === "admins" && row[1] === t("Directory"))}
                        onClick={() => { setEditName(row[0]); setEditor(true); }}>{t("Edit")}</button>
                    )}
                    {sessionList ? !studio && (
                      <button className="link-button delete-action"
                        disabled={!canOperate || row[11] === "pending" || row[11] === "running"}
                        onClick={() => confirmDisconnect(row)}>
                        {terminateLabel(row[6])}
                      </button>
                    ) : deleteAllowed && config.editor?.deletePath && (
                      <button className="link-button delete-action" disabled={!!config.editor.isLocked?.(row)||(page==="admins"&&row[0]===access.me.username)}
                        onClick={async () => {
                          const path = config.editor?.deletePath?.(row);
                          if (!path || !window.confirm(t("Delete") + " " + row[0] + "?")) return;
                          try {
                            await API.delete(path);
                            notify(row[0] + " " + t("Deleted"));
                            reload();
                          } catch (e) { notify(said(e), true); }
                        }}>{t("Delete")}</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {loadError && <p className="resource-load-error" role="alert">{t("Could not load records")} · {loadError} {lastRead && t("Showing the last successful result.")} <button className="link-button" disabled={loading} onClick={reload}>{t("Retry")}</button></p>}
        {!loadError && !loading && shown.length === 0 && (
          <div className="empty-state">
            <span>
              <Icon name="search" size={24} />
            </span>
            <h3>{endpointMAC ? (english ? "No registered endpoint with this MAC" : "台账里没有登记这个 MAC") : hasFilters ? t("No matching objects") : sessionList ? english ? "No online sessions" : "当前没有在线会话" : t("No records")}</h3>
            {endpointMAC && createAllowed && <button className="button primary compact" onClick={()=>{setEditName(null);setEditor(true);}}>{english?"Register this MAC":"登记此 MAC"}</button>}
            {hasFilters ? <button className="button secondary compact" onClick={resetFilters}>{sessionList ? (english ? "Clear search" : "清除搜索") : t("Clear all")}</button>
              : sessionList && <>
                <p>{protocol === "tacacs"
                  ? (english ? "TACACS+ management sessions appear when a device reports a session or starts an authenticated connection." : "设备报告管理会话或建立已认证连接后，可在此查看 TACACS+ 会话。")
                  : (english ? "RADIUS sessions appear after Accounting-Start or Interim-Update and close after Accounting-Stop." : "接入设备发送计费开始或中间更新后，RADIUS 会话会出现在这里。收到计费停止时，会话结束。")}</p>
                {access.canOpen("authentication-log")&&<a className="link-button" href={"#/authentication-log" + (protocol !== "all" ? "?protocol=" + protocol : "")}>{t("Authentication log")}</a>}
              </>}

          </div>
        )}
        <div className="pagination">
          <span>
            {t("Showing")} {shown.length === 0 ? 0 : (safePage - 1) * pageSize + 1}–
            {Math.min(safePage * pageSize, shown.length)} / {shown.length}
          </span>
          <button
            disabled={safePage === 1}
            onClick={() => setPageNumber((n) => Math.max(1, n - 1))}
            aria-label={t("Previous page")}
          >
            ‹
          </button>
          <span className="current" aria-current="page">{safePage}</span>
          <button
            disabled={safePage === pageCount}
            onClick={() => setPageNumber((n) => Math.min(pageCount, n + 1))}
            aria-label={t("Next page")}
          >
            ›
          </button>
        </div>
      </div>
      {details && (
        <dialog ref={detailDialog} className="event-dialog business-record" aria-labelledby="record-title" onClose={() => setDetails(null)}>
          <header><div><small>{t(config.title)}</small><h2 id="record-title">{recordLabel(details)}</h2></div>
            <button className="icon-button" aria-label={t("Close")} onClick={() => detailDialog.current?.close()}><Icon name="close" /></button>
          </header>
          {sessionList && <p className="business-record-note">{details[6]==="radius"
            ? english ? "A disconnect requests the access device to end this connection. The device must support RADIUS Disconnect." : "断开操作会请求接入设备结束连接，设备需支持 RADIUS Disconnect。"
            : english ? "Removing this record clears the accounting entry. The device controls its terminal connection." : "移除会话记录会清理平台的计费登记。设备上的终端连接由接入设备管理。"}</p>}
          <dl>{config.columns.map((label, i) => <Fragment key={i}><dt>{sessionList && i===2 ? t("Endpoint") : t(label)}</dt><dd>{sessionList && i===2
            ? <><EndpointIdentity name={details[19]} mac={details[2]==="—" ? "" : details[2].split(" · ",1)[0]} platform={details[15]}/><small className="cell-sub">{details[2].split(" · ").slice(1).join(" · ")}</small></>
            : t(details[i] || "—")}</dd>
            {sessionList && i===1 && <><dt>{t("Access type")}</dt><dd><AccessTag type={details[20]} english={english}/></dd>
              <dt>{english?"Identification evidence":"接入识别依据"}</dt><dd>{details[21]}</dd>
              <dt>{t("Client IP")}</dt><dd><ClientAddress address={details[17]} source={details[18]}/></dd></>}</Fragment>)}</dl>
          {sessionList && details[12] && <dl>
            <dt>{english ? "DHCP network" : "DHCP 网络"}</dt><dd>{details[12]}</dd>
            <dt>{english ? "DHCP lease IP" : "DHCP 租约 IP"}</dt><dd>{details[16] || "—"}</dd>
            <dt>{english ? "Platform / OS" : "平台系列 / 系统"}</dt>
            <dd>{details[15] ? <DHCPPlatformIcon platform={details[15]} english={english}/> : details[13] || t("Unknown")}</dd>
            <dt>{english ? "DHCP evidence" : "识别依据"}</dt><dd>{details[14] || "—"}</dd>
          </dl>}
          <footer>
            {access.canOpen("endpoint-details")&&(sessionMACAddress || (page==="endpoints" && canonicalEndpointMAC(details[0]))) &&
              <a className="button secondary" href={endpointHref(sessionMACAddress || details[0],sessionMACAddress ? details[8] : "")}>{t("Endpoint details")}</a>}
            {access.canOpen("endpoint-discovery")&&sessionMACAddress && details[12] && <a className="button secondary" href={"#/endpoint-discovery?" + new URLSearchParams({site:details[8],network:details[12],q:sessionMACAddress})}>{english?"View DHCP observation":"查看 DHCP 发现记录"}</a>}
            {studio && sessionList && canOperate && <button className="button danger" disabled={["pending","running"].includes(details[11])} onClick={()=>confirmDisconnect(details)}>{terminateLabel(details[6])}</button>}
            {access.canOpen("endpoints")&&sessionMACAddress && <a className="button secondary" href={"#/endpoints?" + new URLSearchParams({q: sessionMACAddress})}>{english ? "View endpoint inventory" : "查看终端台账"}</a>}
            {access.canOpen("authentication-log")&&sessionList && details[1] !== "—" && <a className="button secondary" href={"#/authentication-log?" + new URLSearchParams({q:details[1],protocol:details[6]})}>{t("Related authentication records")}</a>}
            {studio && canEdit(details) && <button className="button primary" onClick={() => {setDetails(null);openEdit(details);}}>{t("Edit")}</button>}
            <button className="button secondary" onClick={() => detailDialog.current?.close()}>{t("Close")}</button></footer>
        </dialog>
      )}
      {editor && (
        <ResourceEditor initialMAC={endpointMAC || undefined} key={editName ?? ""} editExisting={editAllowed?setEditName:undefined}
          page={page}
          config={config}
          editName={editName}
          close={() => setEditor(false)}
          saved={() => {
            notify(
              editName
                ? t("{title} updated").replace("{title}", t(config.title))
                : t("{title} created").replace("{title}", t(config.title)),
            );
            setEditName(null);
            reload();
          }}
        />
      )}
    </>
  );
}

function ResourceStatus({ value }: { value: string }) {
  const positive =
    /^(active|enabled|ready|connected|passed|healthy|operational|trusted|available|configured|completed|success|synchronized)$/i.test(
      value,
    );
  const warning = /warning|degraded|unknown|needs review|expiring|scheduled/i.test(value);
  if (!positive && !warning && value.length > 18) return <>{t(value)}</>;
  return (
    <span className={`status-badge ${positive ? "active" : warning ? "degraded" : "inactive"}`}>
      {t(value)}
    </span>
  );
}

function ResourceEditor({
  page,
  config,
  editName,
  editExisting,
  initialMAC,
  close,
  saved,
}: {
  page: string;
  config: ResourceDefinition;
  editName: string | null;
  initialMAC?: string;
  editExisting?: (name: string) => void;
  close: () => void;
  saved: () => void;
}) {
  const def = config.editor;
  if (page === "user-groups") return <UserGroupEditor api={API} english={getLang()==="en"} editName={editName} zones={COMMON_TIME_ZONES} close={close} saved={saved} />;
  if (page === "identity-sequences") return <IdentitySequenceEditor editName={editName} close={close} saved={saved} />;
  if (page === "authorization-profiles") {
    return <Suspense fallback={<div className="modal-layer" role="status"><div className="panel">{t("Loading…")}</div></div>}>
      <RadiusProfileEditor editName={editName} close={close} saved={saved} translate={t}
        vendorNames={VENDORS} load={loadRadiusProfile} persist={persistRadiusProfile} />
    </Suspense>;
  }
  if (def)
    return (
      <EditorForm initialMAC={initialMAC} editExisting={editExisting} def={def} title={config.title} editName={editName} close={close} saved={saved} />
    );

  return null;
}

// EditorForm renders the per-page dynamic create form and submits to the
// real API. Settings sections edit raw JSON; certificate generation shows
// the one-time key material.
function EditorForm({
  def,
  title,
  editName,
  editExisting,
  initialMAC,
  close,
  saved,
}: {
  def: EditorDef;
  title: string;
  editName: string | null;
  initialMAC?: string;
  editExisting?: (name: string) => void;
  close: () => void;
  saved: () => void;
}) {
  const dialog = useModalDialog();
  const editing = !!editName && !!def.editPath;
  const adminForm=def.endpoint==="/v1/admins";
  const actor=useAccess().me.username;
  const editingSelf=adminForm&&editing&&actor===editName;
  const roleCatalog=useRoleCatalog(API,adminForm);
  const [values, setValues] = useState<Record<string, string>>(() => ({...Object.fromEntries((def.fields ?? []).filter(f => f.type === "select" && f.options?.length).map(f => [f.key, f.options![0]])), ...(!editName && initialMAC ? {mac: initialMAC} : {})}));
  const [existing, setExisting] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [jsonValue, setJsonValue] = useState("{}");
  const [jsonLoaded, setJsonLoaded] = useState(false);
  const originalValues = useRef<Record<string, string> | null>(null);
  const [entityLoaded, setEntityLoaded] = useState(!editing || !def.fetchEntity || !def.toForm);
  const parentField = def.fields?.some(f=>f.key==="parent");
  const [parentGroups,setParentGroups]=useState<GroupNode[] | null>(null);
  const [parentError,setParentError]=useState("");
  const [parentRetry,setParentRetry]=useState(0);
  useEffect(()=>{
    if(!parentField)return;
    let active=true;
    setParentError("");
    API.get(def.endpoint).then(data=>{if(active)setParentGroups(data.groups ?? []);})
      .catch(e=>{if(active)setParentError(said(e));});
    return ()=>{active=false;};
  },[parentField,def.endpoint,parentRetry]);
  const [loadedOptions, setLoadedOptions] = useState<Record<string, string[]>>({});

  useEffect(() => {
    // Select fields whose choices come from the API (e.g. command rules).
    for (const f of def.fields ?? []) {
      if (!f.optionsFrom) continue;
      f.optionsFrom()
        .then((opts) => setLoadedOptions((prev) => ({ ...prev, [f.key]: opts })))
        .catch(() => {});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [def]);

  useEffect(() => {
    if (def.json) {
      API.get(def.endpoint)
        .then((d) => {
          setJsonValue(JSON.stringify(d.value ?? {}, null, 2));
          setJsonLoaded(true);
        })
        .catch((e) => setError(String(e?.message ?? e)));
    }
    if (editName && def.fetchEntity && def.toForm) {
      def
        .fetchEntity(editName)
        .then((e) => {
          if (!e) {
            setError(t("Object could not be loaded"));
            return;
          }
          originalValues.current = def.toForm!(e);
          setValues(originalValues.current);
          setEntityLoaded(true);
        })
        .catch((e) => setError(String(e?.message ?? e)));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editName]);

  const set = (k: string, v: string) =>
    setValues((prev) => {
      const next = { ...prev, [k]: v };
      return Object.assign(next, def.onFieldChange?.(k, v, prev) ?? {});
    });

  const required = (f: EditorField) => f.required || (!editing && f.requiredOnCreate);
  const selectedRole=roleCatalog.data?.roles.find(r=>r.id===values.role);
  const visibleFields = def.fields?.filter(f => !f.visible || f.visible(values)).map(f=>{
    if(!adminForm||f.key!=="role")return f;
    const choices=roleCatalog.data?.roles||[];
    return {...f,options:[...(f.options||[]),...choices.filter(r=>!r.builtin).map(r=>r.id)],
      optionLabels:{...f.optionLabels,...Object.fromEntries(choices.map(r=>[r.id,roleLabel(r.id,r.name)]))}};
  });
  const fieldError = (f: EditorField) => {
    const value = values[f.key] ?? "";
    if (required(f) && !value.trim()) return t("Complete this field.");
    if (!value || (editing && f.readOnlyOnEdit)) return "";
    if (f.min !== undefined && f.max !== undefined) {
      const n = Number(value);
      if (!integerInRange(n, f.min, f.max))
        return t("Enter a whole number from {min} to {max}.").replace("{min}", String(f.min)).replace("{max}", String(f.max));
    }
    if (f.type === "email" && value.trim() && !isEmailAddress(value.trim())) return t("Enter a valid email address.");
    if (f.type === "timezone" && value !== originalValues.current?.[f.key] && !(f.userZone && value.trim() === USER_ZONE) && !isTimeZone(value))
      return getLang()==="en" ? "Enter an IANA time zone such as Asia/Shanghai." : "请输入有效的 IANA 时区，例如 Asia/Shanghai。";
    return f.validate?.(value, values) || "";
  };
  const validation = useFieldValidation(() => {
    if (!def.json) return Object.fromEntries(visibleFields?.map(f => [f.key, fieldError(f)]) ?? []);
    try {
      const payload = JSON.parse(jsonValue);
      return { "settings-json": (!payload || typeof payload !== "object" || Array.isArray(payload)) && t("Enter a JSON object.") };
    } catch { return { "settings-json": t("Invalid JSON") }; }
  });
  const fieldProps = (f: EditorField) => ({...validation.field(f.key), "aria-required": !!required(f)});

  const submit = (form: HTMLFormElement) => {
    if ((parentField && !parentGroups) || busy || result || !entityLoaded || (def.json && !jsonLoaded)) return;
    setExisting("");
    setError("");
    if (!validation.check(form)) return;
    if(adminForm&&values.role?.startsWith("custom_")&&!selectedRole){
      setError(getLang()==="en"?"Select an available role.":"请选择可用的角色。");return;
    }
    let payload: unknown;
    try {
      payload = def.json
        ? JSON.parse(jsonValue)
        : def.build
          ? def.build(values, editing)
          : values;
    } catch (e) {
      setError(e instanceof SyntaxError ? t("Invalid JSON") : String((e as Error)?.message ?? e));
      return;
    }
    setBusy(true);
    const send = def.customSubmit
      ? def.customSubmit(values)
      : (() => {
          const path = editing && def.editPath ? def.editPath(editName!) : def.endpoint;
          const target = def.guardedWrite ? path + "?intent=" + (editing ? "update" : "create") : path;
          const usePut = editing ? true : def.method === "PUT";
          return usePut ? API.put(target, payload) : API.post(target, payload);
        })();
    send
      .then((res: Record<string, unknown>) => {
        if (def.showResult?.(res)) {
          setResult(res);
          saved();
          return;
        }
        close();
        saved();
      })
      .catch((e) => {
        setError(String(e?.message ?? e));
        if (!editing && e?.detail === "This identifier already exists. Open the existing object to edit it or choose another identifier.") {
          const row = payload as Record<string, unknown>;
          setExisting(String(row.mac ?? row.username ?? row.name ?? ""));
        }
      })
      .finally(() => setBusy(false));
  };

  return (
    <dialog ref={dialog} className="modal resource-editor resource-dialog" aria-labelledby="resource-form-title"
      onCancel={e => { e.preventDefault(); if (!busy) close(); }}>
      <form noValidate onSubmit={e => { e.preventDefault(); submit(e.currentTarget); }}>
        <div className="modal-header">
          <div>
            <h2 id="resource-form-title">
              {editing || def.json
                ? `${t("Edit")} ${t(title)}`
                : `${t("Create")} ${t(title)}`}
            </h2>
            <p>
              {def.endpoint === "/v1/users"
                ? t("Assign groups for this account. Access rules determine which services it can use.")
                : def.json
                ? t("Configure the object using deployment-wide validation and reference checks.")
                : t("Changes apply immediately after saving.")}
            </p>
          </div>
          <button type="button" className="icon-button" disabled={busy} onClick={close} aria-label={t("Close")}>
            <Icon name="close" />
          </button>
        </div>
        <div className="modal-body">
          {result ? (
            <div className="editor-section">
              <h3>{t("Certificate")}</h3>
              <p className="section-help">{t("This key is displayed once. Save a copy before closing.")}</p>
              <label>
                <span>cert PEM</span>
                <textarea readOnly rows={8} value={String(result.cert_pem ?? "")} />
              </label>
              <label>
                <span>key PEM</span>
                <textarea readOnly rows={8} value={String(result.key_pem ?? "")} />
              </label>
            </div>
          ) : def.json ? (
            jsonLoaded ? <SettingsValues json={jsonValue} change={setJsonValue} english={getLang()==="en"} validation={validation} /> : !error && <p role="status">{t("Loading…")}</p>
          ) : !entityLoaded ? (
            error ? null : <p className="section-help">{t("Loading…")}</p>
          ) : (
            <div className="editor-section">
              <h3>{t("General")}</h3>
              {def.presets && def.presets.length > 0 && (
                <div style={{ display: "flex", gap: 8, marginBottom: 10, flexWrap: "wrap" }}>
                  {def.presets.map((p) => (
                    <button
                      type="button" key={p.label}
                      className="button secondary compact"
                      onClick={() => setValues((prev) => ({ ...prev, ...p.values }))}
                    >
                      {t(p.label)}
                    </button>
                  ))}
                </div>
              )}
              <div className="field-grid">
                {visibleFields?.map((f) => f.userGroups ? <UserGroupSelect key={f.key} catalog={f.userGroups}
                  value={selectedUserGroups(values[f.key])} onChange={groups => set(f.key,JSON.stringify(groups))}
                  english={getLang()==="en"} disabled={busy || !entityLoaded}/> : f.key==="parent" ? <div key={f.key}>
                  {parentGroups ? <GroupParentPicker groups={parentGroups} name={values.name || ""} value={values.parent || ""} originalParent={originalValues.current?.parent} onChange={v=>set("parent",v)} english={getLang()==="en"}/> :
                    <p role={parentError?"alert":"status"}>{parentError || t("Loading…")} {parentError && <button type="button" className="link-button" onClick={()=>setParentRetry(n=>n+1)}>{t("Retry")}</button>}</p>}
                </div> : (
                  <label
                    key={f.key}
                    className={f.wide ? "span-all" : undefined}
                  >
                    <span>
                      {t(f.label)} {required(f) ? <b>*</b> : null}
                    </span>
                    {f.type === "select" ? (
                      <select {...fieldProps(f)}
                        disabled={editingSelf&&f.key==="role"}
                        value={values[f.key] ?? (loadedOptions[f.key] ?? f.options)?.[0]}
                        onChange={(e) => set(f.key, e.target.value)}
                      >
                        {values[f.key] && !(loadedOptions[f.key] ?? f.options ?? []).includes(values[f.key]) && <option value={values[f.key]}>{values[f.key]}</option>}
                        {(loadedOptions[f.key] ?? f.options ?? []).map((o) => (
                          <option key={o} value={o}>
                            {o === "—" ? "—" : t(f.optionLabels?.[o] ?? o)}
                          </option>
                        ))}
                      </select>
                    ) : f.type === "timezone" ? (
                      <>
                        <input {...fieldProps(f)}
                          list={`tz-options-${f.key}`}
                          value={values[f.key] ?? ""}
                          placeholder={f.placeholder ?? ""}
                          onChange={(e) => set(f.key, e.target.value)}
                          autoComplete="off"
                          spellCheck={false}
                        />
                        <datalist id={`tz-options-${f.key}`}>
                          {f.userZone && (
                            <option value={USER_ZONE}>
                              {t("The signing-in user's time zone")}
                            </option>
                          )}
                          {COMMON_TIME_ZONES.map((z) => (
                            <option key={z} value={z} />
                          ))}
                        </datalist>
                        {f.help && <small>{t(f.help)}</small>}
                      </>
                    ) : f.type === "textarea" ? (
                      <textarea {...fieldProps(f)}
                        rows={6}
                        value={values[f.key] ?? ""}
                        placeholder={f.placeholder ?? ""}
                        onChange={(e) => set(f.key, e.target.value)}
                        spellCheck={false}
                      />
                    ) : (
                      <>
                      <input {...fieldProps(f)} min={f.min} max={f.max}
                        readOnly={editing && f.readOnlyOnEdit}
                        type={
                          (f.type === "password" || f.type === "email" || f.type === "datetime-local")
                            ? f.type
                            : f.type === "number"
                              ? "number"
                              : "text"
                        }
                        value={values[f.key] ?? ""}
                        placeholder={f.placeholder ?? ""}
                        onChange={(e) => set(f.key, e.target.value)}
                      />
                      </>
                    )}
                    {validation.error(f.key)}
                    {f.help && f.type !== "timezone" && <small>{t(f.help)}
                      {f.type === "datetime-local" && " · " + Intl.DateTimeFormat().resolvedOptions().timeZone}
                    </small>}
                  </label>
                ))}
              </div>
              {adminForm&&roleCatalog.error&&<p role="alert">{roleCatalog.error} <button className="link-button" type="button" onClick={roleCatalog.retry}>{t("Retry")}</button></p>}
              {adminForm&&roleCatalog.data&&selectedRole&&!selectedRole.builtin&&<GrantFields key={selectedRole.id} api={API} role={selectedRole}
                catalog={roleCatalog.data.catalog} values={values} set={set} busy={busy}/>}
              {editingSelf?<p className="section-help">{getLang()==="en"?"Ask another system administrator to change your role.":"请由其他系统管理员调整当前账号的角色。"}</p>:
                adminForm&&selectedRole?.builtin&&<p className="section-help">{getLang()==="en"?"Built-in roles apply across the instance. Use a custom role to restrict access or set an expiry.":"内置角色对整个实例生效。如需限制站点、门户或有效期，请选择自定义角色。"}</p>}
            </div>
          )}
          {error && (
            <div className="warning-banner" role="alert">
              <Icon name="warning" size={17} />
              <p>{error}</p>
              {existing && editExisting && def.editPath && <button type="button" className="button secondary" onClick={() => editExisting(existing)}>{t("Edit existing object")} · {existing}</button>}
            </div>
          )}
        </div>
        <div className="modal-footer">
          <span>{def.endpoint === "/v1/users" ? t("New settings apply after node synchronization.") : t("Changes apply immediately after saving.")}</span>
          <div>
            <button type="button" className="button secondary" onClick={close} disabled={busy}>
              {t(result ? "Close" : "Cancel")}
            </button>
            {!result && <button type="submit" className="button primary" disabled={!!(parentField && !parentGroups) || !entityLoaded || busy || (def.json && !jsonLoaded)}>
              {busy ? t("Saving…") : editing || def.json ? t("Save changes") : t("Create")}
            </button>}
          </div>
        </div>
      </form>
    </dialog>
  );
}

// Search still recognizes the labels used by earlier releases and vendor terminology.
const policySearchAliases: Record<string, string[]> = {
  policy: ["策略集", "policy sets"],
  "authorization-profiles": ["RADIUS 授权档案", "RADIUS authorization profiles"],
  "shell-profiles": ["TACACS+ 授权档案", "TACACS+ Shell 档案", "TACACS+ shell profiles", "Shell 授权档案"],
  "command-sets": ["TACACS+ 命令集", "TACACS+ command sets"],
};

function GlobalSearch({ onNavigate }: { onNavigate: (p: Page) => void }) {
  const {menu:workspaces,canOpen,custom}=useAccess();
  const [q, setQ] = useState("");
  const [focused, setFocused] = useState(false);
  const [index, setIndex] = useState<{ kind: string; label: string; page: Page; sub: string; keywords?: string }[]>(
    [],
  );
  const [active, setActive] = useState(0);
  const loaded = useRef(0);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        input.current?.focus();
      }
    };
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, []);

  const loadIndex = () => {
    if (Date.now()-loaded.current<15000) return;
    loaded.current=Date.now();
    Promise.all([
      canOpen("users")?API.get("/v1/users").catch(() => ({})):{},
      canOpen("devices")?API.get("/v1/devices").catch(() => ({})):{},
      canOpen("policy")?API.get("/v1/policies").catch(() => ({})):{},
      canOpen("endpoints")?API.get("/v1/endpoints").catch(() => ({})):{},
      canOpen("active-sessions")?API.get("/v1/sessions").catch(() => ({})):{},
    ]).then(([u, d, p, e, live]) => {
      const items: { kind: string; label: string; page: Page; sub: string; keywords?: string }[] = [];
      for (const x of ((u as Record<string, unknown>).users ?? []) as Record<string, unknown>[])
        items.push({
          kind: t("Username"),
          label: String(x.username),
          page: "users?" + new URLSearchParams({q:String(x.username)}),
          sub: String(x.full_name ?? ""),
        });
      // A device is one entry in the search, its other addresses with it.
      const listed = (d as { devices?: Record<string, unknown>[] }).devices ?? [];
      const aliases = new Map<string,string[]>();
      for (const x of listed) {
        if (!x.parent_device) continue;
        const key=String(x.parent_device);
        const entries=aliases.get(key) ?? [];
        entries.push([x.ip,x.vdom,x.name].filter(Boolean).join(" "));
        aliases.set(key,entries);
      }
      for (const x of listed) {
        if (x.parent_device) continue;
        const own = String(x.ip ?? "");
        const addresses = aliases.get(String(x.name)) ?? [];
        const others=addresses.length;
        items.push({
          kind: t("Device"),
          label: String(x.name),
          page: "devices?" + new URLSearchParams({ source: "local", device: String(x.name) }),
          sub: others ? `${own} +${others}` : own,
          keywords:[x.vdom,...addresses].filter(Boolean).join(" "),
        });
      }
      for (const x of ((p as Record<string, unknown>).policies ?? []) as Record<string, unknown>[])
        items.push({
          kind: t("Policy"),
          label: String(x.name),
          page: "policy?" + new URLSearchParams({ source: "local", rule: String(x.name) }),
          sub: matchSummary(x.match ?? {}),
        });
      for (const x of ((e as Record<string, unknown>).endpoints ?? []) as Record<string, unknown>[])
        items.push({
          kind: "MAC",
          label: String(x.mac),
          page: "endpoints?" + new URLSearchParams({q: String(x.mac)}),
          sub: String(x.name ?? ""),
        });
      items.push(...sessionSearchItems("sessions" in live&&Array.isArray(live.sessions)?live.sessions:[]));
      setIndex(items.filter(i=>canOpen(i.page.split("?")[0])));
    });
  };

  const pageIndex = workspaces.flatMap(group => group.pages.map(label => ({
    kind: t("Page directory"), label: t(label), page: workspaceHref(label,custom?"":q).slice(2), sub: t(group.label),
    keywords: [label,group.label,taskKeywords(childRoutes[label])].join(" "),
  })));
  const needle = q.trim().toLowerCase();
  const searchMAC = canonicalEndpointMAC(needle);
  const results =
    needle.length === 0
      ? []
      : [...pageIndex, ...index]
          .filter(
            (i) => (i.kind === "MAC" && searchMAC !== null && canonicalEndpointMAC(i.label) === searchMAC) ||
              needle.split(/\s+/).every(word=>[i.label,i.sub,i.keywords,...(policySearchAliases[i.page]??[])]
                .some(value=>value?.toLowerCase().includes(word))),
          )
          .sort((a,b)=>Number(b.label.toLowerCase()===needle)-Number(a.label.toLowerCase()===needle))
          .slice(0, 7);
  if (canOpen("endpoint-details") && needle && (searchMAC || !results.length)) results.push({
    kind: t("Endpoint details"), label: q.trim(), page: endpointHref(q.trim()).slice(2), sub: t("Endpoint discovery"),
  });

  return (
    <div className="global-search" style={{ position: "relative" }}>
      <Icon name="search" size={16} />
      <input
        ref={input}
        role="combobox" aria-label={t("Global search")} aria-controls="global-hits"
        aria-expanded={focused && results.length > 0}
        aria-activedescendant={focused && results[active] ? "global-hit-" + active : undefined}
        onKeyDown={event => {
          if (event.nativeEvent.isComposing) return;
          if (event.key === "Escape") { setFocused(false); input.current?.blur(); return; }
          if (!results.length) return;
          if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            setFocused(true);
            setActive((active + (event.key === "ArrowDown" ? 1 : -1) + results.length) % results.length);
          } else if (event.key === "Enter" && focused) {
            event.preventDefault();
            onNavigate((results[active] || results[0]).page);
            setQ(""); setFocused(false); input.current?.blur();
          }
        }}
        placeholder={custom?(getLang()==="en"?"Search available pages…":"搜索可用页面…"):t("Search users, endpoints, devices…")}
        value={q}
        onFocus={() => {
          loadIndex();
          setFocused(true);
        }}
        onBlur={() => window.setTimeout(() => setFocused(false), 150)}
        onChange={(e) => {
          loadIndex();
          setActive(0); setFocused(true); setQ(e.target.value);
        }}
      />
      <kbd>{navigator.platform.includes("Mac") ? "⌘ K" : "Ctrl K"}</kbd>
      {focused && needle && !results.length && <p className="search-empty" role="status">{getLang()==="en"?"No matches":"没有匹配的页面或资源"}</p>}
      {focused && results.length > 0 && (
        <div id="global-hits" role="listbox"
          style={{
            position: "absolute",
            left: 0,
            top: "115%",
            zIndex: 50,
            width: "min(390px, calc(100vw - 28px))",
            background: "#fff",
            border: "1px solid var(--border)",
            borderRadius: 8,
            boxShadow: "0 8px 24px rgba(20,43,61,.12)",
            overflow: "hidden",
          }}
        >
          {results.map((r, i) => (
            <button
              key={i} id={"global-hit-" + i} role="option" aria-selected={i === active}
              onMouseDown={event => event.preventDefault()}
              onClick={() => {
                onNavigate(r.page);
                setQ("");setFocused(false);input.current?.blur();
              }}
              style={{
                display: "flex",
                justifyContent: "space-between",
                gap: 8,
                width: "100%",
                padding: "8px 12px",
                fontSize: "0.94rem",
                textAlign: "left",
                background: i === active ? "var(--blue-50)" : "transparent",
                border: 0,
                cursor: "pointer",
                borderBottom: "1px solid var(--border)",
                color: "var(--text)",
              }}
            >
              <span>
                <strong>{r.label}</strong>
                {r.sub ? <span style={{ color: "var(--muted)" }}> · {r.sub}</span> : null}
              </span>
              <span style={{ color: "var(--muted)", fontSize: "0.8rem" }}>{r.kind}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

type AlertFeed = { alerts: AlertRow[]; partial?: boolean };
const readAlerts = async (): Promise<AlertFeed> => API.get("/v1/alerts");
type PolledValue<T> = { value: T | null | undefined; refresh: () => void };

// Undefined is the initial read. Null means that the most recent read failed.
function usePolledValue<T>(read: () => Promise<T>, enabled: boolean, interval: number): PolledValue<T> {
  const [value, setValue] = useState<T | null>();
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    let generation = 0;
    const load = async () => {
      const current = ++generation;
      try {
        const next = await read();
        if (current === generation) setValue(next);
      } catch {
        if (current === generation) setValue(null);
      }
    };
    void load();
    const timer = window.setInterval(load, interval);
    return () => { generation++; window.clearInterval(timer); };
  }, [read, enabled, interval, revision]);
  return { value, refresh: () => setRevision(n => n + 1) };
}

function SystemState({ nodes }: { nodes: HealthRow[] | null | undefined }) {
  const ok = nodes?.filter(n => n.ok).length ?? 0;
  const state = nodes === undefined ? "Loading…" : nodes === null ? "Unavailable" :
    !nodes.length ? "No nodes configured" : ok === nodes.length ? "Nodes healthy" : "Node problems";
  return (
    <a className="system-state" href="#/deployment">
      <span className="health-dot" style={{background: state === "Nodes healthy" ? "var(--green)" : state === "Node problems" ? "var(--amber)" : "var(--muted)"}} />
      <div><strong>{t(state)}</strong>
        {!!nodes?.length && <small>{t("{n} of {total} healthy").replace("{n}", String(ok)).replace("{total}", String(nodes.length))}</small>}
      </div>
      <Icon name="chevron" size={14} />
    </a>
  );
}

function AlertFeedStatus({ feed }: { feed: AlertFeed | null | undefined }) {
  const origin=history.state?.alertOrigin;
  const cleared=origin && feed && !feed.partial && !feed.alerts.some(a=>alertId(a)===origin.id);
  const message = cleared ? "This alert has cleared" : feed === undefined ? "Loading…" : feed === null ? "Unavailable" :
    feed.partial ? "Some alert sources are unavailable" : !feed.alerts.length ? "No open alerts" : "";
  return message ? <p className="monitor-empty" role="status">{t(message)}</p> : null;
}

function AlertBell({ feed }: { feed: AlertFeed | null | undefined }) {
  const [open, setOpen] = useState(!!history.state?.alertOrigin?.bell);
  useEffect(()=>{
    const restore=()=>setOpen(!!history.state?.alertOrigin?.bell);
    window.addEventListener("popstate",restore);
    return ()=>window.removeEventListener("popstate",restore);
  },[]);
  const trigger = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const outside = (event: PointerEvent) => { if (!panel.current?.contains(event.target as Node)) setOpen(false); };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") { setOpen(false); trigger.current?.focus(); } };
    document.addEventListener("pointerdown", outside);
    document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("pointerdown", outside); document.removeEventListener("keydown", escape); };
  }, [open]);
  return (
    <div ref={panel} className="alert-bell">
      <button
        className="icon-button notification" ref={trigger} aria-expanded={open}
        aria-label={t("Notifications")}
        onClick={() => setOpen((v) => !v)}
      >
        <Icon name="bell" />
        {!!feed?.alerts.length && <span>{feed.alerts.length}</span>}
      </button>
      {open && (
        <div
          className="alert-popover"
        >
          <div
            style={{
              padding: "8px 12px",
              borderBottom: "1px solid var(--border)",
              fontWeight: 600,
              fontSize: 12,
              color: "var(--navy)",
            }}
          >
            {t("System alerts")}
          </div>
          <div style={{ maxHeight: 260, overflowY: "auto" }}>
            <AlertFeedStatus feed={feed} />
            {feed?.alerts.map(a => (
                <div
                  key={alertId(a)}
                  style={{
                    display: "flex",
                    gap: 8,
                    padding: "8px 12px",
                    fontSize: 12,
                    borderBottom: "1px solid var(--border)",
                    alignItems: "flex-start",
                  }}
                >
                  <Icon name={a.severity === "critical" ? "warning" : "bell"} size={14} />
                  <div>
                    <div style={{ color: "var(--text)" }}><AlertLink alert={a} bell onFollow={()=>setOpen(false)}/></div>
                    <div style={{ color: "var(--muted)", fontSize: 10 }}>{t(a.category)}</div>
                  </div>
                </div>
              ))}
          </div>
        </div>
      )}
    </div>
  );
}

// IdentitySourcesPage lists every authentication source with the two
// operator controls that matter: the default source (dropdown) and the
// fallback priority (up/down arrows). LDAP sources are added via the
// standard editor form; the builtin local store is a locked row.
function IdentitySourcesPage({
  notify,
  canWrite, canJoin,
}: {
  notify: (s: string, error?: boolean) => void;
  canWrite: boolean; canJoin: boolean;
}) {
  const [joinSource,setJoinSource]=useState("");
  type Row = {
    name: string;
    type: string;
    builtin: boolean;
    url?: string;
    base_dn?: string;
    users?: number;
    start_tls?: boolean;
    // The other servers this directory answers at, each with its site.
    servers?: { name: string; url: string; site?: string }[];
  };
  const [sources, setSources] = useState<Row[]>([]);
  const [chain, setChain] = useState<string[]>([]);
  const [chainError, setChainError] = useState("");
  const [version, setVersion] = useState<number | null>(null);
  const [activeSequence, setActiveSequence] = useState("");
  const [sequenceNames, setSequenceNames] = useState<string[]>([]);
  const latestRead = useRef(0);
  const [creating, setCreating] = useState(false);
  // The source being edited, by name.
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tested, setTested] = useState<Record<string, { ok: boolean; ms: number; err: string }>>(
    {},
  );

  const runTest = (name: string) => {
    API.post(`/v1/identity-sources/${encodeURIComponent(name)}/test`, {})
      .then((d) => {
        const steps = (d.steps ?? []) as TestStep[];
        const failed = steps.find((s) => !s.ok);
        setTested((prev) => ({
          ...prev,
          [name]: {
            ok: !!d.ok,
            ms: steps.reduce((n, s) => n + s.ms, 0),
            err: failed ? `${t(failed.name)}: ${failed.detail}` : "",
          },
        }));
      })
      .catch((e) =>
        setTested((prev) => ({
          ...prev,
          [name]: { ok: false, ms: 0, err: String(e?.message ?? e) },
        })),
      );
  };

  async function load() {
    const id = ++latestRead.current;
    setVersion(null);
    setChainError("");
    try {
      const catalog = await API.get("/v1/identity-sources");
      if (latestRead.current !== id) return;
      const list: Row[] = catalog.identity_sources ?? [];
      const selected = catalog.active_sequence as {name: string; sources: string[]} | null;
      const listed = selected
        ? [...new Set(selected.sources ?? [])].filter(name => list.some(source => source.name === name))
        : list.filter(source=>source.builtin || source.type==="ldap" || source.type==="ad").map(source=>source.name);
      setVersion(catalog.config_version ?? null);
      setActiveSequence(selected?.name ?? "");
      setSequenceNames((catalog.identity_sequences ?? []).map((seq: {name: string}) => seq.name));
      setSources(list);
      setChain(listed);
    } catch (error) {
      if (latestRead.current === id) setChainError(String(error));
    }
  }
  useEffect(() => {
    void load();
    return () => { latestRead.current++; };
  }, []);

  async function save(change: {sources: string[]} | {sequence: string}) {
    if (busy || !canJoin || chainError || version == null) return;
    setBusy(true);
    try {
      await API.put("/v1/identity-order", {expected_version: version, ...change});
      notify(t("Authentication order saved"));
    } catch (error) {
      notify(said(error), true);
    } finally {
      await load();
      setBusy(false);
    }
  }

  const move = (i: number, delta: number) => {
    const j = i + delta;
    if (i < 0 || i >= chain.length || j < 0 || j >= chain.length) return;
    const next = [...chain];
    [next[i], next[j]] = [next[j], next[i]];
    void save({sources: next});
  };

  const setDefault = (name: string) => {
    const next = [name, ...chain.filter((n) => n !== name)];
    void save({sources: next});
  };

  const row = (name: string) => sources.find((s) => s.name === name);
  const sequenceMembers = new Set(chain);
  const catalogOrder = [...chain, ...sources.map(s=>s.name).filter(name=>!sequenceMembers.has(name))];
  const outsideSequence = getLang()==="en" ? "Automatic fallback · not explicitly ordered" : "未显式排序 · 自动回退";

  return (
    <>
      <PageHeader
        title={t("Identity Sources")}
        description={t(
          "The first source is the default authenticator; the rest are fallback when a user is not found.",
        )}
      >
        {canWrite && (
          <button className="button primary" onClick={() => setCreating(true)}>
            <Icon name="plus" size={16} /> {t("Add directory source")}
          </button>
        )}
        {!canWrite && <span className="muted">{t("Your role has read-only access to identity sources.")}</span>}
      </PageHeader>
      {chainError && <p role="alert">{t("Unavailable")} · {chainError} <button className="text-button" onClick={load}>{t("Retry")}</button></p>}
      <div className="panel identity-order-panel">
        <div className="identity-order-fields">
        {sequenceNames.length > 0 && <label className="identity-sequence-select">
          {t("Active identity sequence")}
          <select value={activeSequence} disabled={!canJoin || busy || !!chainError || version == null}
            onChange={e => void save({sequence:e.target.value})}>
            {sequenceNames.map(name => <option key={name} value={name}>{name}</option>)}
          </select>
        </label>}
        <label>
          <span>
            {t("Default authentication source")}
          </span>
          <select
            disabled={!canJoin || busy || !!chainError || version == null}
            value={chain[0] ?? ""}
            onChange={(e) => setDefault(e.target.value)}
          >
            {!chain.length && <option value="" disabled>{getLang()==="en" ? "Select a default source" : "请选择默认身份源"}</option>}
            {catalogOrder.map((n) => (
              <option key={n} value={n}>
                {n}
                {row(n)?.builtin ? ` (${t("Builtin")})` : ""}
                {!sequenceMembers.has(n) ? (getLang()==="en" ? " · add as default" : " · 选中后加入序列并设为默认") : ""}
              </option>
            ))}
          </select>
        </label>
        </div>
        <div className="identity-order-table">
        <p className="section-help">{getLang()==="en" ? "Connection tests run from the management node. RADIUS connects from its serving site." : "连接测试从管理节点发起。实际 RADIUS 认证由提供服务的站点连接目录。"}</p>
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: 44 }}>#</th>
              <th>{t("Name")}</th>
              <th>{t("Type")}</th>
              <th>URL / {t("Users")}</th>
              <th>{t("Base DN")}</th>
              <th style={{ width: 260 }}>{t("Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {catalogOrder.map((n, i) => {
              const r = row(n);
              const member = sequenceMembers.has(n);
              return (
                <tr key={n}>
                  <td>{member ? i+1 : <small className="cell-sub">{outsideSequence}</small>}</td>
                  <td>
                    {canWrite && r && !r.builtin ? (
                      <button className="identity-source-edit" aria-label={t("Edit") + " · " + n} onClick={() => setEditing(n)}>
                        <strong>{n}</strong><span><Icon name="edit" size={14} />{t("Edit")}</span>
                      </button>
                    ) : <strong>{n}</strong>}
                    {member && i === 0 && (
                      <span className="status-badge active" style={{ marginLeft: 8 }}>
                        {t("Default")}
                      </span>
                    )}
                    {!!r?.servers?.length && (
                      <small className="cell-sub">
                        {t("{n} more servers").replace("{n}", String(r.servers.length))}
                      </small>
                    )}
                  </td>
                  <td>
                    {r?.builtin ? t("Builtin") : r?.type === "ad" ? "Active Directory" : "LDAP"}
                  </td>
                  <td style={{ fontSize: 12 }}>
                    {r?.builtin ? `${r.users ?? 0} ${t("users")}` : <>
                      {r?.url || "—"}
                      {r?.url && <small className="cell-sub">{/^ldaps:\/\//i.test(r.url) ? "LDAPS" : r.start_tls ? "StartTLS" : (getLang()==="en" ? "Plain LDAP" : "普通 LDAP")}</small>}
                    </>}
                  </td>
                  <td style={{ fontSize: 12, color: "var(--muted)" }}>{r?.base_dn || "—"}</td>
                  <td style={{ textAlign: "right" }}>
                    {r?.type === "ad" && <button className="button secondary compact" onClick={() => setJoinSource(n)}>{getLang()==="en" ? "Join Active Directory" : "AD 加域"}</button>}

                    {canWrite && !r?.builtin && (
                      <>
                        <button
                          className="button secondary compact"
                          style={{ marginRight: 8 }}
                          onClick={() => runTest(n)}
                          title={getLang()==="en" ? "Test from the management node" : "从管理节点发起测试"}
                        >
                          {t("Test connection")}
                        </button>
                        {tested[n] && (
                          <span
                            title={tested[n].err}
                            style={{
                              fontSize: 11,
                              marginRight: 8,
                              color: tested[n].ok ? "var(--green)" : "var(--red)",
                            }}
                          >
                            {tested[n].ok ? `✓ ${tested[n].ms} ms` : `✗ ${tested[n].err || t("Failed")}`}
                          </span>
                        )}
                      </>
                    )}
                    {canWrite && !r?.builtin && (
                      <>
                        <button
                          className="icon-button"
                          aria-label={t("Delete") + " · " + n} title={t("Delete")}
                          onClick={() => {
                            if (
                              !window.confirm(
                                t(
                                  "Delete identity source {name}?",
                                ).replace("{name}", n),
                              )
                            )
                              return;
                            API.delete(`/v1/identity-sources/${encodeURIComponent(n)}`)
                              .then(() => {
                                notify(`${n} ${t("Deleted")}`);
                                load();
                              })
                              .catch((e) => notify(String(e?.message ?? t("Delete failed")), true));
                          }}
                        >
                          <Icon name="trash" size={15} />
                        </button>{" "}
                      </>
                    )}
                    {member && <><button
                      className="icon-button bordered"
                      disabled={!canJoin || busy || !!chainError || version == null || i === 0}
                      onClick={() => move(i, -1)}
                      aria-label={t("Move up") + " · " + n} title={t("Move up")}
                    >
                      <Icon name="chevron" size={14} />
                    </button>{" "}
                    <button
                      className="icon-button bordered"
                      disabled={!canJoin || busy || !!chainError || version == null || i === chain.length - 1}
                      onClick={() => move(i, 1)}
                      aria-label={t("Move down") + " · " + n} title={t("Move down")}
                    >
                      <Icon name="down" size={14} />
                    </button></>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
        {!chainError && sources.length === 1 && (
          <p style={{ fontSize: 11, color: "var(--muted)", marginTop: 10 }}>
            {t("Only one source yet — add an LDAP or AD source to set priority and fallback.")}
          </p>
        )}
        <p style={{ fontSize: 11, color: "var(--muted)", marginTop: 10 }}>
          {t(
            "A source that finds the user but rejects the password denies the login. The next source is tried only when the user is not found, or the source cannot be reached.",
          )}
        </p>
        <p style={{ fontSize: 11, color: "var(--muted)", marginTop: 4 }}>
          {t(
            "This order is what the management node itself uses, and every site that has no chain of its own. A site's own chain is set under Deployment & Nodes.",
          )}
        </p>
      </div>
      {joinSource && <ADMembership api={API} source={joinSource} canJoin={canJoin} english={getLang()==="en"} close={() => setJoinSource("")} />}
      {(creating || editing) && <DirectorySourceEditor key={editing || "new-source"} api={API} editName={editing}
        english={getLang()==="en"} close={() => {setCreating(false); setEditing(null);}}
        editExisting={name => {setCreating(false); setEditing(name);}}
        saved={() => {setCreating(false); setEditing(null); notify(t(editing ? "LDAP source saved" : "Directory source created")); void load();}}/>}
    </>
  );
}

// DeploymentPage manages the sites and the nodes under them
// (docs/design-distributed.md). The management node heads the page — it is
// where everything is configured — followed by one card per site.
// ─── Security compliance: keys kept from growing old ───
// (docs/design.md, section 3.3). The module has one switch; off, this is
// the switch and how the module works, and the accounts the platform logs
// in to devices with — which are of use before the switch is thrown.

type KeyStatus = {
  device: string;
  state: string;
  set_at?: string;
  due_at?: string;
  previous_held?: boolean;
  previous_until?: string;
  switched_at?: string;
  saved_at?: string;
  tried_at?: string;
  next_try?: string;
  error?: string;
  attempts?: number;
  managed?: boolean;
  servers?: string[];
  attention?: boolean;
  hand?: boolean;
};
type CompliancePolicy = {
  enabled: boolean;
  auto_rotate: boolean;
  every_days: number;
  overlap_days: number;
  expire_previous: boolean;
  retry_hours: number;
  batch: number;
};
type ComplianceReport = {
  policy: CompliancePolicy;
  devices: KeyStatus[];
  counts: Record<string, number>;
};
type ProfileRow = {
  name: string;
  username: string;
  password_set: boolean;
  enable_password_set: boolean;
  devices?: number;
};

// label is how a filter or a headline names it; short is what fits a
// badge in a table's column.
const KEY_STATE: Record<string, { label: string; short?: string; badge: string }> = {
  none: { label: "No key of its own", badge: "inactive" },
  unknown: { label: "Set date unknown", badge: "pending" },
  ok: { label: "In order", badge: "active" },
  due: { label: "Due", badge: "expiring" },
  rotating: { label: "Being changed", badge: "pending" },
  failed: { label: "Not written into the device", badge: "failed" },
  overdue: { label: "Past its overlap, still on the old key", short: "Past its overlap", badge: "failed" },
  stranded: { label: "Stranded: the old key is withdrawn", short: "Stranded", badge: "failed" },
};

// Why a key was not written into a device, by the first word of what the
// platform kept.
const KEY_WHY: Record<string, string> = {
  login: "The device refused the account",
  hostkey: "The device's SSH host key is not the one accepted before",
  rejected: "The device refused a command",
  noentry: "The device has no TACACS+ server configured",
  uncommitted: "Someone else's changes are waiting to be committed on the device",
  notcommitted: "Written, but not committed: not in effect",
  notsaved: "In effect, but not saved: the old key again after a restart",
  address: "None of the device's servers is known to be the platform's: mark them on the device",
  profile: "No such management profile",
  unreachable: "The device could not be reached",
  asked: "The device asked something unexpected",
};

function keyWhyText(reason: string): string {
  const i = reason.indexOf(": ");
  const kind = i < 0 ? reason : reason.slice(0, i);
  const detail = i < 0 ? "" : reason.slice(i + 2);
  return t(KEY_WHY[kind] ?? kind) + (detail ? ` — ${detail}` : "");
}

function KeyStateBadge({ s }: { s: KeyStatus }) {
  const known = KEY_STATE[s.state] ?? { label: s.state, badge: "inactive" };
  return <span className={`status-badge ${known.badge}`}>{t(known.short ?? known.label)}</span>;
}

// The server's own words for a refused request, without its status code.
const said = (e: unknown): string =>
  String((e as { message?: string })?.message ?? e).replace(/^\d+\s+/, "");

function CompliancePage({
  notify,
  canWrite,
  canRun,
  go,
}: {
  notify: (s: string, error?: boolean) => void;
  canWrite: boolean;
  canRun: boolean;
  go: (p: Page) => void;
}) {
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [profiles, setProfiles] = useState<ProfileRow[]>([]);
  const [everyDays, setEveryDays] = useState("");
  const [overlapDays, setOverlapDays] = useState("");
  const [retryHours, setRetryHours] = useState("");
  const [batch, setBatch] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  const load = () => {
    API.get("/v1/compliance")
      .then((d) => {
        setReport(d as ComplianceReport);
        const p = (d as ComplianceReport).policy;
        setEveryDays(String(p.every_days));
        setOverlapDays(String(p.overlap_days));
        setRetryHours(String(p.retry_hours));
        setBatch(String(p.batch));
        setFailed(false);
      })
      .catch(() => setFailed(true));
    API.get("/v1/management-profiles")
      .then((d) => setProfiles((d.profiles ?? []) as ProfileRow[]))
      .catch(() => {});
  };
  useEffect(load, []);

  const policy = report?.policy;
  const savePolicy = (next: CompliancePolicy, message: string) => {
    setBusy(true);
    API.put("/v1/compliance/policy", next)
      .then((d) => {
        setReport((r) => (r ? { ...r, policy: d.policy } : r));
        notify(message);
      })
      .catch((e) => notify(said(e), true))
      .finally(() => setBusy(false));
  };
  const runNow = () => {
    setBusy(true);
    API.post("/v1/compliance/run", {})
      .then((d) => {
        const r = d as {
          started?: string[];
          written?: string[];
          ended?: string[];
          failed?: Record<string, string>;
          off?: boolean;
        };
        notify(
          t("Run: {a} keys replaced, {b} written into devices, {c} changes closed, {d} not written")
            .replace("{a}", String(r.started?.length ?? 0))
            .replace("{b}", String(r.written?.length ?? 0))
            .replace("{c}", String(r.ended?.length ?? 0))
            .replace("{d}", String(Object.keys(r.failed ?? {}).length)),
          Object.keys(r.failed ?? {}).length > 0,
        );
        load();
      })
      .catch((e) => notify(said(e), true))
      .finally(() => setBusy(false));
  };
  const counts = report?.counts ?? {};
  const number = (v: string, lo: number, hi: number) => {
    const n = Number(v);
    return Number.isInteger(n) && n >= lo && n <= hi ? n : null;
  };
  const every = number(everyDays, 1, 3650);
  const overlap = number(overlapDays, 1, 364);
  const retry = number(retryHours, 1, 720);
  const oneBatch = number(batch, 1, 100);
  const formValid =
    every !== null && overlap !== null && retry !== null && oneBatch !== null && overlap < every;

  return (
    <>
      <PageHeader
        title="Security Compliance"
        description="Keys devices share with the platform, kept from growing old: replaced when due, written into each device by the platform, and the old one withdrawn once the device has moved over."
      >
        {policy?.enabled && canRun && (
          <button className="button secondary" disabled={busy} onClick={runNow}>
            <Icon name="refresh" size={16} /> {t("Run now")}
          </button>
        )}
      </PageHeader>
      {failed && (
        <div className="warning-banner">
          <Icon name="warning" size={17} />
          <p>{t("Load failed")}</p>
        </div>
      )}
      {report && !policy?.enabled && (
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h2>{t("Security compliance is switched off")}</h2>
              <p>
                {t(
                  "Switched on, the platform keeps every device's TACACS+ key from growing old. Nothing runs before that, and no key changes without it.",
                )}
              </p>
            </div>
          </div>
          <div className="editor-section">
            <h3>{t("How it works")}</h3>
            <ol className="how-list">
              <li>
                {t(
                  "A key that reaches the age set in the policy is replaced — on the platform first, the old one staying accepted beside the new one, so nothing goes dark in between.",
                )}
              </li>
              <li>
                {t(
                  "The platform logs in to the device and puts the new key where the old one was, commits it where a device needs that, and saves it. Where it has no account to log in with, a person does it.",
                )}
              </li>
              <li>
                {t(
                  "Once the device is seen sending with the new key — and it is known saved — the old one is withdrawn. A device that does not move over in time is flagged, and asked for again.",
                )}
              </li>
            </ol>
            <p className="section-help">
              {t(
                "To begin: keep an account below for the platform to log in with, set it on the devices, and try a login there; then switch the module on.",
              )}
            </p>
            {canWrite && (
              <button
                className="button primary"
                disabled={busy}
                onClick={() =>
                  savePolicy(
                    { ...report.policy, enabled: true },
                    t("Security compliance is switched on"),
                  )
                }
              >
                {t("Switch it on")}
              </button>
            )}
          </div>
        </section>
      )}
      {report && policy?.enabled && (
        <>
          <div className="metric-grid">
            {(
              [
                ["due", "Due", counts.due ?? 0],
                ["rotating", "Being changed", counts.rotating ?? 0],
                ["failed", "Not written", counts.failed ?? 0],
                ["overdue", "Past its overlap", counts.overdue ?? 0],
                ["stranded", "Stranded", counts.stranded ?? 0],
                ["unknown", "Set date unknown", counts.unknown ?? 0],
              ] as const
            ).map(([id, label, value]) => (
              <div className="metric-card" key={id}>
                <div className="metric-label">{t(label)}</div>
                <div className="metric-value">{String(value)}</div>
              </div>
            ))}
          </div>
          <section className="panel">
            <div className="panel-heading">
              <div>
                <h2>{t("Key policy")}</h2>
                <p>{t("Saved as given; the next run works by it.")}</p>
              </div>
              {canWrite && (
                <button
                  className="button primary"
                  disabled={busy || !formValid}
                  onClick={() =>
                    savePolicy(
                      {
                        ...policy,
                        every_days: every ?? policy.every_days,
                        overlap_days: overlap ?? policy.overlap_days,
                        retry_hours: retry ?? policy.retry_hours,
                        batch: oneBatch ?? policy.batch,
                      },
                      t("Policy saved"),
                    )
                  }
                >
                  {t("Save policy")}
                </button>
              )}
            </div>
            <div className="editor-section">
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={policy.auto_rotate}
                  disabled={!canWrite}
                  onChange={(e) =>
                    savePolicy({ ...policy, auto_rotate: e.target.checked }, t("Policy saved"))
                  }
                />
                {t("Replace keys that reach the age below, on the platform's own")}
              </label>
              <div className="field-grid">
                <label>
                  <span>{t("Replace every (days)")}</span>
                  <input
                    value={everyDays}
                    disabled={!canWrite}
                    onChange={(e) => setEveryDays(e.target.value)}
                  />
                  <small>
                    {every === null
                      ? t("A whole number from 1 to 3650.")
                      : t("A key older than this is due.")}
                  </small>
                </label>
                <label>
                  <span>{t("Time to move over (days)")}</span>
                  <input
                    value={overlapDays}
                    disabled={!canWrite}
                    onChange={(e) => setOverlapDays(e.target.value)}
                  />
                  <small>
                    {overlap === null || every === null || overlap >= every
                      ? t("A whole number, less than the age above.")
                      : t(
                          "The old key stays accepted this long while the device moves to the new one.",
                        )}
                  </small>
                </label>
                <label>
                  <span>{t("Try the device again after (hours)")}</span>
                  <input
                    value={retryHours}
                    disabled={!canWrite}
                    onChange={(e) => setRetryHours(e.target.value)}
                  />
                  <small>
                    {retry === null
                      ? t("A whole number from 1 to 720.")
                      : t("Never short: an account a device refuses is locked after a few tries.")}
                  </small>
                </label>
                <label>
                  <span>{t("Start at most this many changes an hour")}</span>
                  <input
                    value={batch}
                    disabled={!canWrite}
                    onChange={(e) => setBatch(e.target.value)}
                  />
                  <small>
                    {oneBatch === null
                      ? t("A whole number from 1 to 100.")
                      : t("The oldest keys first.")}
                  </small>
                </label>
              </div>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={policy.expire_previous}
                  disabled={!canWrite}
                  onChange={(e) =>
                    savePolicy({ ...policy, expire_previous: e.target.checked }, t("Policy saved"))
                  }
                />
                {t(
                  "At the end of that time, withdraw the old key whether the device moved over or not",
                )}
              </label>
              <p className="section-help">
                {policy.expire_previous
                  ? t(
                      "A device still on the old key then cannot authenticate until it is given the new one by hand.",
                    )
                  : t(
                      "Off: a device that does not move over in time goes on being let in by the old key, and is flagged until it does.",
                    )}
              </p>
            </div>
          </section>
          <section className="panel">
            <div className="panel-heading">
              <div>
                <h2>{t("Devices")}</h2>
                <p>
                  {t(
                    "How each device's key stands — and replacing one, writing it into the device, withdrawing the old one — is in the device list, under its key.",
                  )}
                </p>
              </div>
              <button className="button secondary" onClick={() => go("devices")}>
                {t("Go to the device list")} <Icon name="chevron" size={14} />
              </button>
            </div>
          </section>
        </>
      )}
      <ManagementProfiles profiles={profiles} canWrite={canWrite} notify={notify} changed={load} />
    </>
  );
}

// ManagementProfiles keeps the accounts the platform logs in to devices
// with. Their passwords are write-only.
function ManagementProfiles({
  profiles,
  canWrite,
  notify,
  changed,
}: {
  profiles: ProfileRow[];
  canWrite: boolean;
  notify: (s: string, error?: boolean) => void;
  changed: () => void;
}) {
  const [editing, setEditing] = useState<ProfileRow | "new" | null>(null);
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [enablePassword, setEnablePassword] = useState("");
  const [busy, setBusy] = useState(false);
  const open = (p: ProfileRow | "new") => {
    setEditing(p);
    setName(p === "new" ? "" : p.name);
    setUsername(p === "new" ? "" : p.username);
    setPassword("");
    setEnablePassword("");
  };
  const creating = editing === "new";
  const valid =
    /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/.test(name) &&
    !!username.trim() &&
    (!creating || password.length >= 8);
  const submit = () => {
    setBusy(true);
    API.post("/v1/management-profiles", {
      name,
      username: username.trim(),
      // Blank keeps the stored one.
      password,
      enable_password: enablePassword,
    })
      .then(() => {
        notify(creating ? t("Account added") : t("Account saved"));
        setEditing(null);
        changed();
      })
      .catch((e) => notify(said(e), true))
      .finally(() => setBusy(false));
  };
  const remove = (p: ProfileRow) => {
    if (!window.confirm(t("Delete account {name}?").replace("{name}", p.name))) return;
    API.delete(`/v1/management-profiles/${encodeURIComponent(p.name)}`)
      .then(() => {
        notify(t("Account deleted"));
        changed();
      })
      .catch((e) => notify(said(e), true));
  };
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>{t("Accounts the platform logs in to devices with")}</h2>
          <p>
            {t(
              "The account is one of this platform's own users: devices ask the platform about it when it logs in. Give it the built-in TACACS+ login permissions named “key-rotation” — “key-rotation-nxos” on NX-OS, whose configuration commands go by role alone — and nothing more.",
            )}
          </p>
        </div>
        {canWrite && (
          <button className="button secondary" onClick={() => open("new")}>
            <Icon name="plus" size={16} /> {t("Add account")}
          </button>
        )}
      </div>
      {profiles.length === 0 ? (
        <p className="section-help">
          {t("No account yet. Add one, then set it on a device under its Device Management tab.")}
        </p>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("Name")}</th>
                <th>{t("Username")}</th>
                <th>{t("Password")}</th>
                <th>{t("Enable password")}</th>
                <th>{t("Devices")}</th>
                <th>{t("Actions")}</th>
              </tr>
            </thead>
            <tbody>
              {profiles.map((p) => (
                <tr key={p.name}>
                  <td>
                    <strong>{p.name}</strong>
                  </td>
                  <td>{p.username}</td>
                  <td>
                    {p.password_set ? t("Set") : <span className="cell-muted">{t("Not set")}</span>}
                  </td>
                  <td>
                    {p.enable_password_set ? (
                      t("Set")
                    ) : (
                      <span className="cell-muted">{t("Not set")}</span>
                    )}
                  </td>
                  <td>{String(p.devices ?? 0)}</td>
                  <td>
                    {canWrite && (
                      <>
                        <button className="text-button" onClick={() => open(p)}>
                          {t("Edit")}
                        </button>
                        <button
                          className="text-button"
                          disabled={!!p.devices}
                          title={p.devices ? t("A device still uses it") : undefined}
                          onClick={() => remove(p)}
                        >
                          {t("Delete")}
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <ManagementDialog title={creating ? t("Add account") : t("Edit account")} busy={busy} close={() => setEditing(null)}>
          <div className="modal resource-editor">
            <div className="modal-header">
              <div>
                <h2>{creating ? t("Add account") : t("Edit account")}</h2>
                <p>{t("The passwords are never shown again after saving.")}</p>
              </div>
              <button className="icon-button" aria-label={t("Close")} disabled={busy} onClick={() => setEditing(null)}>
                <Icon name="close" />
              </button>
            </div>
            <div className="modal-body">
              <div className="field-grid">
                <label>
                  <span>
                    {t("Name")} <b>*</b>
                  </span>
                  <input
                    value={name}
                    disabled={!creating}
                    placeholder="device-ops"
                    onChange={(e) => setName(e.target.value.trim())}
                  />
                </label>
                <label>
                  <span>
                    {t("Username")} <b>*</b>
                  </span>
                  <input value={username} onChange={(e) => setUsername(e.target.value)} />
                </label>
                <label>
                  <span>
                    {t("Password")} {creating && <b>*</b>}
                  </span>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                  <small>
                    {creating
                      ? t("At least 8 characters.")
                      : t("Leave blank to keep the stored one.")}
                  </small>
                </label>
                <label>
                  <span>{t("Enable password")}</span>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={enablePassword}
                    onChange={(e) => setEnablePassword(e.target.value)}
                  />
                  <small>
                    {t(
                      "For Cisco devices whose account does not land in privileged mode. Leave blank to keep the stored one.",
                    )}
                  </small>
                </label>
              </div>
            </div>
            <div className="modal-footer">
              <span />
              <div>
                <button className="button secondary" disabled={busy} onClick={() => setEditing(null)}>
                  {t("Cancel")}
                </button>
                <button className="button primary" disabled={!valid || busy} onClick={submit}>
                  {creating ? t("Add") : t("Save changes")}
                </button>
              </div>
            </div>
          </div>
        </ManagementDialog>
      )}
    </section>
  );
}

type SiteOrderCatalog = { global: string[]; name?: string; sequences: {name: string; sources: string[]}[] };

// Match the node's default lookup order: the active sequence, then local
// and configured directories that the sequence did not list.
async function fetchSiteOrders(catalogRequest: ReturnType<typeof API.get>): Promise<SiteOrderCatalog> {
  const [settings, list, catalog] = await Promise.all([
    API.get("/v1/settings/identity"), API.get("/v1/identity-sequences"), catalogRequest,
  ]);
  const sequences = (list.identity_sequences ?? []) as SiteOrderCatalog["sequences"];
  const active = sequences.find(s => s.name === settings.value?.default_sequence) ?? sequences[0];
  const directories = (catalog.identity_sources as {name:string; type:string}[]).filter(s => ["ldap","ad"].includes(s.type)).map(s => s.name);
  const available = new Set(["local", ...directories]);
  return {sequences, name: active?.name, global: [...new Set([...(active?.sources ?? []).filter(n => available.has(n)), ...available])]};
}

function SiteSourceList({order, nodes, change}: {
  order: string[]; nodes: NodeRow[]; change?: (next: string[]) => void;
}) {
  const health = chainHealth(nodes);
  const en = getLang() === "en";
  function move(index: number, offset: number) {
    const next = [...order];
    [next[index], next[index + offset]] = [next[index + offset], next[index]];
    change?.(next);
  }
  return <ol className={change ? "source-list" : "source-list inherited"} aria-label={en ? "Authentication order" : "认证顺序"}>
    {order.map((name, index) => {
      const label = name === "local" ? t("Local users") : name;
      const state = health[name] ?? "none";
      return <li key={name}>
        <span className="source-list-role">{index === 0 ? (en ? "Primary" : "主用") : (en ? "Backup" : "备用")}</span>
        <span className="source-list-name" title={sourceStateText(state, name, nodes)}>
          <span className={"source-indicator " + state} aria-label={t(SOURCE_STATE_TEXT[state])}/>
          {label}
        </span>
        {change && <div className="source-list-actions">
          {[-1, 1].map(offset => {
            const action = t(offset < 0 ? "Move up" : "Move down");
            return <button type="button" className="icon-button" key={offset} title={action}
              aria-label={action + " · " + label} disabled={index + offset < 0 || index + offset >= order.length}
              onClick={() => move(index, offset)}><span className={offset < 0 ? "source-arrow-up" : ""}><Icon name="down" size={15}/></span></button>;
          })}
          <button type="button" className="icon-button" title={t("Remove")} aria-label={t("Remove") + " · " + label}
            onClick={() => change(order.filter(item => item !== name))}><Icon name="close" size={14}/></button>
        </div>}
      </li>;
    })}
  </ol>;
}

function NativeInstallCommand({node,notify}:{node:Enrollment;notify:(s:string,error?:boolean)=>void}){
  const [manual,setManual]=useState(""),[busy,setBusy]=useState(false);
  const en=getLang()==="en";
  async function copy(){
    setBusy(true);
    try{
      const data=await API.post("/v1/nodes/"+encodeURIComponent(node.id)+"/install-command",{enroll_token:node.token});
      const command=String(data.command);
      try{await navigator.clipboard.writeText(command);notify(en?"Installation command copied":"安装命令已复制");}
      catch{setManual(command);}
    }catch(e){notify(String(e),true);}finally{setBusy(false);}
  }
  return <><button type="button" className="button primary" disabled={busy} onClick={copy}>{en?"Copy install command":"复制安装命令"}</button>
    {manual&&<label>{en?"Copy this command to the site host":"复制此命令到站点机执行"}<textarea autoFocus readOnly rows={3} value={manual} onFocus={e=>e.currentTarget.select()}/></label>}</>;
}

function NativeNodeDownload({id,token,notify}:{id:string;token?:string;notify:(s:string,error?:boolean)=>void}){
  const [busy,setBusy]=useState(false);
  const en=getLang()==="en";
  async function download(){
    if(busy)return;
    if(!token && !window.confirm(en?"Generate a new installer? Earlier installers for this pending node will expire.":"重新生成后，这个待注册节点以前的安装器和注册令牌会失效。继续吗？"))return;
    setBusy(true);
    try{
      const res=await consoleFetch("/v1/nodes/"+encodeURIComponent(id)+"/installer",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(token?{enroll_token:token}:{replace:true})});
      if(!res.ok){const error=await res.json();throw Error(error.error||res.statusText);}
      const href=URL.createObjectURL(await res.blob()),link=document.createElement("a");
      link.href=href;link.download="halocta-"+id+"-linux-amd64.run";document.body.appendChild(link);link.click();link.remove();
      setTimeout(()=>URL.revokeObjectURL(href),30000);
      notify(en?"Installer downloaded":"安装器已下载");
    }catch(e){notify(String(e),true);}finally{setBusy(false);}
  }
  return <button type="button" className="button secondary compact" disabled={busy} onClick={download}>
    {busy?(en?"Preparing installer…":"正在准备安装器…"):token?(en?"Download installer":"下载安装器"):(en?"Reissue installer":"重新生成安装器")}
  </button>;
}

function NodeManagementPage({ notify,canJoin }: { notify: (s: string, error?: boolean) => void; canJoin:boolean }) {
  const en = getLang()==="en";
  const [joinNode,setJoinNode]=useState("");
  const [data, setData] = useState<Deployment>({ nodes: [], sites: [], management: {} });
  const [hasDeployment,setHasDeployment] = useState(false);
  const [placement,setPlacement] = useState<{current:string;initial:string}|null>(null);
  const [roles,setRoles] = useState<LoginRole[] | null>(null);
  const [roleError,setRoleError] = useState("");
  const [roleBusy,setRoleBusy] = useState(false);
  const request = useRef(0);
  const loadRoles = useCallback(async () => {
    if (!canJoin) return;
    const id = ++request.current;
    try {
      const rows = await API.get("/v1/sso/nodes");
      if (request.current===id) { setRoles(rows || []); setRoleError(""); }
    } catch (e) { if (request.current===id) setRoleError(said(e)); }
  },[canJoin]);
  useEffect(()=>{
    setRoles(null);
    setRoleError("");
    if (!canJoin) return;
    void loadRoles();
    const timer = setInterval(loadRoles, 15000);
    return ()=>{request.current++;clearInterval(timer)};
  },[canJoin,loadRoles]);
  const globalSite = data.sites.find(site=>site.global)?.name;
  const managementSSO = roles?.some(role=>role.target==="management" && role.enabled);
  async function changeLogin(target:string, enabled:boolean) {
    setRoleBusy(true);
    try {
      await API.put("/v1/sso/nodes",{target,enabled,...(enabled?{site:globalSite}:{})});
      await loadRoles();
    } finally { setRoleBusy(false); }
  }
  const [error, setError] = useState("");
  // siteModal: the site being edited, "new", or closed.
  const [forwardSite,setForwardSite] = useState("");
  const [siteModal, setSiteModal] = useState<SiteRow | "new" | null>(null);
  const [domainEditor, setDomainEditor] = useState(false);
  useEffect(() => {
    const openRequestedSite = () => {
      if(new URLSearchParams(location.hash.split("?")[1]).has("node"))return;
      const name = new URLSearchParams(window.location.hash.split("?")[1]).get("domains");
      if (!name || !canJoin) return;
      const site = data.sites.find(row => row.name === name);
      if (!site) return;
      setDomainEditor(true);
      setSiteModal(site);
      window.history.replaceState(null, "", "#/deployment");
    };
    openRequestedSite();
    window.addEventListener("hashchange", openRequestedSite);
    return () => window.removeEventListener("hashchange", openRequestedSite);
  }, [data.sites, canJoin]);
  const [nodeModal, setNodeModal] = useState<string|null>(null);
  const [redundantNode,setRedundantNode] = useState(false);
  function openNode(site:string,redundant=false) {setRedundantNode(redundant);setNodeModal(site)}
  // Shown once a node is registered: its enrollment token is never shown
  // again.
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);

  const deploymentRead = useRef(0);
  const load = useCallback(async () => {
    const read = ++deploymentRead.current;
    try {
      const deployment = await fetchDeployment();
      if (read!==deploymentRead.current) return;
      // Keep shared links to a renamed site, including its node and domain selections.
      const params=new URLSearchParams(location.hash.split("?")[1]);
      let renamed=false;
      for(const field of ["site","domains"]){
        const value=params.get(field);
        if(!value || deployment.sites.some(site=>site.name===value))continue;
        const site=deployment.sites.find(site=>site.previous_names?.includes(value));
        if(site){params.set(field,site.name);renamed=true}
      }
      if(renamed && location.hash.split("?")[0]==="#/deployment"){
        history.replaceState(null,"","#/deployment?"+params);
      }
      setData(deployment);
      setHasDeployment(true);
      setError("");
    } catch(e) { if(read===deploymentRead.current) setError(said(e)); }
  },[]);
  useEffect(() => {
    void load();
    const timer=setInterval(load,10000);
    return ()=>{deploymentRead.current++;clearInterval(timer)};
  },[load]);

  const managementSite = data.management.site ?? "";
  async function saveManagementSite(site:string) {
    if (!placement) return;
    try {
      await API.put("/v1/nodes/management/site",{site,expected_site:placement.current});
    } catch (err) {
      if (err instanceof Error && "status" in err && ((err.status===409 && "detail" in err && err.detail==="management site changed") || err.status===404)) {
        await load();
        setPlacement(null);
        notify(err.status===409
          ? (en?"Another administrator changed the site. Review the current assignment and try again.":"其他管理员已更改归属，请确认当前站点后重试。")
          : (en?"The site was deleted. Select another site.":"站点已删除，请重新选择。"),true);
        return;
      }
      throw err;
    }
    setData(previous=>({...previous,management:{...previous.management,site}}));
    setPlacement(null);
    const query = new URLSearchParams({target:"management"});
    if (site && new URLSearchParams(location.hash.split("?")[1]).has("site")) query.set("site",site);
    location.hash="/deployment?"+query;
    void load();
    notify(site ? (en?"Management node assigned to ":"管理节点已归属到 ")+site : (en?"Management node unassigned":"已解除管理节点的站点关联"));
  }
  const mgmtVersion = data.management.config_version ?? 0;
  async function queueUpgrade(n: NodeRow) {
    if (!window.confirm(getLang()==="en" ? `Upgrade ${n.id}? The node services briefly restart.` : `升级 ${n.id}？节点认证服务会短暂重启。`)) return;
    try {
      await API.post("/v1/nodes/" + encodeURIComponent(n.id) + "/software", {digest:data.management.native_release});
      notify(getLang()==="en" ? "Upgrade queued" : "已安排升级");
      load();
    } catch (e) { notify(String(e),true); }
  }
  const saveSite = async (site: SiteRow) => {
    const editing = siteModal !== "new";
    await API.post("/v1/sites?intent=" + (editing ? "update" : "create"), {
      name: site.name,
      description: site.description ?? "",
      ...(site.settings && Object.keys(site.settings).length ? {settings:site.settings} : {}),
    });
    setSiteModal(null);
    setDomainEditor(false);
    notify(editing ? t("Site saved") : t("Site created"));
    void load();
  };
  const deleteSite = (site: SiteRow) => {
    const n = data.nodes.filter((x) => x.site === site.name).length;
    const question = t("Delete site {name}? The {n} nodes under it are removed with it.")
      .replace("{name}", site.name)
      .replace("{n}", String(n)) + (managementSite === site.name
        ? (en?" The management node will become unassigned.":" 管理节点将解除与本站点的关联。") : "");
    if (!window.confirm(question)) return;
    API.delete(`/v1/sites/${encodeURIComponent(site.name)}`)
      .then(() => {
        notify(`${site.name} ${t("Deleted")}`);
        load();
      })
      .catch((e) => notify(String(e?.message ?? t("Delete failed")), true));
  };
  const setDisabled = (n: NodeRow, disabled: boolean) => {
    API.put(`/v1/nodes/${encodeURIComponent(n.id)}/disabled`, { disabled })
      .then(() => {
        notify(
          disabled
            ? t(
                "{id} revoked: it can no longer fetch the configuration or forward events.",
              ).replace("{id}", n.id)
            : t("{id} restored.").replace("{id}", n.id),
        );
        load();
      })
      .catch((e) => notify(String(e?.message ?? t("Save failed")), true));
  };
  const deleteNode = (n: NodeRow) => {
    const question = t(
      "Delete node {id}? Stop the services on it first: they could no longer reach the management node.",
    ).replace("{id}", n.id);
    if (!window.confirm(question)) return;
    API.delete(`/v1/nodes/${encodeURIComponent(n.id)}`)
      .then(() => {
        notify(`${n.id} ${t("Deleted")}`);
        load();
      })
      .catch((e) => notify(String(e?.message ?? t("Delete failed")), true));
  };
  // resync accepts that a node's events before a gap are gone, so it can go
  // on forwarding. It is the one action here that gives up events, so it
  // asks first.
  const resync = (n: NodeRow, kind: string, g: EventGap) => {
    const events = kindLabel(kind);
    const skipped = g.next - g.acked - 1;
    const question =
      skipped > 0
        ? t(
            "Skip the {n} {kind} of {id} (No. {a} to No. {b})? They are gone on the site, and the node cannot go on forwarding until they are skipped. The skip is audited.",
          )
            .replace("{n}", String(skipped))
            .replace("{kind}", events)
            .replace("{id}", n.id)
            .replace("{a}", String(g.acked + 1))
            .replace("{b}", String(g.next - 1))
        : t(
            "Receive the {kind} of {id} from No. {next} on as new events? The node numbers them from the start again. This is audited.",
          )
            .replace("{kind}", events)
            .replace("{id}", n.id)
            .replace("{next}", String(g.next));
    if (!window.confirm(question)) return;
    API.post(`/v1/nodes/${encodeURIComponent(n.id)}/resync?kind=${encodeURIComponent(kind)}`, {
      next: g.next,
    })
      .then(() => {
        notify(
          t("{id}: the management node goes on from No. {next}.")
            .replace("{id}", n.id)
            .replace("{next}", String(g.next)),
        );
        load();
      })
      .catch((e) => notify(String(e?.message ?? t("Save failed")), true));
  };

  const visibleRoles = (canJoin?roles:null) ?? data.serviceRoles ?? [];
  const host=data.management.host;
  const localAgent=host?.agent_node ? data.nodes.find(n=>n.id===host.agent_node):undefined;
  const hostRoles=visibleRoles.filter(r=>(r.host||r.target)==="management");
  const localFault=localAgent && (localAgent.disabled || !nodeOnline(localAgent) ? (host?.protocols.length?t("Offline"):"") : serviceDown(localAgent));
  const loginFault=hostRoles.find(r=>r.enabled && (r.node_disabled || (r.last_seen && (!r.key_matches || Date.now()-Date.parse(r.last_seen)>60000))));
  const hostIssue=host?.apply_error?(en?"Protocol configuration failed":"协议配置失败"):localFault?String(localFault).toUpperCase()+(en?" · Check protocol agent":" · 请检查协议代理"):
    loginFault?(en?"Single sign-on · ":"单点登录 · ")+loginState(loginFault,en):"";
  const localAliases=[...(localAgent?["site/"+localAgent.id]:[]),...hostRoles.map(r=>r.target).filter(k=>k!=="management")];
  async function changeService(row:InventoryNode,node:NodeRow|undefined,service:string,enabled:boolean) {
    if(roleBusy)return;
    const management=row.key==="management";
    const name=service==="sso"?"SSO":service==="radius"?"RADIUS":"TACACS+";
    const restart=service!=="sso" && !!node?.services?.length;
    const action=enabled?(en?"Enable ":"启用 "):(en?"Disable ":"停用 ");
    const impact=restart?(en?" The node’s protocol agent will briefly restart.":"本节点的协议代理会短暂重启。"):
      service==="sso"&&!enabled?(en?" This node will stop accepting new SSO sign-ins.":"本节点将停止接受新的单点登录。"):"";
    if((!enabled||restart)&&!window.confirm(action+name+(en?" on ":"（")+row.id+(en?"?":"）？")+impact))return;
    try {
      if(!management&&service==="sso") {
        await changeLogin(row.key,enabled);
      } else {
        setRoleBusy(true);
        const target=management?"management":"site/"+encodeURIComponent(row.id);
        await API.put("/v1/nodes/"+target+"/services/"+service,{enabled,revision:management?host?.revision:node?.service_revision||0});
        await Promise.all([load(),loadRoles()]);
      }
      notify(en?"Service settings saved":"已保存服务设置");
    }catch(err){notify(said(err),true);void load();void loadRoles()}finally{setRoleBusy(false)}
  }
  const assigned = new Set(visibleRoles.map(role=>role.target));
  const functionsFor = (key:string,services:string[]) => assigned.has(key)?[...services,"sso"]:services;
  const inventory:InventoryNode[] = [];
  if (hasDeployment) {
    inventory.push({key:"management",id:data.management.name||"management",name:t("Management node"),
      location:en?"Management host":"管理主机",site:managementSite,aliases:localAliases,services:["management",...(host?.protocols||[]),...(hostRoles.some(r=>r.enabled)?["sso"]:[])],
      state:error?(en?"Unknown":"未知"):hostIssue?(en?"Needs attention":"需关注"):t("Healthy"),tone:error||hostIssue?"pending":"active",issue:error?(en?"Status unavailable":"状态暂不可用"):hostIssue});
  }
  for (const node of data.nodes) {
    if(node.id===host?.agent_node)continue;
    const key = "site/"+node.id;
    const online=nodeOnline(node);
    const failedService=online?serviceDown(node):undefined;
    let issue="";
    if (node.enrolled && !node.disabled) {
      if (!online) issue=t("Offline");
      else if (failedService) issue=failedService.toUpperCase()+(en?" unavailable":" 无响应");
      else if (nodeGaps(node).length) issue=t("Events held back");
      else if ((node.status?.disk_used_pct??0)>=70) issue=(en?"Disk ":"磁盘已用 ")+node.status!.disk_used_pct+"%";
    }
    inventory.push({key,id:node.id,name:node.name||node.id,location:node.site,site:node.site,
      lastContact:node.last_seen,issue,
      services:functionsFor(key,node.services||[]),state:nodeState(node),tone:nodeTone(node),disabled:node.disabled});
  }
  for (const role of visibleRoles.filter(r=>r.target.startsWith("sso/")&&r.host!=="management")) {
    const name=role.target.slice(4);
    const online=role.enabled && !role.node_disabled && role.key_matches && !!role.last_seen && Date.now()-Date.parse(role.last_seen)<=60000;
    inventory.push({key:role.target,id:name,name,location:en?"Single sign-on":"单点登录",site:role.site||globalSite,services:["sso"],
      state:loginState(role,en),tone:online?"active":role.enabled?"pending":"inactive",lastContact:role.last_seen,disabled:role.node_disabled});
  }
  function details(row:InventoryNode) {
    if(row.key==="management") return <section><h3>{en?"Platform management":"平台管理"}</h3><dl>
      <div><dt>{en?"Site":"所属站点"}</dt><dd>{managementSite || (en?"Unassigned":"未分配")}</dd></div>
      <div><dt>{t("Version")}</dt><dd>{data.management.version||"—"}</dd></div>
      <div><dt>{t("Config version")}</dt><dd>v{mgmtVersion}</dd></div>
    </dl>{localAgent&&<details className="fleet-agent-info"><summary>{en?"Local protocol agent":"本机协议代理"} · {localAgent.name||localAgent.id}</summary>{details({...row,key:"site/"+localAgent.id,id:localAgent.id})}</details>}
    {canJoin&&!localAgent&&managementSSO&&managementSite===globalSite&&<p>{en?"Disable single sign-on before moving this node to another site.":"如需更换所属站点，请先停用本节点的单点登录。"}</p>}
    {canJoin&&!localAgent&&(!managementSSO||managementSite!==globalSite)&&<button className="button secondary compact" onClick={()=>setPlacement({current:managementSite,initial:managementSite})}>{en?"Set site":"设置所属站点"}</button>}</section>;
    const n = row.key.startsWith("site/") && data.nodes.find(n=>n.id===row.id);
    if(!n) return null;
    const update = data.management.software_updates?.[n.id];
    const updateLabel: Record<string,string> = { queued:en?"Queued":"等待节点拉取",applying:en?"Updating":"正在升级",installed:en?"Installed":"升级成功",rolled_back:en?"Rolled back":"已回退",failed:en?"Failed":"升级失败" };
    const current = n.status?.details?.native_release === data.management.native_release;
    const release = data.management.native_release;
    const upgradeReason = n.disabled ? (en ? "Node revoked" : "节点已吊销")
      : !n.enrolled ? (en ? "Awaiting enrollment" : "等待节点注册")
      : !canJoin ? (en ? "Administrator permission required" : "需要管理员权限")
      : !release ? (en ? "No upgrade package available" : "管理端未提供升级包")
      : "";
    const queued = update?.state === "queued" && update.digest === release;
    const applying = update?.state === "applying";

    const waiting = Object.values(n.status?.queue ?? {}).reduce(
      (a, b) => a + Number(b || 0),
      0,
    );
    const gaps = nodeGaps(n);
    const behind =
      n.enrolled && mgmtVersion - (n.config_version ?? 0) > 0
        ? mgmtVersion - (n.config_version ?? 0)
        : 0;
    return <section><h3>{en?"Node operation":"节点运行"}</h3><dl>
        <div><dt>{t("Status")}</dt><dd>
          <span className={`status-badge ${nodeTone(n)}`}>{nodeState(n)}</span>
          {n.version && <small className="node-id">v{n.version}</small>}
          {n.enrolled &&
            n.version &&
            data.management.version &&
            n.version !== data.management.version && (
              <small className="node-warning">
                {t(
                  "Not the management node's version ({v}): upgrade the site image.",
                ).replace("{v}", String(data.management.version))}
              </small>
            )}
          {n.enrolled && !n.disabled && nodeOnline(n) && serviceDown(n) && (
            <small className="node-warning">
              {t("{service} is not running on this node.").replace(
                "{service}",
                serviceDown(n) ?? "",
              )}
            </small>
          )}
        </dd></div>
        <div><dt>{t("Config version")}</dt><dd>
          {n.enrolled ? `v${n.config_version ?? 0}` : "—"}
          {behind > 0 && (
            <small className="node-warning">
              {t("behind by {n}").replace("{n}", String(behind))}
            </small>
          )}
        </dd></div>
        <div><dt>{t("Last contact")}</dt><dd>
          {n.enrolled && n.last_seen ? ago(n.last_seen) : "—"}
        </dd></div>
        <div><dt>{t("Events waiting")}</dt><dd>
          {n.enrolled && waiting > 0 ? (
            <span className={gaps.length > 0 ? "warning-text" : ""}>
              {waiting}
            </span>
          ) : (
            "—"
          )}
          {gaps.map(([kind, g]) => (
            <small className="node-warning" key={kind}>
              {gapText(kind, g)}{" "}
              <button disabled={!canJoin} className="text-button" onClick={() => resync(n, kind, g)}>
                {g.next > g.acked + 1
                  ? t("Skip and continue")
                  : t("Receive from here")}
              </button>
            </small>
          ))}
        </dd></div>
        <div><dt>{t("Disk")}</dt><dd>
          {n.status?.disk_used_pct == null || n.status.disk_used_pct < 0 ? (
            "—"
          ) : (
            <span className={n.status.disk_used_pct >= 85 ? "warning-text" : ""}>
              {n.status.disk_used_pct}%
            </span>
          )}
        </dd></div>
        <div><dt>{t("Node software")}</dt><dd>
          {upgradeReason ? <small>{upgradeReason}</small> :
            n.status?.details?.native_auto_update ? <>
              <button className="button secondary compact" disabled={current || queued || applying} onClick={() => queueUpgrade(n)}>
                {current ? (en ? "Up to date" : "已是最新") : queued || applying ? updateLabel[update!.state] : (en ? "Upgrade node" : "升级节点")}
              </button>
              {update?.digest === release && (update?.state === "failed" || update?.state === "rolled_back") && <small>{updateLabel[update.state]}</small>}
            </> : <NodeUpgradeDownload node={n.id} english={en}/>}
          {!!n.status?.details?.native_release && <small>{en ? "Installed" : "已安装"} {String(n.status.details.native_release).slice(0,12)}</small>}
          {release && !current && <small>{en ? "Available" : "可升级至"} {release.slice(0,12)}</small>}
        </dd></div>
      </dl>
      {canJoin&&<div className="fleet-maintenance">
        {data.management.native_installer&&canJoin&&!n.enrolled&&!n.disabled&&<NativeNodeDownload id={n.id} notify={notify}/>}
        {n.enrolled && !n.disabled && n.services?.includes("radius") && <button className="button secondary compact" onClick={() => setJoinNode(n.id)}>{getLang()==="en" ? "Join Active Directory" : "AD 加域"}</button>}

        {n.enrolled && n!==localAgent && (
          <button
            className="button secondary compact"
            onClick={() => setDisabled(n, !n.disabled)}
          >
            {n.disabled?(en?"Restore node":"恢复节点"):(en?"Revoke node":"撤销节点")}
          </button>
        )}
        {n!==localAgent&&<button
          className="button secondary compact fleet-delete"
          onClick={() => deleteNode(n)}
        >
          {en?"Delete node":"删除节点"}
        </button>}
      </div>}
      {!canJoin && n.enrolled && !n.disabled && n.services?.includes("radius") && <button className="button secondary compact" onClick={()=>setJoinNode(n.id)}>{en?"AD membership":"AD 加域状态"}</button>}
    </section>;
  }
  const inspectedSite = new URLSearchParams(location.hash.split("?")[1]).get("site");
  return <section className="node-management">
    <div className="page-header node-view-heading"><h1>{t("Node management")}</h1><div className="header-actions">
      <a className="button secondary" href={"#/deployment-planner"+(inspectedSite?"?"+new URLSearchParams({site:inspectedSite}):"")}>{t("Site checks")}</a>
      <button className="button secondary" onClick={()=>{void load();void loadRoles()}}><Icon name="refresh" size={15}/>{t("Refresh")}</button>
      {canJoin&&<><button className="button secondary" onClick={()=>setSiteModal("new")}>{t("Add site")}</button>
      <button className="button primary" onClick={()=>openNode(new URLSearchParams(location.hash.split("?")[1]).get("site")||"")}><Icon name="plus" size={15}/>{t("Add node")}</button></>}
    </div></div>
    {error&&<p className="warning-banner" role="alert">{t("Cannot read the sites and nodes")} · {error}</p>}
    {roleError&&<p className="warning-banner" role="alert">{en?"Single sign-on configuration unavailable":"单点登录配置读取失败"} · {roleError} <button className="link-button" onClick={loadRoles}>{t("Retry")}</button></p>}
    {!hasDeployment&&!error&&!inventory.length?<p role="status">{en?"Loading nodes…":"正在读取节点…"}</p>:
      <NodeInventory english={en} ago={ago} nodes={inventory} roles={visibleRoles} canManage={canJoin} sites={data.sites}
        siteActions={name=>{
          const site=data.sites.find(s=>s.name===name);
          if(!canJoin||!site)return null;
          return <SiteActions name={name} en={en} add={()=>openNode(name)} addRedundant={site.global?()=>openNode(name,true):undefined} edit={()=>setSiteModal(site)}
            assignManagement={hasDeployment && !localAgent && (!managementSSO || site.global) && managementSite!==name ? ()=>setPlacement({current:managementSite,initial:name}) : undefined}
            forward={()=>setForwardSite(name)} remove={site.global?undefined:()=>deleteSite(site)}/>;
        }}
        available={roles!==null&&!roleError} renderDetails={row=>{
          const management=row.key==="management";
          const agent=management?localAgent:data.nodes.find(n=>row.key==="site/"+n.id);
          return <><NodeServiceStatus en={en} management={management} global={!!globalSite && row.site===globalSite}
            dedicated={row.key.startsWith("sso/")} stale={!!error} busy={roleBusy} host={management?host:undefined}
            agent={agent} ssoAvailable={roles!==null&&!roleError} roles={management?hostRoles:visibleRoles.filter(r=>r.target===row.key)}
            change={canJoin?(service,on)=>void changeService(row,agent,service,on):undefined}/>{details(row)}</>;
        }}/>}
      {placement&&canJoin&&<ManagementSiteDialog sites={data.sites} current={placement.current} initial={placement.initial} en={en}
        save={saveManagementSite} close={()=>setPlacement(null)}/>}
      {forwardSite && <AccountingTargets site={forwardSite} api={API} nodes={data.nodes.filter(n=>n.site===forwardSite)} english={getLang()==="en"} close={()=>setForwardSite("")}/>}
      {joinNode && <ADMembership api={API} initialNode={joinNode} canJoin={canJoin} english={getLang()==="en"} close={() => setJoinNode("")} />}
      {siteModal && (
        <SiteModal
          openDomains={domainEditor}
          nodes={data.nodes.filter(n => siteModal !== "new" && n.site === siteModal.name)}
          initial={siteModal === "new" ? null : siteModal}
          close={() => { setSiteModal(null); setDomainEditor(false); }}
          save={saveSite}
        />
      )}
      {nodeModal!==null && (
        <NodeModal initialSite={nodeModal} redundant={redundantNode}
          sites={data.sites}
          close={() => setNodeModal(null)}
          siteNodeIds={data.nodes.map(n=>n.id)}
          standaloneIds={visibleRoles.filter(r=>r.target.startsWith("sso/")).map(r=>r.target.slice(4))}
          canCreateStandalone={roles!==null&&!roleError}
          saveStandalone={async id=>{
            await changeLogin("sso/"+id,true);
            setNodeModal(null);
            location.hash="/deployment?"+new URLSearchParams({target:"sso/"+id});
            notify(en?"Node registered":"节点已登记");
          }}
          save={async(id, name, site, services) => {
            const d = await API.post("/v1/nodes", { id, name, site, services });
            if (services.includes("sso")) void loadRoles();
            setEnrollment({id:String(d.node_id??id),token:String(d.enroll_token??""),site,services});
            setNodeModal(null);
            void load();
          }}
        />
      )}
      {enrollment && (
        <EnrollmentDialog
          enrollment={enrollment}
          native={!!data.management.native_installer}
          version={String(data.management.version ?? "")}
          notify={notify}
          close={() => {
            location.hash="/deployment?"+new URLSearchParams({site:enrollment.site,node:enrollment.id});
            setEnrollment(null);
          }}
        />
      )}
    </section>;
}

// nodeTone and nodeState name a node's state the way the status badges
// show it.
function nodeTone(n: NodeRow): string {
  if (n.disabled) return "inactive";
  if (!n.enrolled) return "pending";
  return nodeOnline(n) ? "active" : "degraded";
}
function nodeState(n: NodeRow): string {
  if (n.disabled) return t("Revoked");
  if (!n.enrolled) return t("Awaiting enrollment");
  return nodeOnline(n) ? t("Online") : t("Offline");
}
// nodeAlertText words a node alert in the interface's language.
function nodeAlertText(a: AlertRow): string {
  const who = `${a.node}${a.site ? `（${a.site}）` : ""}`;
  const fill = (text: string) =>
    text
      .replace("{node}", who)
      .replace("{pct}", String(a.pct ?? ""))
      .replace("{minutes}", String(a.minutes ?? ""))
      .replace("{kind}", kindLabel(a.kind ?? ""))
      .replace("{next}", String(a.next ?? ""))
      .replace("{lost}", String(a.lost ?? ""));
  if (a.code === "node.disk") {
    return fill(
      (a.pct ?? 0) >= 95
        ? t("{node}: disk {pct}% used; when it fills, new events can no longer be recorded.")
        : t("{node}: disk {pct}% used."),
    );
  }
  if (a.code === "node.offline") {
    if (getLang()==="zh") return who+" 已有 "+(a.minutes??0)+" 分钟未上报，请检查节点服务和管理连接。";
    return fill(
      t(
        "{node} has not reported for {minutes} minutes: it is cut off from the management node, or down.",
      ),
    );
  }
  if (a.code === "node.service_down") {
    if (getLang()==="zh") return who+" 的 "+protocolName(a.kind??"")+" 服务无响应。";
    return fill(
      t(
        "{node}: its {kind} service is not answering; devices at this site may not be authenticated.",
      ).replace("{kind}", a.kind === "tacacs" ? "TACACS+" : String(a.kind ?? "")),
    );
  }
  if (a.code === "node.source_down") {
    return fill(
      t(
        "{node} cannot reach its identity source {source}: {failures} attempts in a row failed and it is skipped for now; logins go on with the sources after it.",
      )
        .replace("{source}", String(a.source ?? ""))
        .replace("{failures}", String(a.failures ?? 0)),
    );
  }
  if (a.code!=="node.gap") return a.message;
  if ((a.lost ?? 0) > 0) {
    return fill(
      t(
        "{node} cannot forward its {kind}: {lost} are missing before No. {next}. Resync it under Deployment & Nodes.",
      ),
    );
  }
  return fill(
    t("{node} numbers its {kind} from No. {next} again. Resync it under Deployment & Nodes."),
  );
}
// How a source is doing at a node's service: none, when no node reports it.
type SourceState = "ok" | "probing" | "down" | "unknown" | "none";
const SOURCE_RANK: Record<SourceState, number> = {
  none: -1,
  ok: 0,
  unknown: 1,
  probing: 2,
  down: 3,
};

// chainHealth is how each source of a site's chain is doing: the worst its
// nodes' services report.
function chainHealth(nodes: NodeRow[]): Record<string, SourceState> {
  const worst: Record<string, SourceState> = {};
  for (const n of nodes) {
    if (!n.enrolled || n.disabled || !nodeOnline(n)) continue;
    for (const service of Object.values(n.status?.service_status ?? {})) {
      for (const src of service.sources ?? []) {
        const state = (
          ["ok", "probing", "down", "unknown"].includes(src.state) ? src.state : "unknown"
        ) as SourceState;
        if (SOURCE_RANK[state] > SOURCE_RANK[worst[src.name] ?? "none"]) worst[src.name] = state;
      }
    }
  }
  return worst;
}

// serviceDown names a protocol service of an online node that is not
// answering its agent; undefined when every service answers.
function serviceDown(n: NodeRow): string | undefined {
  for (const [name, s] of Object.entries(n.status?.service_status ?? {})) {
    if (!s.reporting) return name === "tacacs" ? "TACACS+" : name;
  }
  return undefined;
}

const SOURCE_STATE_TEXT: Record<SourceState, string> = {
  ok: "Reachable",
  probing: "Cannot be reached; being probed",
  down: "Cannot be reached: skipped for now, logins go on with the sources after it",
  unknown: "Not used since the node's service started",
  none: "No online node of this site reports it",
};

// sourceStateText says how a source is doing at each of the site's nodes.
function sourceStateText(state: SourceState, source: string, nodes: NodeRow[]): string {
  const parts = nodes
    .filter((n) => n.enrolled && !n.disabled && nodeOnline(n))
    .map((n) => {
      const src = Object.values(n.status?.service_status ?? {})
        .flatMap((s) => s.sources ?? [])
        .find((x) => x.name === source);
      return `${n.name || n.id}: ${src ? `${t(SOURCE_STATE_TEXT[src.state as SourceState] ?? SOURCE_STATE_TEXT.unknown)}${src.consecutive_failures ? ` (${src.consecutive_failures})` : ""}` : t("not reported")}`;
    });
  return [t(SOURCE_STATE_TEXT[state]), ...parts].join("\n");
}


const kindLabel = (kind: string) =>
  kind === "acct"
    ? t("accounting events")
    : kind === "authn"
      ? t("authentication events")
      : kind === "acct-radius"
        ? t("RADIUS accounting events")
        : kind === "authn-radius"
          ? t("RADIUS authentication events")
          : t("authorization events");
// nodeGaps lists the kinds the management node refuses because events
// before them are missing, as the node's last heartbeat reported them.
function nodeGaps(n: NodeRow): [string, EventGap][] {
  const gaps = (n.status?.details?.gaps ?? {}) as Record<string, EventGap>;
  return Object.keys(gaps)
    .sort()
    .map((kind) => [kind, gaps[kind]]);
}
function gapText(kind: string, g: EventGap): string {
  const events = kindLabel(kind);
  return g.next > g.acked + 1
    ? t(
        "{kind} received up to No. {acked}, the node's oldest is No. {next}: the {n} in between are gone on the site.",
      )
        .replace("{kind}", events)
        .replace("{acked}", String(g.acked))
        .replace("{next}", String(g.next))
        .replace("{n}", String(g.next - g.acked - 1))
    : t("The node numbers its {kind} from No. {next} again; No. {acked} was received.")
        .replace("{kind}", events)
        .replace("{next}", String(g.next))
        .replace("{acked}", String(g.acked));
}

function SourceOrderPicker({ chain, sources, editChain, flagMissing = false }: {
  chain: string[]; sources: string[]; editChain: (next: string[]) => void; flagMissing?: boolean;
}) {
  const move = (i: number, by: number) => {
    const next = [...chain];
    const j = i + by;
    if (j < 0 || j >= next.length) return;
    [next[i], next[j]] = [next[j], next[i]];
    editChain(next);
  };
  return <>
            {chain.map((item, i) => (
              <div className="chain-row" key={i}>
                <span className="chain-order">{i + 1}</span>
                <strong>{item === "local" ? t("Local users") : item}</strong>
                {flagMissing && !sources.includes(item) && <small role="alert">{t("Source unavailable")}</small>}
                <small className="chain-role">{i === 0 ? t("Primary") : t("Backup")}</small>
                <span className="toolbar-spacer" />
                <button
                  type="button"
                  className="icon-button"
                  title={t("Move up")}
                  disabled={i === 0}
                  onClick={() => move(i, -1)}
                >
                  <Icon name="down" size={14} />
                </button>
                <button
                  type="button"
                  className="icon-button"
                  title={t("Move down")}
                  disabled={i === chain.length - 1}
                  onClick={() => move(i, 1)}
                >
                  <Icon name="down" size={14} />
                </button>
                <button
                  type="button"
                  className="icon-button"
                  title={t("Remove")}
                  onClick={() => editChain(chain.filter((_, j) => j !== i))}
                >
                  <Icon name="close" size={14} />
                </button>
              </div>
            ))}
            <div className="chain-add">
              <select
                value="" aria-label={t("Add a source to the chain")}
                onChange={(e) => e.target.value && editChain([...chain, e.target.value])}
              >
                <option value="">{t("Add a source to the chain")}</option>
                {sources
                  .filter((s) => !chain.includes(s))
                  .map((s) => (
                    <option key={s} value={s}>
                      {s === "local" ? t("Local users") : s}
                    </option>
                  ))}
              </select>
            </div>
  </>;
}

type SequenceEditorProps = {editName:string|null; close:()=>void; saved:()=>void};
function IdentitySequenceEditor(props:SequenceEditorProps) {
  const [revision,setRevision]=useState(0);
  return <IdentitySequenceForm key={revision} {...props} reload={()=>setRevision(n=>n+1)}/>;
}
function IdentitySequenceForm({editName,close,saved,reload}:SequenceEditorProps & {reload:()=>void}) {
  const [name, setName] = useState(editName ?? "");
  const [description, setDescription] = useState("");
  const [chain, setChain] = useState<string[]>([]);
  const [sources, setSources] = useState<string[]>([]);
  const [names, setNames] = useState<string[]>([]);
  const dialog=useModalDialog();
  const [version,setVersion]=useState<number | null>(null);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    setReady(false);setError("");
    API.get("/v1/identity-sources").then(catalog => {
      if (!active) return;
      setVersion(catalog.config_version ?? null);
      const sequences = (catalog.identity_sequences ?? []) as {name: string; description?: string; sources: string[]}[];
      const current = sequences.find(q => q.name === editName);
      if (editName && !current) throw new Error(t("Sequence no longer exists"));
      setSources(((catalog.identity_sources ?? []) as {name: string}[]).map(s => s.name));
      setNames(sequences.map(q => q.name));
      setChain(current?.sources ?? []);
      setDescription(current?.description ?? "");
      setReady(true);
    }).catch(e => { if (active) setError(said(e)); });
    return () => { active = false; };
  }, [editName]);
  const draft=useFormDraft("identity-sequence",editName,{name,description,chain},ready,v=>{
    setName(v.name);setDescription(v.description);setChain(v.chain);
  });
  const requestClose=()=>draft.requestClose(close);
  const duplicate = !editName && names.includes(name.trim());
  const validation = useFieldValidation(() => ({
    "sequence-name": !name.trim() ? t("Complete this field.") : duplicate && t("Sequence name already exists"),
    "sequence-order": !chain.length ? t("Choose at least one identity source.")
      : (chain.some(source => !sources.includes(source)) || new Set(chain).size !== chain.length) &&
        (getLang()==="en" ? "Use available sources once each." : "认证源须可用且不能重复。"),
  }));
  const canSubmit = ready && !draft.blocked && version != null && !busy;
  async function submit(form: HTMLFormElement) {
    if (!canSubmit || !validation.check(form)) return;
    setBusy(true);
    try {
      await API.post("/v1/identity-sequences?intent=" + (editName ? "update" : "create"), {name: editName ?? name.trim(), description, sources: chain, expected_version:version});
      draft.forget();saved();
      close();
    } catch (err) { setError(said(err)); setBusy(false); }
  }
  return <dialog ref={dialog} className="modal resource-dialog resource-editor" aria-labelledby="sequence-title" onCancel={e=>{e.preventDefault();if(!busy)requestClose();}}>
    <form noValidate onSubmit={e=>{e.preventDefault();void submit(e.currentTarget);}}>
    <div className="modal-header"><h2 id="sequence-title">{t(editName ? "Edit identity sequence" : "Add identity sequence")}</h2></div>
    <DraftNotice state={draft.controls} english={getLang()==="en"} close={close}/>
    <div className="modal-body"><fieldset className="sequence-fields" disabled={!ready || busy || draft.blocked}>
      <div className="field-grid"><label><span>{t("Sequence name")} *</span><input {...validation.field("sequence-name")} required value={name} readOnly={!!editName} onChange={e => setName(e.target.value)} />{validation.error("sequence-name")}</label>
        <label><span>{t("Description")}</span><input value={description} onChange={e => setDescription(e.target.value)} /></label></div>
      <fieldset {...validation.field("sequence-order")} tabIndex={-1} className="editor-section site-chain"><legend>{t("Search order")} *</legend>
        <SourceOrderPicker chain={chain} sources={sources} editChain={setChain} flagMissing />
        {validation.error("sequence-order")}
      </fieldset></fieldset>
      {error && <p role="alert">{error} <button type="button" className="text-button" disabled={busy} onClick={()=>{draft.forget();reload();}}>{t("Reload saved sequence")}</button></p>}
    </div><div className="modal-footer"><div>
      <button type="button" className="button secondary" disabled={busy} onClick={requestClose}>{t("Cancel")}</button>
      <button type="submit" className="button primary" disabled={!canSubmit}>{t("Save")}</button>
    </div></div>
    </form>
  </dialog>;
}

// SiteModal creates or edits a site: its name and description, and the
// settings its nodes take from the management node — the TACACS+ key,
// which is never shown back, only set or cleared, and the site's source
// chain.
function SiteModal({
  nodes, initial, openDomains,
  close,
  save,
}: {
  initial: SiteRow | null;
  openDomains: boolean;
  nodes: NodeRow[];
  close: () => void;
  save: (s: SiteRow) => Promise<void>;
}) {
  const dialog = useModalDialog();
  const [busy,setBusy]=useState(false);
  const [saveError,setSaveError]=useState("");
  const [catalogError,setCatalogError]=useState("");
  const [catalogAttempt,retryCatalog]=useState(0);
  const [name, setName] = useState(initial?.name ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");

  // The site's source chain. It is sent only once it is touched: an edit
  // of the description must not turn the site's "no chain of its own"
  // into an empty one, or the other way round.
  const identity = initial?.settings?.identity as
    | { chain?: string[]; budget_ms?: number }
    | undefined;
  const [chain, setChain] = useState<string[]>(identity?.chain ?? []);
  const [customOrder, setCustomOrder] = useState(!!chain.length);
  const [budget, setBudget] = useState(String(identity?.budget_ms ?? 3000));
  const [chainTouched, setChainTouched] = useState(false);
  const [sources, setSources] = useState<string[]>(["local"]);
  const [adSources, setADSources] = useState<ADSource[]>([]);
  const [domains, setDomains] = useState<RadiusDomain[]>((initial?.settings?.radius_domains as RadiusDomain[]) ?? []);
  const previousMachine = initial?.settings?.radius_machine as {source:string;ca_pem:string} | undefined;
  const [machineSource,setMachineSource]=useState(previousMachine?.source || "");
  const [machineCA,setMachineCA]=useState(previousMachine?.ca_pem || "");
  const [ttlsPAP, setTTLSPAP] = useState(initial?.settings?.radius_ttls_pap === true);
  const [domainsTouched, setDomainsTouched] = useState(false);
  const [orders, setOrders] = useState<SiteOrderCatalog | null>(null);
  useEffect(() => {
    if (!initial) return;
    let active = true;
    setCatalogError("");
    const catalog = API.get("/v1/identity-sources");
    catalog.then(d => {
      if (!active) return;
      const all = (d.identity_sources ?? []) as (ADSource & { type: string })[];
      setSources(["local", ...all.filter(s => s.type !== "local").map(s => s.name)]);
      setADSources(all.filter(s => s.type === "ad"));
    }).catch(() => {});
    fetchSiteOrders(catalog).then(result => { if (active) setOrders(result); }).catch(error => {if(active)setCatalogError(said(error));});
    return () => { active = false; };
  }, [initial,catalogAttempt]);
  const editChain = (next: string[]) => {
    setChain(next);
    setChainTouched(true);
  };
  const budgetMs = Number(budget);
  const budgetValid = integerInRange(budgetMs, 1, 30000);

  const en = getLang() === "en";
  const availableSources = sources.filter(source => !chain.includes(source));
  const machineChanged=machineSource!==(previousMachine?.source||"") || (!!machineSource && machineCA!==(previousMachine?.ca_pem??""));
  const dirty=!initial || description!==(initial.description || "") || chainTouched || domainsTouched || machineChanged || ttlsPAP!==(initial.settings?.radius_ttls_pap===true);
  const validation = useFieldValidation(() => ({
    "site-name": !initial && !siteIDPattern.test(name) && (en ? "Use 1 to 63 lowercase letters, digits or hyphens, starting with a letter or digit." : "站点标识须为 1 至 63 位小写字母、数字或连字符，以字母或数字开头。"),
    "site-chain": customOrder && chainTouched && (!chain.length ? (en ? "Select at least one authentication source." : "请选择至少一个认证源。")
      : !!orders && chain.some(source => !sources.includes(source)) && (en ? "Remove unavailable authentication sources." : "请移除不可用的认证源。")),
    "site-budget": customOrder && chainTouched && !budgetValid && (en ? "Enter a whole-number timeout from 1 to 30000 ms." : "请输入 1 至 30000 毫秒的整数。"),
    "machine-source": machineChanged && !!machineSource && !!orders && !adSources.some(source => source.name === machineSource) &&
      (en ? "Select a configured AD identity source." : "请选择已配置的 AD 身份源。"),
    "machine-ca": machineChanged && !!machineSource && (byteLength(machineCA) > 64 * 1024 || !isCertificateBundle(machineCA)) &&
      (en ? "Enter a public CA chain in PEM format, up to 64 KiB." : "请提供最多 64 KiB 的 PEM 格式公开 CA 证书链。"),
    ...(domainsTouched ? radiusDomainIssues(domains, adSources, en) : {}),
  }));
  const submit = async (form: HTMLFormElement) => {
    if (busy || !dirty || !validation.check(form)) return;
    const settings: Record<string, unknown> = {};
    if(machineChanged) settings.radius_machine=machineSource?{source:machineSource,ca_pem:machineCA}:null;
    if (ttlsPAP !== (initial?.settings?.radius_ttls_pap === true)) settings.radius_ttls_pap = ttlsPAP;
    if (domainsTouched) settings.radius_domains = domains;
    if (chainTouched) settings.identity = customOrder ? {chain, budget_ms: budgetMs} : {chain: []};
    setBusy(true);setSaveError("");
    try { await save({ name, description, settings }); }
    catch(error) {setSaveError(said(error));setBusy(false);}

  };
  return (
      <dialog ref={dialog} aria-labelledby="SiteModal-title" onCancel={e => { e.preventDefault(); if(!busy)close(); }} className={"modal resource-dialog resource-editor site-settings-dialog" + (initial ? " site-preferences" : "")}>
        <form noValidate onSubmit={event=>{event.preventDefault();void submit(event.currentTarget);}}>
        <div className="modal-header">
          <div>
            {initial && <span className="site-preferences-context">{t("Edit site")}</span>}
            <h2 id="SiteModal-title">{initial ? initial.name : t("Add site")}</h2>

          </div>
          <button type="button" className="icon-button" disabled={busy} aria-label={en ? "Close" : "关闭"} onClick={close}>
            <Icon name="close" />
          </button>
        </div>
        <div className="modal-body"><fieldset className="business-site-fields" disabled={busy}>
          <div className={initial ? "site-description-field" : "field-grid"}>
            {!initial && <label>
              <span>
                {t("Site name")} <b>*</b>
              </span>
              <input
                {...validation.field("site-name")} required value={name}
                readOnly={!!initial}
                placeholder="site-shanghai"
                onChange={(e) => setName(e.target.value.trim().toLowerCase())}
              />
              {validation.error("site-name")}
              {!initial && (
                <small>
                  {t("Lowercase letters, digits and hyphens; it starts with a letter or digit.")}
                </small>
              )}
            </label>}
            <label>
              <span>{en ? "Description" : "站点描述"}</span>
              <input
                value={description}
                placeholder={initial ? (en ? "Add a description" : "添加描述") : t("e.g. Shanghai data center")}
                onChange={(e) => setDescription(e.target.value)}
              />
            </label>
          </div>
          {initial && <>
          {catalogError && <p className="resource-load-error" role="alert">{en?"Authentication sources unavailable":"认证源读取失败"} · {catalogError} <button type="button" className="link-button" onClick={()=>retryCatalog(n=>n+1)}>{t("Retry")}</button></p>}
          <details className="site-setting-fold site-source-fold" name="site-preference">
            <summary><span>{en ? "Authentication sources" : "认证源顺序"}</span>
              <span className="setting-value">{customOrder ? (en ? "Site order" : "本站顺序") : (en ? "Global order" : "全局顺序")}{!customOrder && orders?.name && " · " + orders.name}</span></summary>
            <section className="site-auth-sources">
            <div className="site-auth-heading">
              <span>{en ? "Order mode" : "顺序设置"}</span>
              <select {...validation.field("site-chain")} aria-label={en ? "Order mode" : "顺序设置"} value={customOrder ? "custom" : "global"}
                onChange={e => {
                  const custom = e.target.value === "custom";
                  if (custom && !chain.length && orders) setChain([...orders.global]);
                  setCustomOrder(custom);
                  setChainTouched(true);
                }}>
                <option value="global">{en ? "Use global order" : "沿用全局顺序"}{orders?.name && " · " + orders.name}</option>
                <option value="custom">{en ? "Customize for this site" : "自定义本站顺序"}</option>
              </select>
            </div>
            {validation.error("site-chain")}

            {customOrder || orders ?
              <SiteSourceList order={customOrder ? chain : orders?.global ?? []} nodes={nodes} change={customOrder ? editChain : undefined}/> :
              <p className="section-help">{t("Global order unavailable")}</p>}
            {customOrder && <>
              {availableSources.length > 0 && <select className="site-add-source" aria-label={en ? "Add source" : "添加认证源"} value=""
                onChange={e => editChain([...chain, e.target.value])}>
                <option disabled value="">{en ? "Add source…" : "添加认证源…"}</option>
                {availableSources.map(source => <option key={source} value={source}>{source === "local" ? t("Local users") : source}</option>)}
              </select>}
              {!chain.length && <p className="section-help">{en ? "Add a source to save this order." : "添加至少一个认证源即可保存。"}</p>}
              <details className="site-auth-options"><summary>{en ? "Advanced settings" : "高级设置"}</summary>
                <div className="field-grid">
                  {!!orders?.sequences.length && <label><span>{t("Copy order from a sequence")}</span>
                    <select value="" onChange={e => {
                      const sequence = orders.sequences.find(item => item.name === e.target.value);
                      if (sequence) editChain([...sequence.sources]);
                    }}>
                      <option value="">{t("Select a sequence")}</option>
                      {orders.sequences.map(sequence => <option key={sequence.name} value={sequence.name}>{sequence.name}</option>)}
                    </select>
                  </label>}
                  <label><span>{en ? "Lookup timeout (ms)" : "查询超时（毫秒）"}</span>
                    <input {...validation.field("site-budget")} type="number" step="any" value={budget} onChange={e => { setBudget(e.target.value); setChainTouched(true); }}/>
                    {validation.error("site-budget")}
                  </label>
                </div>
              </details>
            </>}
          </section>
          </details>
          <details className="site-setting-fold" name="site-preference">
            <summary><span>{en ? "802.1X authentication" : "802.1X 认证"}</span>
              <span className="setting-value">PEAP · EAP-TLS{ttlsPAP && " · TTLS/PAP"}</span></summary>
            <p className="section-help">{getLang() === "en" ? "Enabled by default" : "默认启用"} · PEAP/MS-CHAPv2 · EAP-TLS</p>
            <label>{en?"AD computer authentication":"AD 计算机证书认证"}<select {...validation.field("machine-source")} value={machineSource} onChange={e=>setMachineSource(e.target.value)}><option value="">{en?"Disabled":"关闭"}</option>{machineSource && !adSources.some(s=>s.name===machineSource) && <option>{machineSource}</option>}{adSources.map(s=><option key={s.name}>{s.name}</option>)}</select>{validation.error("machine-source")}</label>
            {machineSource && <><label>{en?"AD CS public CA chain (PEM)":"AD CS 公共 CA 证书链（PEM）"}<textarea {...validation.field("machine-ca")} rows={4} value={machineCA} onChange={e=>setMachineCA(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----"/>{validation.error("machine-ca")}</label>
              <p>{en?"Use a CA that issues directory-controlled computer DNS names. Configure Windows for computer EAP-TLS with host/ as its outer identity. Select the AD computer EAP-TLS method and a permitted computer group in policy.":"仅信任能保证计算机 DNS 名称由目录填写的签发机构。Windows 选择计算机 EAP-TLS，外层标识以 host/ 开头。允许策略中选择 AD 计算机 EAP-TLS 和允许接入的计算机组。"}</p></>}
            <label className="check-row"><input type="checkbox" checked={ttlsPAP} onChange={e => setTTLSPAP(e.target.checked)} /> EAP-TTLS/PAP</label>
            <p className="section-help">{getLang() === "en" ? "Configure clients to trust the site CA and match the server name. The password travels inside the TLS tunnel." : "请在终端配置信任的 CA 和认证服务器名称。用户名和密码在 TLS 隧道内校验。"}</p>
          </details>
          <RadiusDomains validation={validation} initiallyOpen={openDomains} routes={domains} sources={adSources} english={getLang() === "en"}
            change={next => { setDomains(next); setDomainsTouched(true); }} />
          </>}
          </fieldset>
        </div>
        {saveError && <div className="business-site-error" role="alert">{saveError}</div>}
        <div className="modal-footer">
          <span role="status">{initial && dirty ? en?"Unsaved changes":"有未保存的更改" : ""}</span>
          <div>
            <button type="button" className="button secondary" disabled={busy} onClick={close}>
              {t("Cancel")}
            </button>
            <button
              className="button primary"
              type="submit" disabled={!dirty || busy}
            >
              {busy ? t("Saving…") : initial ? t("Save changes") : t("Create")}
            </button>
          </div>
        </div>
        </form>
      </dialog>
  );
}

// NodeModal registers a node under a site. Its result — the enrollment
// token — is shown by EnrollmentDialog.
function NodeModal({initialSite,redundant,sites,siteNodeIds,standaloneIds,canCreateStandalone,saveStandalone,close,save}:{
  initialSite:string; redundant:boolean; sites:SiteRow[]; siteNodeIds:string[]; standaloneIds:string[]; canCreateStandalone:boolean;
  saveStandalone:(id:string)=>Promise<void>; close:()=>void;
  save:(id:string,name:string,site:string,services:string[])=>Promise<void>;
}) {
  const en = getLang()==="en";
  const ref = useModalDialog();
  const knownSite=sites.some(site=>site.name===initialSite);
  const [place,setPlace]=useState(knownSite?"site/"+initialSite:"");
  const [sso,setSSO]=useState(false);
  const title=redundant?(en?"Add HA node":"添加高可用节点"):t("Add node");
  const global = sites.some(s=>s.global && place==="site/"+s.name);
  const [id,setId] = useState(""), [name,setName] = useState("");
  const [radius,setRadius] = useState(false), [tacacs,setTacacs] = useState(!redundant);
  const [error,setError] = useState(""), [busy,setBusy] = useState(false);
  const standalone = global && sso && !tacacs && !radius;
  const validID = (standalone?/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/:siteIDPattern).test(id);
  const idError = !validID?(standalone?(en?"Use 1 to 100 letters, digits, dots, hyphens or underscores, starting with a letter or digit.":"请输入 1 至 100 位字母、数字、点、连字符或下划线，以字母或数字开头。"):t("Lowercase letters, digits and hyphens; it starts with a letter or digit.")):
    (standalone?standaloneIds:siteNodeIds).includes(id)?(en?"This node is already registered.":"该节点标识已登记。"):"";
  const liveIDError = !!id && !!idError;
  const validation = useFieldValidation(() => ({
    "node-site": !sites.some(site=>place==="site/"+site.name) && (en ? "Select a deployment location." : "请选择部署位置。"),
    "node-functions": !(tacacs||radius||standalone) ? t("Pick at least one.") : sso && !canCreateStandalone &&
      (en ? "Single sign-on registration is unavailable." : "当前无法登记单点登录服务。"),
    "node-id": idError,
  }));
  const nodeIDField = validation.field("node-id");
  async function submit(e:React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if(busy || !validation.check(e.currentTarget)) return;
    setBusy(true);setError("");
    try {
      if(standalone) await saveStandalone(id);
      else await save(id,name,place.slice(5),[...(tacacs?["tacacs"]:[]),...(radius?["radius"]:[]),...(global&&sso?["sso"]:[])]);
    } catch(e){setError(said(e))}
    finally {setBusy(false)}
  }
  return <dialog ref={ref} className="modal sso-modal" aria-label={title} onCancel={e=>{e.preventDefault();if(!busy)close()}}>
    <form noValidate onSubmit={submit}><header className="modal-header"><h2>{title}</h2>
    <button type="button" className="icon-button" aria-label={t("Close")} disabled={busy} onClick={close}><Icon name="close"/></button></header>
    <div className="modal-body fleet-editor">
      <label>{en?"Deployment location":"部署位置"}<select {...validation.field("node-site")} value={place} disabled={redundant && knownSite} onChange={e=>{setPlace(e.target.value);setSSO(false);setError("")}}>
        {sites.length>0&&<option value="" disabled>{en?"Choose location":"请选择部署位置"}</option>}
        {sites.map(s=><option value={"site/"+s.name} key={s.name}>{s.name}{s.global?(en?" · Global site":" · 全局站点"):""}</option>)}
      </select>{validation.error("node-site")}</label>
      {place&&<fieldset {...validation.field("node-functions")} tabIndex={-1}><legend>{en?"Node functions":"节点功能"}</legend>
        <label className="check-row"><input type="checkbox" checked={tacacs} onChange={e=>setTacacs(e.target.checked)}/>{en?"Device administration (TACACS+)":"设备管理（TACACS+）"}</label>
        <label className="check-row"><input type="checkbox" checked={radius} onChange={e=>setRadius(e.target.checked)}/>{en?"Network access (RADIUS)":"网络接入（RADIUS）"}</label>
        {global&&<label className="check-row"><input type="checkbox" checked={sso} disabled={!canCreateStandalone} onChange={e=>setSSO(e.target.checked)}/>{en?"Single sign-on (SSO)":"单点登录（SSO）"}</label>}
        {validation.error("node-functions")}
      </fieldset>}
      <label>{t("Node ID")}<input {...nodeIDField} aria-invalid={liveIDError || nodeIDField["aria-invalid"]}
        aria-describedby={liveIDError?"fleet-id-error":nodeIDField["aria-describedby"]} required autoComplete="off" maxLength={standalone?100:63} value={id}
        onChange={e=>setId(e.target.value)} placeholder={standalone?"login-01":"branch-01"}/>{!liveIDError&&validation.error("node-id")}</label>
      {liveIDError&&<small className="field-error" role="alert" id="fleet-id-error">{idError}</small>}
      {place&&!standalone&&<label>{t("Display name")}<input value={name} onChange={e=>setName(e.target.value)}/></label>}
      {place&&(tacacs||radius)&&<p>{en?"The enrollment token is shown once.":"注册令牌仅显示一次。"}</p>}
      {global&&!canCreateStandalone&&<p>{en?"Sign-in configuration unavailable.":"暂时无法读取单点登录配置。"}</p>}
      {global&&sso&&<p>{en?"After registration, configure this node’s SSO deployment account and signing credentials.":"登记后，在节点上配置 SSO 部署账号和签名材料。"}</p>}
      {redundant&&<p>{standalone?(en?"Deploy this instance on another host using the same issuer and signing keys. Add it to the SSO entry point after it is ready.":"请在另一台主机部署此实例，沿用同一签发者和签名材料。实例就绪后，将其加入 SSO 入口。"):(en?"Deploy on another host and configure its address as a second authentication server on the network devices.":"请在另一台主机部署所选服务，并在网络设备上将其地址配置为备用认证服务器。")}</p>}
      {error&&<p role="alert">{error}</p>}
    </div><footer className="modal-footer"><button type="button" className="button secondary" disabled={busy} onClick={close}>{t("Cancel")}</button>
    <button className="button primary" disabled={busy||liveIDError}>{t("Register node")}</button></footer></form>
  </dialog>;
}

// EnrollmentDialog shows the one-time enrollment token and the one command
// that deploys the site (docs/design-distributed.md, section 17): the site
// node image. Once closed the token cannot be shown again.
function EnrollmentDialog({
  native,enrollment,
  version,
  notify,
  close,
}: {
  native:boolean; enrollment: Enrollment;
  version: string; // the management node's, for the image's tag
  notify: (s: string, error?: boolean) => void;
  close: () => void;
}) {
  // The management node as the site machine reaches it.
  const [management, setManagement] = useState(window.location.origin);
  const [image, setImage] = useState(`halocta/site-node:${version || "latest"}`);
  const command = [
    "docker run -d --name halocta-site --restart unless-stopped --network host \\",
    "  --log-driver local --log-opt max-size=10m --log-opt max-file=3 --log-opt compress=true \\",
    "  -v halocta-site:/var/lib/halocta \\",
    `  -e HALOCTA_MANAGEMENT_URL=${management} \\`,
    `  -e HALOCTA_ENROLL_TOKEN=${enrollment.token} \\`,
    `  -e HALOCTA_SERVICES=${enrollment.services.filter(s=>s!=="sso").join(",")} \\`,
    `  ${image}`,
  ].join("\n");
  const byHand = [
    `HALOCTA_ENROLL_TOKEN=${enrollment.token} \\`,
    `  node-agent -supervise -management ${management} -services ${enrollment.services.filter(s=>s!=="sso").join(",")} \\`,
    `    -state-dir /var/lib/halocta-node -spool-dir /var/lib/halocta/spool`,
  ].join("\n");
  const copy = (text: string) =>
    navigator.clipboard?.writeText(text).then(
      () => notify(t("Copied")),
      () => notify(t("Copy failed"), true),
    );
  return (
    <ManagementDialog title={t("Node {id} is registered.").replace("{id}", enrollment.id)} close={close}>
      <div className="modal resource-editor">
        <div className="modal-header">
          <div>
            <h2>{t("Node {id} is registered.").replace("{id}", enrollment.id)}</h2>
            <p>
              {t(
                "The installer includes this node’s settings and a one-time registration valid for 24 hours.",
              )}
            </p>
          </div>
          <button className="icon-button" aria-label={t("Close")} onClick={close}>
            <Icon name="close" />
          </button>
        </div>
        <div className="modal-body">
          <div className="editor-section">
            {native&&<><NativeInstallCommand node={enrollment} notify={notify}/>
            <p className="section-help">{getLang()==="en"?"Run the copied command on the Linux x86_64 site host. Halocta Auth installs the selected services, enrolls this node and enables startup.":"在 Linux x86_64 站点机上执行一次。平台会安装所选服务、完成注册并设置开机启动。"}</p>
            <details><summary>{getLang()==="en"?"Install from a file":"通过文件安装"}</summary><NativeNodeDownload id={enrollment.id} token={enrollment.token} notify={notify}/>
            <pre className="token-box">sudo bash ./halocta-{enrollment.id}-linux-amd64.run</pre></details></>}
          </div>
          {version.includes("-trial.") ? (
            <details className="manual-install" open={native?undefined:true}>
              <summary>{getLang()==="en"?"Docker Compose · offline node":"Docker Compose 离线节点"}</summary>
              <p className="section-help">{getLang()==="en"
                ?"Verify and unpack the matching Node package on a dedicated Linux x86_64 host. Place the management CA at ./ca.crt. Run the command and paste the one-time token only at the prompt."
                :"在独立 Linux x86_64 站点主机上验签并解压同版本 Node 包，放入管理端 CA 证书 ca.crt。执行下方命令，等提示出现后再粘贴一次性令牌。"}</p>
              <pre className="token-box">{`sudo ./nodectl install ${window.location.origin} ./ca.crt ${enrollment.services.filter(s=>s!=="sso").join(",")}`}</pre>
              <button className="button secondary compact" onClick={() => copy(enrollment.token)}>
                {getLang()==="en"?"Copy one-time token":"复制一次性令牌"}
              </button>
              <p className="section-help">{getLang()==="en"
                ?"Use an HTTPS address reachable from the node and covered by the certificate. Later, run nodectl upgrade from the original node directory. See NODES.md for rollback."
                :"请使用节点可达且与证书匹配的 HTTPS 地址。升级时在原节点目录运行 nodectl upgrade，回滚方法见 NODES.md。"}</p>
            </details>
          ) : <>
          <details className="manual-install" open={native?undefined:true}><summary>{getLang()==="en"?"Docker installation":"使用 Docker 安装"}</summary>
            <div className="field-grid">
              <label>
                <span>{t("Management node address")}</span>
                <input value={management} onChange={(e) => setManagement(e.target.value.trim())} />
                <small>
                  {t("As the site machine reaches it, e.g. https://halocta.example.com")}
                </small>
              </label>
              <label>
                <span>{t("Site node image")}</span>
                <input value={image} onChange={(e) => setImage(e.target.value.trim())} />
                <small>
                  {t("The image to run, e.g. registry.example.com/halocta/site-node:1.0.0")}
                </small>
              </label>
            </div>
            <pre className="token-box">{command}</pre>
            <button className="button secondary compact" onClick={() => copy(command)}>
              {t("Copy")}
            </button>
            <p className="section-help">
              {t(
                "Is the management node's certificate signed by a private CA? Add -v /path/to/ca.pem:/etc/halocta/ca.pem:ro and -e HALOCTA_CA=/etc/halocta/ca.pem to the command.",
              )}
            </p>
          </details>
          <details className="manual-install">
            <summary>{t("Installing by hand (systemd, or the binaries on their own)")}</summary>
            <p className="section-help">
              {t(
                "With the binaries next to each other, the agent runs the authentication service itself:",
              )}
            </p>
            <pre className="token-box">{byHand}</pre>
            <button className="button secondary compact" onClick={() => copy(byHand)}>
              {t("Copy")}
            </button>
            <p className="section-help">
              {t(
                "For a machine with systemd, deploy/distributed/site-node/halocta-node.service does the same.",
              )}
            </p>
          </details>
          </>}
        </div>
        <div className="modal-footer">
          <span />
          <div>
            <button className="button primary" onClick={close}>
              {t("Done")}
            </button>
          </div>
        </div>
      </div>
    </ManagementDialog>
  );
}

export default App;
