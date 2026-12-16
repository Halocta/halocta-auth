import {type ReactNode, Fragment, useEffect, useState} from "react";
import {Icon} from "./Icon";
import type {PortalSettings as Settings} from "./GuestAccess";
import type {PortalAPI} from "./PortalApplications";
import type {useFieldValidation} from "./FormValidation";
import {AppearanceFields} from "./PortalPageEditor";
import {guestOrigin, validPortalPath} from "../systemOrigins";
import {isIPAddress} from "../validation";
import {systemAddress, type SystemDomains} from "./ServiceDomains";
import {PortalGatewayDevices} from "./PortalGatewayDevices";
import "./portal-catalog.css";

type Config = Partial<Settings> & {portals?: Partial<Settings>[]};
export type PortalSection = "general" | "flows" | "apps" | "appearance" | "security" | "preview" | "grants";

export function portalNetwork({enabled, device_group, preauth_acl, redirect_acl, gateway_enabled, gateway_group, gateway_devices}: Settings) {
  return {enabled, device_group, preauth_acl, redirect_acl, gateway_enabled, gateway_group, gateway_devices};
}

export function readPortals(config: Config, blank: Settings): Settings[] {
  const {portals, ...root} = config;
  const network = portalNetwork({...blank, ...root, gateway_devices: root.gateway_devices ?? []});
  if (network.gateway_devices.length) network.gateway_group = "";
  return [root, ...(portals ?? [])].map(v => ({
    ...blank, ...v, ...network,
    guest_registration: v.guest_registration || (!v.sponsored_pass && (v.sponsor_group || v.sponsor_directory?.length || v.sponsor_users?.length) ? "approval" : "off"),
    guest_minutes: v.guest_minutes || 60,
    login_groups: v.login_groups ?? [],
    device_access: Object.keys(v.device_access ?? {}).length ? v.device_access : undefined,
    portal_devices: v.portal_devices ?? [],
    sponsor_users: v.sponsor_users ?? [],
    sponsor_directory: (v.sponsor_directory ?? []).map(({source, principal}) => ({source, principal})),
    email_domains: v.email_domains ?? [],
  }));
}

export function writePortals([root, ...others]: Settings[]): Config {
  const portals = others.map(v => {
    const profile: Partial<Settings> = {...v};
    for (const key of Object.keys(portalNetwork(v)) as (keyof Settings)[]) delete profile[key];
    return profile;
  });
  return {...root, portals};
}

export function portalOrigin(raw: string) {
  const origin = guestOrigin(raw || "");
  if (!origin) return "";
  const host = new URL(origin).hostname;
  return isIPAddress(host) || host.startsWith("[") || /(^|\.)localhost$/i.test(host) ? "" : origin;
}

function browserTime(instant: string | null) {
  if (!instant) return "";
  const date = new Date(instant);
  if (!Number.isFinite(date.getTime())) return "";
  return new Date(date.getTime() - date.getTimezoneOffset()*60000).toISOString().slice(0,16);
}

function cutoffTime(value: string) {
  if (!value) return null;
  // Do not turn a nonexistent local time during a DST transition into a later grant.
  if (browserTime(value) !== value) return value;
  return new Date(value).toISOString();
}

export function profileIssues(draft: Settings, records: Settings[], selected: number, english: boolean, domains?: SystemDomains) {
  const t = (zh: string, en: string) => english ? en : zh;
  const other = records.filter((_, i) => i !== selected);
  const path = draft.portal_path || "default";
  return {
    portal_origin: !!draft.portal_origin && (!portalOrigin(draft.portal_origin) ||
      systemAddress(draft.portal_origin, domains) || draft.portal_origin === domains?.guest_origin ||
      other.some(item => item.portal_origin === draft.portal_origin)) &&
      t("请使用独立的 HTTPS 域名，不能与管理台、员工登录、共享入口或其他门户重复。","Use a unique HTTPS hostname separate from management, employee login and other portals."),
    blocked_domains: draft.blocked_domains.some(v=>!/^([a-z0-9-]+\.)+[a-z0-9-]+$/i.test(v)) && t("请输入有效的域名。","Enter valid domains."),
    rate_limit: (!Number.isInteger(draft.rate_limit) || draft.rate_limit < 0 || draft.rate_limit > 1000) && t("每小时最多 1000 次。","Limit must be 0–1,000."),
    redirect_after: draft.redirect_after !== "" && !/^https:\/\/[^\s/?#@]+(?:[/?#][^\s]*)?$/i.test(draft.redirect_after) && t("请输入 HTTPS 地址。","Use HTTPS."),
    source_networks: draft.source_networks.some((s, i) => draft.portal_ssid || !/^([\d.]+)\/\d{1,2}$/.test(s) || draft.source_networks.indexOf(s)!==i || other.some(v=>v.source_networks.includes(s))) &&
      t("请填写唯一的 IPv4 网段，不能同时指定 SSID。","Use unique IPv4 networks without an SSID."),
    portal_name: ((selected > 0 && !draft.portal_name) || other.some(v => v.portal_name.toLowerCase() === draft.portal_name.toLowerCase())) &&
      t("请输入唯一的门户名称。", "Enter a unique portal name."),
    portal_path: (!validPortalPath(path, selected) || other.some(v => (v.portal_path || "default") === path)) &&
      t("请填写唯一的 URL 标识，以小写字母或数字开头，可用短横线和下划线，最多 63 位。", "Enter a unique 1–63 character slug using lowercase letters, digits, underscores and hyphens."),
    portal_devices: selected > 0 && ((!!draft.portal_ssid && !draft.portal_devices.length) ||
      !draft.source_networks.length && other.some(v => !v.source_networks.length && v.portal_ssid === draft.portal_ssid && v.portal_devices.some(name => draft.portal_devices.includes(name)))) &&
      t("请选择设备，且同一设备和 SSID 组合只能使用一个门户。", "Select a device. Each device and SSID combination may use one portal."),
    portal_ssid: (new TextEncoder().encode(draft.portal_ssid).length > 32 || draft.portal_ssid.trim() !== draft.portal_ssid) &&
      t("SSID 最长 32 字节，首尾不能有空格。", "Use up to 32 bytes, without leading or trailing spaces."),
    portal_limit: (!Number.isInteger(draft.portal_limit) || draft.portal_limit < 0 || draft.portal_limit > 1440) &&
      t("请输入 1 至 1440 的整数或留空。", "Use 1 to 1,440 minutes or leave blank."),
    access_until: !!draft.access_until && (draft.access_until.length === 16 || !Number.isFinite(Date.parse(draft.access_until)) ||
      (draft.access_until !== records[selected]?.access_until && Date.parse(draft.access_until) <= Date.now())) &&
      t("请选择有效的未来时间，或留空取消截止时间。", "Choose a valid future date or leave blank for no cutoff."),
  };
}

function address(origin: string | undefined, v: Settings) {
  return (portalOrigin(v.portal_origin) || origin || "").replace(/\/$/,"") + "/portal/" + (v.portal_path.trim() || "default");
}

export function PortalCatalog({records, busy, canWrite, english, choose, remove, origin, duplicate, review}: {
  review: ReactNode;
  duplicate(index:number): void;
  records: Settings[]; origin?: string; busy: boolean; canWrite: boolean; english: boolean;
  choose(index: number): void; remove(index: number): void;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [confirm, setConfirm] = useState<number>();
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");
  const [copy, setCopy] = useState("");
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!records.some(v => v.access_until)) return;
    const timer = window.setInterval(() => setNow(Date.now()), 15000);
    return () => window.clearInterval(timer);
  }, [records]);
  const query = search.trim().toLowerCase();
  const statuses = {
    enabled: t("已启用","Enabled"),
    "network-off": t("待接入","Network off"),
    disabled: t("已停用","Disabled"),
    expired: t("已到期","Expired"),
  };
  function statusOf(v: Settings): keyof typeof statuses {
    if (v.disabled) return "disabled";
    if (v.access_until && Date.parse(v.access_until) <= now) return "expired";
    return v.enabled || v.gateway_enabled ? "enabled" : "network-off";
  }
  const rows = records.map((v, i) => ({
    v, i,
    title: v.portal_name || t("默认门户", "Default portal"),
    url: address(origin, v),
    status: statusOf(v),
    flows: activeFlows(v, english).map(flow => v.flow_labels[flow.key] || (flow.key === "guest" ? (v.guest_registration === "approval" ? t("员工审批", "Staff approval") : t("访客登记", "Registration")) : flow.key === "password" ? t("账号登录", "Sign-in") : flow.label)),
  })).filter(({v, title, url, flows, status}) =>
    (filter === "all" || filter === status) &&
    [title, url, v.portal_ssid, v.description, v.access_policy, v.guest_group, ...v.login_groups, ...v.portal_devices, ...v.source_networks, ...flows]
      .some(s => s.toLowerCase().includes(query)));
  useEffect(() => { setConfirm(undefined); setCopy(""); }, [records, filter, search]);
  const labels = {
    network: t("网络范围", "Network scope"),
    flows: t("接入方式", "Access methods"),
  };
  return <section className="portal-catalog panel" aria-label={t("门户列表", "Portals")}>
    <div className="catalog-filters">
      <div className="catalog-search">
        <Icon name="search" size={17}/>
        <input type="search" aria-label={t("搜索门户","Search portals")} title={t("可搜索名称、地址、网络、规则或组","Search name, URL, network, rule or group")} placeholder={t("搜索名称或地址","Search by name, URL or network")}
          value={search} onChange={e=>setSearch(e.target.value)}/>
      </div>
      <select aria-label={t("门户状态","Status")} value={filter} onChange={e=>setFilter(e.target.value)}>
        <option value="all">{t("全部状态","All statuses")}</option>
        {Object.entries(statuses).map(([value,label])=><option key={value} value={value}>{label}</option>)}
      </select>
      <div className="catalog-commands">
        {review}
      {canWrite && <button type="button" className="button primary" onClick={()=>choose(records.length)} disabled={busy}>
        <Icon name="plus" size={16}/>{t("新建门户", "New portal")}
      </button>}
      </div>
    </div>
    <table className="catalog-table" aria-label={t("门户列表", "Portals")}>
      <thead className="catalog-head">
        <tr>
          <th scope="col" className="catalog-name">{t("门户名称", "Portal name")}</th>
          <th scope="col">{labels.network}</th>
          <th scope="col" className="catalog-flows">{labels.flows}</th>
          <th scope="col" className="catalog-state">{t("配置状态", "Config status")}</th>
          <th scope="col" className="catalog-tools">{t("操作", "Actions")}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map(({v, i, title, url, flows, status}) => {
          const copyLabel = v.portal_origin || origin ? t("复制 URL", "Copy URL") : t("复制路径", "Copy path");
          const devices = v.portal_devices.join(" · ");
          const scope = v.portal_ssid ? "SSID · " + v.portal_ssid : v.source_networks.join(" · ");
          return <Fragment key={i}>
            <tr className="catalog-row">
              <th scope="row" className="catalog-name">
                <div>
                  <button type="button" className="link-button" onClick={() => choose(i)} disabled={busy}>{title}</button>
                  {i === 0 && v.portal_name && <span className="catalog-default">{t("默认", "Default")}</span>}
                </div>
                <div className="catalog-identifier">
                  <small title={url} className="catalog-url">{url}</small>
                  <button type="button" className="link-button" title={copyLabel} aria-label={copyLabel} onClick={async () => {
                    try { await navigator.clipboard.writeText(url); setCopy(t("已复制 ", "Copied ") + url); }
                    catch { setCopy(url); }
                  }}>
                    <svg aria-hidden="true" width="14" height="14" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="1.8" fill="none">
                      <path d="M10 14a5 5 0 0 0 7 0l4-4a5 5 0 0 0-7-7l-2 2M14 10a5 5 0 0 0-7 0l-4 4a5 5 0 0 0 7 7l2-2"/>
                    </svg>
                  </button>
                </div>
              </th>
              <td data-label={labels.network}>
                <div>
                  {i === 0 ? t("其他未分配的网络", "All other networks") : scope || devices || t("待分配", "Unassigned")}
                  {scope && devices && <small>{devices}</small>}
                </div>
              </td>
              <td data-label={labels.flows}>
                <details className="catalog-flow-list">
                  <summary>{flows[0] || t("未配置", "Not configured")}{flows.length > 1 && <span> +{flows.length-1}</span>}</summary>
                  {flows.slice(1).map((flow,index)=><div key={index}>{flow}</div>)}
                  <small>{t("规则", "Rule")} · {v.access_policy || t("按顺序匹配", "Policy order")}</small>
                  {v.guest_group && <small>{t("访客组", "Guests")} · {v.guest_group}</small>}
                  {v.password && v.login_groups.length > 0 && <small>{t("登录组", "Login groups")} · {v.login_groups.join(english ? ", " : "、")}</small>}
                </details>
              </td>
              <td className="catalog-state">
                <span className={status}>{statuses[status]}</span>
                {v.access_until && <small title={t("截止时间","Access until")}>{browserTime(v.access_until).replace("T", " ")}</small>}
              </td>
              <td className="catalog-tools">
                <div className="catalog-actions">
                  <button type="button" disabled={busy} aria-label={(canWrite ? t("编辑门户 ", "Edit portal ") : t("查看门户 ", "View portal ")) + title}
                    title={canWrite ? t("编辑", "Edit") : t("查看", "View")} onClick={() => choose(i)}>
                    <Icon name={canWrite ? "edit" : "eye"} size={16}/>
                  </button>
                  {canWrite && <button type="button" disabled={busy} aria-label={t("复制门户 ", "Duplicate portal ") + title}
                    title={t("复制为新门户", "Duplicate")} onClick={() => duplicate(i)}>
                    <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="1.8" fill="none">
                      <rect x="8" y="8" width="13" height="13" rx="2"/>
                      <path d="M16 5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2"/>
                    </svg>
                  </button>}
                  {canWrite && i > 0 && <button type="button" className="danger" disabled={busy}
                    aria-label={t("删除门户 ", "Delete portal ") + title} title={t("删除", "Delete")}
                    aria-expanded={confirm === i} onClick={() => setConfirm(i)}>
                    <Icon name="trash" size={16}/>
                  </button>}
                </div>
              </td>
            </tr>
            {canWrite && confirm === i && <tr className="catalog-confirm">
              <td colSpan={5}><div>
                <span>{t(`确定删除「${title}」？请先核对这些网络改用其他门户后的权限。`,
                  `Delete “${title}”? Check which access rules will apply to its networks.`)}</span>
                <button type="button" className="link-button" disabled={busy} onClick={() => setConfirm(undefined)}>{t("取消", "Cancel")}</button>
                <button type="button" className="link-button danger" disabled={busy} onClick={() => remove(i)}>{t("确认删除", "Confirm deletion")}</button>
              </div></td>
            </tr>}
          </Fragment>;
        })}
        {rows.length === 0 && <tr className="catalog-empty"><td colSpan={5}>{t("未找到匹配的门户。", "No matching portals.")}</td></tr>}
      </tbody>
    </table>
    <footer><span>{rows.length === records.length ? t("共 ", "Total ") : rows.length + " / "}{records.length} {t("个门户", "portals")}</span>
      <span role="status">{copy}</span>
    </footer>
  </section>;
}

export function activeFlows(v: Settings, english: boolean) {
  const labels: [string, boolean, string, string][] = [
    ["guest",v.guest_registration !== "off","访客接入","Guest access"],
    ["pass",v.guest_pass || v.sponsored_pass,"预发访客账号","Pre-issued accounts"],
    ["byod",v.byod_minutes > 0,"员工自带设备 · BYOD","BYOD"],
    ["signup",v.signup_minutes > 0,"自助注册","Self-registration"],
    ["password",v.password,"使用站点账号登录","Site login"],
    ["email",v.email_domains.length > 0,"邮箱验证","Email"],
    ["enterprise",v.teams || v.wechat || v.wecom || v.wecom_login || v.external_approval,"扫码与企业接入","Enterprise sign-in"],
  ];
  const order = [...v.flow_order,...labels.map(([key])=>key)];
  return labels.filter(([,on])=>on).map(([key,,zh,en])=>({key,label:english?en:zh})).sort((a,b)=>order.indexOf(a.key)-order.indexOf(b.key));
}

export function PortalTabs({english, section, changeSection, canWrite}: {
  english: boolean; section: PortalSection; changeSection(v: PortalSection): void; canWrite: boolean;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const tabs: [PortalSection, string][] = [["general", t("常规", "General")], ["flows", t("工作流", "Flows")],
    ["apps", t("企业应用", "Enterprise apps")],
    ["appearance", t("外观", "Appearance")], ["security", t("安全", "Security")], ["preview", t("预览", "Preview")]];
  if (canWrite) tabs.push(["grants", t("终端授权", "Device grants")]);
  return <nav className="portal-subtabs" aria-label={t("当前门户设置", "Portal configuration")}>
    {tabs.map(([key, label]) => <button key={key} type="button" aria-pressed={key === section} onClick={() => changeSection(key)}>{label}</button>)}
  </nav>;
}

export function PortalProfileFields({english, value, update, request, selected, origin, validation, section}: {
  english: boolean; value: Settings; selected: number; origin?: string; request: PortalAPI;
  update(changes: Partial<Settings>): void; validation: ReturnType<typeof useFieldValidation>;
  section: PortalSection;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [rules, setRules] = useState<string[]>([]);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let current = true;
    request.get<{policies?: {name: string; enabled: boolean; allow: boolean}[]}>("/v1/policies").then(data => {
      if (current) setRules((data.policies ?? []).filter(v => v.enabled && v.allow).map(v => v.name));
    }).catch(() => { if (current) setFailed(true); });
    return () => {current = false;};
  }, [request]);
  const appearance = value.appearance || {};
  const [copied, setCopied] = useState<{url: string; ok: boolean}>();
  const dedicated = value.portal_origin.trim();
  const originField = validation.field("portal_origin");
  const sameAsShared = !!origin && portalOrigin(dedicated) === origin;
  const invalidOrigin = originField["aria-invalid"] || sameAsShared || (!!dedicated && !portalOrigin(dedicated));
  const missingPath = selected > 0 && !value.portal_path.trim();
  const invalidPath = validation.field("portal_path")["aria-invalid"] || !validPortalPath(value.portal_path.trim() || "default", selected);
  const url = invalidOrigin || invalidPath ? "" : address(origin, value);
  const fullURL = !!(dedicated || origin);
  useEffect(() => { setCopied(undefined); }, [url, section]);
  return <>
    <div className="profile-fields portal-basics" hidden={section !== "general"}>
      <header>
        <h3>{t("门户信息","Portal details")}</h3>
        <label className="guest-toggle"><input type="checkbox" checked={!value.disabled} onChange={e=>update({disabled:!e.target.checked})}/>{t("启用门户","Enable portal")}</label>
      </header>
      {value.disabled && <small>{t("停用期间，分配给此门户的网络将拒绝新的接入申请。","New requests on assigned networks are blocked while disabled.")}</small>}
      <div className="flow-grid">
        <label><span>{t("门户名称", "Portal name")}</span>
          <input {...validation.field("portal_name")} value={value.portal_name} maxLength={64}
            placeholder={selected ? t("例如，园区访客", "Campus guests") : t("默认门户", "Default portal")}
            onChange={e => update({portal_name:e.target.value})}/>{validation.error("portal_name")}</label>
        <label><span>{t("URL 标识", "URL slug")}</span>
          <input {...validation.field("portal_path")} value={value.portal_path} maxLength={63} placeholder={selected ? "guests" : "default"}
            onChange={e => update({portal_path:e.target.value})}/>{validation.error("portal_path")}</label>
      </div>
      <section className="profile-origin">
        <label><span>{t("独立域名（可选）","Dedicated hostname (optional)")}</span>
          <input {...originField} value={value.portal_origin} placeholder="https://visitors.example.org" autoCapitalize="none"
            spellCheck={false} onChange={e=>update({portal_origin:e.target.value})}/>
        </label>
        {validation.error("portal_origin")}
        {!dedicated && <small>{t("留空使用共享入口。","Leave blank to use the shared origin.")}</small>}
        {dedicated && !invalidOrigin && <small>{t("请将域名解析到访客入口，配置匹配的 HTTPS 证书，并允许终端在认证前访问。",
          "Point DNS to the guest ingress, install a matching HTTPS certificate and allow access before sign-in.")}</small>}
        <div className="profile-url">
          <strong>{fullURL ? t("门户 URL","Portal URL") : t("门户路径","Portal path")}</strong>
          {url ? <>
            <code>{url}</code>
            <button type="button" className="link-button" onClick={async () => {
              try { await navigator.clipboard.writeText(url); setCopied({url, ok:true}); }
              catch { setCopied({url, ok:false}); }
            }}>{fullURL ? t("复制 URL","Copy URL") : t("复制路径","Copy path")}</button>
          </> : <small>{sameAsShared ? t("使用共享入口时请将独立域名留空。","Clear the hostname to use the shared origin.")
            : invalidOrigin ? t("请检查独立域名和 HTTPS 端口。","Check the hostname and HTTPS port.")
            : missingPath ? t("输入标识后生成入口地址", "Enter a slug to generate the address")
            : t("请检查 URL 标识。","Check the URL slug.")}</small>}
        </div>
        {copied?.url === url && <small role="status">{copied.ok ? t("已复制","Copied")
          : t("无法自动复制，请选中上方地址手动复制。","Select the address above and copy it manually.")}</small>}
      </section>
      <label><span>{t("说明","Description")}</span><textarea value={value.description} rows={2} maxLength={480} onChange={e=>update({description:e.target.value})}/></label>
      <h3>{t("接入与跳转","Access and redirect")}</h3>
      <div className="flow-grid">
      <label><span>{t("默认工作流","Default flow")}</span>
        <select value={value.default_flow} onChange={e=>update({default_flow:e.target.value})}>
          <option value="">{t("显示全部入口","All options")}</option>
          {activeFlows(value,english).map(({key,label})=><option key={key} value={key}>{value.flow_labels[key]||label}</option>)}
        </select></label>
      <label><span>{t("认证后跳转地址","Redirect after sign-in")}</span>
        <input {...validation.field("redirect_after")} value={value.redirect_after} placeholder="https://www.example.com/" onChange={e=>update({redirect_after:e.target.value})}/>
        {validation.error("redirect_after")}</label>
      </div>
      <small>{t("跳转地址留空时，访客将看到联网成功页。","Leave the redirect blank to show the success page.")}</small>
      <h3>{t("网络范围","Network scope")}</h3>
      {selected ? <>
        <PortalGatewayDevices portal {...{english, request}} selected={value.portal_devices} field={validation.field("portal_devices")}
          onChange={portal_devices => update({portal_devices})}/>
        {validation.error("portal_devices")}
        <label><span>{t("指定 SSID（仅适用于思科集中式网页认证）", "SSID (Cisco Central Web Authentication only)")}</span>
          <input {...validation.field("portal_ssid")} value={value.portal_ssid} placeholder={t("留空匹配所选设备的全部网络", "All networks on selected devices")}
            onChange={e=>update({portal_ssid:e.target.value})}/>{validation.error("portal_ssid")}</label>
        <label><span>{t("访客来源网段（通用网关）","Guest source networks (gateway)")}</span>
          <textarea {...validation.field("source_networks")} value={value.source_networks.join("\n")} rows={2} placeholder="192.0.2.0/24"
            onChange={e=>update({source_networks:e.target.value.split("\n")})}/>{validation.error("source_networks")}</label>
        <small>{t("通用网关每行填写一个 IPv4 网段，按最长前缀匹配。选择设备后仅对所选网关生效。思科集中式网页认证（CWA）可按设备和 SSID 匹配。两项都留空则只按设备分配。",
          "Enter one IPv4 network per line for gateways. The longest prefix wins, limited to selected gateways. Cisco Central Web Authentication (CWA) can match devices and SSIDs. Leave both fields blank to match devices only.")}</small>
      </> : <p>{t("未分配给其他门户的网络使用此门户。", "This portal serves networks without a more specific assignment.")}</p>}
    </div>
    <div className="profile-fields" hidden={section !== "appearance"}>
      <AppearanceFields value={appearance} english={english} change={appearance=>update({appearance})}/>
    </div>
    <div className="profile-fields" hidden={section !== "security"}>
      <label className="guest-toggle"><input type="checkbox" checked={value.honeypot} onChange={e=>update({honeypot:e.target.checked})}/>{t("拦截填写隐藏字段的自动提交","Reject honeypot submissions")}</label>
      <label><span>{t("每小时允许的表单提交次数","Form submissions per hour")}</span>
        <input {...validation.field("rate_limit")} type="number" min={0} max={1000} value={value.rate_limit || ""} onChange={e=>update({rate_limit:Number(e.target.value)})}/>
        {validation.error("rate_limit")}</label>
      <small>{t("通用网关按终端 IP 计数，思科集中式网页认证（CWA）按终端 MAC 计数。留空不额外限制。","Per gateway client IP or Cisco Central Web Authentication (CWA) station MAC. Leave empty for no additional limit.")}</small>
      <label><span>{t("访客和 BYOD 使用条款","Guest and BYOD terms")}</span>
        <textarea rows={3} maxLength={2000} value={value.terms} placeholder={t("填写后，访客和 BYOD 表单必须勾选同意","When filled, consent is required")} onChange={e=>update({terms:e.target.value})}/></label>
      <label><span>{t("登记与自注册允许的邮箱域名","Allowed registration email domains")}</span>
        <textarea {...validation.field("registration_domains")} rows={2} placeholder="example.com" value={value.registration_domains.join("\n")} onChange={e=>update({registration_domains:e.target.value.split("\n")})}/>{validation.error("registration_domains")}</label>
      <small>{t("每行一个域名。留空允许所有未禁用的域名。企业邮箱登录的允许列表在工作流中单独设置。","One domain per line. Leave blank to allow all unblocked domains. Work email sign-in uses its own allow list.")}</small>
      <label><span>{t("邮箱禁用域名","Blocked email domains")}</span>
        <textarea {...validation.field("blocked_domains")} rows={2} value={value.blocked_domains.join("\n")} onChange={e=>update({blocked_domains:e.target.value.split("\n")})}/>{validation.error("blocked_domains")}</label>
      <small>{t("每行一个域名。登记、自注册和企业邮箱登录均优先执行禁用列表。","One domain per line. Blocking takes precedence for registration and work email sign-in.")}</small>
      <label><span>{t("限定访问规则", "Required access rule")}</span>
        <select value={value.access_policy} onChange={e=>update({access_policy:e.target.value})}>
          <option value="">{t("按规则顺序匹配", "Use policy order")}</option>
          {value.access_policy && !rules.includes(value.access_policy) && <option value={value.access_policy}>{value.access_policy}</option>}
          {rules.map(rule => <option key={rule} value={rule}>{rule}</option>)}
        </select>
      </label>
      <small>{t("所有工作流先经过现有访问规则。指定规则后，只有命中这条允许规则才能联网。其他匹配结果一律拒绝。",
        "All flows follow the existing policy order. If specified, only a match on this permit rule grants access.")}</small>
      {failed && <p role="alert">{t("无法读取访问规则，请稍后重试。","Unable to load access rules.")}</p>}
      <div className="flow-grid">
      <label><span>{t("单次连接上限（分钟）","Maximum session (minutes)")}</span>
        <input {...validation.field("portal_limit")} type="number" min={1} max={1440} value={value.portal_limit || ""}
          placeholder={t("留空沿用各工作流的时长","Use flow limits")} onChange={e=>update({portal_limit:Number(e.target.value)})}/>
        {validation.error("portal_limit")}</label>
      <label><span>{t("最晚截止时间","Access cutoff")}</span>
        <input {...validation.field("access_until")} type="datetime-local"
          value={value.access_until?.length === 16 ? value.access_until : browserTime(value.access_until)}
          onChange={e=>update({access_until:cutoffTime(e.target.value)})}/>
        {validation.error("access_until")}</label>
      </div>
      <small>{t("浏览器时区", "Browser time zone")} · {Intl.DateTimeFormat().resolvedOptions().timeZone}{english ? ". " : "。"}
        {t("留空不设统一截止时间。所有入口都按工作流、账号、访问规则和本页限制中最早的时间结束。",
          "Leave blank for no shared cutoff. Each connection ends at the earliest flow, account, policy or portal limit.")}</small>
      {value.access_until && Date.parse(value.access_until) <= Date.now() &&
        <p className="flow-alert">{t("此门户已到期。要恢复接入，请清除或延长截止时间并保存。","This portal has expired. Clear or extend the cutoff and save to resume access.")}</p>}
    </div>
  </>;
}
