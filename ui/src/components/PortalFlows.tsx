import { useEffect, useRef, useState } from "react";
import type { PortalSettings } from "./GuestAccess";
import type { PortalAPI } from "./PortalApplications";
import type { useFieldValidation } from "./FormValidation";
import { PortalApprovers, type useApproverDirectory } from "./PortalApprovers";
import {activeFlows} from "./PortalCatalog";
import { FlowDuration, PortalDeviceAccess, type DeviceFlow, type useEndpointGroups } from "./PortalDeviceAccess";
import { Icon } from "./Icon";
import "./portal-flows.css";

export const defaultRegistrationFields = {
  name: "required", email: "required", phone: "optional", company: "optional", purpose: "optional",
} as const;

const guestFields = [
  ["name", "姓名", "Name"],
  ["email", "邮箱", "Email"],
  ["phone", "电话", "Phone"],
  ["company", "公司", "Company"],
  ["purpose", "来访事由", "Reason for visit"],
] as const;

export type FlowMethod = DeviceFlow | "other" | "pass";

export function initialMethod(value: PortalSettings): FlowMethod {
  const key = activeFlows(value, false)[0]?.key;
  if (!key || key === "password") return "password";
  if (key === "guest") return "registration";
  if (key === "signup" || key === "pass" || key === "byod") return key;
  return "other";
}

export function methodForField(field: string, value: PortalSettings): FlowMethod | undefined {
  if (field === "guest_group") {
    if (value.guest_registration !== "off") return "registration";
    if (value.signup_minutes) return "signup";
    return value.sponsored_pass || value.guest_pass ? "pass" : "other";
  }
  if (field.startsWith("sponsor_")) return value.guest_registration === "approval" ? "registration" : "pass";
  if (field === "guest_minutes" || field.startsWith("device_access_registration_")) return "registration";
  if (field === "signup_minutes" || field.startsWith("device_access_signup_")) return "signup";
  if (field.startsWith("byod_") || field.startsWith("device_access_byod_")) return "byod";
  if (field === "login_groups" || field.startsWith("device_access_password_")) return "password";
  if (field === "email_domains") return "other";
}

type Fields = {
  method: FlowMethod;
  setMethod(method: FlowMethod): void;
  english: boolean;
  value: PortalSettings;
  draft: PortalSettings;
  directory: ReturnType<typeof useApproverDirectory>;
  endpointGroups: ReturnType<typeof useEndpointGroups>;
  validation: ReturnType<typeof useFieldValidation>;
  dirty: boolean;
  guest: boolean;
  legacyPass: boolean;
  needsReview: boolean;
  byodEnabled: boolean;
  onByod(enabled: boolean): void;
  domains: string;
  onDomains(domains: string): void;
  onOpen(tab: string): void;
  onPreview(scene: string): void;
  update(changes: Partial<PortalSettings>): void;
};

type DurationName = "guest_minutes" | "signup_minutes" | "byod_minutes";

function PortalLoginGroups({directory, validation, english, value, update}: Pick<Fields, "directory" | "validation" | "english" | "value" | "update">) {
  const t = (zh:string, en:string) => english ? en : zh;
  const [filter, setFilter] = useState("");
  const chosen = value.login_groups || [];
  const groups = directory.localGroups;
  const names = [...new Set([...groups, ...chosen])];
  const visible = names.filter(name => name.toLowerCase().includes(filter.trim().toLowerCase()));
  const usersLink = (group:string) => "#/users?group=" + encodeURIComponent(group);
  return <fieldset className="flow-login-groups" tabIndex={-1} {...validation.field("login_groups")}>
    <legend>{t("允许登录的用户组", "Allowed login groups")}</legend>
    <div className="flow-note">
      <small>{chosen.length
        ? t("仅所选任一组中的本地账号可以登录，仍须匹配访问规则。同名外部目录组不生效。",
          "Only local accounts in a selected group may sign in. Access rules still apply. External groups with the same name are excluded.")
        : t("未选择用户组，沿用站点的认证顺序和访问规则，允许按现有配置验证本地或目录账号。",
          "With no group selected, the site's authentication order and access rules determine which local or directory accounts can sign in.")}</small>
      <a href={chosen.length === 1 ? usersLink(chosen[0]) : "#/users"} target="_blank" rel="noreferrer">
        {t("管理本地用户", "Manage local users")} <span aria-hidden="true">↗</span>
      </a>
      <a href="#/user-groups" target="_blank" rel="noreferrer">{t("管理用户组","Manage groups")} <span aria-hidden="true">↗</span></a>
      <button type="button" className="link-button" onClick={directory.refresh} disabled={directory.loading}>
        {t("刷新用户组","Refresh groups")}
      </button>
    </div>
    {directory.loading ? <small role="status">{t("正在读取用户组…","Loading groups…")}</small>
      : directory.groupError ? <small role="alert">{t("无法读取本地用户组。", "Could not load local groups.")}
        <button type="button" className="link-button" onClick={directory.refresh}>{t("重试", "Retry")}</button></small>
      : names.length === 0 && <small>{t("尚未创建本地用户组。", "No local groups yet.")}</small>}
    {(names.length > 8 || filter) && <input type="search" value={filter} onChange={e=>setFilter(e.target.value)}
      aria-label={t("搜索登录用户组","Search login groups")} placeholder={t("搜索本地用户组","Search local groups")}/>}
    {filter && !visible.length && <small>{t("未找到匹配的用户组。","No matching groups.")}</small>}
    {!!visible.length && <div className="flow-group-options">
      {visible.map(name => <label key={name} className="guest-toggle">
        <input type="checkbox" value={name} checked={chosen.includes(name)}
          onChange={e=>update({login_groups:e.target.checked ? [...chosen, name] : chosen.filter(item => item !== name)})}/>
        <bdi>{name}</bdi>
        {!directory.loading && !directory.groupError && !groups.includes(name) && <small>{t("组不存在", "Group missing")}</small>}
      </label>)}
    </div>}
    {chosen.length > 1 && <div className="flow-group-links">
      <small>{t("查看组内用户", "View users in")}</small>
      {chosen.map(group=><a key={group} href={usersLink(group)} target="_blank" rel="noreferrer">{group} ↗</a>)}
    </div>}
    {validation.error("login_groups")}
  </fieldset>;
}

function hasOtherMethods(draft: PortalSettings) {
  return !!(draft.email_domains.length || draft.wechat || draft.wecom_login || draft.wecom || draft.teams || draft.external_approval);
}

// Keep navigation outside the disabled settings fieldset so a read-only
// administrator can still inspect every configured method.
export function PortalMethodPicker({method, setMethod, english, legacyPass, value, draft, byodEnabled, validation}:
  Pick<Fields, "method"|"setMethod"|"english"|"legacyPass"|"value"|"draft"|"byodEnabled"|"validation">) {
  const t = (zh: string, en: string) => english ? en : zh;
  const methods: [FlowMethod, string, boolean][] = [
    ["password", t("账号登录", "Account sign-in"), value.password],
    ["registration", t("访客登记", "Guest registration"), value.guest_registration !== "off"],
    ["signup", t("自助注册", "Self-registration"), value.signup_minutes !== 0],
    ["byod", t("员工自带设备", "BYOD"), byodEnabled],
    ["other", t("其他方式", "Other options"), hasOtherMethods(draft)],
  ];
  if (legacyPass) methods.push(["pass", t("旧凭证", "Legacy passes"), value.guest_pass || value.sponsored_pass]);
  return <>
    <div role="group" aria-label={t("配置接入方式", "Configure access methods")} className="method-picker" tabIndex={-1} {...validation.field("methods")}>
      {methods.map(([key, label, enabled]) => {
        const status = enabled ? t("已开启", "Enabled") : t("已关闭", "Off");
        return <button key={key} type="button" data-method={key} data-enabled={enabled}
          aria-label={label + " · " + status} title={status} aria-pressed={method === key}
          onClick={() => setMethod(key)}>{label}</button>;
      })}
    </div>
    {validation.error("methods")}
  </>;
}

export function PortalFlowFields({english, value, draft, update, directory, endpointGroups, validation, byodEnabled, onByod,
  guest, legacyPass, needsReview, domains, onDomains, onOpen, onPreview, dirty, method}: Omit<Fields, "setMethod">) {
  const t = (zh: string, en: string) => english ? en : zh;
  const choices = activeFlows(draft, english);
  function changeIcon(key: string, icon: string) {
    const flow_icons = {...value.flow_icons};
    if (icon) flow_icons[key] = icon;
    else delete flow_icons[key];
    update({flow_icons});
  }
  function move(key:string, step:number) {
    const order = choices.map(v=>v.key);
    const pos = order.indexOf(key);
    order.splice(pos,1);
    order.splice(pos+step,0,key);
    update({flow_order:order});
  }
  const registered = value.guest_registration !== "off";
  const signupEnabled = value.signup_minutes !== 0;
  const otherEnabled = hasOtherMethods(draft);
  // Keep a partially edited sign-up duration mounted even if the editor is
  // temporarily empty and no other guest method is enabled.
  const guestMethod = method === "registration" && registered || method === "signup" && signupEnabled ||
    method === "other" && guest && otherEnabled || method === "pass" && (value.guest_pass || value.sponsored_pass);
  const approvalMethod = method === "registration" && value.guest_registration === "approval" || method === "pass" && value.sponsored_pass;
  const approvers = value.sponsor_users.length + value.sponsor_directory.length;
  const alternativeFlows = choices.filter(({key}) =>
    key === "guest" ? value.guest_registration === "self" :
    key === "pass" ? value.guest_pass : true
  ).map(({key,label})=>value.flow_labels[key] || label);
  const otherWaysIn = alternativeFlows.length > 0;
  const [previous, setPrevious] = useState<{methods: Partial<PortalSettings>; domains: string; byodEnabled: boolean}>();
  useEffect(() => {
    if (!dirty || otherWaysIn || !needsReview) setPrevious(undefined);
  }, [dirty, otherWaysIn, needsReview]);
  function keepEmployeeApproval() {
    const {guest_registration, guest_pass, sponsored_pass, signup_minutes, password, wechat, wecom_login, wecom, teams, external_approval} = value;
    setPrevious({domains, byodEnabled, methods: {
      guest_registration, guest_pass, sponsored_pass, signup_minutes, password, wechat, wecom_login, wecom, teams, external_approval,
    }});
    onByod(false);
    onDomains("");
    update({
      guest_registration: value.guest_registration === "approval" ? "approval" : "off",
      signup_minutes: 0, guest_pass: false, password: false, wechat: false, wecom_login: false,
      wecom: false, teams: false, external_approval: false,
    });
  }
  function restoreMethods() {
    if (!previous) return;
    onByod(previous.byodEnabled);
    onDomains(previous.domains);
    update(previous.methods);
    setPrevious(undefined);
  }
  function choice(key: string, label: string, hint: string, mode: string, options: [string, string][], select: (mode: string) => void) {
    return <div className="flow-choice" data-flow={key}>
      {key === "guest"
        ? <strong className="registration-action">{t("登记方式", "Registration mode")}</strong>
        : <div><strong>{label}</strong><small>{hint}</small></div>}
      <div className="flow-options" role="group" aria-label={label}>
        {options.map(([key, title]) => <button key={key} type="button" aria-pressed={key === mode}
          onClick={() => select(key)}>{title}</button>)}
      </div>
      {key==="guest" && mode==="off" && <small>{hint}</small>}
    </div>;
  }
  function duration(field: DurationName, label: string) {
    return <FlowDuration {...{field, label, english, validation}} value={value[field]} onChange={minutes=>update({[field]:minutes})}/>;
  }
  function deviceAccess(flow: DeviceFlow) {
    return <PortalDeviceAccess {...{flow, english, validation, endpointGroups, value, update}}/>;
  }
  function fieldTable(kind: "registration_fields" | "signup_fields") {
    const signup = kind === "signup_fields";
    const title = signup ? t("自助注册字段", "Self-registration fields") : t("自助登记字段", "Registration fields");
    const fields = value[kind] || {};
    // Existing portals used name for registration, plus an optional purpose for employee approval.
    const defaults: PortalSettings["registration_fields"] = signup ? {} : {
      name: "required", purpose: value.guest_registration === "approval" ? "optional" : "hidden",
    };
    const verification = signup ? "signup_code_minutes" : "registration_code_minutes";
    const minutes = value[verification];
    const maxDevices = signup ? "signup_device_limit" : "registration_device_limit";
    return <>
    <div className="flow-grid form-options">
    <label><span>{t("验证方式", "Verification method")}</span>
      <select aria-label={title + " · " + t("验证方式","Verification")} value={minutes ? "email" : "off"}
        onChange={event => update(event.target.value === "email" ? {
          [verification]: 5, [kind]: {...fields, email:"required"},
        } : {[verification]:0, ...(!signup && {registration_device_limit:0})})}>
        <option value="off">{t("无需验证","None")}</option>
        <option value="email">{t("邮箱验证码","Email code")}</option>
      </select>
    </label>
    {minutes > 0 && <label><span>{t("验证码有效期（分钟）","Code validity (minutes)")}</span>
      <select aria-label={title + " · " + t("验证码有效期（分钟）", "Code validity (minutes)")}
        value={minutes} onChange={event=>update({[verification]:Number(event.target.value)})}>
        {[1,2,3,4,5].map(n => <option key={n} value={n}>{n}</option>)}
      </select></label>}
    {(signup || minutes>0) && <label>
      <span>{signup ? t("每个账号的设备上限","Devices per account") : t("每个邮箱的设备上限","Devices per email")}</span>
      <select value={value[maxDevices]} onChange={event=>update({[maxDevices]:Number(event.target.value)})}>
        <option value={0}>{t("不限制","Unlimited")}</option>
        {Array.from({length:32},(_,i)=><option key={i} value={i+1}>{i+1}</option>)}
      </select>
    </label>}
    </div>
    {value[maxDevices]>0 && <small>{t("按当前门户统计。启用临时终端授权后，同站点的授权设备一起计数。","Device limits apply per portal and node. Temporary device grants count across the site.")}</small>}
    {minutes > 0 && <small>{t("需要站点配置 SMTP。邮箱固定为必填，验证码仅用于本次申请。","Requires site SMTP. Email is required. Codes expire with the request.")}</small>}
    <table className="flow-fields">
      <caption>{title}</caption>
      <thead><tr>
        <th scope="col">{t("字段", "Field")}</th>
        <th scope="col">{t("填写要求", "Visibility")}</th>
      </tr></thead>
      <tbody>{guestFields.map(([key, zh, en]) => {
        const label = t(zh, en);
        return <tr key={key}>
          <th scope="row">{label}</th>
          <td><select disabled={key==="email" && minutes>0} aria-label={title + " · " + label} value={fields[key] ?? defaults[key] ?? "hidden"}
            onChange={e => update({[kind]: {...fields, [key]: e.target.value}})}>
            <option value="required">{t("必填", "Required")}</option>
            <option value="optional">{t("选填", "Optional")}</option>
            <option value="hidden">{t("隐藏", "Hidden")}</option>
          </select></td>
        </tr>;
      })}</tbody>
    </table></>;
  }
  function changeSignup(mode: string) {
    if (mode === "on" && !value.signup_minutes && !Object.keys(value.signup_fields || {}).length) {
      update({signup_minutes: 60, signup_fields: defaultRegistrationFields});
      return;
    }
    update({signup_minutes: mode === "on" ? value.signup_minutes || 60 : 0});
  }
  function group(field: "byod_group" | "guest_group", label: string) {
    const guest = field === "guest_group";
    const current = value[field].trim();
    const excluded = guest ? [draft.sponsor_group, draft.byod_group] : [draft.guest_group];
    const names = directory.groups.filter(name => !excluded.includes(name));
    // A matching group name alone does not authorize changing portal membership.
    const suggest = guest && !current && directory.localGroups.includes("Guest") &&
      !directory.mappedGroups.has("Guest") && names.includes("Guest") &&
      directory.groups.filter(name => name.toLowerCase() === "guest").length === 1;
    return <div className="portal-policy-group">
      <label><span>{label}</span>
        <input {...validation.field(field)} list={field + "-choices"} value={value[field]}
          placeholder={t("选择或输入组名", "Choose or enter a group")}
          onChange={e => update({[field]: e.target.value})}/>
        <datalist id={field + "-choices"}>
          {names.map(name => <option key={name} value={name}/>)}
        </datalist>
        {validation.error(field)}
      </label>
      <div className="portal-group-actions">
        {suggest && <button type="button" className="link-button" onClick={() => update({guest_group: "Guest"})}>
          {t("选用 Guest 组", "Use Guest group")}</button>}
        <a href="#/user-groups" target="_blank" rel="noopener noreferrer">{t("管理用户组", "Manage groups")} ↗</a>
        <button type="button" className="link-button" disabled={directory.loading} onClick={directory.refresh}>
          {t("刷新组列表", "Refresh groups")}</button>
      </div>
      {directory.groupError && <small role="alert">{t("无法读取本地用户组，请刷新重试。", "Could not load local groups. Refresh and try again.")}</small>}
      {!directory.loading && !directory.groupError && current && !directory.localGroups.includes(current) &&
        <small role="status">{t("本地没有这个组。保存门户不会创建用户组，请核对访问规则中的组名。", "This is not a local group. Saving will not create it. Check the group name in your access rule.")}</small>}
      {directory.mappedGroups.has(current) && <small role="status">{t("该组关联了 AD，请核对适用的访问规则。", "This group is linked to AD. Review the applicable access rules.")}</small>}
    </div>;
  }
  function toggle(key: "password" | "wechat" | "wecom_login" | "teams" | "wecom" | "external_approval", label: string) {
    return <label className="guest-toggle"><input {...validation.field(key)} type="checkbox"
      checked={value[key]} onChange={e => update({[key]: e.target.checked})}/>{label}</label>;
  }
  const approval = needsReview && <details className="flow-review" open>
        <summary>{t("审批人", "Approvers")} · {[
          draft.sponsor_group,
          approvers > 0 && t(`已指定 ${approvers} 人`, `${approvers} selected`),
        ].filter(Boolean).join(" + ") || t("请选择员工组或个人", "Select a group or people")}</summary>
        <PortalApprovers {...{directory, validation, english}} notify={draft.sponsor_notification === "email"} group={value.sponsor_group}
          selected={value.sponsor_users} selectedDirectory={value.sponsor_directory}
          onDirectory={refs => update({sponsor_directory: refs})} onGroup={name => update({sponsor_group: name})}
          onSelect={names => update({sponsor_users: names})}/>
        <div className="approval-preview">
          <small>{t("保存后，可从本门户顶部打开审批待办。员工也可扫描申请二维码。", "After saving, open the inbox at the top of this portal or scan the guest QR code.")}</small>
          <button type="button" className="link-button" onClick={() => onPreview("approval")}>
            {t("预览访客申请页", "Preview the guest request")} <span aria-hidden="true">→</span>
          </button>
        </div>
      </details>;
  return <>
    <legend className="flow-legend">{t("门户接入方式", "Portal flows")}</legend>
    {method !== "byod" && method !== "other" && <section className="flow-section guest-requests" aria-label={t("访客登记与账号", "Guest registration and accounts")}>
      {method === "password" && <>
      <div className="flow-choice" data-flow="password">
        <div><strong>{t("账号登录", "Account sign-in")}</strong>
          <small>{t("员工、访客和外包人员的本地账号统一在用户目录按组管理，可分别设置账号到期时间。",
            "Manage local accounts for employees, visitors and contractors by group in the user directory. Each account can have an expiry date.")}</small>
        </div>
        {toggle("password", t("站点账号和密码", "Site username and password"))}
      </div>
      {value.password && <>
        <PortalLoginGroups {...{directory, validation, english, value, update}}/>
        {deviceAccess("password")}
      </>}
      </>}
      {method === "registration" && <>
      {choice("guest", t("自助登记", "Registration"),
        t("访客无需账号。网关自动关联终端 MAC，按所选方式核验申请。重连免登需单独开启。", "No account needed. The network associates the MAC with the request. Remembered access is optional."),
        value.guest_registration, [
          ["off", t("关闭", "Off")], ["self", t("登记后接入", "Self-service")], ["approval", t("员工审批", "Approval")],
        ], mode => update({
          guest_registration: mode as PortalSettings["guest_registration"], guest_minutes: value.guest_minutes || 60,
          ...(value.guest_registration==="off" && mode!=="off" && !Object.keys(value.registration_fields || {}).length
            ? {registration_fields:defaultRegistrationFields} : {}),
        }))}
      {value.guest_registration === "self" && !value.registration_code_minutes && <p className="flow-alert">{t(
        "访客登记后即可联网，无需核验身份或等待审批。请仅授予访客网络权限。",
        "Guests can connect after registration without identity checks or approval. Assign guest-only permissions.")}</p>}
      {registered && <div className="registration-setup">
      <div>{fieldTable("registration_fields")}</div>
      {value.guest_registration === "approval" && <div>
        <label>
          <span>{t("审批渠道", "Approval channel")}</span>
          <select {...validation.field("sponsor_notification")} value={value.sponsor_notification}
            onChange={event => update({sponsor_notification:event.target.value})}>
            <option value="">{t("系统待办", "Approval inbox")}</option>
            <option value="email">{t("邮件通知 + 系统待办", "Email + approval inbox")}</option>
          </select>
        </label>
        {value.sponsor_notification === "email" && <>
          <small>{t("需配置站点 SMTP。指定员工从邮件链接打开对应待办，登录后审批。转发邮件不会授予审批权限。",
            "Requires site SMTP. Selected employees follow the email link and sign in to review the request. Forwarding a message grants no rights.")}</small>
          <small>{t("仅通知有邮箱的指定个人。未设置邮箱的员工和其他审批组成员可使用系统待办。",
            "Only selected people with email addresses are notified. Other approvers use the inbox.")}</small>
          {!approvers && !validation.error("sponsor_notification") && <small role="status">
            {t("请在下方指定至少一位有邮箱的员工。", "Select at least one employee with an email address below.")}
          </small>}
        </>}
        {validation.error("sponsor_notification")}
        {approval}
      </div>}
      </div>}
      </>}
      {method === "signup" && <>
      {choice("signup", t("自助注册", "Self-registration"), t("访客自行创建临时账号，限当前门户和认证节点使用。", "Guests create a temporary account for this portal and node."),
        signupEnabled ? "on" : "off", [["off",t("关闭","Off")],["on",t("注册后接入","Sign up")]],
        changeSignup)}
      {signupEnabled && <>
        {fieldTable("signup_fields")}
        <small>{t("开放注册，无需审批。仅授予访客权限。节点重启或认证配置更新后临时账号失效。","Open registration without approval. Guest privileges only. Temporary accounts expire on restart or access configuration changes.")}</small>
      </>}
      </>}
      {method === "pass" && legacyPass && choice("pass", t("预发访客账号", "Pre-issued accounts"),
        t("兼容本站点已发放的旧凭证，沿用原有效期和单次时长。关闭并保存后无法重新启用。",
          "Honor existing site passes until they expire, with their original session limits. Once disabled and saved, this option cannot be re-enabled."),
        value.sponsored_pass ? "approval" : value.guest_pass ? "direct" : "off", [
          ["off", t("关闭", "Off")], ["direct", t("验证后接入", "Sign in")], ["approval", t("验证后审批", "Sign in + approval")],
        ], mode => update({guest_pass: mode === "direct", sponsored_pass: mode === "approval"}))}
      {method === "pass" && value.sponsored_pass && approval}
      {approvalMethod && <>
      {needsReview && otherWaysIn && <div className="flow-note">
        <small>{t("以下入口仍可独立接入，不受此处员工审批限制。", "These options can still be used independently of this employee approval step.")}
          {" "}{alternativeFlows.join(english ? ", " : "、")}</small>
        <button type="button" className="link-button" onClick={keepEmployeeApproval}>
          {t("仅保留上述员工审批入口", "Keep only the selected employee approvals")}
        </button>
      </div>}
      {previous && <div className="flow-note">
        <small>{t("保存后将关闭其他接入方式。", "Saving will turn off all other access methods.")}</small>
        <button type="button" className="link-button" onClick={restoreMethods}>{t("恢复原登录方式", "Restore sign-in methods")}</button>
      </div>}
      </>}
      {(method === "registration" || method === "pass") && !needsReview && !!(value.sponsor_group || value.sponsor_users.length || value.sponsor_directory.length) &&
        <small>{t("保存时会移除原审批名单。", "Saving will clear the previous approvers.")}</small>}
    </section>}
    {method === "byod" && <section className="flow-section" data-flow="byod">
      <label className="flow-switch">
        <span><Icon name="shield"/>{t("员工自带设备", "Personal devices")} · BYOD</span>
        <input type="checkbox" role="switch" checked={byodEnabled} onChange={e => onByod(e.target.checked)}/>
        <i aria-hidden="true"/>
      </label>
      <small>{t("员工用站点账号确认本人设备，账号与当前 MAC 关联至本次授权结束。", "Employees sign in and confirm their device. Its MAC is linked to the account for this session.")}</small>
      {byodEnabled && <>
        <div className="flow-grid">
          {group("byod_group", t("允许登记的员工组", "Eligible employee group"))}
          {duration("byod_minutes", t("BYOD 有效期", "BYOD duration"))}
        </div>
        <small>{t("沿用员工的访问规则和动态码要求。最长 30 天，到期后重新登记。", "Employee network and MFA rules still apply. Re-enroll on expiry, up to 30 days.")}</small>
        {deviceAccess("byod")}
      </>}
    </section>}
    {method === "other" && <>
    <section className="flow-section">
      <h2><Icon name="key"/>{t("其他登录方式", "Other sign-in methods")}</h2>
      <small>{t("这些入口独立验证，不经过访客审批或 BYOD 登记。", "These sign-in options work independently of guest approvals and BYOD enrollment.")}</small>
      <div className="flow-checks" data-flow="qr">
        {toggle("wechat", t("个人微信扫码登录", "WeChat QR sign-in"))}
        {toggle("wecom_login", t("企业微信成员扫码登录", "WeCom member QR sign-in"))}
      </div>
      <label data-flow="email"><span>{t("邮箱验证码 · 允许的域名", "Email codes · Allowed domains")}</span>
        <input {...validation.field("email_domains")} value={domains} placeholder="example.com, partner.org" onChange={e => onDomains(e.target.value)}/>
        {validation.error("email_domains")}
      </label>
      <small>{t("域名用逗号分隔，留空关闭。站点需要配置 SMTP。", "Separate domains by commas. Leave blank to disable. Requires SMTP at the site.")}</small>
      {(draft.wechat || draft.wecom_login) && <p>{t("扫码前请放行", "Allow before QR sign-in")} <code>{[draft.wechat && "open.weixin.qq.com", draft.wecom_login && "login.work.weixin.qq.com"].filter(Boolean).join(", ")}</code> {t("及所需静态资源。", "and the required static resources.")}</p>}
    </section>
    <section className="flow-section" data-flow="enterprise">
      <h2><Icon name="grid"/>{t("企业登录与审批", "Enterprise sign-in and approval")}</h2>
      <small>{t("使用通用网关时，企业微信和 Teams 用于员工审批。使用思科集中式网页认证（CWA）时，两者用于直接登录。", "WeCom and Teams support employee approval on gateways and direct sign-in with Cisco Central Web Authentication (CWA).")}</small>
      <div className="flow-checks">
        {toggle("wecom", t("企业微信", "WeCom"))}
        {toggle("teams", "Teams / Microsoft Entra")}
        {value.gateway_enabled && toggle("external_approval", t("企业自有审批系统", "External approval system"))}
      </div>
      <button className="link-button" type="button" onClick={() => onOpen("apps")}>{t("配置企业应用", "Configure enterprise apps")} →</button>
    </section>
    </>}
    {guestMethod && <section className="flow-section">
      <h2>{t("授权范围与有效期", "Access and expiry")}</h2>
      <div className="flow-grid">
        {group("guest_group", t("访客授权组", "Guest policy group"))}
        {method === "registration" && duration("guest_minutes", t("登记有效期", "Registration duration"))}
        {method === "signup" && duration("signup_minutes", t("自注册账号有效期", "Account lifetime"))}
      </div>
      <small>{t("本门户的访客登记、注册、旧凭证、邮箱和扫码接入共用此组匹配访问规则。", "Guest registration, sign-up, legacy passes, email and QR sign-in share this policy group.")}</small>
      {(method === "registration" || method === "signup") && deviceAccess(method)}
    </section>}
    {draft.device_access && (method === "password" || method === "registration" || method === "byod" || method === "signup") &&
      draft.device_access[method] && <small className="grant-scope">{t("手工分组会保留。系统配置版本变化后需要重新认证，包括修改外观。旧版节点会停用此门户。",
          "Manual groups are preserved. Any new configuration version, including appearance changes, requires reauthentication. Incompatible nodes disable this portal.")}</small>}
    <details className="flow-review flow-sort">
      <summary>{t("入口名称、图标与顺序", "Flow names, icons and order")} · {choices.length}</summary>
      {choices.map(({key,label},i)=><div key={key}>
        <input aria-label={label+t("显示名称"," display name")} value={value.flow_labels[key] || ""} maxLength={40}
          placeholder={label} onChange={e=>update({flow_labels:{...value.flow_labels,[key]:e.target.value}})}/>
        <select aria-label={label+t("图标"," icon")} value={value.flow_icons?.[key] || ""}
          onChange={e=>changeIcon(key,e.target.value)}>
          <option value="">{t("默认图标","Default icon")}</option>
          <option value="person">{t("访客","Person")}</option>
          <option value="user-plus">{t("添加用户","Add user")}</option>
          <option value="phone">{t("手机","Phone")}</option>
          <option value="mail">{t("信封","Envelope")}</option>
          <option value="lock">{t("锁","Lock")}</option>
        </select>
        <button type="button" className="link-button" aria-label={t("上移","Move up")+label} disabled={i===0} onClick={()=>move(key,-1)}>↑</button>
        <button type="button" className="link-button" aria-label={t("下移","Move down")+label} disabled={i===choices.length-1} onClick={()=>move(key,1)}>↓</button>
      </div>)}
      <small>{t("启用的方式会自动加入访客首页。","Enabled methods appear on the landing page.")}</small>
    </details>
    <div className="flow-note method-shortcuts">
      <button type="button" className="link-button" onClick={() => onOpen("access")}>{t("配置网络", "Network setup")} →</button>
      <button type="button" className="link-button" onClick={()=>onOpen("security")}>
        {value.access_until ? t("截止 ", "Until ") + new Date(value.access_until).toLocaleString(english?"en":"zh-CN",{dateStyle:"short",timeStyle:"short"})
          : t("设置统一截止时间", "Set access cutoff")} →
      </button>
    </div>
  </>;
}

// Send flow and form settings to the preview, never user, directory or pass data.
export function previewMethods(methods: PortalSettings, gateway = methods.gateway_enabled) {
  const sponsor = methods.guest_registration === "approval";
  return {
    flow_order: methods.flow_order, flow_labels: methods.flow_labels, flow_icons: methods.flow_icons, default_flow: methods.default_flow,
    terms: methods.terms, honeypot: methods.honeypot,
    password: methods.password, login_groups: methods.password ? methods.login_groups : [],
    guest_minutes: methods.guest_minutes, teams: methods.teams, wecom: methods.wecom,
    guest_pass: methods.guest_pass, sponsored_pass: methods.sponsored_pass,
    registration_fields: methods.registration_fields, signup_fields: methods.signup_fields,
    registration_code_minutes: methods.registration_code_minutes, signup_code_minutes: methods.signup_code_minutes,
    signup_minutes: methods.signup_minutes, byod_minutes: methods.byod_minutes, self_register: methods.guest_registration === "self",
    wechat: methods.wechat, wecom_login: methods.wecom_login,
    sponsor, email: methods.email_domains.length > 0,
    qr: Boolean(sponsor || methods.teams || (gateway && methods.wecom)),
    gateway, external: methods.external_approval,
  };
}

export function profilePage(page: object, methods: PortalSettings) {
  return {...page, ...Object.fromEntries(Object.entries(methods.appearance ?? {}).filter(([,v]) => !!v))};
}

const mainScenes = [
  ["pending", "访客登录", "Guest sign-in"],
  ["approval", "申请审批", "Request approval"],
  ["scan", "员工审批", "Employee approval"],
  ["granted", "已联网", "Connected"],
];
const detailScenes = [
  ["email-code", "邮箱验证码", "Email code"],
  ["confirm", "企业身份确认", "Identity confirmation"],
  ["invalid", "验证失败", "Sign-in error"],
  ["reauth", "等待放行", "Waiting for access"],
  ["expired", "申请过期", "Expired"],
];

export function portalPreviewScene(raw: string | null) {
  return raw && [...mainScenes, ...detailScenes].some(([value]) => value === raw) ? raw : "pending";
}

export function PortalFlowPreview({request, methods, english, loaded, dirty, scene, onScene}: {
  request: PortalAPI;
  methods: PortalSettings;
  english: boolean;
  loaded: boolean;
  dirty: boolean;
  scene: string;
  onScene(scene: string): void;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [page, setPage] = useState<object>();
  const [wide, setWide] = useState(false);
  const [cwa, selectCWA] = useState(false);
  const [result, setResult] = useState<{key: string; html: string}>();
  const [error, setError] = useState(false);
  const [attempt, retry] = useState(0);
  const canvas = useRef<HTMLDivElement>(null);
  const [availableWidth, setAvailableWidth] = useState(0);
  const width = wide ? 840 : 375;
  const height = 680;
  const scale = Math.min(1, availableWidth / width);
  const both = methods.enabled && methods.gateway_enabled;
  const gateway = both ? !cwa : methods.gateway_enabled || !methods.enabled;
  const key = JSON.stringify({
    state: scene,
    methods: previewMethods(methods, gateway),
    page: profilePage(page ?? {}, methods),
  });
  useEffect(() => {
    if (!canvas.current) return;
    const observer = new ResizeObserver(([entry]) => setAvailableWidth(entry.contentRect.width));
    observer.observe(canvas.current);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    let current = true;
    setPage(undefined);
    setError(false);
    request.get<{value: object}>("/v1/settings/portal-page").then(({value}) => {
      if (current) setPage(value || {});
    }).catch(() => { if (current) setError(true); });
    return () => { current = false; };
  }, [request, attempt]);
  useEffect(() => {
    if (!page || !loaded) return;
    let current = true;
    setError(false);
    const timer = window.setTimeout(async () => {
      try {
        const res = await request.post("/v1/portal/page-preview", JSON.parse(key)) as {html: string};
        if (current) setResult({key, html: res.html});
      } catch {
        if (current) setError(true);
      }
    }, 180);
    return () => { current = false; window.clearTimeout(timer); };
  }, [request, loaded, page, key]);
  return <section className="flow-preview" aria-label={t("访客视图", "Guest view")}>
    <div className="flow-preview-tools">
      <div className="flow-options" role="group" aria-label={t("预览页面", "Preview pages")}>
        {mainScenes.map(([value, zh, en]) =>
          <button key={value} type="button" aria-pressed={scene === value} onClick={() => onScene(value)}>
            {t(zh, en)}
          </button>)}
      </div>
      <select aria-label={t("其他页面状态", "Other page states")}
        value={detailScenes.some(([value]) => value === scene) ? scene : ""}
        onChange={e => onScene(e.target.value)}>
        <option value="" disabled>{t("其他页面状态", "Other page states")}</option>
        {detailScenes.map(([value, zh, en]) => <option key={value} value={value}>{t(zh, en)}</option>)}
      </select>
      <div className="flow-preview-display">
        {both && <select aria-label={t("预览网络", "Preview network")} value={cwa ? "cwa" : "gateway"}
          onChange={e => selectCWA(e.target.value === "cwa")}>
          <option value="gateway">{t("通用网关", "Gateway")}</option>
          <option value="cwa">{t("思科集中式网页认证（CWA）","Cisco Central Web Authentication (CWA)")}</option>
        </select>}
        <select aria-label={t("预览宽度", "Preview width")} value={wide ? "wide" : "phone"}
          onChange={e => setWide(e.target.value === "wide")}>
          <option value="phone">{t("手机", "Phone")}</option>
          <option value="wide">{t("桌面", "Desktop")}</option>
        </select>
      </div>
    </div>
    <div className="flow-preview-canvas" ref={canvas} aria-busy={!error && result?.key !== key}>
      {error ? <p role="alert">{t("无法生成预览。", "Preview unavailable.")} <button type="button" className="link-button"
        onClick={() => retry(v => v + 1)}>{t("重试", "Retry")}</button></p>
        : result?.key === key && scale > 0 ?
          <div className="flow-preview-frame" data-device={wide ? "wide" : "phone"}
            style={{width: width * scale, height: height * scale}}>
            <iframe title={t("门户接入预览", "Preview portal flows")} sandbox="" srcDoc={result.html}
              style={{width, height, transform: `scale(${scale})`}}/>
          </div>
          : <p role="status">{t("正在更新预览…", "Updating preview…")}</p>}
    </div>
    <small>{dirty && t("预览包含未保存的更改。", "Showing unsaved changes. ")}
      {t("预览不会发起认证。", "Preview does not authenticate users.")}</small>
  </section>;
}
