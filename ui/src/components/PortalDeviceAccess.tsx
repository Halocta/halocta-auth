import {useEffect, useId, useState} from "react";
import type {PortalSettings} from "./GuestAccess";
import type {PortalAPI} from "./PortalApplications";
import type {useFieldValidation} from "./FormValidation";

const durationUnits = {minutes: 1, hours: 60, days: 1440};
type DurationUnit = keyof typeof durationUnits;
export function FlowDuration({field, label, english, value, validation, onChange, max = 43200}: {
  validation: ReturnType<typeof useFieldValidation>; english: boolean;
  onChange(minutes: number): void; max?: number;
  field: string; label: string; value: number;
}) {
  const id = useId();
  const [unit, setUnit] = useState<DurationUnit>(() =>
    value >= 1440 && value % 1440 === 0 ? "days" : value > 60 && value % 60 === 0 ? "hours" : "minutes");
  const [entry, setEntry] = useState<{text: string; minutes: number}>();
  const labels = english ? {minutes:"minutes", hours:"hours", days:"days"} : {minutes:"分钟", hours:"小时", days:"天"};
  const scale = durationUnits[unit];
  const displayed = entry && Object.is(value, entry.minutes) ? entry.text : Number.isFinite(value) ? value / scale : "";
  function change(text: string) {
    const minutes = Number(text) * scale;
    // Avoid treating a partial edit as the explicit "Off" choice for signup.
    // Only compensate for floating-point noise, never round a fractional minute.
    const rounded = Math.round(minutes);
    const exact = !text || minutes === 0 ? NaN :
      Math.abs(minutes - rounded) <= Number.EPSILON * Math.abs(minutes) * 2 ? rounded : minutes;
    setEntry({text, minutes:exact});
    onChange(exact);
  }
  return <div className="flow-duration">
    <label htmlFor={id}>{label}</label>
    <div>
      <input {...validation.field(field)} id={id} type="number" min={1 / scale} max={max / scale}
        aria-label={english ? label + " (" + labels[unit] + ")" : label + "（" + labels[unit] + "）"}
        step={unit === "minutes" ? 1 : "any"} required value={displayed} onChange={e => change(e.target.value)}/>
      <select name={field + "_unit"} aria-label={label + (english ? " unit" : "单位")} value={unit}
        onChange={e => {setUnit(e.target.value as DurationUnit); setEntry(undefined);}}>
        {(Object.keys(durationUnits) as DurationUnit[]).map(key => <option key={key} value={key}>{labels[key]}</option>)}
      </select>
    </div>
    {unit !== "minutes" && Number.isFinite(value) && <small>
      {Number.isInteger(value) ? value + (english ? " minutes" : " 分钟") : english ? "Use whole minutes." : "请设置为整分钟。"}
    </small>}
    {validation.error(field)}
  </div>;
}

export type DeviceFlow = "registration" | "password" | "byod" | "signup";
type Rule = {endpoint_group:string; minutes:number; remember_minutes:number};
export type DeviceAccess = Partial<Record<DeviceFlow, Rule>>;

// Omit inactive flows from the saved profile. Keep the edits in memory until
// then so a change of sign-in method can be undone before saving.
export function activeDeviceAccess(value: PortalSettings, byod: boolean) {
  const access = {...value.device_access};
  if (!value.password) delete access.password;
  if (!byod) delete access.byod;
  if (value.guest_registration === "off") delete access.registration;
  if (value.signup_minutes === 0) delete access.signup;
  return Object.keys(access).length ? access : undefined;
}

export function useEndpointGroups(request: PortalAPI, enabled: boolean) {
  const [groups, setGroups] = useState<string[] | null>();
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    setGroups(undefined);
    if (!enabled) return;
    let active = true;
    request.get<{groups:{name:string}[] | null}>("/v1/groups/endpoint").then(({groups}) => {
      if (active) setGroups((groups ?? []).map(g=>g.name).sort((a,b)=>a.localeCompare(b)));
    }).catch(() => { if (active) setGroups(null); });
    return () => {active=false;};
  }, [request, enabled, revision]);
  return {groups, loading: enabled && groups === undefined, refresh: () => setRevision(i => i+1)};
}

export function deviceAccessIssues(draft: PortalSettings, groups: string[] | null | undefined, english: boolean) {
  const t = (zh:string, en:string) => english ? en : zh;
  const errors: Record<string,string> = {};
  for (const [flow, rule] of Object.entries(draft.device_access ?? {})) {
    const field = "device_access_" + flow + "_";
    if (!rule.endpoint_group || !groups?.includes(rule.endpoint_group)) {
      errors[field+"endpoint_group"] = t("请选择已有的终端组。", "Choose an existing endpoint group.");
    }
    if (!Number.isInteger(rule.minutes) || rule.minutes < 1 || rule.minutes > 43200) {
      errors[field+"minutes"] = t("授权时长须为 1 至 43200 整分钟。", "Use 1–43200 whole minutes.");
    }
    if (rule.remember_minutes && (flow === "signup" || (flow === "password" && !draft.login_groups.length))) {
      errors[field+"remember"] = flow === "signup"
        ? t("临时账号不支持免登，请关闭免登。", "Turn off remembered access for temporary accounts.")
        : t("请选择允许登录的用户组，或关闭免登。", "Select allowed login groups or turn off remembered access.");
    } else if (!Number.isInteger(rule.remember_minutes) || rule.remember_minutes < 0 || rule.remember_minutes > rule.minutes) {
      errors[field+"remember_minutes"] = t("免登时长须为整分钟，且不能超过授权时长。", "Use whole minutes up to the device grant duration.");
    }
  }
  return errors;
}

export function PortalDeviceAccess({flow, value, english, validation, update, endpointGroups}: {
  flow: DeviceFlow;
  value: PortalSettings;
  english: boolean;
  validation: ReturnType<typeof useFieldValidation>;
  update(changes: Partial<PortalSettings>): void;
  endpointGroups: ReturnType<typeof useEndpointGroups>;
}) {
  const t = (zh:string, en:string) => english ? en : zh;
  const {groups, loading, refresh} = endpointGroups;
  const label = {
    registration: t("自助登记", "Registration"), password: t("账号登录", "Account sign-in"),
    signup: t("自助注册", "Self-registration"), byod: "BYOD",
  }[flow];
  const field = "device_access_" + flow + "_";
  const rule = value.device_access?.[flow];
  const remember = !!rule && rule.remember_minutes !== 0;
  const needsGroup = flow === "password" && !value.login_groups.length;
  const lifetime = {registration:value.guest_minutes, signup:value.signup_minutes, byod:value.byod_minutes, password:60}[flow];
  function setRule(next?: Rule) {
    const device_access = {...value.device_access};
    if (next) device_access[flow] = next;
    else delete device_access[flow];
    update({device_access});
  }
  return <fieldset className="device-access" aria-label={label + t(" · 终端授权", " · Device grant")}>
    <label className="guest-toggle">
      <input type="checkbox" name={field+"enabled"} checked={!!rule}
        onChange={e => setRule(e.target.checked ? {endpoint_group:"", minutes:lifetime || 60, remember_minutes:0} : undefined)}/>
      {t("接入成功后临时加入终端组", "Temporarily add the device to an endpoint group on success")}
    </label>
    {rule && <>
      <div className="flow-grid">
        <label><span>{t("终端组", "Endpoint group")}</span>
          <select {...validation.field(field+"endpoint_group")} required value={rule.endpoint_group}
            onChange={e=>setRule({...rule, endpoint_group:e.target.value})}>
            <option value="">{loading ? t("正在读取…", "Loading…") : t("选择终端组", "Select a group")}</option>
            {rule.endpoint_group && !groups?.includes(rule.endpoint_group) && <option value={rule.endpoint_group}>
              {rule.endpoint_group}{groups && t("（已不存在）", " (missing)")}
            </option>}
            {groups?.map(name => <option key={name} value={name}>{name}</option>)}
          </select>
          {validation.error(field+"endpoint_group")}
        </label>
        <FlowDuration {...{english, validation}} field={field+"minutes"} label={t("终端授权时长", "Device grant duration")}
          value={rule.minutes} onChange={minutes=>setRule({...rule, minutes})}/>
      </div>
      <div className="device-group-links">
        {groups === null && <small role="alert">{t("无法读取终端组。", "Could not load endpoint groups.")}</small>}
        {groups?.length === 0 && <small>{t("请先创建终端组。", "Create an endpoint group first.")}</small>}
        <a href="#/endpoint-groups" target="_blank" rel="noreferrer">{t("管理终端组", "Manage endpoint groups")} ↗</a>
        <button type="button" className="link-button" onClick={refresh} disabled={loading}>{t("刷新终端组", "Refresh groups")}</button>
      </div>
      <small>{t("实际有效期取终端授权、接入方式、账号与访问策略中最早的截止时间。",
        "The earliest device, flow, account or policy expiry applies.")}</small>
      {(flow !== "signup" || remember) && <>
        <label className="guest-toggle">
          <input type="checkbox" {...validation.field(field+"remember")} checked={remember}
            disabled={needsGroup && !remember} onChange={e=>setRule({...rule, remember_minutes:e.target.checked ? rule.minutes : 0})}/>
          {t("按 MAC 地址免登", "Remember this MAC for reconnection")}
        </label>
        {validation.error(field+"remember")}
        {needsGroup && !remember && <small>{t("先选择允许登录的用户组，才能为本地账号开启免登。", "Select allowed login groups to remember local accounts.")}</small>}
        {flow === "byod" && <small>{t("仅本地账号可免登。", "Remembered access is limited to local accounts.")}</small>}
        {remember && <>
          <FlowDuration {...{english, validation}} field={field+"remember_minutes"} label={t("免登时长", "Remember for")}
            max={rule.minutes || 43200} value={rule.remember_minutes} onChange={remember_minutes=>setRule({...rule, remember_minutes})}/>
          <small>{t("免登限同一站点、门户和网络。敏感网络建议关闭免登。强制多因素认证时仍需验证。",
            "Only within this site, portal and network. Avoid remembered access on sensitive networks. Required MFA still applies.")}</small>
        </>}
      </>}
      {flow === "signup" && <small>{t("临时账号不支持免登。", "Temporary accounts cannot be remembered.")}</small>}
    </>}
  </fieldset>;
}
