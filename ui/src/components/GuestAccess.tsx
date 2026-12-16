import { useEffect, useLayoutEffect, useState } from "react";

import { portalOrigin, PortalCatalog, PortalProfileFields, PortalTabs, type PortalSection, profileIssues, portalNetwork, readPortals, writePortals } from "./PortalCatalog";
import { PortalReviewDesk } from "./PortalReviewDesk";
import { PortalGrants } from "./PortalGrants";
import { activeDeviceAccess, deviceAccessIssues, useEndpointGroups, type DeviceAccess } from "./PortalDeviceAccess";
import { defaultRegistrationFields, methodForField, initialMethod, type FlowMethod, PortalMethodPicker, PortalFlowFields, PortalFlowPreview, portalPreviewScene } from "./PortalFlows";
import { DevicePageDefaults } from "./PortalPageEditor";
import { readPortalRoute, portalEditorHash } from "./portalRoute";
import { PortalDeploymentStatus } from "./PortalDeploymentStatus";
import { PortalApplications, type PortalAPI } from "./PortalApplications";
import { PortalGatewayDevices } from "./PortalGatewayDevices";
import { PortalGatewayGuide } from "./PortalGatewayGuide";
import { PortalBundle } from "./PortalBundle";
import "./guest-workflow.css";
import { ServiceDomains, type SystemDomains } from "./ServiceDomains";
import { PortalDevices } from "./PortalDevices";
import { maxApprovers, useApproverDirectory, type DirectorySponsor } from "./PortalApprovers";
import { PortalCredentialCheck } from "./PortalCredentialCheck";
import { useFieldValidation } from "./FormValidation";

type RegistrationFields = Partial<Record<"name" | "email" | "phone" | "company" | "purpose", "required" | "optional" | "hidden">>;

export type PortalSettings = {
  app_scope: string;
  portal_origin: string;
  registration_domains: string[];
  registration_device_limit: number;
  signup_device_limit: number;
  registration_code_minutes: number;
  signup_code_minutes: number;
  registration_fields: RegistrationFields;
  signup_fields: RegistrationFields;
  description: string;
  disabled: boolean;
  source_networks: string[];
  redirect_after: string;
  rate_limit: number;
  honeypot: boolean;
  blocked_domains: string[];
  terms: string;
  flow_order: string[];
  flow_labels: Record<string,string>;
  flow_icons: Record<string,string>;
  default_flow: string;
  portal_name: string;
  portal_path: string;
  portal_devices: string[];
  portal_ssid: string;
  access_policy: string;
  portal_limit: number;
  access_until: string | null;
  signup_minutes: number;
  appearance?: Partial<Record<"brand" | "title" | "welcome" | "footer" | "theme" | "logo" | "primary" | "background" | "success" | "layout",string>>;
  enabled: boolean;
  device_group: string;
  redirect_acl: string;
  preauth_acl: string;
  gateway_enabled: boolean;
  gateway_group: string;
  gateway_devices: string[];
  external_approval: boolean;
  password: boolean;
  login_groups: string[];
  guest_pass: boolean;
  sponsored_pass: boolean;
  guest_registration: "off" | "self" | "approval";
  guest_minutes: number;
  byod_group: string;
  byod_minutes: number;
  wechat: boolean;
  wecom_login: boolean;
  device_access?: DeviceAccess;
  sponsor_notification: string;
  sponsor_group: string;
  sponsor_users: string[];
  sponsor_directory: DirectorySponsor[];
  guest_group: string;
  wecom: boolean;
  teams: boolean;
  email_domains: string[];
};
type Settings = PortalSettings;
const blank: Settings = {
  app_scope:"",
  portal_origin:"", registration_domains:[], registration_device_limit:0, signup_device_limit:0, registration_code_minutes:0, signup_code_minutes:0, registration_fields:{}, signup_fields:{},
  description:"", disabled:false, source_networks:[], redirect_after:"", rate_limit:0, honeypot:false,
  blocked_domains:[], terms:"", flow_order:[], flow_labels:{}, flow_icons:{}, default_flow:"",
  portal_limit: 0, access_until: null, signup_minutes: 0,
  portal_name: "", portal_path: "", portal_devices: [], portal_ssid: "", access_policy: "",
  enabled: false,
  device_group: "",
  redirect_acl: "",
  preauth_acl: "",
  password: true,
  login_groups: [],
  guest_pass: false,
  sponsored_pass: false,
  guest_registration: "off",
  guest_minutes: 60,
  byod_group: "",
  byod_minutes: 0,
  wechat: false,
  wecom_login: false,
  gateway_enabled: false,
  gateway_group: "",
  gateway_devices: [],
  external_approval: false,
  sponsor_notification: "",
  sponsor_group: "",
  sponsor_users: [],
  sponsor_directory: [],
  guest_group: "",
  wecom: false,
  teams: false,
  email_domains: [],
};
const aclName = /^[A-Za-z0-9_.-]{1,100}$/;
const emailDomain = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;

type GatewaySelection = "devices" | "group";
function gatewaySelection(value: Settings): GatewaySelection {
  return !value.gateway_devices.length && value.gateway_group.trim() ? "group" : "devices";
}

export function GuestAccess({
  request,
  routeGuard,
  canWrite,
  english,
}: {
  request: PortalAPI;
  routeGuard: {current: ((event: HashChangeEvent) => boolean) | null};
  canWrite: boolean;
  english: boolean;
}) {
  const [route, setRoute] = useState(() => readPortalRoute());
  const {area: tab, section} = route;
  const scene = portalPreviewScene(route.state);
  const editing = tab === "flows" && (route.profile !== null || route.create);
  const [site, setSite] = useState(route.site);
  const [appsDirty, setAppsDirty] = useState(false);
  const [addresses, setAddresses] = useState<SystemDomains>();
  const [addressFailed, setAddressFailed] = useState(false);
  const [addressAttempt, retryAddresses] = useState(0);
  useEffect(() => {
    let current = true;
    setAddressFailed(false);
    request
      .get<SystemDomains>("/v1/system/domains")
      .then((value) => {
        if (current) setAddresses(value);
      })
      .catch(() => {
        if (current) setAddressFailed(true);
      });
    return () => {
      current = false;
    };
  }, [request, addressAttempt]);
  const [visited, setVisited] = useState(() => new Set([tab]));
  useEffect(() => {
    const sync = () => {
      const next = readPortalRoute();
      setRoute(next);
      setVisited(old => old.has(next.area) ? old : new Set(old).add(next.area));
      if (next.site) setSite(next.site);
    };
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);
  const open = (next: string) => {
    if (next === "apps" || next === "security") {
      changeSection(next);
      return;
    }
    if (next === "flows") {
      window.location.hash = portalEditorHash(creating ? null : savedValue?.portal_path || "default", "flows", "pending", site);
    } else {
      window.location.hash = "/portal?" + new URLSearchParams({tab: next, ...(site ? {site} : {})});
    }
  };
  const [value, setValue] = useState<Settings>(blank);
  const [domains, setDomains] = useState("");
  const [byodEnabled, setByodEnabled] = useState(false);
  const [records, setRecords] = useState<Settings[]>([]);
  const [selected, selectPortal] = useState(0);
  const directory = useApproverDirectory(request, editing || tab === "access", [
    value.guest_group, ...records.filter((_, i) => i !== selected).map(v => v.guest_group || ""),
  ]);
  const [routeMessage, setRouteMessage] = useState("");
  const creating = selected === records.length && records.length > 0;
  const savedValue = records[selected] ?? records[0];
  const [loadError, setLoadError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [saveError, setSaveError] = useState("");
  const [loaded, setLoaded] = useState(false);
  const applications = editing && section === "apps";
  const grants = editing && section === "grants";
  const [method, setMethod] = useState<FlowMethod>("password");
  const legacyPass = !creating && !!(savedValue?.guest_pass || savedValue?.sponsored_pass);
  // During route changes the selected record may still be the previous portal.
  // Only an explicitly selected default portal may access unscoped credentials.
  const matchingPortal = loaded && editing && !route.create && !creating &&
    (route.profile === "default" ? selected === 0 : !!route.profile && route.profile === savedValue?.portal_path);
  const appScope = !matchingPortal ? null : selected === 0 ? "" :
    /^[0-9a-f]{32}$/.test(savedValue.app_scope) ? savedValue.app_scope : null;
  const assignScope = applications && matchingPortal && appScope === null;
  const [busy, setBusy] = useState(false);
  const [savedRevision, setSavedRevision] = useState(0);
  const [notice, setNotice] = useState("");
  const [gatewayGroups, setGatewayGroups] = useState<string[]>([]);
  const [gatewayMode, setGatewayMode] = useState<GatewaySelection>("devices");
  const t = (zh: string, en: string) => (english ? en : zh);
  useEffect(() => {
    let active = true;
    setLoadError("");
    request
      .get<{ value: Parameters<typeof readPortals>[0] }>("/v1/settings/portal")
      .then(({ value: config }) => {
        if (active) {
          const portals = readPortals(config, blank);
          setRecords(portals);
          const initial = portals[0];
          setGatewayMode(gatewaySelection(initial));
          setByodEnabled(!!initial.byod_group);
          setValue(initial);
          setMethod(initialMethod(initial));
          setDomains(initial.email_domains.join(", "));
          setLoaded(true);
        }
      })
      .catch((err) => {
        if (active) setLoadError(String(err.message ?? err));
      });
    return () => {
      active = false;
    };
  }, [request, attempt]);
  useEffect(() => {
    if (tab !== "access") return;
    let active = true;
    request
      .get<{ groups: { name: string }[] }>("/v1/groups/device")
      .then((result) => {
        if (active) setGatewayGroups((result.groups ?? []).map((group) => group.name));
      })
      .catch(() => {
        if (active) setGatewayGroups([]);
      });
    return () => {
      active = false;
    };
  }, [request, tab]);
  const needsReview = value.guest_registration === "approval" || value.sponsored_pass;
  const draft: Settings = {
    ...value,
    source_networks: value.source_networks.map(item => item.trim()).filter(Boolean),
    registration_domains: value.registration_domains.map(item => item.trim()).filter(Boolean),
    blocked_domains: value.blocked_domains.map(item => item.trim()).filter(Boolean),
    redirect_after: value.redirect_after.trim(),
    portal_path: value.portal_path.trim(),
    portal_origin: portalOrigin(value.portal_origin) || value.portal_origin.trim(),
    portal_name: value.portal_name.trim(),
    access_policy: value.access_policy.trim(),
    device_access: activeDeviceAccess(value, byodEnabled),
    sponsor_notification: value.guest_registration === "approval" ? value.sponsor_notification : "",
    sponsor_group: needsReview ? value.sponsor_group.trim() : "",
    sponsor_users: needsReview ? value.sponsor_users : [],
    sponsor_directory: needsReview ? value.sponsor_directory : [],
    byod_group: byodEnabled ? value.byod_group.trim() : "",
    byod_minutes: byodEnabled ? value.byod_minutes : 0,
    guest_group: value.guest_group.trim(),
    guest_minutes: value.guest_registration === "off" ? (savedValue?.guest_minutes || 60) : value.guest_minutes,
    device_group: value.device_group.trim(),
    gateway_devices: gatewayMode === "devices" ? value.gateway_devices : [],
    gateway_group: gatewayMode === "group" ? value.gateway_group.trim() : "",
    email_domains: domains.split(/[,，\s]+/).filter(Boolean),
  };
  const dirty = !!savedValue && (creating || byodEnabled !== !!savedValue.byod_group || JSON.stringify(draft) !== JSON.stringify(savedValue));
  const individuals = [...draft.sponsor_users, ...draft.sponsor_directory];
  const sponsor = !!(draft.sponsor_group || individuals.length);
  const cwaMethods = draft.signup_minutes > 0 || draft.guest_registration !== "off" || draft.guest_pass || draft.sponsored_pass ||
    draft.wechat || draft.wecom_login || draft.email_domains.length > 0 || draft.teams || draft.wecom;
  const guest = cwaMethods || (draft.gateway_enabled && draft.external_approval);
  const invalidPeople = individuals.some(person => directory.issue(person));
  const endpointGroups = useEndpointGroups(request, !!draft.device_access && (editing || tab === "access"));
  const pendingCheck = (individuals.length > 0 && directory.loading) || endpointGroups.loading;
  const aclError = t(
    "请输入设备上的 ACL 名，限 1 至 100 位字母、数字、点、下划线或连字符。",
    "Enter the device ACL name using 1 to 100 letters, digits, dots, underscores or hyphens.",
  );
  const issues = () => ({
          ...profileIssues(draft, records, selected, english, addresses),
          registration_domains: draft.registration_domains.some(domain => !emailDomain.test(domain)) &&
            t("请输入有效的域名。","Enter valid domains."),
          methods: (draft.enabled || draft.gateway_enabled) && !draft.password && !byodEnabled &&
            (!guest || (draft.enabled && !cwaMethods)) &&
            t("请至少启用一种适用于当前网络的门户接入方式。", "Enable at least one portal flow for the active network."),
          login_groups: draft.password && !directory.loading && !directory.groupError &&
            draft.login_groups.some(group => !directory.localGroups.includes(group)) &&
            t("请移除已不存在的用户组，或刷新后重新选择。", "Remove the missing group or refresh and select it again."),
          signup_minutes: (!Number.isInteger(draft.signup_minutes) || draft.signup_minutes < 0 || draft.signup_minutes > 43200) &&
            t("请输入 1 至 43200 的整数。", "Enter a whole number between 1 and 43200."),
          byod_group: byodEnabled && (!draft.byod_group || draft.byod_group === draft.guest_group) &&
            t("请选择与访客授权组不同的员工组。", "Select an employee group distinct from the guest group."),
          byod_minutes: byodEnabled && (!Number.isInteger(draft.byod_minutes) || draft.byod_minutes < 1 || draft.byod_minutes > 43200) &&
            t("请输入 1 至 43200 的整数。", "Enter a whole number between 1 and 43200."),
          guest_minutes: draft.guest_registration !== "off" && (!Number.isInteger(draft.guest_minutes) || draft.guest_minutes < 1 || draft.guest_minutes > 43200) &&
            t("请输入 1 至 43200 的整数。", "Enter a whole number between 1 and 43200."),
          gateway_devices:
            draft.gateway_enabled &&
            gatewayMode === "devices" &&
            !draft.gateway_devices.length &&
            t("请至少选择一台访客网关设备。", "Select at least one guest gateway device."),
          gateway_group:
            draft.gateway_enabled &&
            gatewayMode === "group" &&
            !draft.gateway_group &&
            t("请填写访客网关设备组。", "Enter the guest gateway device group."),
          device_group:
            draft.enabled &&
            !draft.device_group.trim() &&
            t("请填写启用 Portal 的设备组。", "Enter the device group for Portal access."),
          preauth_acl: draft.enabled && !aclName.test(draft.preauth_acl) && aclError,
          redirect_acl: draft.enabled && !aclName.test(draft.redirect_acl) && aclError,
          sponsor_notification: draft.sponsor_notification === "email" && !directory.loading &&
            !individuals.some(directory.canNotify) && t("请至少指定一位有有效邮箱的员工。仅选择审批组无法发送通知。",
              "Select at least one employee with a valid email address. Groups alone cannot receive notifications."),
          sponsor_group: directory.isGuestGroup(draft.sponsor_group)
            ? t("访客组不能作为审批组。请选择员工组或指定员工。", "Guest groups cannot approve requests. Choose an employee group or individual.")
            : needsReview && !sponsor && t("请指定一个审批组或至少一名审批员工。", "Choose a group or an employee to approve requests."),
          sponsor_users:
            individuals.length > maxApprovers
              ? t("最多指定 100 名个人审批人。", "Select up to 100 individual approvers.")
              : invalidPeople && t(
                  "请移除标记为不可用的审批人，或修复账号及组成员关系后刷新。",
                  "Remove unavailable approvers or correct their account or group membership and refresh.",
                ),
          ...deviceAccessIssues(draft, endpointGroups.groups, english),
          email_domains:
            draft.email_domains.some((domain) => !emailDomain.test(domain)) &&
            t("请输入有效的邮箱域名，例如 example.com。", "Enter valid email domains such as example.com."),
          guest_group:
            guest &&
            (!draft.guest_group.trim()
              ? t("访客认证需要访客授权组。", "Select a policy group for guests.")
              : !!draft.sponsor_group.trim() &&
                draft.guest_group.trim() === draft.sponsor_group.trim() &&
                t(
                  "访客授权组须与员工审批组不同。",
                  "Choose different groups for guests and employee approvers.",
                )),
  });
  const validation = useFieldValidation(issues);
  function replaceRoute(hash: string) {
    window.history.replaceState(window.history.state, "", hash);
    setRoute(readPortalRoute(hash));
  }
  function changeSection(next: PortalSection, state = "pending") {
    const hash = portalEditorHash(creating ? null : savedValue?.portal_path || "default", next, state, site, route.copy);
    if (editing) replaceRoute(hash);
    else window.location.hash = hash;
  }
  function preview(state: string) {
    changeSection("preview", state);
  }
  // The list and the network settings keep the portal draft mounted. Other
  // pages discard it, including navigation through browser history.
  useLayoutEffect(() => {
    if (!appsDirty && !dirty) return;
    routeGuard.current = (event: HashChangeEvent) => {
      const previous = event.oldURL ? new URL(event.oldURL).hash :
        portalEditorHash(route.create ? null : route.profile || "default", section, scene, site, route.copy);
      const next = readPortalRoute();
      const [page, params] = window.location.hash.split("?");
      const stay = page === "#/portal" && !["passes","domains"].includes(new URLSearchParams(params).get("tab") || "");
      if (stay && (!appsDirty || (next.area === "flows" && next.profile === route.profile &&
          !next.create && (next.site || site) === site))) return true;
      const message = appsDirty
        ? t("离开当前门户会丢弃未保存的企业应用设置，继续吗？", "Discard unsaved enterprise app settings and leave this portal?")
        : t("离开此页面会丢弃未保存的门户设置，继续吗？", "Discard unsaved portal settings and leave this page?");
      if (!window.confirm(message)) {
        window.history.replaceState(window.history.state, "", previous);
        return false;
      }
      return true;
    };
    return () => { routeGuard.current = null; };
  }, [dirty, appsDirty, routeGuard, route, section, scene, site, english]);
  function showCatalog() {
    setNotice("");
    setSaveError("");
    setRouteMessage("");
    window.location.hash = "/portal";
  }
  function editPortal(index: number, copy = false) {
    const path = records[index]?.portal_path || "default";
    window.location.hash = copy || index === records.length
      ? portalEditorHash(null, "general", "pending", site, copy ? path : null)
      : portalEditorHash(path, "flows", "pending", site);
  }
  function choosePortal(index: number, list = records, copyFrom?: Settings) {
    if (!list.length) return;
    const next = list[index] ?? (copyFrom ? {
      ...copyFrom, portal_devices: [], portal_ssid: "", source_networks: [], portal_path: "", portal_origin: "", app_scope: "",
      guest_pass: false, sponsored_pass: false, device_access: undefined,
      default_flow: copyFrom.default_flow === "pass" ? "" : copyFrom.default_flow,
      flow_order: copyFrom.flow_order.filter(key => key !== "pass"),
      portal_name: (copyFrom.portal_name || t("默认门户", "Default portal")).slice(0, 52) + t(" 副本", " copy"),
    } : {...blank, ...portalNetwork(list[0]), honeypot: true, rate_limit: 5,
      registration_fields: defaultRegistrationFields});
    validation.reset();
    selectPortal(index);
    setGatewayMode(gatewaySelection(next));
    setValue(next);
    if (index !== selected || (method === "pass" && !next.guest_pass && !next.sponsored_pass)) setMethod(initialMethod(next));
    setByodEnabled(!!next.byod_group);
    setDomains(next.email_domains.join(", "));
    setSaveError("");
    setNotice("");
  }
  // The list and the editor share a component. A bare link must always return
  // to the list, including browser history and sidebar navigation.
  useLayoutEffect(() => {
    if (!loaded || tab !== "flows") return;
    if (!editing) {
      if (!dirty && selected !== 0) choosePortal(0);
      return;
    }
    const find = (path: string | null) => path === "default" ? 0 :
      records.findIndex(v => v.portal_path === path && !!path);
    const index = route.create ? records.length : find(route.profile);
    const from = route.copy === null ? undefined : records[find(route.copy)];
    if (index < 0 || (route.copy !== null && !from) || (route.create && !canWrite)) {
      setRouteMessage(t("找不到指定门户或无权新建，请从列表选择。", "Portal unavailable. Select one from the list."));
      replaceRoute("#/portal");
      return;
    }
    if (dirty && index !== selected) {
      replaceRoute("#/portal");
      return;
    }
    setRouteMessage("");
    if (index !== selected) choosePortal(index, records, from);
    const canonical = portalEditorHash(route.create ? null : records[index].portal_path, section, scene, site, route.copy);
    if (window.location.hash !== canonical) window.history.replaceState(window.history.state, "", canonical);
  }, [route, loaded]);
  function discard() {
    choosePortal(creating ? 0 : selected);
    if (creating && tab === "flows") showCatalog();
  }
  async function persist(list: Settings[], index: number, removing = false) {
    setBusy(true);
    setSaveError("");
    try {
      const next = list.map(record => ({...record, ...portalNetwork(draft)}));
      const result = await request.put("/v1/settings/portal", writePortals(next)) as
        {app_scopes?: Record<string, string>} | null | undefined;
      for (const profile of next.slice(1)) {
        const scope = result?.app_scopes?.[profile.portal_path];
        if (scope && /^[0-9a-f]{32}$/.test(scope)) profile.app_scope = scope;
      }
      setRecords(next);
      choosePortal(index, next);
      if (removing) showCatalog();
      else if (editing) replaceRoute(portalEditorHash(next[index].portal_path, section, scene, site));
      setSavedRevision(n => n + 1);
      setNotice(t("设置已保存，站点将在同步后使用新配置。", "Settings saved. Sites apply them after synchronization."));
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }
  function chooseGatewayMode(mode: GatewaySelection) {
    validation.reset();
    setGatewayMode(mode);
    setNotice("");
    setSaveError("");
  }
  const update = (patch: Partial<Settings>) => {
    setValue(old => ({ ...old, ...patch }));
    setNotice("");
    setSaveError("");
  };
  const set = <K extends keyof Settings>(key: K, v: Settings[K]) => update({ [key]: v });
  const text = (
    key: "device_group" | "redirect_acl" | "preauth_acl",
    label: string,
  ) => (
    <label>
      <span>{label}</span>
      <input {...validation.field(key)} value={value[key]} onChange={(e) => set(key, e.target.value)} />
      {validation.error(key)}
    </label>
  );
  const toggle = (
    key: "enabled" | "gateway_enabled",
    label: string,
  ) => (
    <label className="guest-toggle">
      <input
        {...validation.field(key)}
        type="checkbox"
        checked={draft[key]}
        onChange={(e) => set(key, e.target.checked)}
      />
      {label}
    </label>
  );
  useEffect(() => {
    if (!dirty && !appsDirty) return;
    const warn = (ev: BeforeUnloadEvent) => {
      ev.preventDefault();
      ev.returnValue = true;
    };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty, appsDirty]);
  const flows = tab === "flows";
  const devices = tab === "devices";
  return (
    <div className={devices ? "guest-settings device-portal" : "guest-settings"}>
      {devices ? <div className="portal-device-title">
        <h1>{t("Portal 跳转配置", "Portal redirects")}</h1>
        <a href="#/devices?view=manage">← {t("返回网络设备", "Back to network devices")}</a>
      </div> : editing ? <header className="portal-editor-heading">
        <button type="button" className="link-button" disabled={busy} onClick={showCatalog}>← {t("返回列表","Back to list")}</button>
        <h1>{creating ? t("新建门户","New portal") : draft.portal_name || t("默认门户", "Default portal")}</h1>
        {draft.portal_path && <code>/portal/{draft.portal_path}</code>}
        {!creating && (savedValue?.guest_registration === "approval" || savedValue?.sponsored_pass) &&
          <PortalReviewDesk {...{english, request, records, site}} portal={savedValue}/>}
      </header> : flows ? <h1>{t("门户管理", "Portal management")}</h1>
        : tab === "domains" ? <header className="portal-editor-heading">
          <a href="#/general-settings">← {t("返回通用设置","Back to general settings")}</a>
          <h1>{t("共享访客入口", "Shared guest origin")}</h1>
        </header> : <header className="portal-editor-heading">
          <button type="button" className="link-button" disabled={busy} onClick={showCatalog}>← {t("返回列表","Back to list")}</button>
          <h1>{tab === "bundle" ? t("网关配置包", "Gateway bundle") : t("门户网络接入", "Portal network access")}</h1>
        </header>}
      {addressFailed && (
        <p role="alert">
          {t("无法读取共享访客入口，请重试。", "Could not load the shared guest origin.")}{" "}
          <button type="button" className="link-button" onClick={() => retryAddresses((n) => n + 1)}>
            {t("重试", "Retry")}
          </button>
        </p>
      )}
      {tab === "domains" && !addressFailed && !addresses && (
        <p role="status">{t("正在读取共享访客入口…", "Loading the shared guest origin…")}</p>
      )}
      {visited.has("domains") && addresses && (
        <div hidden={tab !== "domains"}>
          <ServiceDomains {...{ request, canWrite, english }} domains={addresses} onSaved={setAddresses} />
        </div>
      )}
      {dirty && tab !== "access" && !editing && !devices && (
        <p role="status" className="gateway-pending">
          {t("门户或网关设置有未保存的更改。", "Portal or gateway settings have unsaved changes.")}{" "}
          <button className="link-button" onClick={() => open("flows")}>
            {t("返回设置", "Review changes")}
          </button>{" "}
          <button type="button" className="link-button" onClick={discard}>{t("撤销更改", "Discard changes")}</button>
        </p>
      )}
      {loadError && tab !== "devices" && tab !== "domains" && (
        <p role="alert">
          {loadError}{" "}
          <button className="link-button" onClick={() => setAttempt((i) => i + 1)}>
            {t("重试", "Retry")}
          </button>
        </p>
      )}
      {visited.has("devices") && (
        <div hidden={tab !== "devices"}>
          <PortalDevices
            {...{ request, canWrite, english, site }}
            domains={addresses}
            portals={records}
            active={devices}
          />
          {canWrite && <DevicePageDefaults request={request} english={english}/>}
        </div>
      )}
      {visited.has("bundle") && canWrite && savedValue?.gateway_enabled && (
        <div hidden={tab !== "bundle" || dirty}>
          <PortalBundle
            key={savedRevision + "-" + site}
            api={request}
            initialSite={site}
            domains={addresses}
          />
        </div>
      )}
      {tab === "bundle" && !dirty && !(canWrite && savedValue?.gateway_enabled) && (
        <p role="status">
          {!loaded
            ? t("正在读取设置…", "Loading settings…")
            : !canWrite
              ? t(
                  "导出网关配置包需要管理员权限。",
                  "Administrator access is required to export gateway configuration.",
                )
              : t(
                  "请先启用通用网关，选择设备并保存。",
                  "Enable gateway access, select devices and save first.",
                )}{" "}
          <button className="link-button" onClick={() => open("access")}>
            {t("返回设置", "Review settings")}
          </button>
        </p>
      )}
      {flows && !loaded && !loadError && <p role="status">{t("正在加载门户…", "Loading portals…")}</p>}
      {flows && loaded && !editing && <>
        {routeMessage && <p role="alert">{routeMessage}</p>}
        <PortalCatalog {...{english, records, canWrite}} busy={busy || dirty} origin={addresses?.guest_origin}
          review={<PortalReviewDesk {...{english, request, records, site}}/>}
          choose={index => editPortal(index)}
          duplicate={index => editPortal(index, true)}
          remove={index => persist(records.filter((_, i) => i !== index), 0, true)}/>
        {saveError && <p role="alert">{saveError}</p>}
        {notice && <p role="status">{notice}</p>}
        <PortalDeploymentStatus {...{request, english, site}} networkEnabled={!!(records[0]?.enabled || records[0]?.gateway_enabled)}/>
      </>}
      {((editing && loaded) || tab === "access") && (
        <div className={"gateway-workflow" + (flows ? " portal-flows" : "")}>
          {!flows && <aside>
            <section className="panel gateway-next">
              <h2>{t("网关配置包", "Gateway configuration bundle")}</h2>
              <p>
                {t(
                  "仅通用网关或 UniFi API 接入需要。下载后按包内说明安装统一入口、站点服务和网关。",
                  "Only for the generic gateway or UniFi API. Install the ingress, site and gateway using the included instructions.",
                )}
              </p>
              {!canWrite ? (
                <small>{t("仅管理员可导出配置包", "Only administrators can export bundles")}</small>
              ) : !loaded ? (
                <small>{t("正在读取设置…", "Loading settings…")}</small>
              ) : dirty ? (
                <small>{t("请先保存或撤销当前更改。", "Save or discard your changes first.")}</small>
              ) : savedValue?.gateway_enabled ? (
                <button type="button" className="button secondary" onClick={() => open("bundle")}>
                  {t("生成网关配置包", "Prepare gateway bundle")} →
                </button>
              ) : (
                <small>
                  {t(
                    "启用网关接入，选择设备并保存后可生成配置包。",
                    "Enable gateway access, select devices and save to unlock export.",
                  )}
                </small>
              )}
            </section>
            <div className="portal-domain-source">
              <a href="#/general-settings?view=guest-ingress">{t("共享访客入口", "Shared guest origin")} →</a>{" "}
              <strong>{addresses?.guest_origin || t("未设置", "Not set")}</strong>
              <p>
                {t(
                  "默认值用于生成配置包。下方显示节点实际上报的地址。",
                  "The default is for configuration bundles. Actual node reports appear below.",
                )}
              </p>
            </div>
            <PortalGatewayGuide
              request={request}
              english={english}
              selectedSite={site}
              setSelectedSite={setSite}
              enabled={savedValue ? savedValue.enabled || savedValue.gateway_enabled : undefined}
            />
          </aside>}
          <div className={flows ? "portal-editor panel" : "gateway-main"}>
          {flows && <PortalTabs {...{english, section, changeSection, canWrite}}/>}
          {grants && !canWrite && <p role="alert">{t("仅管理员可查看终端授权。", "Only administrators can view grants.")}</p>}
          {grants && canWrite && creating && <p className="scope-note">{t("请先保存门户，再查看终端授权。", "Save this portal to view its device grants.")}</p>}
          {applications && appScope === null && <p role="status" className="scope-note">
            {t("请先保存门户，再为各站点配置企业应用。", "Save this portal before configuring enterprise apps for each site.")}
          </p>}
          {applications && appScope !== null && draft.portal_origin !== savedValue.portal_origin &&
            <p role="status">{t("以下回调地址使用已保存的域名。保存门户后，回调地址会随域名更新。",
              "Callback URLs use the saved hostname. Save the portal to apply your hostname change.")}</p>}
          <form
            className={flows ? "portal-editor-form" : "panel"}
            hidden={(grants || (applications && appScope !== null)) && !dirty && !saveError && !notice}
            noValidate
            onSubmit={async (e) => {
              e.preventDefault();
              if (!canWrite || (!dirty && !assignScope) || busy || pendingCheck) return;
              if (!validation.check(e.currentTarget)) {
                const field = Object.entries(issues()).find(([, error]) => error)?.[0];
                if (field) {
                  const target = methodForField(field, draft);
                  if (target) setMethod(target);
                  const gateway = ["gateway_devices", "gateway_group", "device_group", "preauth_acl", "redirect_acl"].includes(field);
                  if (!gateway) changeSection(["access_until","portal_limit","rate_limit","blocked_domains","registration_domains"].includes(field) ? "security" : (field.startsWith("portal_") || ["redirect_after","source_networks"].includes(field)) ? "general" : "flows");
                  if (gateway && flows) open("access");
                }
                return;
              }
              const next = [...records];
              next[selected] = draft;
              await persist(next, selected);
            }}
          >
              {flows && section === "preview" && <PortalFlowPreview key={selected} {...{request, english, loaded, dirty, scene}} methods={draft} onScene={preview}/>}
            {flows && section === "flows" && loaded && <PortalMethodPicker
              {...{method, setMethod, english, legacyPass, value, draft, byodEnabled, validation}}/>}
            <fieldset className="guest-connection" disabled={!loaded || busy || !canWrite}>
              {flows && <PortalProfileFields key={"profile-" + selected} {...{request, english, selected, value, update, validation, section}}
                origin={addresses?.guest_origin}/>}
              {flows ? <div hidden={section !== "flows"}><PortalFlowFields key={selected}
                {...{english, value, update, draft, validation, directory, endpointGroups, method, legacyPass, byodEnabled, needsReview, guest, domains, dirty}}
                onByod={enabled => {
                  setByodEnabled(enabled);
                  update({byod_minutes: value.byod_minutes || 60});
                }}
                onDomains={v => { setDomains(v); setNotice(""); setSaveError(""); }}
                onOpen={open} onPreview={preview}
              /></div> : <>
              <legend>{t("访客网络接入", "Guest network access")}</legend>
              <p>{t("网关范围和思科设备的接入设置由所有门户共用。", "Gateway scope and Cisco network settings apply to all portals.")}</p>
              <p className="scope-note">{t("访客登记、账号审批和员工自带设备在门户中设置。", "Configure registration, approvals and BYOD in the portal.")}{" "}
                <button className="link-button" type="button" onClick={() => open("flows")}>{t("设置门户接入方式", "Configure portal flows")} →</button>
              </p>
              <section className="guest-gateway">
                <h2>{t("通用访客网关", "Guest gateway")}</h2>
                {toggle("gateway_enabled", t("启用网关接入", "Enable gateway access"))}
                <p>
                  {t(
                    "AP 将访客 SSID 接入访客 VLAN。已登记的网关将访客送到本站点的 HTTPS 登录页，并执行接入授权。",
                    "Connect the guest SSID to the guest VLAN. The registered gateway directs visitors to this site's HTTPS sign-in page and enforces access.",
                  )}
                </p>
                {value.gateway_enabled && (
                  <fieldset className="portal-gateway-selection">
                    <legend>{t("允许接入的网关", "Allowed gateways")}</legend>
                    <div className="portal-gateway-options">
                      <label>
                        <input
                          type="radio"
                          name="gateway-selection"
                          checked={gatewayMode === "devices"}
                          onChange={() => chooseGatewayMode("devices")}
                        />
                        {t("直接选择设备", "Select devices")}
                      </label>
                      <label>
                        <input
                          type="radio"
                          name="gateway-selection"
                          checked={gatewayMode === "group"}
                          onChange={() => chooseGatewayMode("group")}
                        />
                        {t("按设备组选择", "Select a device group")}
                      </label>
                    </div>
                    {gatewayMode === "devices" ? (
                      <>
                        <PortalGatewayDevices
                          {...{ request, english }}
                          selected={value.gateway_devices}
                          field={validation.field("gateway_devices", "portal-gateway-devices-help")}
                          onChange={(names) => set("gateway_devices", names)}
                        />
                        {validation.error("gateway_devices")}
                      </>
                    ) : (
                      <div>
                        <label htmlFor="portal-gateway-group">
                          <span>{t("访客网关设备组", "Guest gateway device group")}</span>
                        </label>
                        <input
                          id="portal-gateway-group"
                          {...validation.field("gateway_group", "portal-gateway-group-help")}
                          list="portal-gateway-groups"
                          value={value.gateway_group}
                          onChange={(e) => set("gateway_group", e.target.value)}
                        />
                        <datalist id="portal-gateway-groups">
                          {gatewayGroups.map((name) => (
                            <option key={name} value={name} />
                          ))}
                        </datalist>
                        <small id="portal-gateway-group-help">
                          {t(
                            "使用在「网络资源」中分配给访客网关的设备组。",
                            "Use the device group assigned to the guest gateway under Network Resources.",
                          )}
                        </small>
                        {validation.error("gateway_group")}
                      </div>
                    )}
                  </fieldset>
                )}
              </section>
              <details className="guest-cwa" open={value.enabled || undefined}>
                <summary>{t("思科集中式网页认证（Cisco CWA）", "Cisco Central Web Authentication (CWA)")}</summary>
                <p>{t(
                  "仅用于支持 CWA 的思科无线控制器或交换机。设备先限制上网，将访客引导到门户。访客完成认证后，Halocta 通知设备重新授权。使用 FortiGate 或 FortiAP 外置门户时无需开启。",
                  "For Cisco controllers or switches that support CWA. The device restricts access and redirects guests to the portal. After sign-in, Halocta asks the device to reauthorize the session. Leave this off for FortiGate or FortiAP external portals.",
                )}</p>
                {toggle(
                  "enabled",
                  t("对指定设备组启用 Cisco CWA", "Enable Cisco CWA for the selected device group"),
                )}
                <p>
                  {t(
                    "接入设备须预先配置两份 ACL。站点需部署访客可访问的 HTTPS Portal。",
                    "Configure both ACLs on the access device and deploy the site's publicly reachable HTTPS portal.",
                  )}
                </p>
                <div className="guest-network-fields">
                  {text("device_group", t("接入设备组", "Access device group"))}
                  {text("preauth_acl", t("认证前访问 ACL（限制访客流量）", "Pre-authentication access ACL"))}
                  {text("redirect_acl", t("重定向 ACL（选择重定向流量）", "URL redirect ACL"))}
                </div>
              </details>
              </>}
              {flows && section === "flows" && (method === "other" || method === "pass") && loaded && canWrite && (
                <PortalCredentialCheck key={selected} scope={appScope} {...{ request, english }} selectedSite={site} methods={{
                  guest_pass: method === "pass" && (draft.guest_pass || draft.sponsored_pass),
                  teams: method === "other" && draft.teams,
                  wecom: method === "other" && draft.wecom,
                  wechat: method === "other" && draft.wechat,
                  wecom_login: method === "other" && draft.wecom_login,
                }}/>
              )}
              {saveError && <p role="alert">{saveError}</p>}
              {notice && (
                <p role="status">
                  {notice}{" "}
                  {!flows && savedValue?.gateway_enabled && (
                    <button type="button" className="link-button" onClick={() => open("bundle")}>
                      {t("继续生成配置包", "Prepare configuration")} →
                    </button>
                  )}
                </p>
              )}
              {canWrite && ((!applications && !grants) || dirty || assignScope) && (
                <div className="business-form-actions">
                  {dirty && (
                    <>
                      <span>{t("有未保存的更改", "Unsaved changes")}</span>
                      <button type="button" className="button secondary" onClick={discard}>
                        {t("撤销更改", "Discard changes")}
                      </button>
                    </>
                  )}
                  <button className="button primary" disabled={!loaded || busy || pendingCheck || (!dirty && !assignScope)}>
                    {busy ? t("保存中…", "Saving…") : t("保存设置", "Save settings")}
                  </button>
                </div>
              )}
            </fieldset>
          </form>
          {grants && canWrite && matchingPortal && <PortalGrants
            key={savedRevision + ":" + savedValue.portal_path} {...{request, english, site, appsDirty}}
            portal={savedValue.portal_path || "default"} onSelect={name => {
              setSite(name);
              replaceRoute(portalEditorHash(savedValue.portal_path, "grants", "pending", name));
            }}
          />}
          {flows && appScope !== null && (applications || appsDirty) && <PortalApplications
            key={appScope || "default"} {...{request, canWrite, english}}
            scope={appScope} portalOrigin={portalOrigin(savedValue.portal_origin)}
            active={applications} initialSite={site} onDirty={setAppsDirty}
            onSelect={name => {
              setSite(name);
              replaceRoute(portalEditorHash(savedValue.portal_path, "apps", "pending", name));
            }}
          />}
          </div>
        </div>
      )}
    </div>
  );
}
