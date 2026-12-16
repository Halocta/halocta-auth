import { useEffect, useRef, useState } from "react";
import { deviceAddressGroups, type DeviceAddress } from "../deviceAddresses";
import { isDHCPIPv4, isHostname } from "../validation";
import { guestOrigin, validPortalPath } from "../systemOrigins";
import { portalOrigin } from "./PortalCatalog";
import { CodeBlock } from "./CodeBlock";
import { useFieldValidation } from "./FormValidation";
import type { PortalAPI } from "./PortalApplications";
import { DeviceAddressGuide, guestDefault, systemAddress, type SystemDomains } from "./ServiceDomains";
import "./portalDevices.css";

type Profile = {
  vendor: string;
  name: string;
  local: string;
  local_en: string;
  path?: string;
  external?: string;
  external_en?: string;
  bridge?: string;
  bridge_en?: string;
  page_pack?: boolean;
};
type Device = DeviceAddress & {
  vendor?: string;
  site?: string;
  radius_secret_set: boolean;
};
type Bridge = {
  fgtauth?: boolean;
  access_points: string[];
  check_only?: boolean;
  post_path?: string;
  session_field?: string;
  username_field?: string;
  password_field?: string;
  return_field?: string;
};
type Row = {
  id: string;
  login_slug?: string;
  login_origin?: string;
  vendor: string;
  device: string;
  nas: string;
  radius: string;
  mode: "local" | "external";
  controller_origin: string;
  bridge?: Bridge;
};
const blank = (): Row => ({
  login_slug: undefined,
  login_origin: undefined,
  id: "",
  vendor: "",
  device: "",
  nas: "",
  radius: "",
  mode: "local",
  controller_origin: "",
});
const idPattern = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const aliases: Record<string, string> = {
  fortigate: "fortinet",
  ubiquiti: "unifi",
  "cisco-wlc": "cisco",
  "aruba-instant": "aruba",
};
function address(device: Device) {
  return device.ip.replace(/\/32$/, "");
}
function inventoryDevices(devices: Device[]): Device[] {
  // As in DeviceByIP, the owner supplies the vendor and site, the selected
  // entry supplies its own protocol, VDOM and secret.
  return deviceAddressGroups(devices).flatMap(({ root, addresses }) => {
    const vendor = root.vendor?.toLowerCase() || "";
    return addresses.map((d) => ({ ...d, site: root.site, vendor: aliases[vendor] || vendor }));
  });
}
function deviceRow(device: Device, vendor = device.vendor || ""): Row {
  const nas = address(device);
  return {
    ...blank(),
    device: device.name,
    nas,
    vendor,
    id: vendor ? vendor + "-" + nas.replace(/\./g, "-") : "",
  };
}
function validHost(value: string) {
  return (
    isDHCPIPv4(value) ||
    (isHostname(value) && !/(^|\.)(?:[0-9]+|0x[^.]*)$/i.test(value) && value.toLowerCase() !== "localhost")
  );
}
function validOrigin(value: string) {
  return value.length <= 160 && value.startsWith("https://") && !value.endsWith("/") && !!guestOrigin(value);
}
function bridgeAddresses(b: Bridge) {
  return b.access_points.map((s) => s.trim()).filter(Boolean);
}
function readBridge(b: Bridge | undefined, profile: Profile, mode: string): Bridge | undefined {
  if (b === undefined) return;
  if (
    !profile.bridge ||
    mode !== "external" ||
    !b ||
    (b.fgtauth !== undefined && typeof b.fgtauth !== "boolean") ||
    !Array.isArray(b.access_points) ||
    b.access_points.length > 256 ||
    !b.access_points.every((s) => typeof s === "string" && s.length <= 24) ||
    typeof (b.check_only ?? false) !== "boolean" ||
    ![b.post_path, b.session_field, b.username_field, b.password_field, b.return_field].every(
      (field) => field === undefined || (typeof field === "string" && field.length <= 160),
    )
  ) {
    throw Error();
  }
  if (b.fgtauth) {
    if (
      b.access_points.length ||
      b.post_path ||
      b.session_field ||
      b.username_field ||
      b.password_field ||
      b.return_field
    )
      throw Error();
    return { fgtauth: true, access_points: [], check_only: !!b.check_only };
  }
  if (b.check_only) return { access_points: b.access_points, check_only: true };
  return {
    access_points: b.access_points,
    post_path: b.post_path,
    session_field: b.session_field,
    username_field: b.username_field,
    password_field: b.password_field,
    return_field: b.return_field,
  };
}
function exportRow(row: Row, origin: string) {
  if (row.mode === "local") return { ...row, login_slug: undefined, login_origin: undefined, controller_origin: "", bridge: undefined };
  const dedicated = portalOrigin(row.login_origin || "");
  row = { ...row, login_origin: dedicated && dedicated !== guestOrigin(origin) ? dedicated : undefined };
  if (!row.bridge) return row;
  const b = row.bridge;
  const access_points = bridgeAddresses(b);
  return b.check_only
    ? { ...row, controller_origin: "", bridge: { access_points, check_only: true, fgtauth: b.fgtauth } }
    : { ...row, bridge: { ...b, access_points } };
}
function readPlan(text: string, profiles: Profile[]): { origin: string; devices: Row[] } {
  const data = JSON.parse(text);
  if (
    typeof data?.origin !== "string" ||
    !Array.isArray(data.devices) ||
    !data.devices.length ||
    data.devices.length > 64
  )
    throw Error();
  const devices = data.devices.map((row: Row, i: number) => {
    const p = profiles.find((p) => p.vendor === row?.vendor);
    if (
      !p ||
      !(row.mode === "local" || (p.path && row.mode === "external")) ||
      ![row.id, row.login_slug ?? "", row.login_origin ?? "", row.device, row.nas, row.radius ?? "", row.controller_origin ?? ""].every(
        (s) => typeof s === "string" && s.length <= 256,
      ) ||
      (row.mode === "local" && !idPattern.test(row.id))
    )
      throw Error();
    return {
      id: row.id,
      login_origin: row.mode === "external" ? row.login_origin : undefined,
      login_slug: row.mode === "external" ? row.login_slug || (i ? "guest-" + (i + 1) : "guest") : undefined,
      device: row.device,
      nas: row.nas,
      radius: row.radius ?? "",
      mode: row.mode,
      vendor: p.vendor,
      controller_origin: row.mode === "external" ? row.controller_origin || "" : "",
      bridge: readBridge(row.bridge, p, row.mode),
    };
  });
  return { origin: data.origin, devices };
}

type Props = {
  request: PortalAPI;
  canWrite: boolean;
  english: boolean;
  active: boolean;
  domains?: SystemDomains;
  portals: {portal_origin: string; portal_name: string}[];
  site: string;
};
export function PortalDevices({ request, canWrite, english, active, domains, portals, site }: Props) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [rows, setRows] = useState<Row[]>([blank()]);
  const [draftOrigin, setOrigin] = useState<string>();
  const savedOrigin = guestDefault(domains);
  const origin = draftOrigin ?? savedOrigin;
  const [failure, setFailure] = useState("");
  const [attempt, retry] = useState(0);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const requestedDevice = active ? new URLSearchParams(window.location.hash.split("?")[1]).get("device") : null;
  const appliedDevice = useRef<string | null>(null);
  useEffect(() => {
    let active = true;
    setFailure("");
    Promise.all([
      request.get<{ profiles: Profile[] }>("/v1/portal/device-profiles"),
      request.get<{ devices: Device[] }>("/v1/devices"),
    ])
      .then(([catalog, inventory]) => {
        if (active) {
          setProfiles(catalog.profiles);
          setDevices(inventoryDevices(inventory.devices || []));
        }
      })
      .catch((e) => {
        if (active) setFailure(String(e.message || e));
      });
    return () => {
      active = false;
    };
  }, [request, attempt]);
  // A device link chooses only a saved RADIUS source. The inventory supplies
  // its address, site and vendor, including the address of a selected VDOM.
  useEffect(() => {
    if (!active || !profiles.length || requestedDevice === appliedDevice.current) return;
    appliedDevice.current = requestedDevice;
    if (!requestedDevice) return;
    const device = devices.find(d => d.name === requestedDevice);
    const entry = device ? deviceRow(device) : { ...blank(), device: requestedDevice };
    setRows(current => {
      if (current.some(row => row.device === requestedDevice)) return current;
      if (current.length === 1 && !current[0].device) return [entry];
      return [entry, ...current];
    });
  }, [active, requestedDevice, devices, profiles]);
  const originOK = validOrigin(origin) && !systemAddress(origin, domains);
  const deviceIssue = (d: Device) => {
    if (!isDHCPIPv4(address(d))) return t("需要独立 IPv4 地址", "Single IPv4 address required");
    if (d.vendor && !profiles.some((p) => p.vendor === d.vendor))
      return t("暂不支持该型号", "Unsupported model");
    if (d.auth_protocols && !d.auth_protocols.includes("radius"))
      return t("未启用 RADIUS", "RADIUS disabled");
    if (!d.radius_secret_set) return t("未设置 RADIUS 密钥", "RADIUS key missing");
    return "";
  };
  const selected = (r: Row) =>
    devices.find(
      (d) =>
        d.name === r.device &&
        address(d) === r.nas &&
        (!d.vendor || d.vendor === r.vendor) &&
        !deviceIssue(d),
    );
  const eligible = devices.some((d) => !deviceIssue(d));
  const firstExternal = rows.findIndex((r) => r.mode === "external" && !!selected(r));
  const external = firstExternal >= 0;
  const uniqueID = (r: Row, i: number) =>
    idPattern.test(r.id) &&
    !rows.some(
      (other, j) =>
        j !== i && other.id === r.id && (r.mode === "external" || (other.mode === "local" && j < i)),
    );
  const publicOrigin = (r: Row) => r.login_origin ? portalOrigin(r.login_origin) : guestOrigin(origin);
  const allOrigins = new Set([guestOrigin(origin), ...rows.filter(r => r.mode === "external").map(publicOrigin)].filter(Boolean));
  const uniquePath = (r: Row, i: number) =>
    validPortalPath(r.login_slug || "") &&
    !rows.some((other, j) => j !== i && other.mode === "external" && other.login_slug === r.login_slug && publicOrigin(other) === publicOrigin(r));
  const hostError = t(
    "填写 HTTPS 域名或 IP，可带端口，不含路径或斜杠。",
    "Enter an HTTPS hostname or IP with optional port, without a path or slash.",
  );
  const validation = useFieldValidation(() => {
    const issues: Record<string, string> = {};
    if (external && !validOrigin(origin)) issues.origin = hostError;
    else if (external && systemAddress(origin, domains))
      issues.origin = t("访客入口不能使用管理台或员工登录地址。", "Use a separate HTTPS origin for guests.");
    rows.forEach((r, i) => {
      const d = selected(r);
      if (!d) {
        issues["device" + i] = t(
          "选择已设置共享密钥并启用 RADIUS 的独立 IPv4 地址。",
          "Select a single IPv4 RADIUS source with a shared secret.",
        );
        return;
      }
      if (!r.vendor) {
        issues["vendor" + i] = t("请选择设备型号。", "Select the appliance model.");
        return;
      }
      if (r.radius && !validHost(r.radius))
        issues["radius" + i] = t(
          "填写节点 IPv4 地址或域名，也可留空。",
          "Enter a node IPv4 address or hostname, or leave this blank.",
        );
      if (!uniqueID(r, i)) {
        if (r.mode === "local")
          issues["device" + i] = t(
            "设备或方案标识重复，请移除重复项或重新选择设备。",
            "Duplicate device or plan ID. Remove the duplicate or reselect the device.",
          );
        else
          issues["id" + i] = t(
            "标识需唯一，1 至 63 位小写字母、数字、短横线或下划线，首位为字母或数字。",
            "Use a unique ID of up to 63 lowercase letters, numbers, dashes or underscores. Start with a letter or number.",
          );
      }
      if (r.mode === "external") {
        if (r.login_origin && (!publicOrigin(r) || systemAddress(publicOrigin(r), domains))) {
          issues["loginOrigin" + i] = t(
            "请填写独立访客域名，可带端口。不要使用 IP、管理台或员工登录地址。",
            "Use a guest domain with an optional port. IPs, console and employee login origins are reserved.",
          );
        }
        if (!uniquePath(r, i)) issues["slug" + i] = t(
          "同一域名下路径须唯一，不能使用系统保留名或恰好 32 位。用 1 至 63 位小写字母、数字、短横线或下划线，以字母或数字开头。",
          "Use a unique, non-reserved path of 1–63 characters, except 32. Start with a lowercase letter or number. Dashes and underscores are also allowed.",
        );
        if (r.bridge?.fgtauth && r.bridge.check_only) return;
        if (r.bridge && !r.bridge.fgtauth) {
          const b = r.bridge;
          const endpoints = bridgeAddresses(b);
          if (
            !endpoints.length ||
            endpoints.length > 256 ||
            new Set(endpoints).size !== endpoints.length ||
            endpoints.some((raw) => {
              const [ip, port, extra] = raw.split(":");
              return (
                extra !== undefined ||
                !isDHCPIPv4(ip) ||
                !/^[1-9]\d{0,4}$/.test(port) ||
                Number(port) > 65535 ||
                systemAddress("https://" + raw, domains) ||
                allOrigins.has(guestOrigin("https://" + raw))
              );
            })
          ) {
            issues["aps" + i] = t(
              "每行填写一组有效的 IPv4 地址和端口，最多 256 组，不能重复。",
              "Enter up to 256 unique IPv4:port pairs, one per line.",
            );
          }
          if (b.check_only) return;
          const path = b.post_path || "";
          const inPath = path.endsWith("/{session}");
          const pathBase = inPath ? path.slice(0, -10) : path;
          if (
            !path ||
            (!(inPath && !pathBase) &&
              !(!inPath && path === "/") &&
              !/^(\/[A-Za-z0-9_-][A-Za-z0-9._~-]{0,63})+$/.test(pathBase))
          ) {
            issues["post_path" + i] = t(
              "填写设备规定的回传路径，可用 /{session} 结尾。",
              "Enter the device path, optionally ending in /{session}.",
            );
          }
          if (inPath === !!b.session_field)
            issues["session_field" + i] = t(
              "请使用会话字段或路径末尾的 /{session}，两者选一。",
              "Use either a session field or a trailing /{session}.",
            );
          const keys = new Set<string>();
          for (const [field, name] of Object.entries({
            username_field: b.username_field || "username",
            password_field: b.password_field || "password",
            session_field: b.session_field,
            return_field: b.return_field,
          })) {
            if (!name) continue;
            if (!/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(name) || keys.has(name.toLowerCase()))
              issues[field + i] = t("字段名无效或重复。", "Invalid or duplicate field name.");
            keys.add(name.toLowerCase());
          }
        }
        if (!validOrigin(r.controller_origin)) issues["controller" + i] = hostError;
        else if (
          systemAddress(r.controller_origin, domains) ||
          allOrigins.has(guestOrigin(r.controller_origin))
        )
          issues["controller" + i] = t(
            "请填写设备的认证地址，与访客入口、员工登录和管理台分开。",
            "Use the device's login origin, separate from the guest portal and admin console.",
          );
      }
    });
    return issues;
  });
  function clear() {
    setError("");
    setNotice("");
  }
  function update(index: number, patch: Partial<Row>) {
    if (patch.mode === "external" && rows[index].login_slug == null) {
      const used = new Set(rows.map(row => row.login_slug));
      let slug = "guest";
      for (let n = 2; used.has(slug); n++) slug = "guest-" + n;
      patch.login_slug = slug;
    }
    setRows(rows.map((row, i) => (i === index ? { ...row, ...patch } : row)));
    clear();
  }
  if (failure)
    return (
      <p role="alert">
        {failure}{" "}
        <button className="button secondary" onClick={() => retry(attempt + 1)}>
          {t("重试", "Retry")}
        </button>
      </p>
    );
  if (!profiles.length) return <p role="status">{t("正在加载设备…", "Loading devices…")}</p>;
  return (
    <form
      className="portal-device-form"
      noValidate
      onSubmit={async (e) => {
        e.preventDefault();
        if (!canWrite || !eligible || busy || !validation.check(e.currentTarget)) return;
        clear();
        setBusy(true);
        try {
          // Keep an unfinished external form in memory when trying the built-in page.
          const zip = await request.downloadPlan({
            origin: external ? origin : "",
            devices: rows.map(row => exportRow(row, origin)),
          });
          const link = document.createElement("a");
          link.href = URL.createObjectURL(zip);
          link.download = "halocta-devices.zip";
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href), 30000);
          setNotice(
            t(
              "已下载配置包。按 README.txt 部署后生效，请在真实网络验证放行和拒绝。",
              "Exported. Follow README.txt and verify both allow and deny with a real client.",
            ),
          );
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
        } finally {
          setBusy(false);
        }
      }}
    >
      <div className="device-plan-heading">
        <div>
          <h2>{t("设备登录页与跳转地址", "Device sign-in pages and redirect URLs")}</h2>
          <p>
            {canWrite
              ? t(
                  "沿用网络设备中已保存的 RADIUS 地址和密钥。需要核对登录页跳转或导出设备配置包时使用此工具。下载不会修改在线设备。",
                  "Use existing RADIUS sources and secrets to check redirects or export a device bundle. Downloads leave running devices unchanged.",
                )
              : t(
                  "可查看设备接入指引。下载配置包需要管理员权限。",
                  "View device setup steps. Downloading a bundle requires administrator access.",
                )}
          </p>
        </div>
        <label className="button secondary portal-import">
          {t("导入方案", "Import plan")}
          <input
            disabled={busy}
            type="file"
            accept=".json"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (!file) return;
              clear();
              setBusy(true);
              try {
                if (file.size > 128 * 1024) throw Error();
                const plan = readPlan(await file.text(), profiles);
                setOrigin(plan.origin);
                setRows(plan.devices);
                validation.reset();
                setNotice(
                  t(
                    "已导入，请按当前台账核对设备和地址。",
                    "Imported. Review device and login addresses before exporting.",
                  ),
                );
              } catch {
                setError(
                  t("请使用配置包内的 device-plan.json。", "Choose device-plan.json from a device bundle."),
                );
              } finally {
                setBusy(false);
              }
            }}
          />
        </label>
      </div>
      {active && (
        <DeviceAddressGuide
          {...{ request, domains, english, external }}
          site={selected(rows[external ? firstExternal : 0])?.site || site}
          useOrigin={(value) => {
            setOrigin(value);
            clear();
          }}
        />
      )}
      <datalist id="portal-dedicated-origins">
        {portals.filter(v => portalOrigin(v.portal_origin)).map(v =>
          <option key={v.portal_origin} value={v.portal_origin}>{v.portal_name}</option>)}
      </datalist>
      <fieldset disabled={busy}>
        {rows.map((r, i) => {
          const current = selected(r);
          const unavailable = !current && r.device ? devices.find(d => d.name === r.device) : undefined;
          const p = profiles.find((p) => p.vendor === r.vendor);
          const isExternal = r.mode === "external";
          const bridge = isExternal ? r.bridge : undefined;
          const editBridge = (patch: Partial<Bridge>) => update(i, { bridge: { ...bridge!, ...patch } });
          const loginOrigin = publicOrigin(r);
          const url = originOK && loginOrigin && !systemAddress(loginOrigin, domains) && uniqueID(r, i) && uniquePath(r, i)
            ? loginOrigin + "/portal/" + r.login_slug + "/login" : "";
          const help = bridge
            ? english
              ? p?.bridge_en
              : p?.bridge
            : isExternal
              ? english
                ? p?.external_en
                : p?.external
              : english
                ? p?.local_en
                : p?.local;
          const controllerOK =
            validOrigin(r.controller_origin) &&
            !systemAddress(r.controller_origin, domains) &&
            !allOrigins.has(guestOrigin(r.controller_origin));
          return (
            <article className="panel device-binding" key={i}>
              {rows.length > 1 && (
                <header>
                  <h3>
                    {t("设备 ", "Device ")}
                    {i + 1}
                  </h3>
                  <button
                    type="button"
                    className="link-button"
                    onClick={() => {
                      setRows(rows.filter((_, j) => j !== i));
                      clear();
                      validation.reset();
                    }}
                  >
                    {t("从方案移除", "Remove from plan")}
                  </button>
                </header>
              )}
              <div className="device-plan-grid">
                <section>
                  <label>
                    {t("设备与认证源 IP", "Device and RADIUS source")}
                    <select
                      disabled={!devices.length}
                      {...validation.field("device" + i)}
                      value={current?.name || ""}
                      onChange={(e) => {
                        const d = devices.find((d) => d.name === e.target.value);
                        update(i, d ? deviceRow(d) : blank());
                      }}
                    >
                      <option value="">
                        {eligible
                          ? t("选择设备地址", "Select a device address")
                          : t("暂无可用设备", "No eligible devices")}
                      </option>
                      {devices.map((d) => {
                        const reason = deviceIssue(d);
                        return (
                          <option key={d.name} disabled={!!reason} value={d.name}>
                            {[d.site, d.parent_device || d.name, d.vdom, address(d), reason]
                              .filter(Boolean)
                              .join(" · ")}
                          </option>
                        );
                      })}
                    </select>
                    {validation.error("device" + i)}
                  </label>
                  {r.device && !current && (
                    <p role="alert">
                      {[r.device, r.nas, (unavailable && deviceIssue(unavailable)) ||
                        t("设备信息已变更，请重新选择。", "Inventory no longer matches. Select the device again.")]
                        .filter(Boolean).join(" · ")}
                    </p>
                  )}
                  {!current && eligible && (
                    <small>
                      {t(
                        "多地址设备请选择实际发送认证请求的地址。",
                        "Choose the address that sends RADIUS requests.",
                      )}{" "}
                      <a href="#/devices?view=manage">{t("登记或编辑设备", "Register or edit a device")} →</a>
                    </small>
                  )}
                  {!eligible && i === 0 && (
                    <>
                      <small>
                        {t(
                          "请在网络设备中登记独立 IPv4 地址，启用 RADIUS 并配置共享密钥。",
                          "Register a single IPv4 address with RADIUS and a shared secret in Network Devices.",
                        )}
                      </small>
                      <div className="device-setup-actions">
                        <a className="button primary" href="#/devices?view=manage">
                          {canWrite
                            ? t("登记或编辑设备", "Register or edit a device")
                            : t("查看网络设备", "View network devices")}{" "}
                          →
                        </a>
                        <button className="button secondary" type="button" onClick={() => retry(attempt + 1)}>
                          {t("刷新台账", "Refresh inventory")}
                        </button>
                      </div>
                    </>
                  )}
                  {current && !current.vendor && (
                    <label>
                      {t("台账未指定厂商，请选择设备型号", "Vendor missing in inventory. Choose a model")}
                      <select
                        {...validation.field("vendor" + i)}
                        value={r.vendor}
                        onChange={(e) => update(i, deviceRow(current, e.target.value))}
                      >
                        <option value="">{t("选择型号", "Select a model")}</option>
                        {profiles.map((profile) => (
                          <option key={profile.vendor} value={profile.vendor}>
                            {profile.name}
                          </option>
                        ))}
                      </select>
                      {validation.error("vendor" + i)}
                    </label>
                  )}
                  {current && p && (
                    <>
                      <dl className="device-source">
                        <div>
                          <dt>{t("所属站点", "Site")}</dt>
                          <dd>{current.site || t("未分配", "Unassigned")}</dd>
                        </div>
                        {current.vdom && (
                          <div>
                            <dt>VDOM / VRF</dt>
                            <dd>{current.vdom}</dd>
                          </div>
                        )}
                        <div>
                          <dt>{t("认证源 IP", "Source IP")}</dt>
                          <dd>{r.nas}</dd>
                        </div>
                        <div>
                          <dt>{t("共享密钥", "Shared key")}</dt>
                          <dd>{t("已登记", "On file")}</dd>
                        </div>
                      </dl>
                      {p.path ? (
                        <fieldset className="device-modes">
                          <legend>{t("访客登录页面", "Guest sign-in page")}</legend>
                          <label>
                            <input
                              type="radio"
                              name={"mode" + i}
                              checked={!isExternal}
                              onChange={() =>
                                update(i, {
                                  mode: "local",
                                  id: uniqueID(r, i) ? r.id : deviceRow(current, r.vendor).id,
                                })
                              }
                            />
                            {t("设备内置页", "Built-in page")}
                          </label>
                          <label>
                            <input
                              type="radio"
                              name={"mode" + i}
                              checked={isExternal && !bridge}
                              onChange={() =>
                                update(i, {
                                  mode: "external",
                                  bridge: undefined,
                                  controller_origin: r.bridge ? "" : r.controller_origin,
                                })
                              }
                            />
                            {t("Halocta 外置页", "Halocta external page")}
                          </label>
                          {p.bridge && (
                            <label>
                              <input
                                type="radio"
                                name={"mode" + i}
                                checked={!!bridge}
                                onChange={() =>
                                  update(i, {
                                    mode: "external",
                                    controller_origin: "",
                                    bridge: { fgtauth: true, access_points: [], check_only: true },
                                  })
                                }
                              />
                              {t("FortiAP 桥接", "FortiAP bridge")}
                            </label>
                          )}
                        </fieldset>
                      ) : (
                        <p className="device-local-only">
                          {t("本接入方式使用设备内置页。", "This integration uses the built-in page.")}
                        </p>
                      )}
                      {isExternal && (
                        <>
                          {i === firstExternal ? (
                            <label>
                              {t("统一访客入口", "Shared guest origin")}
                              <input
                                {...validation.field("origin")}
                                value={origin}
                                placeholder="https://guest.example.org"
                                maxLength={160}
                                onChange={(e) => {
                                  setOrigin(e.target.value.trim());
                                  clear();
                                }}
                              />
                              {validation.error("origin")}
                              {origin === savedOrigin && !!origin && (
                                <small>
                                  {t(
                                    "已带入系统默认地址，可仅在本方案中修改。",
                                    "Using the system default. Edits apply only to this plan.",
                                  )}
                                </small>
                              )}
                              <small>
                                {t(
                                  "只有一个域名时填这里。将 DNS 指向入口服务，并允许访客在登录前访问。",
                                  "For a single domain, enter it here. Deploy portal-ingress with a trusted certificate and allow access before sign-in.",
                                )}
                              </small>
                            </label>
                          ) : (
                            <small>
                              {t("共用访客入口", "Shared guest origin")} ·{" "}
                              {origin || t("请在首台外置页设备填写", "Enter on the first external page")}
                            </small>
                          )}
                          {i === firstExternal && savedOrigin && savedOrigin !== origin && (
                            <button
                              className="link-button"
                              type="button"
                              onClick={() => {
                                setOrigin(undefined);
                                clear();
                              }}
                            >
                              {t("恢复系统默认入口", "Use system default")}
                            </button>
                          )}
                          <label>
                            {t("外置页独立域名（可选）", "External page domain (optional)")}
                            <input
                              {...validation.field("loginOrigin" + i)}
                              value={r.login_origin ?? ""}
                              maxLength={160}
                              list="portal-dedicated-origins"
                              placeholder={t("默认使用统一访客入口", "Use shared guest origin")}
                              onChange={(e) => update(i, { login_origin: e.target.value.trim() })}
                            />
                            {validation.error("loginOrigin" + i)}
                            <small>{t(
                              "可选用已有门户域名或填写新域名。仅复用地址，外置页仍由设备认证。请核对 DNS、端口和证书。",
                              "Choose a portal domain or type a new one. The appliance still authenticates users. Check DNS, port and certificate.",
                            )}</small>
                          </label>
                          <label>
                            {t("公开路径", "Public path")}
                            <input
                              {...validation.field("slug" + i)}
                              value={r.login_slug ?? ""}
                              maxLength={63}
                              placeholder="guest"
                              onChange={(e) => update(i, { login_slug: e.target.value.trim() })}
                            />
                            {validation.error("slug" + i)}
                          </label>
                          {bridge && (
                            <>
                              <label>
                                {t("回传格式", "Submission format")}
                                <select
                                  value={bridge.fgtauth ? "fgtauth" : "path"}
                                  onChange={(e) =>
                                    update(i, {
                                      controller_origin: "",
                                      bridge: {
                                        fgtauth: e.target.value === "fgtauth",
                                        access_points: [],
                                        check_only: true,
                                      },
                                    })
                                  }
                                >
                                  <option value="fgtauth">
                                    {t("标准回传（magic + post）", "Standard (magic + post)")}
                                  </option>
                                  <option value="path">
                                    {t("路径会话（ap_ip + ap_port）", "Path session (ap_ip + ap_port)")}
                                  </option>
                                </select>
                              </label>
                              {!bridge.fgtauth && (
                                <label>
                                  {t("允许的跳转参数（ap_ip:ap_port）", "Allowed redirects (ap_ip:ap_port)")}
                                  <textarea
                                    {...validation.field("aps" + i)}
                                    rows={2}
                                    maxLength={6400}
                                    placeholder="192.0.2.4:2066"
                                    value={bridge.access_points.join("\n")}
                                    onChange={(e) =>
                                      editBridge({ access_points: e.target.value.split("\n") })
                                    }
                                  />
                                  {validation.error("aps" + i)}
                                  <small>
                                    {t(
                                      "每行一组。这里只核对跳转参数，设备登录地址需单独填写。",
                                      "One per line. Login uses the separately configured HTTPS origin.",
                                    )}
                                  </small>
                                </label>
                              )}
                              <label>
                                {t("桥接用途", "Bridge operation")}
                                <select
                                  value={bridge.check_only ? "check" : "login"}
                                  onChange={(e) => editBridge({ check_only: e.target.value === "check" })}
                                >
                                  <option value="check">{t("仅检查跳转", "Check redirect only")}</option>
                                  <option value="login">{t("提交设备认证", "Sign in on the device")}</option>
                                </select>
                                {bridge.fgtauth && (
                                  <small>
                                    {t(
                                      "若检查页仍显示 HTTP，请核对 SSID 的 auth-cert 和 auth-portal-addr。确认回传为 HTTPS 且证书可信后，再选「提交设备认证」。",
                                      "If the check still shows HTTP, verify auth-cert and auth-portal-addr on the SSID. Switch to device sign-in once the POST uses HTTPS with a trusted certificate.",
                                    )}
                                  </small>
                                )}
                              </label>
                            </>
                          )}
                          {!bridge?.check_only && (
                            <label>
                              {bridge ? t("FortiAP HTTPS 回传地址", "FortiAP HTTPS return origin")
                                : p.vendor === "fortinet" ? t("网关 HTTPS 回传地址", "Gateway HTTPS form target")
                                : t("控制器 HTTPS 回传地址", "Controller HTTPS form target")}
                              <input
                                {...validation.field("controller" + i)}
                                value={r.controller_origin}
                                maxLength={160}
                                placeholder={
                                  bridge
                                    ? "https://login.example.org:2067"
                                    : p.vendor === "fortinet"
                                      ? "https://login.example.org:1003"
                                      : "https://login.example.org"
                                }
                                onChange={(e) => update(i, { controller_origin: e.target.value.trim() })}
                              />
                              {validation.error("controller" + i)}
                              <small>
                                {bridge && !bridge.fgtauth
                                  ? t(
                                      "请核实设备的认证域名与证书，勿填写终端地址。",
                                      "Verify the device login name and certificate. Do not use a client IP.",
                                    )
                                  : t(
                                      "登记实际认证地址，须与设备跳转一致。只填协议、主机和端口，系统添加 ",
                                      "Register the authentication origin supplied by the device. The form path is ",
                                    )}
                                {(!bridge || bridge.fgtauth) && p.path}
                              </small>
                            </label>
                          )}
                          {bridge && !bridge.fgtauth && !bridge.check_only && (
                            <div className="bridge-fields">
                              {(
                                [
                                  ["post_path", t("表单回传路径", "POST path"), "/…"],
                                  [
                                    "session_field",
                                    t("会话字段", "Session field"),
                                    t("使用 /{session} 时留空", "Leave blank for /{session}"),
                                  ],
                                  ["username_field", t("账号字段", "Username field"), "username"],
                                  ["password_field", t("密码字段", "Password field"), "password"],
                                  [
                                    "return_field",
                                    t("返回地址字段（可选）", "Return URL field (optional)"),
                                    "",
                                  ],
                                ] as const
                              ).map(([key, label, placeholder]) => (
                                <label key={key}>
                                  {label}
                                  <input
                                    {...validation.field(key + i)}
                                    maxLength={key === "post_path" ? 160 : 40}
                                    placeholder={placeholder}
                                    value={bridge[key] || ""}
                                    autoComplete="off"
                                    onChange={(e) => editBridge({ [key]: e.target.value.trim() })}
                                  />
                                  {validation.error(key + i)}
                                </label>
                              ))}
                              <small>
                                {t(
                                  "按设备固件要求填写字段名。会话标识可放入指定字段或追加在路径末尾。返回地址固定为访客入口的网络检查页。",
                                  "Use the firmware field names. The session goes into a field or the final path segment. A configured return field points to the guest network check page.",
                                )}
                              </small>
                            </div>
                          )}
                          <details className="device-option">
                            <summary>{t("兼容旧版地址", "Legacy URL settings")}</summary>
                            <label>
                              {t("设备标识（旧版路径使用）", "Device ID for legacy links")}
                              <input
                                {...validation.field("id" + i)}
                                value={r.id}
                                maxLength={63}
                                placeholder="guest-east"
                                onChange={(e) => update(i, { id: e.target.value.trim() })}
                              />
                              {validation.error("id" + i)}
                            </label>
                          </details>
                        </>
                      )}
                      <details className="device-option" key={r.device}>
                        <summary>
                          {t("交接备注（可选）", "Handover note (optional)")}
                          {r.radius && " · " + r.radius}
                        </summary>
                        <label>
                          {t("RADIUS 节点地址备注", "RADIUS node address note")}
                          <input
                            {...validation.field("radius" + i)}
                            value={r.radius}
                            placeholder={t("可留空", "Optional")}
                            maxLength={253}
                            onChange={(e) => update(i, { radius: e.target.value.trim() })}
                          />
                          {validation.error("radius" + i)}
                          <small>
                            {t(
                              "仅写入 README.txt 和 device-plan.json，供实施人员核对。实际认证节点由设备上的 RADIUS 配置决定。",
                              "Only recorded in README.txt and device-plan.json. The appliance's RADIUS settings determine the actual server.",
                            )}
                          </small>
                        </label>
                      </details>
                    </>
                  )}
                </section>
                {current && p ? (
                  <aside className="device-instructions">
                    <h4>
                      {bridge ? "FortiAP" : p.name} · {t("设备端设置", "On the appliance")}
                    </h4>
                    <p>{help}</p>
                    {isExternal ? (
                      <>
                        {url ? (
                          <CodeBlock
                            english={english}
                            title={t("设备跳转地址", "Redirect URL")}
                            command={url}
                            ariaLabel={t("复制设备跳转地址", "Copy redirect URL")}
                          />
                        ) : (
                          <p>
                            {t(
                              "核对统一访客入口和跳转路径后生成跳转地址。",
                              "Check the shared guest origin and path to get the redirect URL.",
                            )}
                          </p>
                        )}
                        {url && !bridge?.check_only && r.vendor === "fortinet" && (
                          <CodeBlock
                            english={english}
                            title={t("认证后返回地址", "After sign-in")}
                            command={loginOrigin + "/portal/network/return"}
                            ariaLabel={t("复制认证后返回地址", "Copy return URL")}
                          />
                        )}
                        {bridge?.check_only && (
                          <p>
                            {t(
                              "只检查跳转参数，不显示账号表单。",
                              "Checks redirect parameters without showing a login form.",
                            )}
                          </p>
                        )}
                        {controllerOK &&
                          !bridge?.check_only &&
                          (!bridge || bridge.fgtauth || bridge.post_path) && (
                            <p>
                              {t("表单直接提交到", "Browser posts directly to")}{" "}
                              <code>
                                {r.controller_origin}
                                {bridge && !bridge.fgtauth ? bridge.post_path : p.path}
                              </code>
                            </p>
                          )}
                        <small>
                          {t(
                            "部署配置包后回传地址才生效。请连接访客 Wi-Fi 触发跳转，直接打开会缺少设备参数。",
                            "Branding is captured on export. Start the login from the appliance, not a direct visit.",
                          )}
                        </small>
                      </>
                    ) : (
                      <p className="device-mode-note">
                        {t("无需填写外置 Portal URL。", "No external Portal URL required.")}
                        {p.page_pack &&
                          t(
                            "导出包包含六个页面组成的 halocta.zip。",
                            "The bundle includes six pages in halocta.zip.",
                          )}
                      </p>
                    )}
                    <small>
                      {t(
                        "首次接入时请在设备上核对 Halocta RADIUS 节点地址和共享密钥。默认认证 UDP 1812，计费 UDP 1813。放行和结果页由设备处理。",
                        "For first-time setup, check the Halocta RADIUS address and shared key on the appliance. Defaults are UDP 1812 for authentication and 1813 for accounting. The appliance handles access and the result page.",
                      )}
                    </small>
                    <p className="device-approval-help">
                      {t(
                        "设备表单使用站点账号和密码。访客免密申请、预发限时账号和微信扫码需通过通用网关或 Cisco CWA 接入。",
                        "Appliance forms use site credentials. For passwordless requests, timed guest accounts or WeChat QR sign-in, use the guest gateway or Cisco CWA.",
                      )}{" "}
                      <a href={"#/portal" + (current.site ? "?" + new URLSearchParams({ site: current.site }) : "")}>
                        {t("配置访客自助申请", "Set up guest requests")} →
                      </a>
                    </p>
                    {r.vendor === "unifi" && (
                      <details className="device-approval">
                        <summary>
                          {t("使用 UniFi 外置登录与审批", "UniFi external sign-in and approvals")}
                        </summary>
                        <p>
                          {t(
                            "在通用网关中选择并保存 UniFi 设备，下载站点配置和网关密钥。部署包内的 unifi.py 通过 Network API 核对终端并放行，服务器须能看到访客真实 IP。",
                            "Select the UniFi device as a guest gateway. Download the site configuration and gateway key. The unifi.py adapter needs the Network API and the actual guest IP.",
                          )}
                        </p>
                        <p>
                          {t(
                            "将 External Portal Server 指向适配器的 HTTPS 地址，默认站点的路径为 /guest/s/default/。密钥只放在适配器主机上。UniFi 按整分钟向下取整，预发账号和策略请至少预留 2 分钟。",
                            "Point External Portal Server to the adapter's HTTPS address. The default path is /guest/s/default/. Keep API keys on that host. UniFi rounds down to whole minutes. Allow at least two minutes on guest accounts and policies.",
                          )}
                        </p>
                        <a href="#/portal?tab=access">
                          {t("配置通用网关", "Configure guest gateway")} →
                        </a>
                      </details>
                    )}
                    <p>
                      <a href="#/policy?source=local">{t("检查访客规则", "Check guest rules")}</a> ·{" "}
                      <a href={"#/logs?" + new URLSearchParams({ source: "local", nas_ip: r.nas })}>
                        {t("查看此地址的认证日志", "View logs for this address")}
                      </a>
                    </p>
                  </aside>
                ) : (
                  <aside className="device-instructions">
                    <h4>{t("在设备上配置登录", "Configure sign-in on the appliance")}</h4>
                    <p>
                      {t(
                        "设备将访客账号交给 Halocta 验证，再根据认证结果放行。选择设备后可查看具体步骤和可用页面。",
                        "The appliance asks Halocta to verify each guest account, then grants access based on the result. Select a device for setup steps and page options.",
                      )}
                    </p>
                    <small>{profiles.map((p) => p.name).join(" · ")}</small>
                  </aside>
                )}
              </div>
            </article>
          );
        })}
      </fieldset>
      <div className="device-plan-actions">
        <button
          type="button"
          className="button secondary"
          disabled={busy || rows.length >= 64 || rows.some((r) => !selected(r) || !r.vendor)}
          onClick={() => {
            setRows([...rows, blank()]);
            clear();
          }}
        >
          {t("添加设备", "Add device")}
        </button>
        {canWrite && (
          <button
            type="submit"
            className={eligible ? "button primary" : "button secondary"}
            disabled={busy || !eligible}
          >
            {t("下载设备配置包", "Download device bundle")}
          </button>
        )}
      </div>
      <p className="device-plan-bottom">
        {t(
          "使用包内的 device-plan.json 可再次编辑方案。",
          "Use the enclosed device-plan.json to reopen this plan.",
        )}{" "}
        <a href="#/portal">
          {t("配置企业微信、Teams 和审批", "Configure WeCom, Teams and approvals")} →
        </a>
      </p>
      {error && <p role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
    </form>
  );
}
