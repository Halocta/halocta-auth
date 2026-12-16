import { defaultPortalSite } from "./portalSite";
import { useEffect, useState } from "react";
import { getLang, t } from "../consoleI18n";
import { deviceAddressGroups, type DeviceAddress } from "../deviceAddresses";
import { useFieldValidation } from "./FormValidation";
import { dhcpSubnet, httpsURL, isDHCPIPv4, ipv4Value } from "../validation";
import { guestDefault, systemAddress, type SystemDomains } from "./ServiceDomains";
import type { DHCPNode } from "./DHCPNetworkEditor";

const tr = (zh: string, en: string) => (getLang() === "zh" ? zh : en);
type Portal = {
  gateway_enabled?: boolean;
  gateway_group?: string;
  gateway_devices?: string[];
  external_approval?: boolean;
};
type Device = DeviceAddress & { groups?: string[]; site?: string };
type PilotNode = DHCPNode & { services?: string[] };
type Nodes = { nodes: PilotNode[]; management?: { site?: string; config_version?: number } };
type Site = { name: string; global?: boolean };
type Inventory = { inventory: Nodes; sites: Site[]; portal: Portal; devices: Device[] };
type API = { get<T>(path: string): Promise<T>; downloadPlan(data: unknown): Promise<Blob> };
type Gateway = { id: string; device: string; nas: string; subnet: string };
type Branch = { site: string; node: string; upstream: string; gateways: Gateway[] };
const supports = (n: PilotNode) => n.enrolled && !n.disabled && n.services?.includes("radius");
function validOrigin(value: string) {
  const url = httpsURL(value);
  return (
    !!url &&
    /^https:\/\/[^/?#]+$/.test(value) &&
    !value.endsWith(":") &&
    url.port !== "0" &&
    value.length <= 160
  );
}
// A single concrete NAS address can be selected without guessing which
// interface is used. Address ranges still need an explicit host.
function gatewayFor(device: string, ips: string[] = []): Gateway {
  const nas = ips.length === 1 && isDHCPIPv4(ips[0]) ? ips[0] : "";
  return { id: nas ? "gw-" + nas.split(".").join("-") : "", device, nas, subnet: "" };
}
const blankGateway = () => gatewayFor("");
function containsNAS(entry: DeviceAddress, nas: string) {
  const [ip, mask = "32"] = entry.ip.split("/");
  const address = ipv4Value(ip);
  const value = ipv4Value(nas);
  const size = 2 ** (32 - Number(mask));
  return address != null && value != null && Math.floor(address / size) === Math.floor(value / size);
}

function validate(
  origin: string,
  branches: Branch[],
  options: { root: Device; addresses: Device[] }[],
  domains?: SystemDomains,
) {
  const errors: Record<string, string> = {};
  if (!validOrigin(origin))
    errors.origin = tr(
      "请输入不含路径和末尾斜杠的 HTTPS 地址。",
      "Enter an HTTPS origin without a path or trailing slash.",
    );
  else if (systemAddress(origin, domains))
    errors.origin = tr(
      "访客入口不能使用管理台或员工登录地址。",
      "Use an origin separate from the console and employee sign-in.",
    );
  const ids = new Set<string>();
  const upstreams = new Set(validOrigin(origin) ? [new URL(origin).origin] : []);
  branches.forEach((b, i) => {
    if (!b.node) errors["node-" + i] = tr("选择运行 Portal 的站点节点。", "Choose the site's Portal host.");
    if (systemAddress(b.upstream, domains))
      errors["upstream-" + i] = tr("站点后端不能使用管理台或员工登录地址。", "Use a separate site upstream.");
    else if (!validOrigin(b.upstream) || upstreams.has(new URL(b.upstream).origin))
      errors["upstream-" + i] = tr(
        "每个站点需要独立的 HTTPS 后端地址，不能与统一入口重复。",
        "Use a distinct HTTPS upstream for each site, separate from the public address.",
      );
    else upstreams.add(new URL(b.upstream).origin);
    b.gateways.forEach((g, j) => {
      const prefix = i + "-" + j + "-";
      const selected = options.find((d) => d.root.name === g.device);
      if (!selected) errors[prefix + "device"] = tr("请选择已登记的网关。", "Select a registered gateway.");
      else if (!isDHCPIPv4(g.nas) || !selected.addresses.some((a) => containsNAS(a, g.nas)))
        errors[prefix + "nas"] = tr(
          "请输入所选设备台账中的 IPv4 认证地址。",
          "Enter an IPv4 address registered to the selected device.",
        );
      if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(g.id) || ids.has(g.id))
        errors[prefix + "id"] = tr(
          "网关 ID 需唯一，以小写字母或数字开头，可含 - 和 _，最多 63 个字符。",
          "Use a unique ID of up to 63 lowercase letters, numbers, underscores or hyphens, starting with a letter or digit.",
        );
      ids.add(g.id);
      if (!dhcpSubnet(g.subnet))
        errors[prefix + "subnet"] = tr(
          "请填写访客 IPv4 网络地址和前缀，例如 192.0.2.0/24。",
          "Enter a guest IPv4 network such as 192.0.2.0/24.",
        );
    });
  });
  return errors;
}

export function PortalBundle({
  api,
  initialSite,
  domains,
}: {
  api: API;
  initialSite: string;
  domains?: SystemDomains;
}) {
  const [data, setData] = useState<Inventory>();
  const [failure, setFailure] = useState("");
  const [revision, refresh] = useState(0);
  useEffect(() => {
    let current = true;
    setFailure("");
    Promise.all([
      api.get<Nodes>("/v1/nodes"),
      api.get<{ sites: Site[] }>("/v1/sites"),
      api.get<{ value: Portal }>("/v1/settings/portal"),
      api.get<{ devices: Device[] }>("/v1/devices"),
    ])
      .then(([inventory, catalog, settings, devices]) => {
        if (current)
          setData({
            inventory: { ...inventory, nodes: inventory.nodes || [] },
            sites: catalog.sites || [],
            portal: settings.value || {},
            devices: devices.devices || [],
          });
      })
      .catch((err) => {
        if (current) setFailure(String(err));
      });
    return () => {
      current = false;
    };
  }, [api, revision]);
  if (failure)
    return (
      <p role="alert">
        {failure}{" "}
        <button className="link-button" onClick={() => refresh((v) => v + 1)}>
          {t("Retry")}
        </button>
      </p>
    );
  if (!data) return <p role="status">{t("Loading…")}</p>;
  if (initialSite && !data.sites.some((s) => s.name === initialSite))
    return (
      <p role="alert">
        {tr("未找到指定站点，请重新选择。", "The requested site was not found.")}{" "}
        <a href="#/portal?tab=access">{tr("返回接入设置", "Return to access settings")}</a>
      </p>
    );
  const site = initialSite || defaultPortalSite(data.sites, data.inventory.management?.site);
  return <BundleForm domains={domains} api={api} data={data} site={site} />;
}

function BundleForm({
  api,
  data,
  site,
  domains,
}: {
  domains?: SystemDomains;
  api: API;
  data: Inventory;
  site: string;
}) {
  const { portal, devices, inventory, sites } = data;
  const nodes = inventory.nodes;
  const options = deviceAddressGroups(devices).filter(({ root }) =>
    portal.gateway_devices?.length
      ? portal.gateway_devices.includes(root.name)
      : !!portal.gateway_group && root.groups?.includes(portal.gateway_group),
  );
  const forDevice = (device: string) =>
    gatewayFor(
      device,
      options.find((d) => d.root.name === device)?.addresses.map((a) => a.ip.replace(/\/32$/, "")),
    );
  const blankBranch = (name: string): Branch => {
    const candidates = nodes.filter((n) => n.site === name && supports(n));
    // Device ownership is a hint. AAA can be handled by a different site.
    const local = options.filter((d) => d.root.site === name);
    return {
      site: name,
      node: candidates.length === 1 ? candidates[0].id : "",
      upstream: "",
      gateways: [local.length === 1 ? forDevice(local[0].root.name) : blankGateway()],
    };
  };
  const [draftOrigin, setOrigin] = useState<string>();
  const origin = draftOrigin ?? guestDefault(domains);
  const [branches, setBranches] = useState(() => [blankBranch(site)]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const update = (next: Branch[]) => {
    setError("");
    setDone(false);
    setBranches(next);
  };
  const patch = (i: number, value: Partial<Branch>) =>
    update(branches.map((row, k) => (i === k ? { ...row, ...value } : row)));
  const unused = sites.filter((s) => !branches.some((b) => b.site === s.name));
  const validation = useFieldValidation(() => validate(origin, branches, options, domains));
  async function download() {
    setBusy(true);
    setError("");
    setDone(false);
    try {
      const blob = await api.downloadPlan({ origin, sites: branches });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "halocta-portal.zip";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 30000);
      setDone(true);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel op-pane gateway-package">
      <div className="op-heading">
        <h2>{tr("网关配置包", "Gateway configuration bundle")}</h2>
        <a href={"#/portal?" + new URLSearchParams({ tab: "access", site })}>
          {tr("返回接入设置", "Return to access settings")}
        </a>
      </div>
      {!portal.gateway_enabled || !options.length || !site ? (
        <p className="op-note">
          {tr(
            "请先在“门户网络接入”中启用通用网关，选择设备并保存。",
            "Enable the generic gateway and save your devices under Portal network access first.",
          )}
        </p>
      ) : (
        <form
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            if (!busy && validation.check(e.currentTarget)) void download();
          }}
          onChange={() => {
            setError("");
            setDone(false);
          }}
        >
          <fieldset disabled={busy} style={{ margin: 0, padding: 0, minWidth: 0, border: 0 }}>
            <label className="op-field">
              {tr("统一访客 HTTPS 地址", "Public guest HTTPS origin")}
              <input
                required
                type="url"
                maxLength={160}
                placeholder="https://guest.example.org"
                {...validation.field("origin")}
                aria-label={tr("统一访客 HTTPS 地址", "Public guest HTTPS origin")}
                value={origin}
                onChange={(e) => setOrigin(e.target.value.trim())}
              />
              {validation.error("origin")}
              {origin === guestDefault(domains) && !!origin && (
                <small>
                  {tr("已带入系统默认地址，可仅在本方案中修改。", "Using the system default for this plan.")}
                </small>
              )}
            </label>
            <p className="op-note">
              {tr(
                "所有网关填写同一个访客域名，DNS 指向统一入口。下方为每个站点指定运行 Portal 的节点和入口可访问的后端地址。请核对自动带入的网关和认证地址。",
                "Use this origin on every gateway. Point DNS to the ingress, which routes by gateway and session. Use a separate guest service from this console.",
              )}
            </p>
            {branches.map((b, i) => (
              <section className="op-branch" key={b.site}>
                <div className="op-heading">
                  <h3>
                    {tr("站点", "Site")} {i + 1}
                  </h3>
                  {branches.length > 1 && (
                    <button
                      className="link-button"
                      type="button"
                      onClick={() => update(branches.filter((x) => x !== b))}
                    >
                      {tr("移除站点", "Remove site")}
                    </button>
                  )}
                </div>
                <div className="op-fields">
                  <label>
                    {t("Site")}
                    <select value={b.site} onChange={(e) => patch(i, blankBranch(e.target.value))}>
                      {[b.site, ...unused.map((s) => s.name)].map((name) => (
                        <option key={name}>{name}</option>
                      ))}
                    </select>
                  </label>
                  <label>
                    {tr("运行 Portal 的节点", "Portal host")}
                    <select
                      {...validation.field("node-" + i)}
                      aria-label={tr("运行 Portal 的节点", "Portal host")}
                      value={b.node}
                      required
                      onChange={(e) => patch(i, { node: e.target.value })}
                    >
                      <option value="">{tr("选择本站点节点", "Choose a site node")}</option>
                      {nodes
                        .filter((n) => n.site === b.site && supports(n))
                        .map((n) => (
                          <option key={n.id} value={n.id}>
                            {n.name || n.id}
                          </option>
                        ))}
                    </select>
                    {validation.error("node-" + i)}
                  </label>
                  <label>
                    {tr("站点 HTTPS 后端", "Site HTTPS upstream")}
                    <input
                      type="url"
                      required
                      placeholder="https://site.lan:8843"
                      {...validation.field("upstream-" + i)}
                      aria-label={tr("站点 HTTPS 后端", "Site HTTPS upstream")}
                      value={b.upstream}
                      maxLength={160}
                      onChange={(e) => patch(i, { upstream: e.target.value.trim() })}
                    />
                    {validation.error("upstream-" + i)}
                  </label>
                </div>
                {!nodes.some((n) => n.site === b.site && supports(n)) && (
                  <p className="op-note">
                    {tr(
                      "此站点还没有可运行 Portal 的节点。请注册节点并启用 RADIUS 服务。",
                      "Enroll a node and enable its RADIUS service to host this site's Portal.",
                    )}{" "}
                    <a href={"#/deployment?" + new URLSearchParams({ site: b.site })}>
                      {t("Node management")} →
                    </a>
                  </p>
                )}
                {b.gateways.map((g, j) => {
                  const prefix = i + "-" + j + "-";
                  const edit = (value: Partial<Gateway>) =>
                    patch(i, { gateways: b.gateways.map((x, k) => (k === j ? { ...x, ...value } : x)) });
                  const addresses = options.find((d) => d.root.name === g.device)?.addresses || [];
                  return (
                    <div className="op-gateway" key={j}>
                      <div className="op-heading">
                        <strong>
                          {tr("网关", "Gateway")} {j + 1}
                        </strong>
                        {b.gateways.length > 1 && (
                          <button
                            type="button"
                            className="link-button"
                            onClick={() => patch(i, { gateways: b.gateways.filter((x) => x !== g) })}
                          >
                            {tr("移除网关", "Remove gateway")}
                          </button>
                        )}
                      </div>
                      <div className="op-fields">
                        <label>
                          {tr("已选设备", "Registered device")}
                          <select
                            required
                            {...validation.field(prefix + "device")}
                            aria-label={tr("已选设备", "Registered device")}
                            value={g.device}
                            onChange={(e) => {
                              const device = e.target.value;
                              edit(forDevice(device));
                            }}
                          >
                            <option value="">—</option>
                            {options.map((d) => (
                              <option key={d.root.name} value={d.root.name}>
                                {[d.root.name, d.root.site].filter(Boolean).join(" · ")}
                              </option>
                            ))}
                          </select>
                          {validation.error(prefix + "device")}
                        </label>
                        <label>
                          {tr("认证地址", "NAS IP")}
                          <input
                            list={"nas-" + i + "-" + j}
                            required
                            {...validation.field(prefix + "nas")}
                            aria-label={tr("认证地址", "NAS IP")}
                            value={g.nas}
                            onChange={(e) => {
                              const nas = e.target.value.trim();
                              const autogenerated = !g.id || g.id === gatewayFor(g.device, [g.nas]).id;
                              edit({ nas, id: autogenerated ? gatewayFor(g.device, [nas]).id : g.id });
                            }}
                          />
                          <datalist id={"nas-" + i + "-" + j}>
                            {addresses
                              .filter((d) => isDHCPIPv4(d.ip.replace(/\/32$/, "")))
                              .map((d) => (
                                <option key={d.name} value={d.ip.replace(/\/32$/, "")} />
                              ))}
                          </datalist>
                          {validation.error(prefix + "nas")}
                        </label>
                        <label>
                          {tr("网关 ID", "Gateway ID")}
                          <input
                            autoCapitalize="none"
                            required
                            maxLength={63}
                            placeholder="guest-west"
                            {...validation.field(prefix + "id")}
                            aria-label={tr("网关 ID", "Gateway ID")}
                            value={g.id}
                            onChange={(e) => edit({ id: e.target.value.trim() })}
                          />
                          {validation.error(prefix + "id")}
                        </label>
                        <label>
                          {tr("访客网段", "Guest subnet")}
                          <input
                            required
                            placeholder="192.0.2.0/24"
                            {...validation.field(prefix + "subnet")}
                            aria-label={tr("访客网段", "Guest subnet")}
                            value={g.subnet}
                            onChange={(e) => edit({ subnet: e.target.value.trim() })}
                          />
                          {validation.error(prefix + "subnet")}
                        </label>
                      </div>
                    </div>
                  );
                })}
                <button
                  type="button"
                  className="link-button"
                  onClick={() => patch(i, { gateways: [...b.gateways, blankGateway()] })}
                >
                  + {tr("添加网关", "Add gateway")}
                </button>
              </section>
            ))}
            {unused.length > 0 && (
              <button
                className="button secondary"
                type="button"
                onClick={() => update([...branches, blankBranch(unused[0].name)])}
              >
                + {tr("加入其他站点", "Add another site")}
              </button>
            )}
            <p className="op-notice">
              {tr(
                "压缩包只包含上方站点，每次生成都会创建新密钥。请保密保存，按包内说明分别安装证书、入口、站点和网关，再核对回报。下载不会应用到现网。",
                "The archive covers only selected sites and contains fresh credentials. Store it securely. Install TLS and deploy each component as documented, then verify reporting. Downloading changes no running service.",
              )}
            </p>
            {error && <p role="alert">{error}</p>}
            {done && (
              <p role="status">
                {tr(
                  "配置已生成，请按 README.txt 完成部署。",
                  "Configuration generated. Follow README.txt to deploy.",
                )}
              </p>
            )}
            <button type="submit" className="button primary">
              {busy ? t("Loading…") : tr("校验并下载部署包", "Validate and download bundle")}
            </button>
          </fieldset>
        </form>
      )}
    </section>
  );
}
