import { useEffect, useState } from "react";
import { httpsURL, isDHCPIPv4 } from "../validation";
import { hasHeartbeat } from "../siteHealth";
import { CodeBlock } from "./CodeBlock";
import { defaultPortalSite } from "./portalSite";
import type { PortalAPI } from "./PortalApplications";

type GatewayLink = { id: string; url: string };
type PortalRuntime = {
  origin?: string;
  ingress_site?: string;
  gateway_enabled?: boolean;
  cwa_enabled?: boolean;
  sponsor_enabled?: boolean;
  gateways?: GatewayLink[];
};
type PortalNode = {
  id: string;
  name: string;
  site: string;
  enrolled: boolean;
  disabled: boolean;
  services: string[];
  last_seen?: string;
  status?: { service_status?: { radius?: { reporting?: boolean; portal?: PortalRuntime } } };
};
type PortalInventory = { nodes: PortalNode[]; sites: string[]; defaultSite: string };
type PortalAddress = {
  origin: string;
  nodes: string[];
  unified: boolean;
  enabled: boolean;
  gatewayEnabled: boolean;
  gateways: Map<string, GatewayLink>;
};

function safeGatewayURL(value: string) {
  try {
    const url = new URL(value);
    return (
      url.protocol === "http:" &&
      !url.username &&
      !url.password &&
      url.pathname === "/" &&
      !url.search &&
      !url.hash &&
      isDHCPIPv4(url.hostname)
    );
  } catch {
    return false;
  }
}

export function useReportedAddresses(request: PortalAPI, selectedSite: string, english: boolean, enabled = true) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const [inventory, setInventory] = useState<PortalInventory | null>(null);
  const [failed, setFailed] = useState(false);
  const [refresh, retry] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    let active = true;
    let loading = false;
    async function load() {
      if (loading) return;
      loading = true;
      try {
        const [nodes, sites] = await Promise.all([
          request.get<{ nodes: PortalNode[]; management?: { site?: string } }>("/v1/nodes"),
          request.get<{ sites: { name: string; global?: boolean }[] }>("/v1/sites").catch(() => ({ sites: [] })),
        ]);
        if (active) {
          const managementSite = nodes.management?.site || "";
          const names = new Set([
            ...(sites.sites ?? []).map((site) => site.name),
            ...(nodes.nodes ?? []).map((node) => node.site),
            managementSite,
          ]);
          names.delete("");
          const defaultSite = defaultPortalSite(sites.sites ?? [], managementSite) || managementSite;
          setInventory({ nodes: nodes.nodes ?? [], sites: [...names].sort(), defaultSite });
          setFailed(false);
        }
      } catch {
        if (active) setFailed(true);
      } finally {
        loading = false;
      }
    }
    void load();
    const timer = window.setInterval(load, 30_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [request, refresh, enabled]);

  const site = selectedSite || inventory?.defaultSite || inventory?.sites[0] || "";
  const addresses = new Map<string, PortalAddress>();
  const sharedOrigins = new Map<string, Set<string>>();
  const sponsorURLs = new Map<string, string[]>();
  const nodeIssues: { id: string; name: string; message: string }[] = [];
  const radiusNodes = inventory?.nodes.filter((node) => node.services?.includes("radius")) ?? [];
  const siteNodes = radiusNodes.filter((node) => node.site === site);
  const now = Date.now();
  for (const node of radiusNodes) {
    const name = node.name || node.id;
    const portal = node.status?.service_status?.radius?.portal;
    const origin = portal?.origin;
    const href = origin ? httpsURL(origin) : undefined;
    let message = "";
    if (node.disabled) message = t("节点已停用", "Node disabled");
    else if (!node.enrolled) message = t("节点尚未注册", "Node enrollment pending");
    else if (!hasHeartbeat(node, now)) message = t("节点离线，暂无实时地址", "Node offline");
    else if (node.status?.service_status?.radius?.reporting === false)
      message = t("RADIUS 服务无响应", "RADIUS service unresponsive");
    else if (!portal) message = t("节点尚未上报 Portal 地址", "Portal address not reported");
    else if (!origin || !href || href.pathname !== "/" || href.search || href.hash)
      message = t("节点未配置访客 Portal 地址", "Guest Portal address unconfigured");
    if (message || !origin) {
      if (node.site === site) nodeIssues.push({ id: node.id, name, message });
      continue;
    }
    const groupingKey = href?.origin ?? origin;
    if (portal?.ingress_site) {
      const sites = sharedOrigins.get(groupingKey) ?? new Set<string>();
      sites.add(node.site);
      sharedOrigins.set(groupingKey, sites);
    }
    if (node.site !== site) continue;
    if (portal?.sponsor_enabled === true && (portal.gateway_enabled || portal.cwa_enabled)) {
      const query = portal.ingress_site ? "?site=" + encodeURIComponent(portal.ingress_site) : "";
      const url = groupingKey + "/portal/sponsors" + query;
      sponsorURLs.set(url, [...(sponsorURLs.get(url) ?? []), name]);
    }
    const address: PortalAddress = addresses.get(groupingKey) ?? {
      origin,
      nodes: [],
      unified: false,
      enabled: false,
      gatewayEnabled: false,
      gateways: new Map(),
    };
    address.nodes.push(name);
    address.unified ||= !!portal?.ingress_site;
    address.enabled ||= !!(portal?.gateway_enabled || portal?.cwa_enabled);
    address.gatewayEnabled ||= !!portal?.gateway_enabled;
    for (const link of portal?.gateways ?? []) {
      if (safeGatewayURL(link.url)) address.gateways.set(JSON.stringify([link.id, link.url]), link);
    }
    addresses.set(groupingKey, address);
  }
  return { inventory, site, addresses, sharedOrigins, sponsorURLs, nodeIssues, siteNodes, failed, retry };
}

export function PortalAppAddresses({
  request,
  site,
  english,
  portalOrigin,
}: {
  request: PortalAPI;
  site: string;
  english: boolean;
  portalOrigin: string;
}) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const { inventory, addresses, failed, retry } = useReportedAddresses(request, site, english, !portalOrigin);
  const origins = portalOrigin ? [portalOrigin] : [...addresses.values()].map(v => v.origin.replace(/\/$/, ""));
  return (
    <div className="provider-addresses">
      <h3>
        {t("企业后台登记地址", "Provider registration URLs")} · {site}
      </h3>
      {!portalOrigin && failed ? (
        <p role="alert">
          {t("无法读取站点地址。", "Could not read site addresses.")}{" "}
          <button type="button" className="link-button" onClick={() => retry((v) => v + 1)}>
            {t("重试", "Retry")}
          </button>
        </p>
      ) : !portalOrigin && !inventory ? (
        <p role="status">{t("正在读取站点地址…", "Reading site addresses…")}</p>
      ) : !origins.length ? (
        <p>
          {t(
            "本站点暂无可用的 Portal 地址。请先检查节点的 HTTPS 入口。",
            "This site has no reported Portal URL. Check its HTTPS listener first.",
          )}{" "}
          <a href={"#/portal?" + new URLSearchParams({ tab: "access", site })}>
            {t("查看站点上报", "Check site reports")} →
          </a>
        </p>
      ) : (
        <>
          <p>
            {t(
              "微信开放平台的网站应用填写授权回调域名。企业微信请核对可信域名，Microsoft Entra 请登记完整的登录回调地址。",
              "Register the callback domain for WeChat website login, check the trusted domain for WeCom and register the full callback URL in Microsoft Entra.",
            )}
          </p>
          {origins.map((origin) => {
            return (
              <div className="callback-pair" key={origin}>
                <CodeBlock
                  english={english}
                  title={t("微信授权回调域名", "WeChat callback domain")}
                  command={new URL(origin).hostname}
                  ariaLabel={t("复制微信授权回调域名", "Copy WeChat callback domain") + " " + origin}
                />
                <CodeBlock
                  english={english}
                  title={t("登录回调地址", "Sign-in callback")}
                  command={origin + "/portal/callback"}
                  ariaLabel={t("复制登录回调地址", "Copy sign-in callback") + " " + origin}
                />
                <CodeBlock
                  english={english}
                  title={t("Teams 扫码选项卡", "Teams scanning tab")}
                  command={origin + "/portal/teams"}
                  ariaLabel={t("复制 Teams 选项卡地址", "Copy Teams tab URL") + " " + origin}
                />
              </div>
            );
          })}
        </>
      )}
    </div>
  );
}

export function PortalGatewayGuide({
  request,
  enabled,
  english,
  selectedSite,
  setSelectedSite,
}: {
  selectedSite: string;
  setSelectedSite: (site: string) => void;
  request: PortalAPI;
  enabled?: boolean;
  english: boolean;
}) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const { inventory, site, addresses, sharedOrigins, sponsorURLs, nodeIssues, siteNodes, failed, retry } =
    useReportedAddresses(request, selectedSite, english);
  const unified = sharedOrigins.size === 1 ? [...sharedOrigins][0] : undefined;

  return (
    <section className="panel portal-setup-guide" aria-labelledby="portal-setup-heading">
      <header className="portal-setup-header">
        <h2 id="portal-setup-heading">{t("当前访客 Portal 地址", "Current guest Portal addresses")}</h2>
        <a href="#/portal">{t("查看门户列表", "View portals")}</a>
      </header>

      {enabled === false && (
        <p>{t("通用网关与思科集中式网页认证均未启用。", "Gateway access and Cisco CWA are disabled.")}</p>
      )}
      {failed ? (
        <p role="alert">
          {t("暂时无法读取站点的 Portal 地址。", "Could not read the sites' Portal addresses.")}{" "}
          <button type="button" className="link-button" onClick={() => retry((v) => v + 1)}>
            {t("重试", "Retry")}
          </button>
        </p>
      ) : !inventory ? (
        <p role="status">{t("正在读取站点地址…", "Reading site addresses…")}</p>
      ) : (
        <>
          {unified && unified[1].has(site) && (
            <article className="portal-address">
              <CodeBlock
                title={t("统一访客 Portal URL", "Unified guest Portal URL")}
                command={unified[0]}
                english={english}
                ariaLabel={t("复制统一访客 Portal URL", "Copy unified guest Portal URL")}
              />
              <p>
                {t("这些站点的网关都填写上面的地址。", "Use this address on the gateways for these sites.")}{" "}
                <span>{[...unified[1]].sort().join(" · ")}</span>
              </p>
            </article>
          )}
          {sharedOrigins.size > 1 && (
            <p role="alert">
              {t(
                "站点上报了不同的统一入口。请核对入口配置和各站点的 origin。",
                "Sites reported different shared origins. Check the ingress configuration and site origins.",
              )}
            </p>
          )}
          {inventory.sites.length > 0 && (
            <div className="portal-site-select">
              <label htmlFor="portal-site-select">{t("Portal 站点", "Portal site")}</label>
              <select
                id="portal-site-select"
                value={site}
                onChange={(e) => {
                  setSelectedSite(e.target.value);
                  history.replaceState(
                    history.state,
                    "",
                    "#/portal?" + new URLSearchParams({ tab: "access", site: e.target.value }),
                  );
                }}
              >
                {!inventory.sites.includes(site) && (
                  <option disabled value={site}>
                    {site} · {t("未找到", "Not found")}
                  </option>
                )}
                {inventory.sites.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
          )}
          {!addresses.size && (
            <p className="portal-no-address">
              {t("该站点暂无访客 Portal 地址。", "This site has no reported guest Portal address.")}
            </p>
          )}
          {!siteNodes.length && (
            <p>{t("该站点尚无 RADIUS 节点。", "No RADIUS nodes are assigned to this site.")}</p>
          )}
          {[...addresses.values()].map((address) => (
            <article className="portal-address" key={address.origin}>
              {address.unified && unified ? (
                <strong>{t("该站点使用统一入口", "This site uses the unified ingress")}</strong>
              ) : (
                <CodeBlock
                  title={t("站点 Portal HTTPS 地址", "Site Portal HTTPS origin")}
                  command={address.origin}
                  english={english}
                  ariaLabel={t("复制站点 Portal 地址", "Copy site Portal address") + " " + address.origin}
                />
              )}
              <p>
                {t("上报节点", "Reporting nodes")} <span>{address.nodes.join(" · ")}</span>
              </p>
              {(!address.unified || !unified) && (
                <p>
                  {t(
                    "参考网关的 --portal 填这条地址。",
                    "Use this address for the reference gateway's --portal option.",
                  )}
                </p>
              )}
              {!address.enabled && (
                <p>
                  {t(
                    "节点已配置地址，访客接入尚未启用。",
                    "The address is configured. Guest access is disabled on these nodes.",
                  )}
                </p>
              )}
              {address.gatewayEnabled && !address.gateways.size && (
                <p>{t("当前没有网关上报访客入口。", "No gateway has reported a guest entry point.")}</p>
              )}
              {address.gateways.size > 0 && (
                <dl className="portal-gateway-urls">
                  <dt>
                    {t("访客入口（连接访客 Wi-Fi 后打开）", "Guest entry points (open from guest Wi-Fi)")}
                  </dt>
                  {[...address.gateways.values()].map((link) => (
                    <dd key={JSON.stringify([link.id, link.url])}>
                      <span>{link.id}</span>{" "}
                      <a href={link.url} target="_blank" rel="noreferrer">
                        {link.url}
                      </a>
                    </dd>
                  ))}
                </dl>
              )}
            </article>
          ))}
          {sponsorURLs.size > 0 && (
            <article className="portal-address">
              <h3>{t("访客审批待办", "Guest approval inbox")}</h3>
              <p>
                {t(
                  "以下链接仅发给审批人。请勿用作访客入口或网关跳转地址。",
                  "Share these links only with approvers. Keep them separate from guest entry and gateway redirect URLs.",
                )}
              </p>
              <p>
                {t(
                  "审批人直接打开链接，用获授权的站点账号和密码登录。已绑定动态码的账号还需输入动态码。",
                  "Approvers can open the link directly and sign in with an authorized site account and password. Enter a one-time code if enrolled.",
                )}
              </p>
              {[...sponsorURLs].map(([url, names]) => (
                <div key={url}>
                  <a href={url} target="_blank" rel="noreferrer">
                    {t("打开待办", "Open inbox")} · {names.join(" · ")}
                  </a>
                  <CodeBlock
                    title={t("审批人专用地址", "Approver URL")}
                    command={url}
                    english={english}
                    ariaLabel={t("复制访客审批待办地址", "Copy guest approval inbox URL") + " " + url}
                  />
                </div>
              ))}
            </article>
          )}
          {nodeIssues.length > 0 && (
            <ul className="portal-node-status">
              {nodeIssues.map((node) => (
                <li key={node.id}>
                  <strong>{node.name}</strong> {node.message}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      <a href={"#/deployment-planner?" + new URLSearchParams({ site })}>
        {t("检查站点服务", "Check site services")} →
      </a>
      <details className="portal-setup-details">
        <summary>{t("网关接入指引", "Gateway setup guide")}</summary>
        <ol className="portal-setup-steps">
          <li>
            <strong>{t("登记访客网关", "Register the visitor gateway")}</strong>
            <p>
              {t(
                "登记网关的管理 IP，然后在接入设置中选择这台设备。也可以将多台网关加入同一个设备组后按组选择。站点 portal.json 的 nas 填网关管理 IP。",
                "Register the gateway's management IP and select the device in access settings. You can also assign several gateways to a device group and select the group. Use the gateway's management IP for nas in the site's portal.json.",
              )}
            </p>
            <p>
              {t(
                "新增设备时，可选择 RADIUS 并生成共享密钥完成登记。网关调用 Portal 接口时，使用站点 portal.json 中登记的专用 key。",
                "When registering a new device, select RADIUS and generate a shared secret. The gateway uses its own key registered in the site's portal.json for Portal calls.",
              )}
            </p>
            <div className="portal-setup-links">
              <a href="#/device-groups">{t("管理设备组", "Manage device groups")}</a>
              <a href="#/devices">{t("登记网络设备", "Register a network device")}</a>
            </div>
          </li>
          <li>
            <strong>
              {t("设置访客 SSID 和 Portal 地址", "Configure the guest SSID and Portal address")}
            </strong>
            <p>
              {t(
                "将访客 SSID 桥接到访客 VLAN，并通过 DHCP 下发访客网关地址。使用统一入口时，各站点 portal.json 的 origin 和网关的 --portal 填同一个 HTTPS 地址。",
                "Bridge the guest SSID to the guest VLAN and advertise the gateway via DHCP. With unified ingress, use one HTTPS address in every site's portal.json origin and every gateway's --portal option.",
              )}
            </p>
          </li>
          <li>
            <strong>{t("验证认证与放行", "Verify sign-in and access")}</strong>
            <p>
              {t(
                "在策略中允许所选网关设备或设备组接入。访客登录或审批通过后，页面先显示「等待网关放行」。网关确认后显示「已连接访客网络」。",
                "Allow access for the selected gateway devices or group in policy. Login or approval leads to Waiting for gateway access. The connected page appears after the gateway applies the grant.",
              )}
            </p>
          </li>
        </ol>
      </details>
    </section>
  );
}
