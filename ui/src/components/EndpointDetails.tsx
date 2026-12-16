import { useEffect, useState } from "react";
import { getLang, t } from "../consoleI18n";
import { canonicalEndpointMAC, type RadiusEndpoint } from "../radiusEndpoint";
import { DHCPPlatformIcon, dhcpPlatform } from "./DHCPPlatform";

type Site = { name: string; global?: boolean };
type Session = {
  protocol: string;
  id: string;
  site?: string;
  node?: string;
  username: string;
  nas?: string;
  framed_ip?: string;
  started_at: string;
  endpoint?: RadiusEndpoint;
};
type Observation = NonNullable<RadiusEndpoint["dhcp"]> & {
  mac: string;
  observed_at: string;
  ip?: string;
  last_accounting_ip?: string;
  vlan?: number;
  generation: number;
};
type Inventory = { mac: string; name?: string; device_type?: string; groups?: string[]; enabled: boolean };
type Login = {
  time: string;
  username: string;
  site: string;
  nas_ip: string;
  endpoint?: RadiusEndpoint;
  result: string;
  reason?: string;
  client_ip?: string;
};
type Reader = { get<T>(path: string): Promise<T> };
type Evidence = {
  sessions: Session[];
  observations: Observation[];
  endpoints: Inventory[];
  events: Login[];
  failed: string[];
};
const showTime = (date: string) =>
  date ? new Date(date).toLocaleString(getLang() === "zh" ? "zh-CN" : "en-GB", { hour12: false }) : "—";
const join = (...parts: (string | undefined)[]) => parts.filter(Boolean).join(" · ");
const tr = (zh: string, en: string) => (getLang() === "zh" ? zh : en);

export function endpointHref(term: string, site = "") {
  const mac = canonicalEndpointMAC(term);
  const params = new URLSearchParams();
  if (site && site !== "—") params.set("site", site);
  if (term) params.set(mac ? "mac" : "q", mac || term);
  return "#/endpoint-details?" + params;
}

export function sessionSearchItems(rows: Session[]) {
  return rows.flatMap((s) => {
    const mac = canonicalEndpointMAC(s.endpoint?.mac || "");
    if (!mac || s.protocol !== "radius") return [];
    return [
      {
        kind: t("Endpoint details"),
        label: s.endpoint?.dhcp?.hostname || s.endpoint?.name || mac,
        sub: join(s.framed_ip, s.username, s.site, mac),
        page: endpointHref(mac, s.site).slice(2),
      },
    ];
  });
}

async function collect(api: Reader, site: string, term: string, mac: string | null): Promise<Evidence> {
  const filters = new URLSearchParams({ site, protocol: "radius", limit: "30" });
  filters.set(mac ? "endpoint_mac" : "q", mac || term);
  const observations = new URLSearchParams({ q: mac || term, limit: "50", offset: "0" });
  const failed: string[] = [];
  async function read<T>(label: string, path: string, field: string): Promise<T[]> {
    try {
      return (await api.get<Record<string, T[]>>(path))[field] || [];
    } catch {
      failed.push(label);
      return [];
    }
  }
  const [endpoints, live, discovery, history] = await Promise.all([
    read<Inventory>(t("Endpoint inventory"), "/v1/endpoints", "endpoints"),
    read<Session>(t("Active Sessions"), "/v1/sessions", "sessions"),
    read<Observation>(
      "DHCP",
      "/v1/sites/" + encodeURIComponent(site) + "/dhcp/observations?" + observations,
      "observations",
    ),
    read<Login>(t("Authentication log"), "/v1/access/local/authlog?" + filters, "events"),
  ]);
  const matches = (...fields: (string | undefined)[]) =>
    fields.some((f) => f?.toLowerCase().includes(term.toLowerCase()));
  const same = (m?: string) => !!m && canonicalEndpointMAC(m) === mac;
  return {
    failed,
    endpoints: endpoints.filter((e) => (mac ? same(e.mac) : matches(e.mac, e.name))),
    sessions: live.filter(
      (s) =>
        s.protocol === "radius" &&
        s.site === site &&
        (mac
          ? same(s.endpoint?.mac)
          : matches(s.framed_ip, s.username, s.endpoint?.mac, s.endpoint?.name, s.endpoint?.dhcp?.hostname)),
    ),
    observations: discovery.filter((d) => !mac || same(d.mac)),
    events: history.filter((e) => e.site === site && (!mac || same(e.endpoint?.mac))),
  };
}

export function EndpointDetails({ api, params }: { api: Reader; params: URLSearchParams }) {
  const term = (params.get("mac") || params.get("q") || "").trim();
  const mac = canonicalEndpointMAC(term);
  const [query, setQuery] = useState(term);
  const [sites, setSites] = useState<Site[]>();
  const [failure, setFailure] = useState("");
  const [data, setData] = useState<Evidence>();
  const [revision, refresh] = useState(0);
  const site = params.get("site") || sites?.find((s) => s.global)?.name || sites?.[0]?.name || "";
  const known = !!sites?.some((s) => s.name === site);
  useEffect(() => {
    let current = true;
    setFailure("");
    api
      .get<{ sites: Site[] }>("/v1/sites")
      .then((r) => {
        if (current) setSites(r.sites || []);
      })
      .catch((e) => {
        if (current) setFailure(String(e));
      });
    return () => {
      current = false;
    };
  }, [api, revision]);
  useEffect(() => {
    let current = true;
    setData(undefined);
    if (known && term)
      void collect(api, site, term, mac).then((d) => {
        if (current) setData(d);
      });
    return () => {
      current = false;
    };
  }, [api, known, term, mac, site, revision]);
  const candidates = new Map<string, Set<string>>();
  const add = (value?: string, ...labels: (string | undefined)[]) => {
    const key = canonicalEndpointMAC(value || "");
    if (!key) return;
    const names = candidates.get(key) || new Set<string>();
    for (const label of labels) if (label) names.add(label);
    candidates.set(key, names);
  };
  if (!mac && data) {
    data.sessions.forEach((s) => add(s.endpoint?.mac, s.username, s.framed_ip, s.endpoint?.dhcp?.hostname));
    data.observations.forEach((o) => add(o.mac, o.hostname, o.assigned_ip));
    data.endpoints.forEach((e) => add(e.mac, e.name));
    data.events.forEach((e) => add(e.endpoint?.mac, e.username, e.client_ip, e.endpoint?.dhcp?.hostname));
  }
  const inventory = data?.endpoints[0];
  const history =
    "#/authentication-log?" +
    new URLSearchParams({ site, protocol: "radius", source: "local", endpoint_mac: mac || "" });
  const empty = (label: string) => (
    <p className="op-note">
      {data?.failed.includes(label) ? tr("读取失败", "Read failed") : tr("暂无匹配记录", "No matching records")}
    </p>
  );
  const linked = (label: string, href: string) => (
    <a className="op-link" href={href}>
      {label} ↗
    </a>
  );
  return (
    <div className="op-page">
      <section className="panel op-pane">
        <div className="op-heading">
          <h2>{t("Endpoint details")}</h2>
          <span>{tr("本地管理端 · RADIUS", "Local management · RADIUS")}</span>
        </div>
        <form
          className="op-bar"
          onSubmit={(e) => {
            e.preventDefault();
            if (!query.trim() || !known) return;
            const href = endpointHref(query.trim(), site);
            if (location.hash === href) refresh((r) => r + 1);
            else location.hash = href;
          }}
        >
          <label>
            {t("Site")}
            <select
              value={site}
              onChange={(e) => {
                location.hash = endpointHref(query.trim(), e.target.value);
              }}
            >
              {!known && <option value={site}>{site || "—"}</option>}
              {sites?.map((s) => (
                <option key={s.name}>{s.name}</option>
              ))}
            </select>
          </label>
          <label className="op-grow">
            {tr("查找终端", "Find endpoint")}
            <input
              type="search"
              required
              maxLength={128}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={tr("主机名、IP、MAC 或用户名", "Hostname, IP, MAC or username")}
            />
          </label>
          <button className="button primary" disabled={!known || !query.trim()}>
            {t("Search")}
          </button>
        </form>
        {failure && (
          <p role="alert">
            {failure}{" "}
            <button className="link-button" onClick={() => refresh((n) => n + 1)}>
              {t("Retry")}
            </button>
          </p>
        )}
        {sites && !known && (
          <p role="alert">
            {tr("请选择已登记的站点。", "Choose a registered site.")}{" "}
            {linked(t("Node management"), "#/deployment")}
          </p>
        )}
        {!term && (
          <p className="op-note">
            {tr(
              "台账在管理端共享，会话、认证和 DHCP 记录只查询所选站点。",
              "Inventory is shared. Session, authentication and DHCP data are scoped to the selected site.",
            )}
          </p>
        )}
        {term && known && !data && <p role="status">{t("Loading…")}</p>}
        {!!data?.failed.length && (
          <p role="alert">
            {tr("部分数据读取失败", "Some sources unavailable")} · {data.failed.join(" / ")}{" "}
            <button className="link-button" onClick={() => refresh((n) => n + 1)}>
              {t("Retry")}
            </button>
          </p>
        )}
        {data && !mac && (
          <>
            <p className="op-note">
              {tr(
                "选择 MAC 查看详情。匹配范围包括台账、在线会话、最多 50 条 DHCP 记录及 30 条近期认证。",
                "Select a MAC. Matches include inventory, live sessions, up to 50 DHCP observations and 30 recent logins.",
              )}
            </p>
            {Array.from(candidates).map(([key, labels]) => (
              <a className="op-row" key={key} href={endpointHref(key, site)}>
                <strong>{key}</strong>
                <span>{[...labels].slice(0, 5).join(" · ")}</span>
              </a>
            ))}
            {!candidates.size && (
              <p role="status">
                {tr(
                  "未找到匹配的终端，请核对站点或输入完整 MAC。",
                  "No matches. Verify the site or enter a full MAC address.",
                )}
              </p>
            )}
          </>
        )}
      </section>
      {data && mac && (
        <>
          <div className="op-columns">
            <section className="panel op-pane">
              <div className="op-heading">
                <h3>{t("Endpoint inventory")}</h3>
                {linked(
                  tr("查看终端台账", "View endpoint inventory"),
                  "#/endpoints?" + new URLSearchParams({ q: mac }),
                )}
              </div>
              <strong className="op-mac">{mac}</strong>
              {inventory ? (
                <>
                  <h3>{inventory.name || "—"}</h3>
                  <p>
                    {join(
                      t(inventory.enabled ? "Enabled" : "Disabled"),
                      inventory.device_type,
                      inventory.groups?.join(", "),
                    )}
                  </p>
                </>
              ) : (
                empty(t("Endpoint inventory"))
              )}
            </section>
            <section className="panel op-pane">
              <div className="op-heading">
                <h3>{t("Active Sessions")}</h3>
                {linked(
                  tr("会话管理", "Manage sessions"),
                  "#/active-sessions?" + new URLSearchParams({ q: mac, protocol: "radius" }),
                )}
              </div>
              {data.sessions.map((s) => (
                <div key={s.id} className="op-record">
                  <strong>{join(s.username, s.framed_ip)}</strong>
                  <span>
                    {join(s.node, s.nas, s.endpoint?.ssid, s.endpoint?.registered_ap || s.endpoint?.ap)}
                  </span>
                  <small>{showTime(s.started_at)}</small>
                </div>
              ))}
              {!data.sessions.length && empty(t("Active Sessions"))}
            </section>
          </div>
          <section className="panel op-pane">
            <div className="op-heading">
              <h3>{tr("DHCP 发现记录", "DHCP observations")}</h3>
              {linked(t("Endpoint discovery"), "#/endpoint-discovery?" + new URLSearchParams({ site, q: mac }))}
            </div>
            {data.observations.map((d) => (
              <div className="op-row" key={[d.network, d.generation, d.vlan].join("/")}>
                <strong>
                  <DHCPPlatformIcon platform={dhcpPlatform(d)} english={getLang() === "en"} />{" "}
                  {d.hostname || t("Not recorded")}
                </strong>
                <span>{join(d.network, d.assigned_ip || d.ip, d.platform || d.os_family, d.device_type)}</span>
                <small>{showTime(d.observed_at)}</small>
              </div>
            ))}
            {!data.observations.length && empty("DHCP")}
          </section>
          <section className="panel op-pane">
            <div className="op-heading">
              <h3>{tr("最近认证", "Recent authentication")}</h3>
              {linked(t("Authentication log"), history)}
            </div>
            {data.events.map((e, i) => (
              <div className="op-row" key={i}>
                <strong data-state={e.result === "success" ? "good" : "bad"}>
                  {t(e.result === "success" ? "Success" : "Failed")} · {e.username}
                </strong>
                <span>{join(e.endpoint?.dhcp?.hostname, e.client_ip, e.nas_ip, e.reason)}</span>
                <small>{showTime(e.time)}</small>
              </div>
            ))}
            {!data.events.length && empty(t("Authentication log"))}
          </section>
        </>
      )}
    </div>
  );
}
