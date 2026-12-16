import {useAccess} from "../managementAccess";
import { addressLabel } from "../deviceAddresses";
import { radiusMethodName } from "../radiusMethods";
import { radiusEndpointLines, type RadiusEndpoint } from "../radiusEndpoint";
import { useEffect, useState } from "react";
import {
  authenticationInstances,
  authenticationLogs,
  type LogInstance,
} from "../authenticationLogs";
type Reader = { get(path: string): Promise<any> };
type Detail = {
  endpoint?: RadiusEndpoint;
  method: string;
  version: number;
  attributes: Record<string, string[]>;
};
export function readRadiusGrant(value: unknown): Detail | null {
  try {
    const d = JSON.parse(String(value));
    return d &&
      typeof d.method === "string" &&
      typeof d.attributes === "object" &&
      d.attributes &&
      Object.values(d.attributes).every(
        (v) => Array.isArray(v) && v.every((x) => typeof x === "string"),
      )
      ? d
      : null;
  } catch {
    return null;
  }
}
export function RadiusAuthorizationLog({
  api,
  english,
  translate,
}: {
  api: Reader;
  english: boolean;
  translate: (s: string) => string;
}) {
  const tr = (zh: string, en: string) => (english ? en : zh);
  const access=useAccess();
  const hashQuery = () => new URLSearchParams(window.location.hash.split("?")[1]);
  const [catalog, setCatalog] = useState<{ sources: LogInstance[]; failed: boolean } | null>(null),
    [source, setSource] = useState(() => hashQuery().get("source") || "all"),
    [search, setSearch] = useState(() => hashQuery().get("q") || ""),
    [policy,setPolicy] = useState(() => hashQuery().get("policy") || ""),
    [site,setSite] = useState(() => hashQuery().get("site") || ""),
    [result, setResult] = useState(""),
    [before, setBefore] = useState("");
  const [events, setEvents] = useState<Awaited<ReturnType<typeof authenticationLogs>> | null>(null);
  const [refresh, setRefresh] = useState(0);
  const sources = catalog?.sources ?? [];
  const missingSource = !!catalog && !catalog.failed && source !== "all" && !sources.some(s => s.id === source);
  const log = sources.length && !missingSource ? events : null;
  const rows = log?.events ?? [];
  useEffect(() => {
    const read = () => { setPolicy(hashQuery().get("policy") || ""); setSite(hashQuery().get("site") || ""); setSource(hashQuery().get("source") || "all"); setSearch(hashQuery().get("q") || ""); };
    window.addEventListener("hashchange", read);
    return () => window.removeEventListener("hashchange", read);
  }, []);
  useEffect(() => {
    let active = true;
    setCatalog(null);
    authenticationInstances(api,!access.custom)
      .then((items) => {
        if (active) setCatalog({ sources: items, failed: false });
      })
      .catch(() => {
        if (active) setCatalog({ sources: [], failed: true });
      });
    return () => {
      active = false;
    };
  }, [api, refresh]);
  useEffect(() => {
    setEvents(null);
    if (!catalog || catalog.failed) return;
    const selected = catalog.sources.filter((s) => source === "all" || s.id === source);
    if (!selected.length) return;
    let active = true, seq = 0;
    const q = new URLSearchParams({ protocol: "radius", limit: "200" });
    if (policy) q.set("policy",policy);
    if (site) q.set("site",site);
    if (before) q.set("to", new Date(before).toISOString());
    if (result) q.set("result", result);
    const read = async () => {
      const id = ++seq;
      const data = await authenticationLogs(
        api,
        selected,
        q,
        search.trim(),
        "authzlog",
      ).catch(() => ({ events: [], failed: selected.map(s => s.id), available: false }));
      if (active && id === seq) setEvents(data);
    };
    const timer = setTimeout(read, 150);
    const poll = setInterval(read, 10000);
    return () => {
      active = false;
      clearTimeout(timer);
      clearInterval(poll);
    };
  }, [api, catalog, source, result, search, before, policy, site]);
  const failedNames = log?.failed.map(id => sources.find(s => s.id === id)?.name || id).join(", ");
  let problem = "";
  if (catalog?.failed) problem = tr("无法读取管理实例列表。", "Could not load the management instances.");
  else if (missingSource) problem = tr("所选管理实例不可用。", "The selected management instance is unavailable.");
  else if (catalog && !sources.length) problem = tr("当前没有可查询的管理实例。", "No management instances are available to query.");
  else if (log && !log.available) problem = tr("无法读取 RADIUS 授权日志。", "Could not load the RADIUS authorization log.");
  else if (failedNames) problem = tr("部分管理实例的授权日志读取失败。", "Some management instances could not return authorization logs.");
  return (
    <section className="access-workspace">
      <header>
        <h1>{tr("RADIUS 授权日志", "RADIUS authorization log")}</h1>
        <button
          className="button secondary"
          onClick={() => setRefresh((x) => x + 1)}
        >
          {tr("刷新", "Refresh")}
        </button>
      </header>
      {access.canOpen("policy")&&<nav className="access-shortcuts">
        <a href="#/policy">{tr("查看访问规则", "View access rules")}</a>
      </nav>}
      <div className="access-controls">
        {policy && <button className="button secondary compact" onClick={() => {
          window.location.hash = "/radius-authorization?" + new URLSearchParams({source});
        }}>{tr("策略","Policy")} · {policy}{site && " · " + (site === "-" ? tr("未上报站点","Unreported site") : site)} ×</button>}
        {(sources.length > 1 || (missingSource && sources.length > 0)) && (
          <label>
            {tr("管理实例", "Management instance")}{" "}
            <select value={source} onChange={(e) => {window.location.hash = "/radius-authorization?" + new URLSearchParams({source:e.target.value});}}>
              <option value="all">
                {tr("全部可见实例", "All available instances")}
              </option>
              {missingSource && <option value={source} disabled>{source}</option>}
              {sources.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name || tr("当前管理平台", "Current platform")}
                </option>
              ))}
            </select>
          </label>
        )}
        <label>
          {tr("授权结果", "Decision")}{" "}
          <select value={result} onChange={(e) => setResult(e.target.value)}>
            <option value="">{tr("全部", "All")}</option>
            <option value="permit">{tr("允许", "Permit")}</option>
            <option value="deny">{tr("拒绝", "Deny")}</option>
          </select>
        </label>
        <label>
          {tr("截至", "Before")}{" "}
          <input
            type="datetime-local"
            value={before}
            onChange={(e) => setBefore(e.target.value)}
          />
        </label>
        <input
          aria-label={tr(
            "搜索用户、MAC、设备或策略",
            "Search users, MACs, devices or policies",
          )}
          placeholder={tr(
            "搜索用户、MAC、设备或策略",
            "Search users, MACs, devices or policies",
          )}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>
      {problem && (
        <p role="alert" data-tone={log?.available || missingSource || (catalog && !catalog.failed && !sources.length) ? "warning" : "danger"}>
          {problem}{failedNames && " " + failedNames}
          {" "}<button type="button" className="link-button" onClick={() => setRefresh(n => n + 1)}>{tr("重试", "Retry")}</button>
        </p>
      )}
      <p>
        {tr(
          "节点升级后开始保存授权快照。显示符合条件的最近 200 条平台决定，属性取自当时交给 FreeRADIUS 的回复。",
          "Latest 200 platform decisions. Attributes reflect the reply prepared for FreeRADIUS.",
        )}
      </p>
      <div className="access-table">
        <table>
          <thead>
            <tr>
              {[
                tr("时间", "Time"),
                tr("用户 / 方式", "User / method"),
                tr("终端类型 / MAC", "Endpoint type / MAC"),
                tr("实例 / 设备", "Instance / NAS"),
                tr("授权结果", "Decision"),
                tr("命中策略", "Matched policy"),
                tr("当时的授权属性", "Recorded attributes"),
              ].map((h) => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((e, i) => {
              const d = readRadiusGrant(e.detail);
              const s = sources.find((s) => s.id === e.instance);
              const policy = String(e.policy || "");
              return (
                <tr key={String(e.time) + i}>
                  <td>
                    {new Date(String(e.time)).toLocaleString(
                      english ? "en-GB" : "zh-CN",
                      { hour12: false },
                    )}
                  </td>
                  <td>
                    {String(e.username)}
                    <small>{d && radiusMethodName(d.method)}</small>
                  </td>
                  <td>
                    {radiusEndpointLines(d?.endpoint, english, translate).map((line, index) =>
                      index === 0 ? <strong key={index}>{line}</strong> : <small key={index}>{line}</small>
                    )}
                  </td>
                  <td>
                    {(() => {
                      const entry = s?.devices.find(a => a.name === e.device || a.ip.replace(/\/(32|128)$/, "") === e.nas_ip);
                      return entry ? addressLabel(entry) : String(e.device || e.nas_ip);
                    })()}
                    <small>
                      {[
                        s?.name || tr("当前管理平台", "Current platform"),
                        e.site,
                        e.node,
                        e.port,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </small>
                  </td>
                  <td>
                    {e.result === "permit"
                      ? tr("允许", "Permit")
                      : tr("拒绝", "Deny")}
                    <small>{String(e.reason || "")}</small>
                  </td>
                  <td>
                    {policy && s?.policies.includes(policy) ? (
                      <a
                        href={
                          "#/policy?" +
                          new URLSearchParams({ source: s.id, rule: policy })
                        }
                      >
                        {policy}
                      </a>
                    ) : (
                      policy || "—"
                    )}
                    {d && (
                      <small>
                        {tr("配置版本", "Config version")} {d.version}
                      </small>
                    )}
                  </td>
                  <td>
                    {d
                      ? Object.keys(d.attributes).length
                        ? Object.entries(d.attributes).map(([name, values]) => (
                            <div key={name}>
                              {name} = {values.join(", ")}
                            </div>
                          ))
                        : "—"
                      : tr("未记录", "Not recorded")}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!rows.length && !problem && (
          <p role="status">
            {!log
              ? tr("正在读取记录…", "Loading…")
              : tr("暂无授权记录", "No authorization records")}
          </p>
        )}
      </div>
    </section>
  );
}
