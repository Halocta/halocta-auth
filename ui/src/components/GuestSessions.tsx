import { Fragment, useEffect, useRef, useState } from "react";
import { getLang, t } from "../consoleI18n";
import { canonicalEndpointMAC } from "../radiusEndpoint";
import { Icon } from "./Icon";
import { useModalDialog } from "./useModalDialog";
import "./guest-sessions.css";

type GuestSession = {
  site: string; node: string; portal: string; mac: string; nas: string; device: string;
  ip?: string; ssid?: string; method: "self-register" | "sponsor";
  visitor?: string; company?: string; approver?: string; policy: string; endpoint_group?: string;
  started_at: string; expires_at: string; remember_until?: string; resumed: boolean;
  reported_at: string; source: "gateway" | "cwa";
};
type Report = {
  sessions: GuestSession[] | null; reporting_nodes: number; truncated: boolean; server_time: string;
};
type Reader = { get<T>(path: string): Promise<T> };
type Snapshot = { rows: GuestSession[]; nodes: number; truncated: boolean; received: number; clockOffset: number };

const tr = (zh: string, en: string) => getLang() === "en" ? en : zh;
const source = (r: GuestSession) => r.source === "cwa" ? "Cisco CWA" : tr("通用网关", "Gateway");
const method = (r: GuestSession) => r.method === "sponsor" ? tr("员工审批", "Staff approval") : tr("自助登记", "Self-service");
const key = (r: GuestSession) => JSON.stringify([r.site,r.node,r.portal,r.mac,r.nas,r.ssid,r.started_at,r.source]);
const timestamp = (value: string) => new Date(value).toLocaleString(getLang() === "en" ? "en-GB" : "zh-CN", {hour12:false});

// The management service discards reports after 45 seconds, independently of
// the guest access deadline. Apply both deadlines even between refreshes.
const reportLifetime = 45_000;
function deadline(r: GuestSession) {
  return Math.min(Date.parse(r.expires_at), Date.parse(r.reported_at) + reportLifetime);
}

export function SessionViews({guests = false}: {guests?: boolean}) {
  return <nav className="report-views session-views" aria-label={tr("会话视图", "Session view")}>
    <button type="button" aria-pressed={!guests} onClick={() => {if (guests) location.hash = "/active-sessions"}}>
      RADIUS / TACACS+
    </button>
    <button type="button" aria-pressed={guests} onClick={() => {if (!guests) location.hash = "/active-sessions?view=guests"}}>
      {tr("访客登记", "Guest registrations")}
    </button>
  </nav>;
}

function GuestDetails({row, now, close}: {row: GuestSession; now: number; close: () => void}) {
  const dialog = useModalDialog();
  const fields = [
    [tr("姓名","Name"), row.visitor], [tr("公司","Company"), row.company],
    [tr("登记方式","Registration"), method(row)], [tr("审批人","Approver"), row.approver],
    [t("Site"), row.site], [tr("门户","Portal"), row.portal], [t("Node"), row.node],
    [tr("接入方式","Source"), source(row)], [tr("接入设备","Access device"), row.device],
    ["NAS", row.nas], ["SSID", row.ssid], ["MAC", row.mac], [t("Client IP"), row.ip],
    [tr("访问规则","Access rule"), row.policy], [t("Endpoint Group"), row.endpoint_group],
    [tr("本次按 MAC 免登","Resumed by MAC"), row.resumed ? tr("是","Yes") : tr("否","No")],
    [tr("免登截止","Remembered until"), row.remember_until ? timestamp(row.remember_until) +
      (Date.parse(row.remember_until) <= now ? tr("（已到期）"," (expired)") : "") : undefined],
    [tr("放行时间","Access granted"), timestamp(row.started_at)], [tr("放行到期","Access expires"), timestamp(row.expires_at)],
    [tr("节点上报时间","Reported at"), timestamp(row.reported_at)]
  ];
  return <dialog ref={dialog} className="event-dialog business-record guest-session-dialog"
    aria-labelledby="guest-title" onCancel={e => {e.preventDefault();close()}}>
    <header><div><small>{tr("访客登记详情","Guest registration details")}</small>
      <h2 id="guest-title">{row.visitor || row.mac}</h2></div>
      <button className="icon-button" type="button" aria-label={t("Close")} onClick={close}><Icon name="close"/></button>
    </header>
    <dl>{fields.map(([label,value]) => <Fragment key={label}><dt>{label}</dt><dd>{value || "—"}</dd></Fragment>)}</dl>
  </dialog>;
}

export function GuestSessions({api}: {api: Reader}) {
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [clock, setClock] = useState(Date.now);
  const [selected, select] = useState<string>();
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);
  const [revision, retry] = useState(0);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let active = true, pending = false;
    async function refresh() {
      setClock(Date.now());
      if (pending || document.hidden) return;
      pending = true;
      setLoading(true);
      try {
        const report = await api.get<Report>("/v1/sessions/guests");
        if (!active) return;
        const received = Date.now(), server = Date.parse(report.server_time);
        if (!Number.isFinite(server) || !(report.sessions === null || Array.isArray(report.sessions))) throw new Error();
        setSnapshot({rows: report.sessions || [], nodes: report.reporting_nodes, truncated: report.truncated,
          received, clockOffset: server - received});
        setClock(received);
        setFailed(false);
      } catch {
        if (active) { setSnapshot(undefined); select(undefined); setFailed(true); }
      } finally {
        pending = false;
        if (active) setLoading(false);
      }
    }
    void refresh();
    const timer = window.setInterval(refresh, 10_000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      active = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [api,revision]);

  const now = clock + (snapshot?.clockOffset || 0);
  const rows = (snapshot?.rows || []).filter(r => deadline(r) > now);
  const detail = selected ? rows.find(r => key(r) === selected) : undefined;
  useEffect(() => {
    if (selected && !detail) select(undefined);
  }, [detail,selected]);
  useEffect(() => {
    if (!snapshot) return;
    // Wake up at the next expiry, including while the details dialog is open.
    let next = snapshot.received + reportLifetime;
    for (const row of snapshot.rows) {
      const until = deadline(row) - snapshot.clockOffset;
      if (until > clock) next = Math.min(next, until);
    }
    if (detail?.remember_until) {
      const until = Date.parse(detail.remember_until) - snapshot.clockOffset;
      if (until > clock) next = Math.min(next, until);
    }
    if (next <= clock) return;
    const timer = window.setTimeout(() => setClock(Date.now()), Math.max(1, next - Date.now()));
    return () => window.clearTimeout(timer);
  }, [clock,detail,snapshot]);

  const needle = search.trim().toLocaleLowerCase(), mac = canonicalEndpointMAC(search);
  const results = rows.filter(r => !needle || (mac && canonicalEndpointMAC(r.mac) === mac) ||
    [r.visitor,r.company,r.approver,r.mac,r.ip,r.site,r.portal,r.device,r.ssid,r.policy,r.endpoint_group]
      .some(value => value?.toLocaleLowerCase().includes(needle)));
  const size = 25, pages = Math.max(1,Math.ceil(results.length / size)), current = Math.min(page,pages);
  const shown = results.slice((current-1)*size,current*size);
  const headers = [tr("访客","Visitor"),tr("登记方式","Registration"),tr("MAC 与 IP","MAC and IP"),
    tr("站点与门户","Site and portal"),tr("访问规则","Access rule"),tr("放行到期","Access expires"),t("Actions")];
  const manualRefresh = () => retry(n => n+1);

  return <section className="panel table-panel business-inventory guest-session-panel" aria-label={tr("访客登记","Guest registrations")}>
    <div className="table-toolbar">
      <div className="table-search"><Icon name="search" size={16}/>
        <input type="search" ref={input} value={search} aria-label={tr("搜索访客登记","Search guest registrations")}
          placeholder={tr("搜索姓名、MAC、IP 或审批人","Name, MAC, IP or approver")}
          onChange={e => {setSearch(e.target.value);setPage(1)}}/>
      </div>
      <span className="toolbar-spacer"/>
      {snapshot && clock < snapshot.received + reportLifetime && <span className="table-updated">
        {tr("上报节点","Reporting nodes")} {snapshot.nodes} · {tr("有效记录","Valid records")} {rows.length}
      </span>}
      <span className="table-updated">{loading ? t("Loading…") : snapshot ?
        t("Last successful refresh")+" "+new Date(snapshot.received + snapshot.clockOffset).toLocaleTimeString(getLang()==="en" ? "en-GB" : "zh-CN", {hour12:false}) : ""}</span>
      <button type="button" className="icon-button bordered" aria-label={t("Refresh")} title={t("Refresh")}
        disabled={loading} onClick={manualRefresh}><Icon name="refresh" size={16}/></button>
    </div>
    {snapshot?.truncated && <p role="status" className="guest-report-note">{tr(
      "节点上报的记录超过显示上限。搜索仅覆盖已返回的记录。","Only a subset of reported records is available. Search covers this subset.")}</p>}
    {failed ? <p className="resource-load-error" role="alert">
      {tr("无法读取访客登记，请重试。","Could not load guest registrations.")}
      <button className="link-button" type="button" disabled={loading} onClick={manualRefresh}>{t("Retry")}</button>
    </p> : snapshot && (shown.length ? <>
      <div className="table-scroll"><table className="data-table guest-session-table">
        <thead><tr>{headers.map(label => <th key={label} scope="col">{label}</th>)}</tr></thead>
        <tbody>{shown.map(r => <tr key={key(r)}>
          <td data-label={headers[0]}><button type="button" className="link-button" onClick={() => select(key(r))}>
            {r.visitor || tr("未填写姓名","Name not provided")}</button>{r.company && <small>{r.company}</small>}</td>
          <td data-label={headers[1]}>{method(r)}{r.approver && <small>{r.approver}</small>}</td>
          <td data-label={headers[2]}>{r.mac}<small>{r.ip || "—"}</small></td>
          <td data-label={headers[3]}>{r.site}<small>{r.portal}</small></td>
          <td data-label={headers[4]}>{r.policy || "—"}{r.endpoint_group && <small>{r.endpoint_group}</small>}</td>
          <td data-label={headers[5]}>{timestamp(r.expires_at)}{r.resumed && <small>{tr("本次按 MAC 免登","Resumed by MAC")}</small>}</td>
          <td><button type="button" className="link-button" onClick={() => select(key(r))}>{t("View")}</button></td>
        </tr>)}</tbody>
      </table></div>
      <div className="pagination">
        <span>{t("Showing")} {(current-1)*size+1}–{Math.min(results.length,current*size)} / {results.length}</span>
        <button type="button" aria-label={t("Previous page")} disabled={current===1} onClick={() => setPage(current-1)}>‹</button>
        <span className="current" aria-current="page">{current}</span>
        <button type="button" aria-label={t("Next page")} disabled={current===pages} onClick={() => setPage(current+1)}>›</button>
      </div>
    </> : <div role="status" className="empty-state">
      <h3>{!snapshot.nodes || clock >= snapshot.received + reportLifetime
        ? tr("暂无节点上报","No recent node reports")
        : rows.length ? tr("未找到匹配的访客","No matching visitors") : tr("暂无有效的访客登记","No current guest registrations")}</h3>
      {needle && <button className="button secondary compact" type="button" onClick={() => {setSearch("");setPage(1);input.current?.focus()}}>
        {tr("清除搜索","Clear search")}</button>}
    </div>)}
    {detail && <GuestDetails row={detail} now={now} close={() => select(undefined)}/>}
  </section>;
}
