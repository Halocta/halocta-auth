import { useState, type ReactNode } from "react";
import { Icon } from "./Icon";
import "./briefing.css";

export const dashboardLinks = [
  "#/authentication-log?source=local&exclude_probes=1&hours=24",
  "#/authentication-log?source=local&exclude_probes=1&result=success&hours=24",
  "#/active-sessions",
  "#/authentication-log?source=local&exclude_probes=1&result=failure&hours=24",
];

type Hour = { hour: string; sso: number; radius: number; tacacs: number };
const protocols = [
  { label: "SSO", key: "sso" },
  { label: "RADIUS", key: "radius" },
  { label: "TACACS+", key: "tacacs" },
] as const;
type Translate = (key: string) => string;

function ActivityChart({ trend, series, chooseSeries, t, english, status }: {
  trend: Hour[]; series: string; chooseSeries: (value: string) => void; t: Translate;
  english: boolean; status: "loading" | "failed" | "ready";
}) {
  const [inspected, setInspected] = useState<number | null>(null);
  const [tabStop, setTabStop] = useState(0);
  const selected = protocols.filter(p => series === "Total" || p.label === series);
  const sums = trend.map(point => selected.reduce((count, p) => count + (point[p.key] || 0), 0));
  const peak = Math.max(0, ...sums);
  const unit = 10 ** Math.floor(Math.log10(Math.max(1, peak / 2)));
  const step = ([1, 2, 5, 10].find(n => n * unit >= peak / 2) ?? 10) * unit;
  const ceiling = step * 2;
  const point = inspected === null ? undefined : trend[inspected];
  const tickIndexes = [...new Set([0, .25, .5, .75, 1].map(n => Math.round((trend.length - 1) * n)))];
  const empty = status === "failed" ? t("Unavailable") : status === "loading" ? t("Loading…") :
    !peak ? (english ? "No authentications in this period" : "此时段暂无认证记录") : "";
  return <section className="activity-chart" aria-label={t("Authentication trends")}>
    <header><h2>{t("Authentication trends")}</h2>
      <div className="activity-filter" role="group" aria-label={english ? "Protocol filter" : "按协议筛选"}>
        {["Total", ...protocols.map(p => p.label)].map(label => <button key={label} type="button" aria-pressed={series === label}
          onClick={() => { chooseSeries(label); setInspected(null); }}>{t(label)}</button>)}
      </div>
    </header>
    <div className="plot-key" aria-live="polite">
      {point && <strong>{point.hour}</strong>}
      {selected.map(p => <span key={p.key}><i data-series={p.key}/>{p.label}{point && <b>{point[p.key] || 0}</b>}</span>)}
      <small>{english ? "Server time" : "服务端时间"}</small>
    </div>
    <div className="activity-plot">
      <div className="plot-scale" aria-hidden="true">{[ceiling, step, 0].map(n => <span key={n}>{n.toLocaleString(english ? "en" : "zh")}</span>)}</div>
      <div className="plot-grid">
        {empty && <span className="plot-message" role="status">{empty}</span>}
        {!!peak && <div className="plot-bars" onMouseLeave={() => setInspected(null)} onBlur={() => setInspected(null)}>
          {trend.map((hour, i) => <button key={hour.hour} type="button" className="plot-bucket"
            aria-label={[hour.hour, ...selected.map(p => p.label + " " + (hour[p.key] || 0))].join(" · ")}
            tabIndex={i === Math.min(tabStop, trend.length - 1) ? 0 : -1}
            onKeyDown={e => {
              const destination = {ArrowLeft: i-1, ArrowRight: i+1, Home: 0, End: trend.length-1}[e.key];
              if (destination === undefined) return;
              e.preventDefault();
              const next = Math.max(0, Math.min(trend.length - 1, destination));
              e.currentTarget.parentElement?.querySelectorAll("button")[next]?.focus();
            }}
            onPointerEnter={() => setInspected(i)} onFocus={() => {setTabStop(i); setInspected(i);}} onClick={() => setInspected(i)}>
            {selected.map(p => <i key={p.key} data-series={p.key} style={{height: ((hour[p.key] || 0) / ceiling * 100) + "%"}}/>)}
          </button>)}
        </div>}
      </div>
      {!!trend.length && <div className="plot-times">{tickIndexes.map(i => <span key={i}>{trend[i].hour}</span>)}</div>}
    </div>
  </section>;
}

export function ConsoleOverview({ english, t, metrics, updatedAt, refresh, trend, statsFailed, series, chooseSeries,
  briefing, healthPanel, alertPanel, breakdown, hasFailures }: {
  english: boolean; t: Translate; metrics: {label: string; value: string}[];
  updatedAt: string; refresh: () => void; trend: Hour[]; statsFailed: boolean;
  series: string; chooseSeries: (value: string) => void;
  briefing: ReactNode; healthPanel: ReactNode; alertPanel: ReactNode; breakdown: ReactNode; hasFailures: boolean;
}) {
  const locale = english ? "en" : "zh-CN";
  const date = new Intl.DateTimeFormat(locale, { month: "long", day: "numeric", weekday: "long" }).format(new Date());
  return <div className="overview">
    <header className="overview-header">
      <div><p className="overview-date">{date}</p><h1>{t("Monitoring overview")}</h1></div>
      <div className="overview-tools">
        <button className="overview-refresh" type="button" onClick={refresh} aria-label={t("Refresh")} title={t("Refresh")}>
          <Icon name="refresh" size={15}/><span>{t("Last updated {time}").replace("{time}", updatedAt || "—")}</span>
        </button>
        <a className="overview-planner" href="#/deployment-planner">{t("Site checks")}</a>
        <a className="overview-log" href="#/authentication-log">{t("Authentication log")}<Icon name="arrow" size={15}/></a>
      </div>
    </header>
    <div className="activity-deck">
      {briefing}
      <ActivityChart trend={trend} series={series} chooseSeries={chooseSeries} t={t} english={english}
        status={statsFailed ? "failed" : updatedAt ? "ready" : "loading"}/>
    </div>
    <section className="overview-readouts" aria-label={english ? "Authentication metrics" : "认证指标"}>
      {metrics.map((metric, i) => <a className="metric-card overview-readout" key={metric.label} href={dashboardLinks[i]}>
        <span className={'readout-icon tone-' + (i === 0 ? "total" : i-1)}><Icon name={["pulse", "shield", "server", "warning"][i]} size={18}/></span>
        <div><span>{metric.label}</span><strong>{metric.value}</strong></div>
        <Icon name="chevron" size={15}/>
      </a>)}
    </section>
    <div className="overview-lower">{healthPanel}{alertPanel}</div>
    <details className="overview-details" open={hasFailures || undefined}>
      <summary><Icon name="sliders" size={17}/>{english ? "Failure breakdown" : "失败分析"}<Icon name="down" size={15}/></summary>
      <div>{breakdown}</div>
    </details>
  </div>;
}
