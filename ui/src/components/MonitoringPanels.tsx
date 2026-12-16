export type FailureGroup = {
  dimension: "site" | "result";
  label: string;
  protocol: string;
  current: number;
  previous: number;
};

export function MonitoringPanels({ groups, english, outcome }: {
  groups: FailureGroup[] | null;
  english: boolean;
  outcome: (result: string) => string;
}) {
  const tr = (zh: string, en: string) => english ? en : zh;
  const sites = groups?.filter(g => g.dimension === "site") || [];
  const results = groups?.filter(g => g.dimension === "result") || [];
  const empty = groups === null ? tr("暂无统计数据", "Statistics unavailable") : tr("过去 24 小时没有认证失败", "No authentication failures in the last 24 hours");
  return <>
    <section className="panel monitor-breakdown">
      <header className="panel-heading"><div><h2>{tr("站点认证失败", "Authentication failures by site")}</h2><p>{tr("按失败次数排序，与前 24 小时比较", "Ranked by failures, compared with the previous 24 hours")}</p></div></header>
      {sites.length ? <table><thead><tr>{[tr("站点","Site"),tr("协议","Protocol"),tr("失败次数","Failures"),tr("较上期","Change")].map(label=><th key={label}>{label}</th>)}</tr></thead>
        <tbody>{sites.map(g => {
          const diff = g.current - g.previous;
          const query = new URLSearchParams({protocol:g.protocol, site: g.label || "-", result:"failure", exclude_probes:"1", source:"local", hours:"24"});
          return <tr key={g.protocol + "/" + g.label}><td><a href={'#/authentication-log?' + query}>{g.label || tr("未记录站点","Unassigned")}</a></td>
            <td>{g.protocol === 'sso' ? 'SSO' : g.protocol === 'radius' ? 'RADIUS' : 'TACACS+'}</td><td>{g.current}</td><td className={diff > 0 ? "monitor-rise" : ""}>{diff > 0 ? "+" : ""}{diff}</td></tr>;
        })}</tbody></table> : <p className="monitor-empty">{empty}</p>}
    </section>
    <section className="panel monitor-breakdown"><header className="panel-heading"><div><h2>{tr("失败类型分布","Failure categories")}</h2><p>{tr("过去 24 小时最常见的认证失败类型","Most frequent authentication outcomes in the last 24 hours")}</p></div></header>
      {results.length ? <ol className="monitor-ranks">{results.map(g=><li key={g.label}>
        <span>{outcome(g.label) || g.label}</span><strong>{g.current}</strong><progress aria-label={outcome(g.label) || g.label} max={results[0].current} value={g.current}/>
      </li>)}</ol> : <p className="monitor-empty">{empty}</p>}
    </section>
  </>;
}
