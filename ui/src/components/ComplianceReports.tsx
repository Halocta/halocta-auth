import { downloadReportCSV } from "./reportCSV";
import { radiusMethodName } from "../radiusMethods";
import { useEffect, useState } from "react";

import "./reports.css";
import { AccessUsageReport } from "./AccessUsageReport";

type ReviewEvent = {time: string; actor: string; protocol: string; site: string; object: string; outcome: string; reason: string};
type Section = {total: number; events: ReviewEvent[] | null};
type Report = {
  from: string; until: string; total_auths: number; success_rate: number;
  failures: Section; denials: Section; administration: Section;
  top_users: {username:string;count:number;success:number}[];
  method_dist: {method:string;count:number}[];
};
type Review = "failures" | "denials" | "administration";
const methodName = (value:string) => ["saml","oidc","ascii"].includes(value) ? value.toUpperCase() : radiusMethodName(value);
type Props = {
  api: {get(path:string):Promise<Report>}; english:boolean;
  outcome:(result:string,protocol:string)=>string;
};

export function ComplianceReports(props:Props) {
  const [view,setView]=useState<"usage"|"review">("usage");
  const [reviewOpened,setReviewOpened]=useState(false);
  const en=props.english;
  return <section className="review-page"><div className="page-header"><h1>{en?"Access and compliance reports":"访问与合规报表"}</h1></div>
    <nav className="report-views" aria-label={en?"Report category":"报表类别"}>
      <button aria-pressed={view==="usage"} onClick={()=>setView("usage")}>{en?"Access usage":"接入使用分析"}</button>
      <button aria-pressed={view==="review"} onClick={()=>{setReviewOpened(true);setView("review")}}>{en?"Compliance review":"合规复核"}</button>
    </nav>
    <div hidden={view!=="usage"}><AccessUsageReport api={props.api} english={en}/></div>
    {reviewOpened && <div hidden={view!=="review"}><ComplianceReview {...props}/></div>}
  </section>;
}
function ComplianceReview({api,english,outcome}:Props) {
  const tr = (zh:string,en:string) => english ? en : zh;
  const [hours,setHours]=useState(168), [section,setSection]=useState<Review>("failures");
  const [report,setReport]=useState<Report|null>(null), [failed,setFailed]=useState(false);
  const [exportBusy,setExportBusy]=useState(false);
  const [exportError,setExportError]=useState(false);
  const [revision,setRevision]=useState(0);
  useEffect(()=>{
    let active=true;
    setReport(null);setFailed(false);setExportError(false);
    api.get("/v1/reports/summary?hours="+hours).then(data=>{if(active)setReport(data)}).catch(()=>{if(active)setFailed(true)});
    return ()=>{active=false};
  },[api,hours,revision]);
  const reviews = {
    failures: [tr("认证失败","Authentication failures"),tr("点击账号查看本周期内的失败记录，核对访问的设备或应用和失败原因。","Select an account to review failures for this period, including the device or application and the recorded reason.")],
    denials: [tr("授权拒绝","Authorization denials"),tr("核对被拒绝的设备访问或命令，以及当时命中的策略，确认拒绝符合授权范围。","Compare the denied access or command with the recorded policy and intended permissions.")],
    administration: [tr("管理操作","Administrative activity"),tr("核对操作人、操作时间和目标对象；涉及权限或策略变更时，对照变更工单。","Verify the actor, time and affected object. Match permission and policy changes to approved change records.")],
  };
  const keys:Review[]=["failures","denials","administration"];
  const fmt=(time:string)=>new Date(time).toLocaleString(english?"en-GB":"zh-CN",{hour12:false});
  const headers=[tr("发生时间","Time"),tr("账号","Account"),tr("协议 / 站点","Protocol / site"),tr("对象或命令","Object or command"),tr("结果 / 操作","Outcome / action"),tr("策略或原因","Policy or reason")];
  function cells(e:ReviewEvent,kind:Review) {
    const protocol=e.protocol==="tacacs"?"TACACS+":e.protocol.toUpperCase();
    return [fmt(e.time),e.actor,[protocol,e.site].filter(Boolean).join(" / "),e.object,kind==="failures"?(outcome(e.outcome,e.protocol)||e.outcome):kind==="denials"?tr("拒绝","Denied"):e.outcome,e.reason].map(v=>v||"—");
  }
  async function download(){
    if(!report)return;
    setExportBusy(true);setExportError(false);
    try{
      const q=new URLSearchParams({from:report.from,until:report.until});
      const date=new Date(report.until).toISOString().slice(0,10);
      await downloadReportCSV("/v1/reports/evidence.csv?"+q,"halocta-access-review-"+date+".csv");
    }catch{setExportError(true)}finally{setExportBusy(false)}
  }
  const selected=report?.[section];
  function evidenceLink(event:ReviewEvent) {
    if (!event.actor || event.actor === "—") return "";
    const params=new URLSearchParams({q:event.actor});
    if (section === "administration") return "#/audit-logs?"+params;
    if (section === "failures" && report) {
      params.set("source","local");
      params.set("result","failure");
      params.set("exclude_probes","1");
      params.set("hours",String(hours));
      params.set("from",report.from);
      params.set("before",report.until);
    }
    if (["radius","tacacs","sso"].includes(event.protocol)) params.set("protocol",event.protocol);
    if (section === "denials" && event.protocol === "tacacs") return "#/tacacs-authorization?"+params;
    if (section === "denials" && event.protocol === "radius") return "#/radius-authorization?"+params;
    return "#/authentication-log?"+params;
  }
  return <section className="compliance-review" aria-label={tr("合规复核","Compliance review")}>
    <div className="report-toolbar">
      <div className="report-fields">
        <label>{tr("报表周期","Reporting period")}
          <select value={hours} disabled={exportBusy} onChange={e=>setHours(Number(e.target.value))}>
            {[1,7,30,90].map(days=><option key={days} value={days*24}>{tr("最近 "+days+" 天","Last "+days+" days")}</option>)}
          </select>
        </label>
      </div>
      <div className="report-actions">
        <button className="button primary" disabled={!report || exportBusy} onClick={download}>{tr("导出复核证据 CSV","Export review evidence CSV")}</button>
      </div>
    </div>
    {exportError && <p role="alert">{tr("导出失败，请重试。","Export failed. Please retry.")}</p>}
    {failed ? <p role="alert">{tr("报表读取失败","Report unavailable")} <button className="text-button" onClick={()=>setRevision(v=>v+1)}>{tr("重试","Retry")}</button></p>
      : !report ? <p role="status">{tr("正在生成报表…","Generating report…")}</p> : <>
      <div className="review-period">{fmt(report.from)} — {fmt(report.until)} <span>{tr("认证请求","Authentication requests")} <b>{report.total_auths.toLocaleString()}</b> · {tr("成功率","Success rate")} <b>{report.total_auths?report.success_rate+"%":"—"}</b></span></div>
      <div className="review-choices" aria-label={tr("复核事项","Review areas")}>{keys.map(k=><button key={k} aria-pressed={k===section} onClick={()=>setSection(k)}><span>{reviews[k][0]}</span><strong>{report[k].total.toLocaleString()}</strong></button>)}</div>
      <section className="panel review-evidence"><header className="panel-heading"><div><h2>{reviews[section][0]}</h2><p>{reviews[section][1]}</p></div></header>
        {!!selected?.total && <p className="review-limit">{tr("按时间倒序，显示最近 "+(selected.events?.length??0)+" 条，共 "+selected.total+" 条。","Showing the latest "+(selected.events?.length??0)+" of "+selected.total+" events.")}</p>}
        {selected?.events?.length ? <div className="review-scroll" role="region" tabIndex={0} aria-label={reviews[section][0]}>
          <table>
            <thead><tr>{headers.map(h=><th key={h} scope="col">{h}</th>)}</tr></thead>
            <tbody>{selected.events.map((e,i)=>{
              const link = evidenceLink(e);
              return <tr key={i}>{cells(e,section).map((value,n)=><td key={n}>
                <span className="review-field" aria-hidden="true">{headers[n]}</span>
                {n===1 && link ? <a href={link} aria-label={tr("查找该账号的记录","Find records for account")+" "+value}>{value}</a> : value}
              </td>)}</tr>;
            })}</tbody>
          </table>
        </div>
        : <p className="monitor-empty">{tr("所选周期内没有此类记录。","No events of this kind in the selected period.")}</p>}
      </section>
      <div className="review-distribution">{[
        [tr("认证方式分布","Authentication methods"),(report.method_dist||[]).map(m=>[methodName(m.method),m.count])],
        [tr("认证次数最多的账号","Most active accounts"),(report.top_users||[]).map(u=>[u.username,u.count])]
      ].map(([title,items])=><section className="panel" key={String(title)}><header className="panel-heading"><h2>{String(title)}</h2></header>
        {(items as (string|number)[][]).length ? <ul>{(items as (string|number)[][]).map(([label,count])=><li key={label}><span>{label}</span><b>{count}</b></li>)}</ul> : <p className="monitor-empty">{tr("暂无认证记录","No authentication records")}</p>}
      </section>)}</div>
    </>}
  </section>;
}
