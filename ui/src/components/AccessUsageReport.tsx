import { accessTypes } from "../accessTypes";
import { downloadReportCSV } from "./reportCSV";
import {useEffect, useState} from "react";

type Counts = {accounts:number; logins:number};
type Person = {username:string;source:string;logins:number;sites:number;first_seen:string;last_seen:string};
type Usage = Counts & {from:string;until:string;cross_site:number;repeat_accounts:number;people:Person[];site_options:string[];policy_options:string[];by_site:(Counts & {site:string})[];daily:(Counts & {day:string})[]};
type Reader = {get(path:string):Promise<unknown>};
const scenarios = [
  ...accessTypes.filter(([id])=>id!=="unknown" && id!=="mab"),
  ["endpoint","MAC 认证","MAC authentication"],["other","未识别的 RADIUS","Unidentified RADIUS"],["policy","指定 RADIUS 策略","Specific RADIUS policy"]
] as const;

export function AccessUsageReport({api,english}:{api:Reader;english:boolean}){
  const tr=(zh:string,en:string)=>english?en:zh;
  const [scenario,setScenario]=useState("vpn"),[days,setDays]=useState(30);
  const [site,setSite]=useState<string|null>(null),[policy,setPolicy]=useState(""),[page,setPage]=useState(1);
  const [asOf,setAsOf]=useState(()=>new Date().toISOString());
  const [data,setData]=useState<Usage|null>(null),[failed,setFailed]=useState(false),[downloading,setDownloading]=useState(false),[exportError,setExportError]=useState(false);
  const params=new URLSearchParams({scenario,days:String(days),until:asOf,page:String(page)});
  if(site!==null)params.set("site",site);
  if(scenario==="policy")params.set("policy",policy);
  const path="/v1/reports/usage?"+params;
  useEffect(()=>{
    let active=true;
    setData(null);setFailed(false);setExportError(false);
    api.get(path).then(v=>{if(active)setData(v as Usage)}).catch(()=>{if(active)setFailed(true)});
    return ()=>{active=false};
  },[path,api]);
  async function download(){
    setDownloading(true);setExportError(false);
    try{
      await downloadReportCSV(path+"&format=csv","halocta-"+scenario+"-"+asOf.slice(0,10)+".csv");
    }catch{setExportError(true)}finally{setDownloading(false)}
  }
  const endpoint=scenario==="endpoint";
  const unit=endpoint?tr("终端标识","Endpoint IDs"):tr("去重账号","Distinct accounts");
  const scope=scenarios.find(s=>s[0]===scenario)!;
  const label=english?scope[2]:scope[1];
  const needsPolicy=scenario==="policy" && !policy;
  // Keep an active filter visible when the new period has no matching events.
  const siteOptions=data?.site_options??[];
  const policyOptions=data?.policy_options??[];
  const sites=site!==null && !siteOptions.includes(site)?[site,...siteOptions]:siteOptions;
  const policies=policy && !policyOptions.includes(policy)?[policy,...policyOptions]:policyOptions;
  const fmt=(v:string)=>new Date(v).toLocaleString(english?"en-GB":"zh-CN",{hour12:false});
  const changeScenario=(value:string)=>{setScenario(value);setSite(null);setPage(1)};
  const daily=new Map(data?.daily.map(d=>[d.day,d.accounts]));
  const dayKeys:string[]=[];
  if(data){
    const start=new Date(data.from.slice(0,10)+"T00:00:00Z").getTime(),end=Date.parse(data.until);
    for(let n=start;n<end;n+=86400000) dayKeys.push(new Date(n).toISOString().slice(0,10));
  }
  const peak=Math.max(1,...daily.values());
  return <section className="usage-report">
    <div className="report-toolbar usage-controls">
      <div className="report-fields">
        <label>{tr("接入场景","Access scenario")}
          <select value={scenario} onChange={e=>changeScenario(e.target.value)}>
            {scenarios.map(([v,zh,en])=><option key={v} value={v}>{tr(zh,en)}</option>)}
          </select>
        </label>
        {scenario==="policy" && <label>{tr("命中策略","Matched policy")}
          <select value={policy} onChange={e=>{setPolicy(e.target.value);setSite(null);setPage(1)}}>
            <option value="">{tr("选择策略","Choose policy")}</option>
            {policies.map(p=><option key={p}>{p}</option>)}
          </select>
        </label>}
        <label>{tr("站点","Site")}
          <select value={site===null?"all":"site:"+site} onChange={e=>{setSite(e.target.value==="all"?null:e.target.value.slice(5));setPage(1)}}>
            <option value="all">{tr("全部站点","All sites")}</option>
            {sites.map(s=><option key={s} value={"site:"+s}>{s||tr("未上报站点","Unreported site")}</option>)}
          </select>
        </label>
        <label>{tr("统计周期","Reporting period")}
          <select value={days} onChange={e=>{setDays(Number(e.target.value));setPage(1);setAsOf(new Date().toISOString())}}>
            {[1,7,30,90].map(d=><option key={d} value={d}>{tr("最近 "+d+" 天","Last "+d+" days")}</option>)}
          </select>
        </label>
      </div>
      <div className="report-actions">
        <button className="button secondary" onClick={()=>{setAsOf(new Date().toISOString());setPage(1)}}>{tr("刷新","Refresh")}</button>
        <button className="button primary" disabled={needsPolicy||!data?.accounts||downloading} onClick={download}>{tr("导出使用清单 CSV","Export usage CSV")}</button>
      </div>
    </div>
    {exportError && <p role="alert">{tr("导出失败，请重试","Export failed. Please retry.")}</p>}
    {failed?<p role="alert">{tr("统计读取失败，请刷新重试。","Could not load usage. Refresh to retry.")}</p>:!data?<p role="status">{tr("正在统计…","Loading usage…")}</p>:needsPolicy?
      <p role="status">{policies.length?tr("请选择要统计的 RADIUS 策略。","Choose a RADIUS policy to view usage."):tr("所选周期内没有可供统计的 RADIUS 策略，可更改统计周期。","No RADIUS policies were recorded in this period. Try a different reporting period.")}</p>:<>
      <div className="usage-kpis">
        <div><span>{label} · {unit}</span><strong>{data.accounts.toLocaleString()}</strong></div>
        <div><span>{tr("成功认证次数","Successful authentications")}</span><strong>{data.logins.toLocaleString()}</strong></div>
        <div><span>{(endpoint?tr("多次认证的终端","Repeat endpoints"):tr("多次登录的账号","Repeat accounts"))}</span><strong>{data.repeat_accounts.toLocaleString()}</strong></div>
        <div><span>{(endpoint?tr("跨站点终端","Multi-site endpoints"):tr("跨站点账号","Multi-site accounts"))}</span><strong>{data.cross_site.toLocaleString()}</strong></div>
      </div>
      <p className="usage-basis">{tr("按来源和登录名去重；记录成功认证，未验证会话时长。","Deduplicated by identity source and login. Counts successful authentications; session duration is unverified.")}
      {(scenario==="vpn" || scenario.startsWith("vpn-")) && <> {tr("统计策略指定或设备属性识别的 VPN 认证。旧记录可","Counts VPN access classified by policy or device attributes. For older records, ")}<button className="link-button" onClick={()=>changeScenario("policy")}>{tr("按指定策略查询","select a policy")}</button>。</>}
      {scenario==="other" && tr(" 此处包含缺少接入类型的历史记录。"," Includes historical records without an access type.")}
      {scenario==="management" && tr(" 包含 TACACS+ 登录和 RADIUS 管理登录，不含提权及命令授权。"," Counts TACACS+ and RADIUS administration logins.")}
      </p>
      <div className="usage-charts">
        <section className="panel"><header className="panel-heading"><div><h2>{tr("每日活跃"+(endpoint?"终端":"账号"),endpoint?"Daily active endpoints":"Daily active accounts")}</h2><p>UTC · {dayKeys[0]} — {dayKeys[dayKeys.length-1]}</p></div></header>
          <div className="usage-trend"><div className="usage-bars" aria-label={tr("按日去重的使用量","Distinct identities per day")}>{dayKeys.map(day=>{
            const count=daily.get(day)||0;return <div key={day} title={day+" · "+count} aria-label={day+" · "+count}><i style={{height:count?Math.max(3,100*count/peak)+"%":"1px"}}/></div>
          })}</div><div className="usage-axis"><span>{dayKeys[0]}</span><span>{tr("单日峰值","Daily peak")} {Math.max(0,...daily.values())}</span><span>{dayKeys[dayKeys.length-1]}</span></div></div>
        </section>
        <section className="panel"><header className="panel-heading"><h2>{tr("站点使用分布","Usage by site")}</h2></header><div className="usage-sites">
        {data.by_site.length?<table><thead><tr><th>{tr("站点","Site")}</th><th>{unit}</th><th>{tr("认证次数","Logins")}</th></tr></thead><tbody>{data.by_site.map(s=><tr key={s.site}><td><button className="link-button" onClick={()=>{setSite(s.site);setPage(1)}}>{s.site||tr("未上报站点","Unreported site")}</button></td><td>{s.accounts}</td><td>{s.logins}</td></tr>)}</tbody></table>:<p className="monitor-empty">{tr("本周期没有匹配记录","No matching records in this period")}</p>}</div></section>
      </div>
      <section className="panel review-evidence usage-people"><header className="panel-heading"><div><h2>{endpoint?tr("终端清单","Endpoint list"):tr("使用账号清单","Accounts using this service")}</h2><p>{fmt(data.from)} — {fmt(data.until)}</p></div></header>
        {data.people.length?<div className="review-scroll" role="region" tabIndex={0} aria-label={endpoint?tr("终端清单","Endpoint list"):tr("使用账号清单","Accounts using this service")}><table><thead><tr>{[endpoint?tr("终端","Endpoint"):tr("账号","Account"),tr("身份源","Identity source"),tr("认证次数","Logins"),tr("站点数","Named sites"),tr("首次认证","First in period"),tr("最近认证","Latest in period")].map(c=><th key={c}>{c}</th>)}</tr></thead><tbody>
        {data.people.map(p=><tr key={JSON.stringify([p.source,p.username])}><td>{p.username}</td><td>{p.source||"—"}</td><td>{p.logins}</td><td>{p.sites}</td><td>{fmt(p.first_seen)}</td><td>{fmt(p.last_seen)}</td></tr>)}</tbody></table></div>:<p className="monitor-empty">{tr("所选范围没有成功认证记录。","No successful authentications match these filters.")}</p>}
        {data.accounts>25 && <div className="pagination"><button aria-label={tr("上一页","Previous page")} disabled={page===1} onClick={()=>setPage(page-1)}>‹</button><span>{page} / {Math.ceil(data.accounts/25)}</span><button aria-label={tr("下一页","Next page")} disabled={page*25>=data.accounts} onClick={()=>setPage(page+1)}>›</button></div>}
      </section>
    </>}
  </section>;
}
