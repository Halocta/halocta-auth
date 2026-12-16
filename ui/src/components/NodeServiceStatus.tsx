import { loginState, type LoginRole } from "./NodeInventory";
import { dhcpRuntime, type DHCPReport } from "./DHCPStatus";

export type ManagementHost = {
  hostname:string; agent_node:string; protocols:string[]; revision:number; applied:number;
  worker_seen:string|null; apply_error:string;
};
type Protocol = "tacacs"|"radius";
type Agent = {site?:string; disabled?:boolean; enrolled?:boolean; services?:string[]; service_revision?:number; last_seen?:string|null;
  status?:{services?:string[];details?:Record<string,unknown>;service_status?:Record<string,{reporting?:boolean;reported_s_ago?:number}> & {dhcp?:DHCPReport}}};
type State = {label:string;tone:string};
type Props = {
  en:boolean; management:boolean; global:boolean; dedicated:boolean; stale:boolean; busy:boolean; host?:ManagementHost;
  agent?:Agent; roles:LoginRole[]; ssoAvailable:boolean; change?:(key:string,on:boolean)=>void;
};
export function NodeServiceStatus({en,management,global,dedicated,stale,busy,host,agent,roles,ssoAvailable,change}:Props) {
  const say=(zh:string,eng:string)=>en?eng:zh;
  const state=(zh:string,eng:string,tone="pending"):State=>({label:say(zh,eng),tone});
  const off=state("未启用","Off","inactive"), running=state("运行中","Running","active"), unknown=state("状态未知","Unknown");
  const ownerOnline=!!agent?.last_seen && Date.now()-Date.parse(agent.last_seen)<120000;
  const controllerOnline=!!host?.worker_seen && Date.now()-Date.parse(host.worker_seen)<120000;
  const protocolControl=management?!!host:!!agent?.enrolled && !agent.disabled && agent.status?.details?.service_control===true;
  const protocolHint=management||dedicated||!change||protocolControl?"":agent?.disabled?say("节点已撤销，恢复后可管理服务。","Restore the revoked node to manage services."):
    !agent?.enrolled?say("节点注册后可管理服务。","Service controls are available after enrollment."):
    say("此节点需要支持远程启停的协议代理。请在节点软件中升级。","Update the node software to a supervised agent with remote service control.");
  const records:{key:string;name:string;status:State;on:boolean;observed?:string|null}[]=[];
  if(management) records.push({key:"management",name:say("平台管理","Platform management"),status:stale?unknown:running,on:true});
  if(!dedicated) for(const key of ["tacacs","radius"] as Protocol[]){
    const name=key==="tacacs"?"TACACS+":"RADIUS";
    const on=(management&&host?host.protocols:agent?.services||[]).includes(key);
    const report=agent?.status?.service_status?.[key];
    const configured=agent?.services?.includes(key)??false;
    let status=off;
    if(stale) status=unknown;
    else if(management && host && host.revision!==host.applied && (on || configured)){
      status=host.apply_error?state("配置失败","Apply failed"):!controllerOnline?state("等待主机连接","Awaiting host"):state("正在应用","Applying");
    } else if(!management && (agent?.service_revision||0)>Number(agent?.status?.details?.service_revision||0)
      && on!==Boolean(agent?.status?.services?.includes(key))){
      status=agent?.status?.details?.service_error_revision===agent?.service_revision?state("配置失败","Apply failed"):
        ownerOnline?state("正在应用","Applying"):state("等待节点连接","Awaiting node");
    } else if(on){
      if(agent?.disabled) status=state("节点已撤销","Node revoked");
      else if(!agent?.enrolled || !agent.last_seen) status=state("等待上报","Awaiting report");
      else if(!ownerOnline) status=state("节点离线","Node offline");
      else if(!report) status=state("等待服务上报","Awaiting service report");
      else status=report.reporting?running:state("无响应","Unresponsive");
    }
    const last=on&&agent?.last_seen&&report&&typeof report.reported_s_ago==="number"&&report.reported_s_ago>=0
      ? new Date(Date.parse(agent.last_seen)-1000*report.reported_s_ago).toISOString():null;
    records.push({key,name,status,on,observed:last});
  }
  const dhcp=agent?.status?.service_status?.dhcp;
  const status=dhcpRuntime(agent,en,dhcp?.desired_revision,dhcp?.ha?.role);
  const enabled=roles.filter(r=>r.enabled);
  if(global||roles.length){
    const live=enabled.filter(r=>!r.node_disabled&&r.key_matches&&r.last_seen&&Date.now()-Date.parse(r.last_seen)<=60000);
    const status=stale||(!ssoAvailable&&!!change)?unknown:!enabled.length?off:live.length===enabled.length?running:live.length?
      state("部分异常","Degraded"):!enabled[0].last_seen?state("等待上报","Awaiting report"):state(loginState(enabled[0],false),loginState(enabled[0],true));
    records.push({key:"sso",name:say("单点登录（SSO）","Single sign-on (SSO)"),status,on:!!enabled.length,
      observed:roles.map(r=>r.last_seen).filter((v):v is string=>!!v).sort().pop()});
  }
  const stamp=(v:string)=>new Date(v).toLocaleString(en?"en-GB":"zh-CN",{hour12:false});
  return <section className={"fleet-host-services"+(change?" editable":"")}><h3>{say("服务状态","Service status")}</h3>
    <ul>{records.map(r=><li key={r.key}><div><strong>{r.name}</strong>{r.observed&&<small>{say("最近上报","Last report")} · <time dateTime={r.observed}>{stamp(r.observed)}</time></small>}</div>
      <span className={"status-badge "+r.status.tone}>{r.status.label}</span>
      {change&&r.key!=="management"&&(r.key!=="sso"||global||r.on)&&<button type="button" className="button secondary compact"
        aria-label={(r.on?say("停用 ","Disable "):say("启用 ","Enable "))+r.name} disabled={busy||stale||(r.key==="sso"?!ssoAvailable||(!r.on&&(agent?.disabled||roles.some(role=>role.node_disabled))):!protocolControl)} onClick={()=>change(r.key,!r.on)}>
        {r.on?say("停用","Disable"):say("启用","Enable")}</button>}
    </li>)}
    {!dedicated && dhcp?.state && dhcp.state!=="disabled" && <li>
      <div><strong>{say("DHCP 与采集","DHCP and collection")}</strong>
        {agent?.site && <small className="fleet-dhcp-links">
          <a className="link-button" href={"#/dhcp-service?"+new URLSearchParams({site:agent.site})}>{say("地址作用域","Scopes")}</a>
          <a className="link-button" href={"#/endpoint-discovery?"+new URLSearchParams({site:agent.site,tab:"sources"})}>{say("采集来源","Sources")}</a>
        </small>}
        {!stale && status.detail && <small>{status.detail}</small>}
      </div>
      <span className={"status-badge "+(!stale && status.tone==="healthy"?"active":"pending")}>{stale?unknown.label:status.label}</span>
    </li>}</ul>{protocolHint&&<p>{protocolHint}</p>}
  </section>;
}
