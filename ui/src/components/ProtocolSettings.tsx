import {AccessMappings} from "./AccessMappings";
import {useEffect, useState} from "react";
import {downloadCertificate} from "./certificateRequests";
import {mfaModes} from "./MFAProtocolSettings";
import {integerInRange, isHostname, isIPAddress} from "../validation";
import {useFieldValidation} from "./FormValidation";

type Protocol="radius"|"tacacs";
type API={get<T>(path:string):Promise<T>;patch(path:string,values:unknown):Promise<unknown>};
type Authority={name:string;signing:boolean;expires:string};
type Certificate={name:string;not_after:string};
type Node={id:string;name?:string;site:string;enrolled?:boolean;disabled?:boolean;services?:string[];last_seen?:string;status?:{details?:{radius_certificate?:string};service_status?:Record<string,{reporting:boolean}>}};
type RadiusConfig={eap_ca?:string;eap_server_names?:string[];vendor_dictionary?:unknown};
type Translate=(zh:string,en:string)=>string;
const message=(e:unknown)=>e instanceof Error?e.message:String(e);
function ProtocolMFA({protocol,api,admin,tr}:{protocol:Protocol;api:API;admin:boolean;tr:Translate}){
  const [saved,setSaved]=useState<string|null>(null),[mode,setMode]=useState("enrolled");
  const [busy,setBusy]=useState(false),[error,setError]=useState(""),[notice,setNotice]=useState("");
  useEffect(()=>{let active=true;api.get<{value:Record<string,string>}>("/v1/settings/mfa-protocols").then(d=>{
    if(active){const v=d.value[protocol]||"enrolled";setSaved(v);setMode(v)}
  }).catch(e=>{if(active)setError(message(e))});return()=>{active=false}},[api,protocol]);
  return <section className="panel"><h2>{tr("登录验证","Login verification")}</h2>
    <form onSubmit={async e=>{e.preventDefault();if(busy)return;setBusy(true);setError("");setNotice("");try{
      await api.patch("/v1/settings/mfa-protocols",{[protocol]:mode});setSaved(mode);setNotice(tr("已保存，节点同步后生效。","Saved. Applies after node synchronization."));
    }catch(e){setError(message(e))}finally{setBusy(false)}}}>
      <label>{tr("默认双因素验证","Default MFA mode")}<select disabled={!admin||busy||saved===null} value={saved===null?"":mode} onChange={e=>{setMode(e.target.value);setNotice("")}}>
        {saved===null&&<option value="">{error?tr("读取失败","Unavailable"):tr("正在读取…","Loading…")}</option>}{mfaModes.map(([value,zh,en])=><option key={value} value={value}>{tr(zh,en)}</option>)}</select></label>
      <p>{tr("允许策略可以覆盖本协议的默认值。","A permit policy can override this default.")} {protocol==="tacacs"?tr("PAP 和 ASCII 支持密码紧接 6 位验证码。","For PAP and ASCII, append the six-digit code to the password."):tr("PAP 可通过二次提示验证动态码。无线 EAP-TLS 使用证书；如 VPN 需要动态码，可在无线允许策略中关闭动态码验证。","PAP supports an OTP challenge. EAP-TLS uses certificates. If VPN requires OTP, disable it in the wireless permit policy as needed.")}</p>
      {admin && <button className="button primary" disabled={busy||saved===null||saved===mode}>{tr("保存验证设置","Save verification settings")}</button>}
      {notice&&<p role="status">{notice}</p>}{error&&<p role="alert">{error}</p>}
    </form></section>;
}

function EAPSettings({api,admin,tr}:{api:API;admin:boolean;tr:Translate}){
  const [original,setOriginal]=useState<RadiusConfig|null>(null),[authorities,setAuthorities]=useState<Authority[]>([]);
  const [ca,setCA]=useState(""),[names,setNames]=useState(""),[dictionary,setDictionary]=useState("");
  const [busy,setBusy]=useState(false),[error,setError]=useState(""),[notice,setNotice]=useState("");
  useEffect(()=>{let active=true;Promise.all([api.get<{value:RadiusConfig}>("/v1/settings/radius"),api.get<Authority[]>("/v1/certificate-authorities")]).then(([{value},cas])=>{
    if(active){setOriginal(value);setCA(value.eap_ca||"");setNames((value.eap_server_names||[]).join("\n"));setDictionary(JSON.stringify(value.vendor_dictionary??[],null,2));setAuthorities(cas)}
  }).catch(e=>{if(active)setError(message(e))});return()=>{active=false}},[api]);
  const serverNames=[...new Set(names.split(/[,，\n]/).map(n=>n.trim().toLowerCase()).filter(Boolean))];
  const eligible=authorities.filter(a=>a.signing&&Date.parse(a.expires)>Date.now()+3600000);
  const selected=authorities.find(a=>a.name===ca);
  const caChanged=original!==null && ca!==(original.eap_ca||"");
  const namesChanged=original!==null && JSON.stringify(serverNames)!==JSON.stringify(original.eap_server_names||[]);
  const dictionaryChanged=original!==null && dictionary!==JSON.stringify(original.vendor_dictionary??[],null,2);
  const validation = useFieldValidation(() => ({
    eap_ca: caChanged && !!ca && !eligible.some(authority=>authority.name===ca) &&
      tr("请选择具备签发密钥且仍有效的 CA。","Select a valid CA with a signing key."),
    eap_server_names: namesChanged && (serverNames.length>32 || serverNames.some(name=>{
      const host=name.replace(/\.$/,"");
      return !isHostname(host) || isIPAddress(host);
    })) && tr("请输入最多 32 个 DNS 名称，每行一个。","Enter up to 32 DNS names, one per line."),
    vendor_dictionary: dictionaryChanged ? dictionaryIssue(dictionary, tr) : "",
  }));
  async function save(e:React.FormEvent<HTMLFormElement>){
    e.preventDefault();if(!admin||!original||busy||!validation.check(e.currentTarget))return;
    setError("");setNotice("");
    const change:RadiusConfig={};
    if(caChanged)change.eap_ca=ca;
    if(namesChanged)change.eap_server_names=serverNames;
    if(dictionaryChanged)change.vendor_dictionary=JSON.parse(dictionary);
    setBusy(true);
    try{const result=await api.patch("/v1/settings/radius",change) as {value:RadiusConfig};
      setOriginal(result.value);setCA(result.value.eap_ca||"");setNames((result.value.eap_server_names||[]).join("\n"));setDictionary(JSON.stringify(result.value.vendor_dictionary??[],null,2));setNotice(tr("已保存 EAP 配置，节点同步后会检查服务器证书。","Saved. Nodes check their server certificates after synchronization."));
    }catch(e){setError(message(e))}finally{setBusy(false)}
  }
  return <section className="panel"><h2>{tr("无线 802.1X 证书","Wireless 802.1X certificates")}</h2>
    <form noValidate onSubmit={save}><fieldset disabled={!admin||busy||!original}>
      <label>{tr("EAP 签发 CA","EAP issuing CA")}<select {...validation.field("eap_ca")} value={ca} onChange={e=>{setCA(e.target.value);setNotice("")}}>
        <option value="">{tr("未配置","Unconfigured")}</option>{ca && !eligible.some(a=>a.name===ca)&&<option disabled value={ca}>{ca} · {tr("不可签发","Unavailable")}</option>}
        {eligible.map(a=><option key={a.name}>{a.name}</option>)}</select>{validation.error("eap_ca")}</label>
      {original&&!eligible.length&&<p>{tr("暂无可签发的 CA。请先在「管理签发 CA」中创建具有签名密钥的 CA。","Create a CA with a signing key under Manage issuing CAs first.")}</p>}
      {selected&&<p>{tr("CA 到期日","CA expiry")} · {selected.expires.slice(0,10)}</p>}
      <label>{tr("额外的 RADIUS 服务器 DNS 名称","Additional RADIUS server DNS names")}<textarea {...validation.field("eap_server_names")} rows={2} placeholder="radius.example.com" value={names} onChange={e=>{setNames(e.target.value);setNotice("")}}/>{validation.error("eap_server_names")}</label>
      <p>{tr("每行一个名称。节点 ID 自动包含在证书中。终端的无线配置应校验 CA 和服务器名称。","Enter one name per line. Node IDs are included automatically. Configure wireless clients to validate the CA and server name.")}</p>
      <details><summary>{tr("高级 · RADIUS 厂商字典","Advanced · RADIUS vendor dictionary")}</summary><textarea {...validation.field("vendor_dictionary")} aria-label={tr("厂商字典 JSON","Vendor dictionary JSON")} rows={5} value={dictionary} onChange={e=>setDictionary(e.target.value)}/>{validation.error("vendor_dictionary")}</details>
      {caChanged&&original?.eap_ca&&<p role="status">{tr("更换 CA 会影响所有受管 RADIUS 节点。切换前先分发新的信任链和终端证书。","Changing the CA affects all managed RADIUS nodes. Distribute the new trust chain and client certificates before switching.")}</p>}
      {admin&&<button className="button primary" disabled={!caChanged&&!namesChanged&&!dictionaryChanged}>{tr("保存 EAP 设置","Save EAP settings")}</button>}
    </fieldset></form>
    {error&&<p role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
    <div className="protocol-links"><a href="#/ca">{tr("管理签发 CA","Manage issuing CAs")}</a>
    {original?.eap_ca&&<button className="button secondary compact" onClick={()=>downloadCertificate(original.eap_ca!,false,true).catch(e=>setError(message(e)))}>{tr("下载当前 CA 公钥证书","Download current CA certificate")}</button>}</div>
    <details><summary>{tr("终端证书配置与续期","Client setup and certificate renewal")}</summary>
      <ol><li>{tr("选择同一 CA 签发的客户端认证模板。终端生成私钥和 CSR，证书 CN 填写 Halocta Auth 能解析的登录名。","Use a client-authentication template issued by the same CA. Generate a key and CSR on the client and use its Halocta Auth login name as the certificate CN.")}</li>
      <li>{tr("安装已签发证书并与原私钥配对。SSID 选择 WPA2/WPA3-Enterprise；终端选择 EAP-TLS，并配置受信任 CA 和服务器名称。","Install the issued certificate with its original key. Use WPA2/WPA3-Enterprise on the SSID and configure EAP-TLS, trusted CA and server name on the client.")}</li>
      <li>{tr("节点证书最长 90 天，在到期前 30 天或有效期的最后三分之一（取较短者）开始自动申请续签。续签需要能联系管理端且 CA 有效。","Node certificates last up to 90 days. Automatic renewal starts in the shorter of the last 30 days or the last third of the validity period. It requires management connectivity and a valid CA.")}</li>
      <li>{tr("终端证书到期前重新申请、安装并测试新证书。已过期时，改用有线或其他可用网络领取新证书。CA 也有独立的到期日。","Request, install and test a new client certificate before expiry. If expired, use another available network to enroll. Track the CA expiry separately.")}</li></ol>
      <div className="protocol-links"><a href="#/ca-templates">{tr("证书模板","Certificate templates")}</a><a href="#/ca-requests">{tr("申请证书","Request certificates")}</a><a href="#/ca-inventory">{tr("证书清单","Certificate inventory")}</a></div>
    </details></section>;
}

function dictionaryIssue(text: string, tr: Translate): string {
  let value: unknown;
  try { value = JSON.parse(text); }
  catch { return tr("厂商字典须为有效的 JSON。", "Enter valid JSON for the vendor dictionary."); }
  if (!Array.isArray(value)) return tr("厂商字典须为 JSON 数组。", "Enter a JSON array of vendors.");
  const vendors = new Set<string>(), vendorIDs = new Set<number>(), attributes = new Set<string>();
  const validName = (name: unknown): name is string => typeof name==="string" && /^[A-Za-z][A-Za-z0-9-]*$/.test(name);
  for (const [index, vendor] of value.entries()) {
    if (!vendor || !validName(vendor.name) || !integerInRange(vendor.id,1,4294967295) ||
        vendors.has(vendor.name.toLowerCase()) || vendorIDs.has(vendor.id) || (vendor.attributes != null && !Array.isArray(vendor.attributes))) {
      return tr(`第 ${index+1} 个厂商的名称、编号或属性列表无效，或名称、编号重复。`, `Vendor ${index+1} has an invalid name, ID or attribute list, or a repeated name or ID.`);
    }
    vendors.add(vendor.name.toLowerCase()); vendorIDs.add(vendor.id);
    const numbers = new Set<number>();
    for (const [position, attribute] of (vendor.attributes ?? []).entries()) {
      if (!attribute || !validName(attribute.name) || !integerInRange(attribute.number,1,255) ||
          !["string","integer","octets","ipaddr","ipv6addr"].includes(attribute.type) ||
          attributes.has(attribute.name.toLowerCase()) || numbers.has(attribute.number)) {
        return tr(`第 ${index+1} 个厂商的第 ${position+1} 个属性无效或重复。`, `Attribute ${position+1} for vendor ${index+1} is invalid or repeated.`);
      }
      attributes.add(attribute.name.toLowerCase()); numbers.add(attribute.number);
    }
  }
  return "";
}

export function ProtocolSettings({protocol,api,admin,english}:{protocol:Protocol;api:API;admin:boolean;english:boolean}){
  const tr:Translate=(zh,en)=>english?en:zh;
  const radius=protocol==="radius",name=radius?"RADIUS":"TACACS+";
  const [nodes,setNodes]=useState<Node[]|null>(null),[certs,setCerts]=useState<Certificate[]>([]),[error,setError]=useState("");
  useEffect(()=>{let active=true;Promise.all([api.get<{nodes:Node[]}>("/v1/nodes"),radius?api.get<{certificates:Certificate[]}>("/v1/certificates"):Promise.resolve({certificates:[]})]).then(([d,c])=>{
    if(active){setNodes((d.nodes||[]).filter(n=>n.enrolled&&!n.disabled&&n.services?.includes(protocol)));setCerts(c.certificates||[])}
  }).catch(e=>{if(active)setError(message(e))});return()=>{active=false}},[api,protocol,radius]);
  const links=radius?[["#/deployment","站点 802.1X 与计费转发","Site 802.1X and accounting forwarding"],["#/authorization-profiles","RADIUS 接入权限","RADIUS Access Permissions"]]:[["#/shell-profiles","TACACS+ 登录权限","TACACS+ Login Permissions"],["#/command-sets","TACACS+ 命令规则","TACACS+ Command Rules"]];
  return <div className="protocol-settings"><div className="page-header"><div><h1>{name} {tr("设置","settings")}</h1>
    <p>{radius?tr("网络接入认证、计费与无线证书","Network access authentication, accounting and wireless certificates"):tr("设备管理登录、Shell 授权与命令控制","Device administration, shell authorization and command control")}</p></div></div>
    <div className="protocol-columns"><ProtocolMFA protocol={protocol} api={api} admin={admin} tr={tr}/>{radius&&<EAPSettings api={api} admin={admin} tr={tr}/>}</div>
    {radius && <AccessMappings api={api} admin={admin} english={english}/>}
    <section className="panel"><h2>{tr("站点服务节点","Site service nodes")}</h2><p>{radius?tr("默认端口：认证 UDP 1812，计费 UDP 1813。","Default ports: authentication UDP 1812, accounting UDP 1813."):tr("默认监听端口：TCP 49。","Default listener: TCP 49.")}</p>
    <table><thead><tr><th>{tr("站点","Site")}</th><th>{tr("节点","Node")}</th><th>{tr("服务状态","Service status")}</th>{radius&&<th>{tr("已签发服务器证书到期日","Issued server certificate expiry")}</th>}</tr></thead><tbody>
    {nodes?.map(n=><tr key={n.id}><td>{n.site}</td><td>{n.name||n.id}</td><td>{Date.now()-Date.parse(n.last_seen||"")>120000?tr("心跳已过期","Stale heartbeat"):n.status?.service_status?.[protocol]?.reporting?tr("已上报","Reporting"):tr("尚未上报","No service report")}</td>{radius&&<td>{certs.find(c=>c.name==="node:"+n.id)?.not_after||tr("无签发记录","No issuance record")}{n.status?.details?.radius_certificate&&<p role="status">{n.status.details.radius_certificate}</p>}</td>}</tr>)}
    {!nodes?.length&&<tr><td colSpan={radius?4:3}>{error||(!nodes?tr("正在读取…","Loading…"):tr("暂无承载此协议的已注册节点","No enrolled nodes for this protocol"))}</td></tr>}</tbody></table>
    <div className="protocol-links">{links.map(([href,zh,en])=><a key={href} href={href}>{tr(zh,en)}</a>)}<a href="#/policy">{tr("接入策略","Access policies")}</a></div></section></div>;
}
