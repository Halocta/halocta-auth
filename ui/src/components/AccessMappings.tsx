import { useEffect, useState } from "react";
import { accessTypes, accessLabel } from "../accessTypes";
import { useFieldValidation } from "./FormValidation";

type Device = {name:string; ip:string; parent_device?:string; vdom?:string; auth_protocols?:string[]; radius_secret_set?:boolean};
type Mapping = {device:string; ip:string; attribute:string; value:string; access_type:string};
type Settings = {value:{access_mappings?:Mapping[]}};
type API = {get<T>(path:string):Promise<T>; patch(path:string,values:unknown):Promise<unknown>};

export function AccessMappings({api,admin,english}:{api:API;admin:boolean;english:boolean}) {
  const tr = (zh:string,en:string)=>english ? en : zh;
  const [devices,setDevices]=useState<Device[]>([]);
  const [saved,setSaved]=useState<Mapping[]|null>(null);
  const [rows,setRows]=useState<Mapping[]>([]);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [notice,setNotice]=useState("");
  useEffect(()=>{
    let active=true;
    Promise.all([api.get<Settings>("/v1/settings/radius"),api.get<{devices:Device[]}>("/v1/devices")])
      .then(([settings,inventory])=>{
        if(!active)return;
        const mappings=settings.value.access_mappings || [];
        setSaved(mappings);
        setRows(mappings);
        setDevices((inventory.devices||[]).filter(d=>d.radius_secret_set && (!d.auth_protocols || d.auth_protocols.includes("radius"))
          && (!d.ip.includes("/") || d.ip.endsWith(d.ip.includes(":")?"/128":"/32"))));
      }).catch(e=>{if(active)setError(String(e))});
    return ()=>{active=false};
  },[api]);
  const changed=!!saved && JSON.stringify(rows)!==JSON.stringify(saved);
  const registered=(r:Mapping)=>devices.some(d=>d.name===r.device && d.ip===r.ip);
  const validation=useFieldValidation(()=>{
    const issues:Record<string,string>={};
    rows.forEach((r,i)=>{
      if(!registered(r)) issues["device-"+i]=tr("请选择有效的 RADIUS 发送地址。","Choose a registered RADIUS sender.");
      if(!r.value || r.value.trim()!==r.value || /[\x00-\x1f\x7f-\x9f]/.test(r.value) || new TextEncoder().encode(r.value).length>253)
        issues["match-"+i]=tr("请输入 1 至 253 字节的属性值，首尾不留空格。","Enter 1–253 bytes without leading or trailing spaces.");
      else if(rows.slice(0,i).some(p=>p.device===r.device && p.ip===r.ip && p.attribute===r.attribute && p.value===r.value))
        issues["match-"+i]=tr("此地址已有相同条件。","This sender already has the same condition.");
      if(!r.access_type) issues["type-"+i]=tr("请选择具体的接入类型。","Choose a specific access type.");
    });
    return issues;
  });
  function change(next:Mapping[]) {
    setError("");setNotice("");setRows(next);
  }
  function update(i:number,patch:Partial<Mapping>) {
    change(rows.map((r,j)=>i===j ? {...r,...patch} : r));
  }

  return <section className="panel access-mappings" aria-labelledby="access-mappings-title">
    <h2 id="access-mappings-title">{tr("接入类型识别","Access type identification")}</h2>
    <p>{tr("单一业务可直接在访问规则中指定接入类型。多个业务共用策略时，可为未识别的请求补充设备属性规则。请使用业务专用的值，避免误判。","Set an access type on a dedicated policy. For policies shared across services, map only service-specific attributes on unidentified requests.")}</p>
    <details>
      <summary>{tr("查看六家厂商的识别依据","View evidence for six vendors")}</summary>
      <ul>
        <li>{tr("FortiGate 使用 Connect-Info 区分 SSL VPN、IPsec、管理登录、门户和设备测试。","FortiGate Connect-Info distinguishes SSL VPN, IPsec, administrative access, web logins and tests.")}</li>
        <li>{tr("Cisco ASA 使用 ClientType 和 SessionType 分别识别 VPN 认证与计费。","Cisco ASA uses ClientType for VPN authentication and SessionType for accounting.")}</li>
        <li>{tr("华为使用 Huawei-Auth-Type，Aruba 使用 Aruba-Essid-Name。H3C 和锐捷可通过 Called-Station-Id 中的 SSID 识别无线接入。","Huawei uses Huawei-Auth-Type and Aruba uses Aruba-Essid-Name. H3C and Ruijie can report a wireless SSID in Called-Station-Id.")}</li>
        <li>{tr("只上报 Virtual 或使用 PAP 时，系统无法确认 VPN。补充规则要求属性值完全相同，区分大小写。","Virtual ports or PAP alone cannot identify VPN. Rule values require an exact, case-sensitive match.")}</li>
      </ul>
    </details>
    <form noValidate onSubmit={async e=>{
      e.preventDefault();
      if(!admin||busy||!changed||!validation.check(e.currentTarget))return;
      setBusy(true);setError("");setNotice("");
      try{
        const result=await api.patch("/v1/settings/radius",{access_mappings:rows}) as Settings;
        const next=result.value.access_mappings || [];
        setSaved(next);setRows(next);
        setNotice(tr("已保存。节点同步后，新请求将使用这些识别规则。","Saved. Rules apply to new requests after node synchronization."));
      }catch(e){setError(String(e))}finally{setBusy(false)}
    }}>
      <fieldset disabled={!admin||busy||!saved}>
        {rows.map((r,i)=><div className="access-mapping-row" key={i}>
          <label>{tr("设备发送地址","Device sender")}
            <select {...validation.field("device-"+i)} value={registered(r)?r.device:""} onChange={e=>{
              const device=devices.find(d=>d.name===e.target.value);
              update(i,{device:device?.name||"",ip:device?.ip||""});
            }}>
              <option value="">{r.device ? r.device+" · "+r.ip+" · "+tr("已失效","Unavailable") : tr("选择设备地址","Choose a sender")}</option>
              {devices.map(d=><option key={d.name} value={d.name}>{[d.parent_device||d.name,d.vdom,d.ip].filter(Boolean).join(" · ")}</option>)}
            </select>{validation.error("device-"+i)}
          </label>
          <label>{tr("上报属性","Attribute")}
            <select value={r.attribute} onChange={e=>update(i,{attribute:e.target.value})}>
              {["NAS-Identifier","Connect-Info","NAS-Port-Id"].map(a=><option key={a}>{a}</option>)}
            </select>
          </label>
          <label>{tr("属性值完全等于","Value equals")}
            <input {...validation.field("match-"+i)} value={r.value} autoComplete="off" placeholder={tr("填写设备上报的值","Reported value")} onChange={e=>update(i,{value:e.target.value})}/>
            {validation.error("match-"+i)}
          </label>
          <label>{tr("接入类型","Access type")}
            <select {...validation.field("type-"+i)} value={r.access_type} onChange={e=>update(i,{access_type:e.target.value})}>
              <option value="">{tr("选择类型","Choose type")}</option>
              {accessTypes.filter(([v])=>!["unknown","test"].includes(v)).map(([v])=><option value={v} key={v}>{accessLabel(v,english)}</option>)}
            </select>{validation.error("type-"+i)}
          </label>
          {admin && <button className="button secondary compact" type="button" onClick={()=>change(rows.filter((_,j)=>j!==i))}>{tr("移除","Remove")}</button>}
        </div>)}
        {saved && !devices.length && <p>{tr("请先在网络设备中为单个地址启用 RADIUS 并设置密钥。","Enable RADIUS and set a secret for a single device address first.")}</p>}
        {admin && <div className="protocol-links">
          <button type="button" className="button secondary" disabled={!devices.length||rows.length>=128} onClick={()=>change([...rows,{device:"",ip:"",attribute:"NAS-Identifier",value:"",access_type:""}])}>{tr("添加识别规则","Add identification rule")}</button>
          {changed && <><button type="submit" className="button primary">{tr("保存识别规则","Save identification rules")}</button>
            <button type="button" className="text-button" onClick={()=>{validation.reset();change(saved||[])}}>{tr("取消更改","Discard changes")}</button></>}
        </div>}
      </fieldset>
    </form>
    {notice && <p role="status">{notice}</p>}{error && <p role="alert">{error}</p>}
    <div className="protocol-links"><a href="#/authentication-log?protocol=radius&access_type=unknown">{tr("查看未识别的认证","View unidentified requests")}</a>
      <a href="#/devices">{tr("网络设备","Network devices")}</a></div>
  </section>;
}
