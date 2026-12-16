import {useState} from "react";
import "./device-authorization.css";

export type ShellProfile = {name:string;builtin:boolean;description:string;platform?:string;command_set?:string;args?:string[];replies:Record<string,string[]>};
export type CommandChoice = {name:string;platform?:string};
export function devicePlatform(value = "") {
  const platform = value.toLowerCase().trim();
  const aliases:Record<string,string> = {fortigate:"fortinet",nxos:"cisco-nxos","cisco-ios":"cisco","huawei-vrp":"huawei",junos:"juniper"};
  return aliases[platform] ?? platform;
}
export function fitsPlatform(platform:string, bound = "") {
  if (platform === "legacy") return true;
  if (platform === "fortinet") return bound === "fortinet";
  return !bound || bound === platform;
}

type Props = {
  english:boolean; vendors:Record<string,string>; platforms:Record<string,number>; platform:string; setPlatform(v:string):void;
  devices:{name:string;ip:string;vendor?:string}[]; selected:string[]; setSelected(v:string[]):void; specific:boolean; setSpecific(v:boolean):void;
  profiles:ShellProfile[]; profile:string; setProfile(v:string):void; commands:CommandChoice[]; command:string; setCommand(v:string):void;
  source:"builtin"|"custom"; setSource(value:"builtin"|"custom"):void;
  fortiScopeArgs:string[]; customForti:string|null; setCustomForti(value:string|null):void;
  level:string; setLevel(v:string):void; allow:boolean; legacy:boolean; hasInline:boolean; error:string; retry():void;
};
export function DeviceAuthorization(p:Props) {
  const tr = (zh:string,en:string) => p.english ? en : zh;
  const [filter,setFilter] = useState("");
  const devices=p.devices.filter(d => ["any","legacy"].includes(p.platform) || devicePlatform(d.vendor)===p.platform);
  const listed=devices.filter(d => (d.name+" "+d.ip).toLowerCase().includes(filter.toLowerCase()));
  const missing=p.selected.filter(name=>!devices.some(d=>d.name===name));
  const profiles=p.profiles.filter(profile=>fitsPlatform(p.platform,profile.platform) && profile.builtin === (p.source==="builtin"));
  const current=p.profiles.find(profile=>profile.name===p.profile);
  const custom=p.customForti;
  const args=custom !== null && custom.trim() ? ["admin_prof="+custom.trim(),...p.fortiScopeArgs] : current?.replies?.[p.platform];
  const forti=p.platform==="fortinet" || (p.platform==="legacy" && (current?.platform==="fortinet" || custom !== null));
  const commands=p.commands.filter(command=>fitsPlatform(p.platform,devicePlatform(command.platform)));
  const inherit=current?.command_set;
  return <section className="device-authorization" aria-label={tr("设备授权","Device authorization")}>
    <div className="da-fields">
      <label>{tr("设备平台","Device platform")}
        <select value={p.platform} onChange={e=>{p.setPlatform(e.target.value);setFilter("");}}>
          <option value="" disabled>{tr("选择设备平台","Choose a platform")}</option>
          {p.legacy && <option value="legacy">{tr("原策略范围（未限定平台）","Existing scope (all platforms)")}</option>}
          {Array.from(new Set([...Object.keys(p.vendors),...Object.keys(p.platforms),...(p.platform && !["legacy","any"].includes(p.platform)?[p.platform]:[])])).map(v=><option key={v} value={v}>{p.vendors[v] || v}</option>)}
          <option value="any">{tr("跨平台通用","Cross-platform")}</option>
        </select>
      </label>
      {p.platform && <label>{tr("适用设备","Target devices")}<select value={p.specific?"selected":"all"} onChange={e=>p.setSpecific(e.target.value==="selected")}>
        <option value="all">{tr("范围内全部设备","All devices in scope")} ({devices.length})</option><option value="selected">{tr("指定设备","Selected devices")}</option>
      </select></label>}
    </div>
    {p.platform && p.specific && <div className="da-targets"><input type="search" value={filter} onChange={e=>setFilter(e.target.value)} placeholder={tr("搜索设备名称或 IP","Search device name or IP")} aria-label={tr("搜索适用设备","Search target devices")}/>
      <div>{missing.map(n=><label key={n}><input type="checkbox" checked onChange={()=>p.setSelected(p.selected.filter(v=>v!==n))}/>{n} · {tr("不在当前平台","Outside this platform")}</label>)}
      {listed.map(d=><label key={d.name}><input type="checkbox" checked={p.selected.includes(d.name)} onChange={e=>p.setSelected(e.target.checked?[...p.selected,d.name]:p.selected.filter(n=>n!==d.name))}/>{d.name}<small>{d.ip}</small></label>)}
      {!listed.length && <small>{tr("没有匹配的设备","No matching devices")}</small>}</div></div>}
    {p.error && <div role="alert">{p.error} <button type="button" className="link-button" onClick={p.retry}>{tr("重试","Retry")}</button></div>}
    {p.platform && p.allow && <div className="da-grant">
      <fieldset className="da-source">
        <legend>{tr("Shell 授权来源","Shell authorization source")}</legend>
        {(["builtin","custom"] as const).map(source=><label key={source}>
          <input type="radio" name="shell-profile-source" checked={p.source===source} onChange={()=>p.setSource(source)} />
          {source==="builtin"?tr("内置","Built-in"):tr("自定义","Custom")}
        </label>)}
      </fieldset>
      <div className="da-fields">
        <div className="da-profile-field">
        {forti && custom !== null ? <label>{tr("设备上的档案名称","Profile name on FortiGate")}
          <input value={custom} autoFocus placeholder="noc_readonly" onChange={e=>p.setCustomForti(e.target.value)} />
        </label> : <label>{forti ? tr("FortiGate 管理档案","FortiGate access profile") : tr("TACACS+ 登录权限","TACACS+ Login Permissions")}
          <select value={p.profile} onChange={e=>p.setProfile(e.target.value)}>
            <option value="">{p.source==="builtin" ? tr("选择内置档案","Choose a built-in profile") : forti ? tr("选择自定义档案","Choose a custom profile") : tr("沿用策略的会话权限","Use policy session settings")}</option>
            {p.profile && !profiles.some(v=>v.name===p.profile) && <option value={p.profile} disabled>{p.profile} · {tr("请重新选择","Reselect")}</option>}
            {profiles.map(v=><option key={v.name} value={v.name} title={v.description}>{v.name}</option>)}
          </select>
        </label>}
        {forti && p.source==="custom" && <button type="button" className="link-button" onClick={()=>p.setCustomForti(custom === null ? "" : null)}>
          {custom === null ? tr("直接填写设备档案名","Enter device profile name") : tr("选择已保存的自定义档案","Choose a saved custom profile")}
        </button>}
        </div>
        {p.source==="custom" && !p.profile && ["cisco","cisco-asa","huawei"].includes(p.platform) && <label>{tr("会话特权级别","Session privilege level")}
          <select value={p.level} onChange={e=>p.setLevel(e.target.value)}>
            <option value="">{tr("默认级别 1","Default level 1")}</option>
            {Array.from({length:p.platform==="huawei"?4:16},(_,n)=><option key={n} value={n}>{n}</option>)}
            {p.platform==="huawei" && Number(p.level)>3 && <option value={p.level}>{p.level} → 3</option>}
          </select>
        </label>}
      </div>
      {args?.length && !p.hasInline ? <div className="da-reply"><span>{tr("会话应答","Session reply")}</span>{args.map((a,i)=><code key={i}>{a}</code>)}</div> : null}
      <div className="da-fields da-commands">
        {(!forti || p.command) && <label>{tr("TACACS+ 命令规则","TACACS+ Command Rules")}
          <select value={p.command} onChange={e=>p.setCommand(e.target.value)}>
            <option value="">{inherit ? tr("随档案","Inherit")+" · "+inherit : tr("沿用策略的命令设置","Use policy command settings")}</option>
            {p.command && !commands.some(v=>v.name===p.command) && <option value={p.command} disabled>{p.command} · {tr("请重新选择","Reselect")}</option>}
            {!forti && commands.map(v=><option key={v.name}>{v.name}</option>)}
          </select>
        </label>}
      </div>
      {forti && <small>{tr("只读权限由设备上的同名档案定义。可选择已有档案，或填写设备上的自定义档案名。","For read-only access, select or enter the exact name of a read-only profile configured on the FortiGate.")}</small>}
      {p.platform==="cisco-nxos" && <small>{tr("NX-OS 的命令授权取决于设备角色和 AAA 配置。","NX-OS command authorization depends on the device role and AAA configuration.")}</small>}
    </div>}
  </section>;
}
