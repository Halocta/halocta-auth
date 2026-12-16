import {useEffect,useState} from "react";

export const mfaModes = [
  ["enrolled","已绑定时验证","Verify enrolled users"],
  ["required","开启 · 必须验证，未绑定拒绝","Require MFA, deny unenrolled users"],
  ["off","关闭 · 无需动态码","No OTP required"],
] as const;

export function mfaLabel(mode:string,english:boolean){
  const option=mfaModes.find(([value])=>value===mode);
  return option?option[english?2:1]:(english?"Use protocol default":"继承协议默认值");
}

type Defaults=Partial<Record<"radius"|"tacacs",string>>;
type Api={get(path:string):Promise<unknown>;patch(path:string,value:unknown):Promise<unknown>};
export function MFAProtocolSettings({api,english}:{api:Api;english:boolean}){
  const [modes,setModes]=useState<Defaults|null>(null),[busy,setBusy]=useState(false);
  const [initial,setInitial]=useState<Defaults>({});
  const [error,setError]=useState(""),[saved,setSaved]=useState(false);
  const path="/v1/settings/mfa-protocols";
  const tr=(zh:string,en:string)=>english?en:zh;
  useEffect(()=>{let active=true;api.get(path).then(d=>{if(active){const value=(d as {value:Defaults}).value;setModes(value);setInitial(value)}}).catch(e=>{if(active)setError(e.message)});return()=>{active=false}},[api]);
  return <form className="panel binding-settings" onSubmit={async e=>{
    e.preventDefault();if(!modes)return;setBusy(true);setError("");setSaved(false);
    try{const changed=Object.fromEntries(Object.entries(modes).filter(([key,value])=>initial[key as keyof Defaults]!==value));if(Object.keys(changed).length){const updated=await api.patch(path,changed) as {value:Defaults};setInitial(updated.value);setModes(updated.value)}setSaved(true)}catch(err){setError((err as Error).message)}finally{setBusy(false)}
  }}><fieldset disabled={!modes||busy}><legend>{tr("双因素验证 · 协议默认值","Two-factor authentication · protocol defaults")}</legend>
    <p>{tr("命中的允许策略可以覆盖默认值。必须验证时，未绑定的账号或不支持动态码的认证方式会被拒绝。","A matching permit policy may override the default. Required MFA rejects unenrolled accounts and methods that cannot verify an OTP.")}</p>
    <div className="binding-fields">{(["radius","tacacs"] as const).map(protocol=><label key={protocol}>{protocol==="radius"?"RADIUS":"TACACS+"}<select aria-label={protocol==="radius"?"RADIUS":"TACACS+"} value={modes?.[protocol]||"enrolled"} onChange={e=>{setModes({...modes,[protocol]:e.target.value});setSaved(false)}}>
      {mfaModes.map(([value,zh,en])=><option key={value} value={value}>{tr(zh,en)}</option>)}</select></label>)}</div>
    <p>{tr("TACACS+ 登录需要动态码时，在密码末尾直接输入验证器的 6 位数字，中间不加空格。PAP 和 ASCII 均支持这种方式。","When TACACS+ requires MFA, append the six digits from your authenticator directly to your password. Both PAP and ASCII accept this format.")}</p>
    <button className="button primary">{tr("保存协议设置","Save protocol settings")}</button>
  </fieldset>{error && <p role="alert">{error}</p>}{saved && <p role="status">{tr("协议设置已保存，节点同步后生效。","Saved. Changes take effect when nodes synchronize.")}</p>}</form>
}
