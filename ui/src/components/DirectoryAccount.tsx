import { FormEvent, useEffect, useRef, useState } from "react";
import { CloseOutlined, UserOutlined } from "@ant-design/icons";
import { AuthenticatorDownloads } from "./AuthenticatorDownloads";
import { MFAEnrollment, type BindingSession } from "./MFAEnrollment";
import type { DirectoryAPI, DirectoryRow } from "./UserDirectory";
import { byteLength, isEmailAddress, isTimeZone } from "../validation";
import { useFieldValidation } from "./FormValidation";
import { UserGroupSelect, type UserGroupCatalog } from "./UserGroupSelect";

export type AccountAction = "profile" | "status" | "factor" | "revoke" | "delete" | "activity";
type Tab = "profile" | "factor" | "activity";
function localTime(value?:string) {
  if (!value) return "";
  const d=new Date(value);
  if (!Number.isFinite(d.getTime())) return "";
  return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);
}

export function DirectoryAccount({row,action,api,english,groupCatalog,canWrite,manageMFA,phase,phaseText,sync,close,refresh}:{
  groupCatalog: UserGroupCatalog;
  row:DirectoryRow; action:AccountAction; api:DirectoryAPI; english:boolean; canWrite:boolean; manageMFA:boolean;
  phase:string; phaseText:string; sync:string; close():void; refresh():void;
}) {
  const tr=(zh:string,en:string)=>english?en:zh;
  const dialog=useRef<HTMLDialogElement>(null);
  const original=useRef(row).current;
  const local=original.local, account=original.account, info=local??account;
  const source=row.source==="local"?tr("本地","Local"):row.source;
  const [tab,setTab]=useState<Tab>(action==="factor" || action==="revoke"?"factor":action==="activity"?"activity":"profile");
  const [busy,setBusy]=useState(false),[error,setError]=useState(""),[notice,setNotice]=useState("");
  const [name,setName]=useState(local?.full_name||""),[groups,setGroups]=useState(local?.groups ?? []);
  const [tz,setTZ]=useState(local?.tz||""),[password,setPassword]=useState("");
  const [email,setEmail]=useState(info?.email||""),[manual,setManual]=useState(!!account?.email_manual);
  const [resync,setResync]=useState(false);
  const [disabled,setDisabled]=useState(action==="status"?!info?.disabled:!!info?.disabled);
  const [expiry,setExpiry]=useState(localTime(info?.expires_at));
  const [deleting,setDeleting]=useState(action==="delete"),[revoking,setRevoking]=useState(action==="revoke");
  const [onsite,setOnsite]=useState(false),[recipient,setRecipient]=useState(info?.email||"");
  const [verified,setVerified]=useState(false),[invite,setInvite]=useState(""),[assisted,setAssisted]=useState<BindingSession|null>(null);
  const permitEdit=local?canWrite:manageMFA;
  const activeFactor=["active","preparing","retiring"].includes(phase);
  const hasFactor=activeFactor||phase==="waiting";
  const current=row.local??row.account;
  const allowEnroll=manageMFA && phase!=="unknown" && !current?.disabled && !(current?.expires_at && Date.parse(current.expires_at)<=Date.now());
  const validation = useFieldValidation(() => ({
    email: (!!local || manual) && !!email.trim() && !isEmailAddress(email.trim()) && tr("请输入有效的邮箱地址。","Enter a valid email address."),
    tz: !!local && tz !== local.tz && !isTimeZone(tz) && tr("请输入有效的 IANA 时区，例如 Asia/Shanghai。","Enter an IANA time zone such as Asia/Shanghai."),
    expiry: manageMFA && !!expiry && !Number.isFinite(Date.parse(expiry)) && tr("请输入有效的日期和时间。","Enter a valid date and time."),
    password: !!local && !!password && byteLength(password)<8 && tr("新密码至少需要 8 个 UTF-8 字节。","Enter at least 8 UTF-8 bytes for the new password."),
  }));
  useEffect(()=>{const el=dialog.current;el?.showModal();return()=>el?.close()},[]);
  async function run(task:()=>Promise<void>){
    if(busy)return;
    setBusy(true);setNotice("");setError("");
    try{await task()}catch(e){setError((e as Error).message)}finally{setBusy(false)}
  }
  function save(e:FormEvent<HTMLFormElement>){
    e.preventDefault();
    if (!permitEdit || deleting || busy || !validation.check(e.currentTarget)) return;
    void run(async()=>{
      const access:Record<string,unknown>={};
      if(manageMFA && expiry!==localTime(info?.expires_at))access.expires_at=expiry?new Date(expiry).toISOString():null;
      if(local){
        await api.put("/v1/users/"+encodeURIComponent(row.username),{full_name:name,groups,email:email.trim(),tz,disabled,...access,...(password?{password}:{})});
      }else{
        if(disabled!==!!info?.disabled)access.disabled=disabled;
        if(manual!==!!account?.email_manual || (manual && email!==info?.email) || (!manual && resync)){
          access.mode=manual?"manual":"ad";if(manual)access.email=email.trim();
        }
        if(Object.keys(access).length)await api.post("/v1/directory-users/profile",{source:row.source,principal:account!.principal,username:account!.login_name||row.username,...access});
      }
      refresh();close();
    });
  }
  function issue(delivery:"link"|"email"|"assisted"){
    if(!allowEnroll || (activeFactor && !verified))return;
    void run(async()=>{
      const d=await api.post("/v1/mfa/invite",{source:row.source,principal:row.account?.principal,username:row.account?.login_name||row.username,recovery:activeFactor,delivery,recipient:delivery==="email"?recipient.trim():undefined});
      setInvite(d.invite?location.origin+location.pathname+"#/mfa-enroll/"+d.invite:"");
      if(delivery==="assisted"){setAssisted(d);return}
      if(d.delivery==="sent")setNotice(tr("绑定邮件已提交发送。","Invitation submitted for delivery."));
      if(d.delivery==="failed")setError(tr("邮件投递失败，可复制下方邀请链接。","Email delivery failed. Copy the invitation link below."));
      refresh();
    });
  }
  const closeWindow=()=>{if(!busy && !assisted)close()};
  const labels={profile:tr("账号资料","Account"),factor:tr("验证器","Authenticator"),activity:tr("认证记录","Activity")};
  return <dialog ref={dialog} className="user-management-dialog" aria-labelledby="user-management-title" onCancel={e=>{e.preventDefault();closeWindow()}}>
    <header><span className="directory-profile-icon"><UserOutlined/></span><div><h2 id="user-management-title">{row.username}</h2><small>{source}{account?.login_name && account.login_name!==row.username?" · "+account.login_name:""}</small></div>
      {!assisted && <button type="button" className="directory-close" aria-label={tr("关闭用户窗口","Close user window")} disabled={busy} onClick={closeWindow}><CloseOutlined/></button>}</header>
    <nav aria-label={tr("用户管理项目","Account sections")}>{(Object.keys(labels) as Tab[]).map(v=><button type="button" key={v} disabled={busy||!!assisted} aria-pressed={v===tab} onClick={()=>{setTab(v);setError("");setNotice("")}}>{labels[v]}</button>)}</nav>
    <div className="user-management-content">
    {error && <p role="alert">{error}</p>}{notice && <p role="status">{notice}</p>}
    {tab==="profile" && <form noValidate onSubmit={save}>
      <fieldset disabled={busy||!permitEdit}><legend>{tr("身份资料","Identity")}</legend>
        {local ? <div className="user-form-grid">
          <label>{tr("显示名称","Display name")}<input value={name} onChange={e=>setName(e.target.value)}/></label>
          <label>{tr("邮箱","Email")}<input {...validation.field("email")} type="email" value={email} onChange={e=>setEmail(e.target.value)}/>{validation.error("email")}</label>
          <UserGroupSelect catalog={groupCatalog} value={groups} onChange={setGroups} english={english} disabled={busy||!permitEdit}/>
          <label>{tr("时区","Time zone")}<input {...validation.field("tz")} value={tz} placeholder="Asia/Shanghai" onChange={e=>setTZ(e.target.value)}/>{validation.error("tz")}</label>
        </div> : <>
          <dl><dt>AD SID</dt><dd>{account?.principal}</dd></dl>
          <div className="user-form-grid"><label>{tr("邮箱来源","Email source")}<select value={manual?"manual":"ad"} onChange={e=>setManual(e.target.value==="manual")}><option value="ad">{tr("从 AD 同步","Sync from AD")}</option><option value="manual">{tr("手动填写","Manual")}</option></select></label>
            <label>{tr("邮箱","Email")}<input {...validation.field("email")} type="email" readOnly={!manual} value={manual?email:account?.email||""} onChange={e=>setEmail(e.target.value)}/>{validation.error("email")}</label></div>
          {!manual && permitEdit && <label className="user-check"><input type="checkbox" checked={resync} onChange={e=>setResync(e.target.checked)}/>{tr("保存时重新读取 AD 邮箱","Refresh email from AD on save")}</label>}
        </>}
      </fieldset>
      <fieldset disabled={busy||!permitEdit}><legend>{tr("访问权限","Access")}</legend><div className="user-form-grid">
        <label>{tr("账号状态","Account status")}<select value={disabled?"disabled":"enabled"} onChange={e=>setDisabled(e.target.value==="disabled")}><option value="enabled">{tr("已启用","Enabled")}</option><option value="disabled">{tr("已禁用","Disabled")}</option></select></label>
        <label>{tr("有效期至（留空为长期有效）","Expires at (blank for no expiry)")}<input {...validation.field("expiry")} disabled={!manageMFA} type="datetime-local" value={expiry} onChange={e=>setExpiry(e.target.value)}/>{validation.error("expiry")}</label></div>
        {local && permitEdit && <label>{tr("新密码（留空保留当前密码）","New password (leave blank to keep)")}<input {...validation.field("password")} type="password" autoComplete="new-password" value={password} onChange={e=>setPassword(e.target.value)}/>{validation.error("password")}</label>}
        {disabled && !info?.disabled && <p>{tr("保存并同步到站点后，将拒绝该账号的新认证请求。","After saving and site sync, new sign-ins will be rejected.")}</p>}
      </fieldset>
      {deleting && <div className="user-confirm"><p>{tr("确认从 Halocta Auth 删除此本地账号？","Delete this local account from Halocta Auth?")}</p><button type="button" className="button secondary" onClick={()=>setDeleting(false)}>{tr("取消删除","Cancel deletion")}</button> <button type="button" className="button danger" disabled={busy} onClick={()=>void run(async()=>{await api.delete("/v1/users/"+encodeURIComponent(row.username));refresh();close()})}>{tr("确认删除","Confirm deletion")}</button></div>}
      <footer>{local && canWrite && !deleting && <button type="button" className="link-button delete-action" disabled={busy} onClick={()=>setDeleting(true)}>{tr("删除本地用户","Delete local user")}</button>}<span/>
        <button type="button" className="button secondary" disabled={busy} onClick={closeWindow}>{tr("关闭","Close")}</button>{permitEdit && <button className="button primary" disabled={busy||deleting}>{tr("保存更改","Save changes")}</button>}</footer>
    </form>}
    {tab==="activity" && <section><h3>{tr("按此用户名查看认证记录","Authentication records for this username")}</h3><div className="directory-log-links">
      {[["logs","RADIUS"],["tacacs-logs","TACACS+"]].map(([path,label])=><a key={path} href={"#/"+path+"?"+new URLSearchParams({q:row.username})}>{label} {tr("认证日志","authentication log")} ›</a>)}</div></section>}
    {tab==="factor" && (assisted?<MFAEnrollment assisted={assisted} account={row.username} doneLabel={tr("返回账号资料","Back to account")} done={()=>{setAssisted(null);setTab("profile");refresh()}}/>:<section className="user-factor">
      <dl><dt>{tr("绑定状态","Enrollment")}</dt><dd>{phaseText}</dd><dt>{tr("节点同步","Site sync")}</dt><dd>{sync}</dd></dl>
      {manageMFA && hasFactor && !revoking && <button className="link-button delete-action" disabled={busy} onClick={()=>setRevoking(true)}>{tr("吊销验证器","Revoke authenticator")}</button>}
      {revoking && hasFactor && manageMFA ? <div className="user-confirm"><h3>{tr("吊销验证器","Revoke authenticator")}</h3><p>{tr("旧验证器和绑定邀请将失效。离线站点恢复同步后生效。","The authenticator and invitations will be invalidated. Offline sites enforce revocation after sync.")}</p>
        <button className="button secondary" disabled={busy} onClick={()=>setRevoking(false)}>{tr("取消","Cancel")}</button> <button className="button danger" disabled={busy} onClick={()=>void run(async()=>{await api.post("/v1/mfa/revoke",{source:row.source,principal:row.account?.principal||row.username,revision:row.account?.revision??0});setRevoking(false);setInvite("");refresh();setNotice(tr("验证器已吊销","Authenticator revoked"))})}>{tr("确认吊销","Confirm revocation")}</button></div>
        :allowEnroll && <><h3>{activeFactor?tr("更换验证器","Replace authenticator"):tr("绑定验证器","Enroll authenticator")}</h3>
          {activeFactor && <label className="user-check"><input type="checkbox" checked={verified} onChange={e=>setVerified(e.target.checked)}/>{tr("已核验本人身份，确认更换旧验证器","Identity verified for authenticator replacement")}</label>}
          <div className="directory-delivery"><button type="button" aria-pressed={!onsite} onClick={()=>setOnsite(false)}>{tr("自助绑定","Self-service")}</button><button type="button" aria-pressed={onsite} onClick={()=>setOnsite(true)}>{tr("现场协助","In person")}</button></div>
          {onsite?<><AuthenticatorDownloads/><button type="button" className="button primary" disabled={busy||(activeFactor&&!verified)} onClick={()=>issue("assisted")}>{tr("生成现场绑定二维码","Generate enrollment QR")}</button></>:
            <form onSubmit={e=>{e.preventDefault();issue("email")}}><label>{tr("收件邮箱","Recipient")}<input type="email" required value={recipient} onChange={e=>setRecipient(e.target.value)}/></label><div className="header-actions">
            <button disabled={busy||(activeFactor&&!verified)} className="button primary">{tr("发送邀请邮件","Email invitation")}</button><button type="button" disabled={busy||(activeFactor&&!verified)} className="button secondary" onClick={()=>issue("link")}>{tr("生成邀请链接","Generate invitation link")}</button></div></form>}
          {invite && <label>{tr("一次性邀请链接（15 分钟有效）","Invitation link (valid for 15 minutes)")}<input readOnly value={invite} onFocus={e=>e.target.select()}/></label>}
        </>}
    </section>)}
    </div>
  </dialog>;
}
