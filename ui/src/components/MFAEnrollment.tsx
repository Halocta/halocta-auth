import { FormEvent, useEffect, useRef, useState } from "react";
import { QrcodeOutlined } from "@ant-design/icons";
import "./mfa.css";
import "./employee-binding.css";
import { AuthenticatorDownloads } from "./AuthenticatorDownloads";

export type BindingSession = {session: string; qr: string; expires_in: number};
export type BindingBrand = {brand: string; logo?: string; title: string; welcome: string; theme: string; footer?: string};
const readyMessage = "验证器已可使用";
class EnrollmentError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}
async function enroll(action: string, body: unknown) {
  const res = await fetch("/v1/mfa/enroll/" + action, {method:"POST",headers:{"Content-Type":"application/json"},credentials:"omit",cache:"no-store",body:JSON.stringify(body)});
  if (res.status === 204) return;
  const d = await res.json();
  if (!res.ok) throw new EnrollmentError(res.status, d.error || "请求失败");
  return d;
}
export type PreviewStage = "login" | "scan" | "complete";
export function MFAEnrollment({invitation="", assisted, account, done, doneLabel="返回用户目录", preview}: {
  preview?: {brand:BindingBrand; stage:PreviewStage};
  invitation?: string; assisted?: BindingSession; account?: string; done?: () => void; doneLabel?:string;
}) {
  const [savedBrand,setBrand] = useState<BindingBrand>({brand:"Halocta Auth",title:"绑定身份验证器",welcome:"使用工作账号登录，然后用手机完成绑定。",theme:"ocean"});
  const [confirmedSession,setConfirmedSession] = useState("");
  const [revealPassword,setRevealPassword] = useState(false);
  const titleRef = useRef<HTMLHeadingElement>(null);
  const [source,setSource] = useState("local"), [username,setUsername] = useState("");
  const [password,setPassword] = useState(""), [oldCode,setOldCode] = useState("");
  const [pending,setPending] = useState<BindingSession | null>(assisted ?? null);
  const [phone,setPhone] = useState(""), [code,setCode] = useState("");
  const [error,setError] = useState(""), [busy,setBusy] = useState(false), [message,setMessage] = useState("");
  const brand = preview?.brand ?? savedBrand;
  const session = useRef(assisted?.session ?? "");
  useEffect(()=>{
    if (preview) return;
    let active=true;
    fetch("/v1/mfa/brand",{credentials:"omit"}).then(r=>r.ok?r.json():null).then(b=>{if(active && b)setBrand(b)}).catch(()=>{});
    return ()=>{active=false};
  },[!!preview]);
  useEffect(()=>{
    if (!pending) return;
    const expire=()=>{
      if (!session.current) return;
      const id=session.current;session.current="";
      setPending(null);setPhone("");setCode("");setMessage("此次绑定已结束，请重新申请。");
      void fetch("/v1/mfa/enroll/cancel",{method:"POST",credentials:"omit",keepalive:true,headers:{"Content-Type":"application/json"},body:JSON.stringify({session:id})}).catch(()=>{});
    };
    const timer=setTimeout(expire,pending.expires_in*1000);
    window.addEventListener("pagehide",expire);
    return ()=>{clearTimeout(timer);window.removeEventListener("pagehide",expire)};
  },[pending]);
  useEffect(()=>{
    if (!confirmedSession) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function check() {
      try {
        const result = await enroll("status", {session:confirmedSession});
        if (!active) return;
        if (result.status === "ready") {
          setMessage(readyMessage); setConfirmedSession(""); return;
        }
      } catch (err) {
        if (!active) return;
        if (err instanceof EnrollmentError && err.status === 409) {
          setMessage("此次绑定已失效"); setConfirmedSession(""); return;
        }
        setMessage("正在确认是否可用…");
      }
      if (active) timer = setTimeout(check, 5000);
    }
    timer = setTimeout(check, 3000);
    return ()=>{ active=false; clearTimeout(timer); };
  },[confirmedSession]);
  async function submit(e:FormEvent) {
    e.preventDefault();
    if(preview)return;
    if(!window.isSecureContext){setError("请使用 HTTPS 打开绑定页面。");return}
    setBusy(true);setError("");
    try {
      if(pending){
        const result = await enroll("confirm",{session:pending.session,phone,code});
        session.current="";setPending(null);setCode("");setPhone("");
        if (result.status === "ready") setMessage(readyMessage);
        else { setMessage("验证器正在启用…"); setConfirmedSession(pending.session); }
      }else{
        const d=await enroll("begin",{invite:invitation,source,username:username.trim(),password,old_code:oldCode});
        session.current=d.session;setPending(d);setPassword("");setOldCode("");setRevealPassword(false);
      }
    }catch(e){
      if (e instanceof EnrollmentError && e.status === 409) {
        session.current=""; setPending(null); setCode(""); setPhone(""); setOldCode(""); setPassword("");
        setMessage("此次绑定已失效");
      } else setError((e as Error).message);
    }finally{setBusy(false)}
  }
  async function cancel(){
    setBusy(true);setError("");
    try{if(session.current)await enroll("cancel",{session:session.current});session.current="";setPending(null);setPhone("");setCode("");setMessage("已取消绑定，本次二维码已失效。");done?.()}
    catch(e){setError((e as Error).message)}finally{setBusy(false)}
  }
  const scanning = preview ? preview.stage === "scan" : !!pending;
  const result = preview ? (preview.stage === "complete" ? readyMessage : "") : message;
  const invited = !!invitation || !!preview;
  const stage = result ? 2 : scanning ? 1 : 0;
  const previousStage = useRef(stage);
  useEffect(() => {
    if (stage !== previousStage.current && !preview) titleRef.current?.focus();
    previousStage.current = stage;
  }, [stage, !!preview]);
  const finished = result === readyMessage;
  const awaiting = Boolean(confirmedSession);
  const content=<section className="binding-card" data-theme={brand.theme}>
    <header className="binding-brand"><img src={brand.logo || "/halocta.svg"} alt="" /><strong>{brand.brand || "Halocta Auth"}</strong></header>
    <div className="binding-body">
      <ol className="binding-progress" aria-label="绑定进度">
        {["确认账号","连接手机","绑定结果"].map((label, index) => <li key={label} aria-current={index === stage ? "step" : undefined} data-past={index < stage}>
          <span aria-hidden="true">{index < stage ? "✓" : index + 1}</span>{label}
        </li>)}
      </ol>
      <h1 ref={titleRef} tabIndex={-1} aria-live="polite">{result || (scanning?"连接手机验证器":invited?(brand.title || "绑定身份验证器"):"更换验证器")}</h1>
      {result ? <div className="binding-result">
        <p>{finished ? "下次登录要求验证时，打开手机验证器，输入当前的六位码即可。" : awaiting ? "系统正在同步验证器状态，请保持本页打开。" : invited || assisted ? "此链接的二维码已失效。请联系管理员领取新的绑定邀请。" : "使用工作账号和原验证器，可重新开始绑定。"}</p>
        {done ? <button className="binding-primary" onClick={done}>{doneLabel}</button> : !finished && !awaiting && !invited && <button className="binding-primary" onClick={()=>{setMessage("");setError("")}}>重新开始绑定</button>}
      </div> :
      <form onSubmit={submit} aria-busy={busy}>
        {scanning ? <>
          <p>{(account || username) && <strong>{account || username} · </strong>}使用本人的 privacyIDEA Authenticator 扫描下方二维码，然后填写手机显示的信息。</p>
          <div className="binding-scan">{preview ? <div className="binding-sample-code"><QrcodeOutlined aria-hidden="true"/><small>示例二维码</small></div> : <img width="220" height="220" src={pending!.qr} alt="手机验证器绑定二维码" />}
            <div><label>手机回填字符<input disabled={!!preview} required type="password" autoComplete="off" spellCheck={false} value={phone} onChange={e=>setPhone(e.target.value)} /></label>
              <label>当前 6 位验证码<input disabled={!!preview} required inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" placeholder="6 位数字" value={code} onChange={e=>setCode(e.target.value)} /></label></div>
          </div></> : <>
          <p>{invited?brand.welcome:"使用工作账号和旧验证器确认身份，再绑定新手机。"}</p>
          {!invited && <label>身份源<input disabled={!!preview} required spellCheck={false} autoCapitalize="none" value={source} onChange={e=>setSource(e.target.value)} /></label>}
          <label>用户名<input disabled={!!preview} autoComplete="username" autoCapitalize="none" spellCheck={false} required value={username} onChange={e=>setUsername(e.target.value)} /></label>
          <div className="binding-password"><label>账号密码<input disabled={!!preview} autoComplete="current-password" type={revealPassword?"text":"password"} required value={password} onChange={e=>setPassword(e.target.value)} /></label>
            <button type="button" disabled={!!preview} aria-label={revealPassword?"隐藏密码":"显示密码"} aria-pressed={revealPassword} onClick={()=>setRevealPassword(value=>!value)}>{revealPassword?"隐藏":"显示"}</button></div>
          {!invited && <label>旧验证器的 6 位码<input disabled={!!preview} required pattern="[0-9]{6}" maxLength={6} inputMode="numeric" autoComplete="one-time-code" placeholder="6 位数字" value={oldCode} onChange={e=>setOldCode(e.target.value)} /></label>}
        </>}
        {error && <p role="alert">{error}</p>}
        <div className="binding-actions"><button className="binding-primary" disabled={busy || !!preview}>{busy?"处理中…":scanning?"确认绑定":"登录并继续"}</button>
        {scanning && <button type="button" disabled={busy || !!preview} onClick={cancel}>取消绑定</button>}</div>
        <details className="binding-help"><summary>安装手机验证器</summary><AuthenticatorDownloads/></details>
      </form>}
    </div>
    {!result && brand.footer && <footer>{brand.footer}</footer>}
  </section>;
  return assisted || preview ? content : <main className="binding-page">{content}</main>;
}
