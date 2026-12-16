import { FormEvent, useEffect, useRef, useState } from "react";
import {MFAEnrollment, type BindingBrand, type PreviewStage} from "./MFAEnrollment";
import "./mfa.css";
import { downloadInstructions } from "./AuthenticatorDownloads";
import { byteLength, httpsURL, integerInRange, isHostname, isIPAddress } from "../validation";
import { useFieldValidation } from "./FormValidation";
import { readBrandLogo } from "./brandLogo";

import { MFAProtocolSettings } from "./MFAProtocolSettings";

type Settings = {brand:BindingBrand;mail:{host:string;port:number;user:string;from:string;tls_mode:string;password?:string};base_url:string;subject:string;body:string;has_password?:boolean};
type Props = {english:boolean;api:{patch(path:string,value:unknown):Promise<unknown>;get(path:string):Promise<Settings>;put(path:string,value:unknown):Promise<Settings>}};
export function EnrollmentSettings({api,english}:Props){
  const [s,set]=useState<Settings|null>(null),[error,setError]=useState(""),[notice,setNotice]=useState(""),[busy,setBusy]=useState(false);
  const [uploading,setUploading]=useState(false);
  const t = (zh: string, en: string) => english ? en : zh;
  const [preview, setPreview] = useState<PreviewStage | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(()=>{if(preview && !dialog.current?.open)dialog.current?.showModal();},[preview]);
  useEffect(()=>{let active=true;api.get("/v1/mfa/settings").then(d=>{if(active)set(d)}).catch(e=>{if(active)setError(e.message)});return()=>{active=false}},[api]);
  const validation = useFieldValidation(() => s ? {
    host: !!s.mail.host && !isIPAddress(s.mail.host) && !isHostname(s.mail.host.replace(/\.$/,"")) &&
      t("请输入有效的 SMTP 主机名或 IP 地址。", "Enter a valid SMTP hostname or IP address."),
    port: !!s.mail.host && !integerInRange(s.mail.port, 1, 65535) && t("请输入 1 至 65535 的端口。", "Enter a port from 1 to 65535."),
    from: !!s.mail.host && !s.mail.from && t("启用 SMTP 时需填写发件地址。", "Enter a sender address when using SMTP."),
    base_url: !!s.base_url && (!httpsURL(s.base_url) || s.base_url.includes("?")) &&
      t("请输入用户可访问的 HTTPS 绑定地址。", "Enter the HTTPS enrollment URL users can reach."),
    subject: (!s.subject.trim() || byteLength(s.subject)>240 || /[\r\n]/.test(s.subject)) &&
      t("邮件主题须为单行且最多 240 字节。", "Enter a subject on one line, up to 240 bytes."),
    body: (byteLength(s.body)>12000 || !s.body.includes("{{link}}")) &&
      t("邮件正文最多 12000 字节，且须包含 {{link}}。", "Use up to 12000 bytes and include {{link}} in the message."),
    brand: !s.brand.brand.trim() && t("请输入公司名称。", "Enter the company name."),
    title: !s.brand.title.trim() && t("请输入绑定页标题。", "Enter the enrollment page title."),
  } : {});
  async function save(e:FormEvent<HTMLFormElement>){e.preventDefault();if(!s||busy||uploading||!validation.check(e.currentTarget))return;setBusy(true);setError("");setNotice("");try{set(await api.put("/v1/mfa/settings",s));setNotice("设置已保存")}catch(e){setError((e as Error).message)}finally{setBusy(false)}}
  if(!s)return <p role="status">{error || "正在读取设置…"}</p>;
  const mail=(k:keyof Settings["mail"],v:string|number)=>set({...s,mail:{...s.mail,[k]:v}});
  const brand=(k:keyof BindingBrand,v:string)=>set({...s,brand:{...s.brand,[k]:v}});
  const render=(text:string)=>text.replace(/{{(company|username|source|minutes|link)}}/g,(_,k:string)=>({company:s.brand.brand,username:"sample.user",source:"AD",minutes:"15",link:(s.base_url || location.origin)+"/#/mfa-enroll/示例"}[k] || ""));
  const previewBody = s.body.includes("{{app_downloads}}") ? s.body.split("{{app_downloads}}").join(downloadInstructions) : s.body.replace(/[\r\n]+$/, "") + "\n\n" + downloadInstructions;
  return <><div className="page-header"><h1>{english?"Two-factor authentication and enrollment":"双因素与绑定设置"}</h1></div>
    <MFAProtocolSettings api={api} english={english}/>
    <form className="panel binding-settings" noValidate onSubmit={save}>
      <fieldset><legend>系统邮件服务器</legend><div className="binding-fields">
        <label>SMTP 主机<input {...validation.field("host")} value={s.mail.host} onChange={e=>mail("host",e.target.value.trim())}/>{validation.error("host")}</label>
        <label>端口<input {...validation.field("port")} type="number" min={1} max={65535} required={!!s.mail.host} value={s.mail.port||""} onChange={e=>mail("port",Number(e.target.value))}/>{validation.error("port")}</label>
        <label>传输安全<select value={s.mail.tls_mode} onChange={e=>mail("tls_mode",e.target.value)}><option value="starttls">STARTTLS</option><option value="tls">TLS</option></select></label>
        <label>发件地址<input {...validation.field("from")} type="email" required={!!s.mail.host} value={s.mail.from} onChange={e=>mail("from",e.target.value)}/>{validation.error("from")}</label>
        <label>SMTP 用户名<input autoComplete="off" value={s.mail.user} onChange={e=>mail("user",e.target.value)}/></label>
        <label>SMTP 密码<input type="password" autoComplete="new-password" placeholder={s.has_password?"已配置，留空沿用":""} value={s.mail.password || ""} onChange={e=>mail("password",e.target.value)}/></label>
      </div></fieldset>
      <fieldset><legend>验证器绑定邀请邮件</legend>
        <label>用户可访问的绑定站点地址<input {...validation.field("base_url")} type="url" placeholder="https://auth.example.com" value={s.base_url} onChange={e=>set({...s,base_url:e.target.value})}/>{validation.error("base_url")}</label>
        <label>主题<input {...validation.field("subject")} required value={s.subject} onChange={e=>set({...s,subject:e.target.value})}/>{validation.error("subject")}</label>
        <label>正文<textarea {...validation.field("body")} required value={s.body} onChange={e=>set({...s,body:e.target.value})}/>{validation.error("body")}</label>
        <p>可用变量　{"{{company}}　{{username}}　{{source}}　{{minutes}}　{{link}}　{{app_downloads}}"}</p>
        <details><summary>预览邮件</summary><pre>{render(s.subject)}{"\n\n"}{render(previewBody)}</pre></details>
      </fieldset>
      <fieldset><legend>用户绑定页面</legend><button type="button" className="button secondary binding-preview-open" onClick={()=>setPreview("login")}>预览绑定页面</button><div className="binding-fields">
        <label>公司名称<input {...validation.field("brand")} required maxLength={64} value={s.brand.brand} onChange={e=>brand("brand",e.target.value)}/>{validation.error("brand")}</label>
        <label>绑定页标题<input {...validation.field("title")} required maxLength={96} value={s.brand.title} onChange={e=>brand("title",e.target.value)}/>{validation.error("title")}</label>
        <label>主题色<select value={s.brand.theme} onChange={e=>brand("theme",e.target.value)}>{[["ocean","海蓝"],["forest","墨绿"],["plum","梅紫"],["graphite","石墨"]].map(([value,label])=><option key={value} value={value}>{label}</option>)}</select></label>
      </div>
        <label>登录引导语<input maxLength={480} value={s.brand.welcome} onChange={e=>brand("welcome",e.target.value)}/></label>
        <label>页脚<input maxLength={240} value={s.brand.footer || ""} onChange={e=>brand("footer",e.target.value)}/></label>
        <label>公司 Logo（PNG 或 JPEG，最大 64 KB）<input type="file" accept="image/png,image/jpeg" disabled={uploading||busy} onChange={async e=>{
          const file=e.target.files?.[0];if(!file || uploading)return;
          e.target.value="";setUploading(true);setError("");setNotice("");
          try{const logo=await readBrandLogo(file,t);set(prev=>prev&&({...prev,brand:{...prev.brand,logo}}));}
          catch(error){setError(error instanceof Error?error.message:String(error));}
          finally{setUploading(false);}
        }}/></label>
        {s.brand.logo && <><img className="binding-logo-preview" src={s.brand.logo} alt="公司 Logo 预览"/><button type="button" className="link-button" disabled={uploading||busy} onClick={()=>brand("logo","")}>移除 Logo</button></>}
      </fieldset>
      {error && <p role="alert">{error}</p>}{notice && <p role="status">{notice}</p>}
      <button className="button primary" disabled={busy||uploading}>{busy?"正在保存…":"保存设置"}</button>
    </form>
    {preview && <dialog ref={dialog} className="binding-preview-dialog" aria-labelledby="binding-preview-title" onClose={()=>setPreview(null)}>
      <header><h2 id="binding-preview-title">绑定页面预览</h2><button className="button secondary compact" onClick={()=>dialog.current?.close()}>关闭预览</button></header>
      <nav aria-label="预览步骤">{(["login","scan","complete"] as const).map((stage,i)=>
        <button key={stage} aria-pressed={preview===stage} onClick={()=>setPreview(stage)}>{["账号登录","扫码绑定","绑定完成"][i]}</button>)}</nav>
      <div className="binding-preview-canvas"><MFAEnrollment preview={{brand:s.brand,stage:preview}}/></div>
    </dialog>}</>;
}
