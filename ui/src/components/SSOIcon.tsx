import {useRef,useState} from "react";
type Props={
  icon?:string;name:string;launch:string;onChange:(value:string)=>void;
  request:(url:string)=>Promise<{image:string}>;tr:(zh:string,en:string)=>string;
  onBusy:(busy:boolean)=>void;
};
export function ApplicationIcon({icon,name}:{icon?:string;name:string}){
  return <span className="sso-app-icon" aria-hidden="true">{icon?<img src={icon} alt=""/>:(Array.from(name.trim())[0]??"◇")}</span>;
}
async function normalizedImage(url:string){
  const img=new Image();img.crossOrigin="anonymous";img.referrerPolicy="no-referrer";
  img.src=url;
  const timer=window.setTimeout(()=>{img.removeAttribute("src")},5500);
  try{await img.decode()}finally{window.clearTimeout(timer)}
  if(!img.naturalWidth||!img.naturalHeight)throw Error();
  const canvas=document.createElement("canvas");
  const scale=Math.min(1,96/Math.max(img.naturalWidth,img.naturalHeight));
  canvas.width=Math.max(1,Math.round(img.naturalWidth*scale));
  canvas.height=Math.max(1,Math.round(img.naturalHeight*scale));
  const ctx=canvas.getContext("2d");if(!ctx)throw Error();ctx.drawImage(img,0,0,canvas.width,canvas.height);
  return canvas.toDataURL("image/png");
}
export function IconEditor({icon,name,launch,onChange,request,tr,onBusy}:Props){
  const file=useRef<HTMLInputElement>(null);
  const [status,setStatus]=useState("");const [busy,setBusy]=useState(false);
  async function preview(source:()=>Promise<string>){
    setStatus("");setBusy(true);onBusy(true);
    try{onChange(await source())}catch(e){setStatus(e instanceof Error&&e.message?e.message:tr("图片读取失败，可上传 PNG 或 JPEG。","Could not load the icon. Upload a PNG or JPEG."))}
    finally{setBusy(false);onBusy(false)}
  }
  async function readWebsite(){
    const u=new URL(launch);if(u.protocol!=="https:"||u.username||u.password)throw Error(tr("请先填写有效的 HTTPS 应用入口。","Enter an HTTPS launch URL first."));
    try{return await normalizedImage((await request(u.href)).image)}
    catch{try{return await normalizedImage(new URL("/favicon.ico",u).href)}
      catch{throw Error(tr("网站未提供可读取的图标，或限制跨域读取。请上传图片。","The website has no readable icon or restricts cross-origin access. Upload an image."))}}
  }
  async function readFile(f:File){
    if(f.size>2*1024*1024)throw Error(tr("文件不能超过 2 MB。","Choose a file of 2 MB or less."));
    const url=URL.createObjectURL(f);
    try{return await normalizedImage(url)}finally{URL.revokeObjectURL(url)}
  }
  return <div className="sso-logo-field"><span>{tr("应用图标","Application icon")}</span>
    <div className="sso-actions"><ApplicationIcon icon={icon} name={name}/>
      <button type="button" className="button secondary compact" disabled={busy||!launch} onClick={()=>void preview(readWebsite)}>{tr("读取网站图标","Read website icon")}</button>
      <button type="button" className="button secondary compact" disabled={busy} onClick={()=>file.current?.click()}>{tr("上传图标","Upload icon")}</button>
      {icon&&<button type="button" className="button secondary compact" disabled={busy} onClick={()=>onChange("")}>{tr("移除","Remove")}</button>}
    </div>
    <input ref={file} type="file" hidden aria-label={tr("选择图标文件","Choose icon file")} accept="image/png,image/jpeg,image/webp,image/x-icon,.ico" onChange={e=>{const f=e.target.files?.[0];e.target.value="";if(f)void preview(()=>readFile(f))}}/>
    {busy&&<small role="status">{tr("正在读取图标…","Reading icon…")}</small>}{status&&<small role="alert">{status}</small>}
  </div>;
}
