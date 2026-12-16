import { useEffect, useRef, useState } from "react";
import type { PortalSettings } from "./GuestAccess";
import type { PortalAPI } from "./PortalApplications";
import { useReportedAddresses } from "./PortalGatewayGuide";
import { portalOrigin } from "./PortalCatalog";
import { Icon } from "./Icon";

type Props = {english:boolean; request:PortalAPI; records:PortalSettings[]; site:string; portal?:PortalSettings};

// This console never collects a sponsor's password or treats an administrator
// cookie as an employee session. The selected site's Halocta inbox signs in
// the assigned reviewer and checks their rights for every decision.
export function PortalReviewDesk({english,request,records,site,portal}: Props) {
  const t = (zh:string,en:string) => english ? en : zh;
  const dialog = useRef<HTMLDialogElement>(null);
  const [open,setOpen] = useState(false);
  const close = () => dialog.current?.close();
  return <>
    <button type="button" className="button secondary" onClick={()=>{
      setOpen(true);dialog.current?.showModal();
    }}><Icon name="list" size={16}/>{t("审批待办","Review requests")}</button>
    <dialog ref={dialog} className="portal-review-desk" onClose={()=>setOpen(false)} aria-labelledby="portal-review-title">
      <header><h2 id="portal-review-title">{t("访客审批待办","Guest approvals")}</h2>
        <button type="button" className="icon-button" aria-label={t("关闭","Close")} onClick={close}><Icon name="close"/></button>
      </header>
      <p>{portal ? t("使用本门户已保存的设置。请用获授权的员工账号登录。","Uses the saved portal settings. Sign in with an authorized employee account.") : t("选择门户，用获授权的员工账号登录 Halocta 处理申请。审批人可以直接收藏待办地址。","Choose a portal and sign in to Halocta with an authorized employee account. Reviewers can bookmark their inbox.")}</p>
      {open && <ReviewInboxes key={site} {...{english,request,records,site,portal,close}}/>}
    </dialog>
  </>;
}

// Opening the dialog starts with a fresh inventory. Keep the displayed site
// fixed across refreshes, even when a rename changes the default site.
function ReviewInboxes({english,request,records,site,portal,close}: Props & {close:()=>void}) {
  const t = (zh:string,en:string) => english ? en : zh;
  const [selected,setSelected] = useState(site);
  const [copied,setCopied] = useState<{href:string;message:string}>();
  const report = useReportedAddresses(request, selected, english);
  useEffect(()=>{
    if (!selected && report.site) setSelected(report.site);
  },[selected,report.site]);
  const candidates = (portal ? [portal] : records).filter(v=>v.guest_registration==="approval" || v.sponsored_pass);
  const profiles = candidates.filter(v=>!v.disabled && (!v.access_until || Date.parse(v.access_until)>Date.now()));
  const retry = <button type="button" className="link-button" onClick={()=>report.retry(n=>n+1)}>{t("重试","Retry")}</button>;
  if (!profiles.length) return <p role="status">{candidates.length
    ? t("已配置员工审批的门户均已停用或到期。请检查门户状态和截止时间。","All portals with employee approval are disabled or expired. Check their status and access deadlines.")
    : t("目前没有启用员工审批的门户。请在目标门户的访客登记中开启员工审批。","No active portal uses employee approval. Enable approval under registration.")}</p>;
  if (report.failed) return <p role="alert">{t("无法读取站点上报。","Site reports unavailable.")} {retry}</p>;
  if (!report.inventory) return <p role="status">{t("正在读取站点…","Loading sites…")}</p>;
  const {sites} = report.inventory;
  if (!sites.length) return <p role="status">{t("暂无可选站点。请检查站点配置或访问权限。","No sites available. Check site configuration or access permissions.")} {retry}</p>;
  const missing = !sites.includes(report.site);
  // A node can still advertise yesterday's address while it applies a
  // network shutdown. Do not offer that address as a current inbox.
  const networkOn = records.some(v=>v.enabled || v.gateway_enabled);
  const inboxes = networkOn ? profiles.flatMap(v=>{
    const unique = new Map<string,string[]>();
    for (const [link,nodes] of report.sponsorURLs) {
      const url = new URL(link);
      if (v.portal_origin) {
        const origin=portalOrigin(v.portal_origin);
        if (!origin) continue;
        url.host=new URL(origin).host;
        url.port=new URL(origin).port;
      }
      url.searchParams.set("portal",v.portal_path || "default");
      unique.set(url.href,[...(unique.get(url.href) || []),...nodes]);
    }
    return Array.from(unique,([href,nodes])=>({href,nodes,title:v.portal_name||t("默认门户","Default portal")}));
  }) : [];
  return <>
    <label>{t("站点","Site")}
      <select value={report.site} onChange={e=>{setSelected(e.target.value);setCopied(undefined);}}>
        {missing && <option disabled value={report.site}>{report.site} · {t("未找到","Not found")}</option>}
        {sites.map(name=><option key={name}>{name}</option>)}
      </select>
    </label>
    {missing ? <p role="status">{t("站点可能已更名或移除。请重新选择站点。","The site may have been renamed or removed. Select a site to continue.")}</p>
      : !inboxes.length ? <div className="portal-review-empty">
        <strong>{t("此站点暂时无法打开待办","No inbox available at this site")}</strong>
        <p>{!networkOn && report.sponsorURLs.size
          ? t("网络接入已关闭，节点仍在上报待办地址。请先核对配置同步状态。","Network access is off but nodes still report an inbox. Check configuration sync.")
          : !networkOn
          ? t("请在“门户网络接入”中按设备类型启用网关接入或 Cisco CWA，保存后等待站点同步。","Enable gateway access or Cisco CWA for your device in Portal network access, save and wait for the site to synchronize.")
          : !report.siteNodes.length ? t("该站点尚无 RADIUS 节点。","No RADIUS nodes are assigned to this site.")
          : t("节点还没有上报可用的审批地址。请检查门户服务和站点同步状态。","No active inbox has been reported. Check portal services and synchronization.")}</p>
        <a href={"#/portal?"+new URLSearchParams({tab:"access",site:report.site})} onClick={close}>{t("查看站点上报","View site reports")} →</a>
      </div>
      : inboxes.map(({href,title,nodes})=><article key={href}>
        <strong>{title}</strong><small>{nodes.join(" · ")}</small>
        <a href={href} target="_blank" rel="noopener noreferrer">{t("打开待办","Open inbox")} ↗</a>
        <button type="button" className="link-button" onClick={async()=>{
          try {await navigator.clipboard.writeText(href);setCopied({href,message:t("已复制待办地址","Inbox address copied")})}
          catch {setCopied({href,message:href})}
        }}>{t("复制地址","Copy address")}</button>
      </article>)}
    {copied && inboxes.some(row=>row.href===copied.href) && <p role="status">{copied.message}</p>}
  </>;
}
