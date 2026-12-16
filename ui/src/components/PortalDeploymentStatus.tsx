import type {PortalAPI} from "./PortalApplications";
import {useReportedAddresses} from "./PortalGatewayGuide";

export function PortalDeploymentStatus({request, english, site, networkEnabled}: {request: PortalAPI; english:boolean; site:string; networkEnabled:boolean}) {
  const t = (zh:string, en:string) => english ? en : zh;
  const report = useReportedAddresses(request, site, english);
  const running = [...report.addresses.values()].filter(item => item.enabled);
  const count = running.reduce((sum, item) => sum + item.nodes.length, 0);
  const params = new URLSearchParams({tab:"access", ...(report.site ? {site: report.site} : {})});
  return <section className="portal-status panel" aria-label={t("站点上报", "Site reports")}>
    <strong>{t("门户服务","Portal service")}{report.site && " · "+report.site}</strong>
    {report.failed ? <button type="button" className="link-button" onClick={() => report.retry(value => value + 1)}>{t("读取失败，重试","Unavailable, retry")}</button>
      : !report.inventory ? <span>{t("正在读取节点上报…","Loading node reports…")}</span>
      : report.site && !report.inventory.sites.includes(report.site) ? <span>{t("站点已更名或移除，请重新选择站点。","Site not found. Select an existing site.")}</span>
      : !networkEnabled && !count ? <span>{t("尚未开启网络接入。管理员可在站点上报页配置网关接入或 Cisco CWA。","Portal network access is off. An administrator can configure a gateway or Cisco CWA in site reports.")}</span>
      : !count ? <span>{t("本站点还没有节点上报可用的门户地址。","No node at this site reports an active portal address.")}</span>
      : !networkEnabled ? <span>{t("网络接入已关闭，仍有节点上报入口。请核对配置同步状态。","Portal network access is off but nodes still report an origin. Check configuration sync.")}</span>
      : <span>{count} / {report.siteNodes.length} {t("个节点上报入口", "nodes reporting an origin")} · {running.map(row=>row.origin).join(" · ")}</span>}
    <a href={"#/portal?"+params}>{t("查看站点上报","View site reports")} →</a>
  </section>;
}
