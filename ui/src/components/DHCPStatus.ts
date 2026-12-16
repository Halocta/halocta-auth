export type DHCPReport = {
  revision?: number;
  desired_revision?: number;
  reporting?: boolean;
  subnet_options?: boolean;
  ha?: {role: string; state: string; peer_state?: string; peer_reachable: boolean};
  state?: string;
  error?: string;
};
export type DHCPNodeRuntime = {label: string; tone: "neutral" | "healthy" | "warning"; detail?: string; takeover?:boolean};
type Node = {
  disabled?: boolean;
  enrolled?: boolean;
  last_seen?: string | null;
  status?: {service_status?: {dhcp?: DHCPReport}};
};

// Node management and the lease snapshot query both use a two-minute window.
export function recentDHCPReport(lastSeen?: string | null) {
  return !!lastSeen && Date.now() - Date.parse(lastSeen) < 120_000;
}

export function dhcpRuntime(node: Node | undefined, english: boolean, revision?: number, role?: string): DHCPNodeRuntime {
  const t = (zh: string, en: string) => english ? en : zh;
  if (!node || !node.enrolled || node.disabled) return {label:t("节点不可用","Node unavailable"), tone:"warning"};
  if (!recentDHCPReport(node.last_seen)) return {label:t("节点离线","Node offline"), tone:"warning"};
  const report = node.status?.service_status?.dhcp;
  if (!report) return {label:t("等待 DHCP 状态","Awaiting DHCP status"), tone:"neutral"};
  if (report.state === "error") return {label:t("应用失败","Application failed"), tone:"warning", detail:report.error};
  if ((revision !== undefined && report.revision !== revision) || report.state === "applying")
    return {label:t("等待应用","Pending application"), tone:"neutral"};
  if (report.state === "disabled") return {label:t("已停用","Disabled"), tone:"warning"};
  if (report.state !== "running") return {label:t("等待 DHCP 状态","Awaiting DHCP status"), tone:"neutral"};
  const ha = report.ha;
  if (role && ha) {
    if (ha.role !== role) return {label:t("主备角色异常","Unexpected peer role"), tone:"warning"};
    if (ha.state === "terminated") return {label:t("热备已中止","HA terminated"), tone:"warning",
      detail:t("已停止交换租约和心跳。请核查两端日志与时钟。","Lease updates and heartbeats stopped. Check both peers’ logs and clocks.")};
    if (ha.state === "partner-down") {
      const takeover = role === "standby" && report.reporting;
      return {label:takeover ? t("故障接管","Serving after failover") : t("对端故障","Partner down"), tone:"warning", takeover};
    }
    if (ha.state === "syncing") return {label:t("同步租约中","Syncing leases"), tone:"neutral"};
    if (!ha.peer_reachable) return {label:t("对端失联","Peer unreachable"), tone:"warning"};
    if (ha.state === "hot-standby" && report.reporting) return {label:t("热备就绪","Hot standby ready"), tone:"healthy",
      detail:role === "primary" ? t("主节点响应客户端请求。","The primary responds to clients.")
        : t("备用节点接收租约更新，等待接管。","The standby receives lease updates and waits for failover.")};
    if (ha.state === "waiting" || ha.state === "ready") return {label:t("等待对端","Awaiting peer"), tone:"neutral"};
    return {label:t("热备状态待确认","Awaiting hot standby"), tone:"neutral", detail:ha.state};
  }
  if (!report.reporting) return {label:t("等待服务就绪","Awaiting service readiness"), tone:"neutral"};
  if (role) return {label:t("等待主备状态","Awaiting HA status"), tone:"neutral"};
  return {label:t("运行中","Running"), tone:"healthy"};
}
