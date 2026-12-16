// The same task descriptions drive the page directory and the console's search.
const descriptions: Record<string, [string, string]> = {
  "endpoint-details": ["按主机名、IP、MAC 或账号查看同一站点的认证、会话和 DHCP 记录", "Find sessions, authentication and DHCP records by hostname, IP, MAC or account"],
  "deployment-planner": ["检查节点在线状态、配置同步和 DHCP 主备，导出现场验收报告", "Review nodes, configuration sync and DHCP standby, export a handover report"],
  "policy-simulation": ["按当前配置模拟匹配，查看规则未命中原因", "Simulate current policy matches and review missed conditions"],
  "dhcp-service": ["配置站点地址池、租期、DHCP 选项和双机热备", "Configure site address pools, leases, DHCP options and failover"],
  "endpoint-discovery": ["查询终端指纹，管理 DHCP 中继副本与镜像采集来源", "Inspect endpoint fingerprints and manage DHCP relay or mirror collectors"],
  dashboard: ["查看认证流量、失败趋势和节点状态", "Review authentication traffic, failures and node health"],
  reports: ["按时间汇总接入情况并导出报表", "Summarize access activity and export reports"],
  "authentication-log": ["排查登录失败，查看拒绝原因、用户和设备", "Investigate failed sign-ins by user, device and rejection reason"],
  "radius-authorization": ["核对匹配的接入策略与下发的 VLAN 属性", "Inspect matched access rules and returned VLAN attributes"],
  "tacacs-authorization": ["查看设备登录与命令获得授权或被拒绝的原因", "Inspect device login and command authorization decisions"],
  "tacacs-accounting": ["追溯管理员在网络设备上执行的命令", "Trace commands executed on network devices"],
  "audit-logs": ["查看谁在何时修改了系统配置", "Trace configuration changes to an administrator"],
  endpoints: ["按 MAC 查询终端台账、登记类型和归属组", "Identify registered endpoints by MAC address, type or group"],
  "endpoint-groups": ["把同类终端分组，用于制定接入策略", "Group endpoints for access policies"],
  "active-sessions": ["按用户、终端或接入设备查找 RADIUS 和 TACACS+ 在线会话", "Find active RADIUS and TACACS+ sessions by user, endpoint or access device"],
  devices: ["登记交换机和网络接入设备，维护认证地址", "Register switches and manage network access device addresses"],
  "access-points": ["定位无线接入点，核对 AP 和控制器", "Find wireless access points and controllers"],
  "device-groups": ["将网络设备按位置或用途分组", "Group network devices by location or purpose"],
  oui: ["根据 MAC 地址前缀查找设备厂商", "Look up device manufacturers by MAC prefix"],
  policy: ["设置访问条件、优先级并选择授权档案", "Set access conditions, priority and select authorization profiles"],
  conditions: ["设置规则生效的日期和时间段", "Set dates and schedules for access rules"],
  "authorization-profiles": ["设置共享的 RADIUS 会话时长、VLAN 和 ACL", "Set shared RADIUS session duration, VLANs and ACLs"],
  "shell-profiles": ["定义网络设备登录后的权限级别", "Set privilege levels for network device logins"],
  "command-sets": ["定义设备管理命令的允许与拒绝规则", "Allow or deny device administration commands"],
  users: ["按组管理员工和访客账号，设置有效期及验证方式", "Manage staff and guest accounts by group, expiry and authentication method"],
  "user-groups": ["维护用户组、成员和组层级", "Manage user groups, membership and hierarchy"],
  "identity-sources": ["配置并测试 LDAP、LDAPS 和 Active Directory（AD）身份目录", "Configure and test LDAP, LDAPS and Active Directory (AD) identity sources"],
  "identity-sequences": ["安排认证时查询身份源的顺序", "Set the lookup order for identity sources"],
  sso: ["接入单点登录应用，维护员工门户可用服务", "Manage single sign-on applications for the employee portal"],
  "sso-adfs": ["配置上游身份提供方和联合登录", "Configure upstream identity providers and federation"],
  "sso-endpoints": ["查找签发者、发现文档和公钥地址", "Find OIDC issuer, discovery and public key endpoints"],
  ca: ["维护证书颁发机构和信任链", "Manage certificate authorities and trust chains"],
  "ca-workbench": ["处理证书有效期、吊销状态和待审批申请", "Review certificate validity, revocation status and pending requests"],
  "ca-templates": ["定义证书用途、有效期和签发参数", "Define certificate usage, validity and issuance parameters"],
  "ca-requests": ["查看和审批待签发的证书申请", "Review and approve certificate requests"],
  "ca-inventory": ["查找已签发证书，查看状态与到期时间", "Find issued certificates, expiry dates and revocation status"],
  deployment: ["注册节点、检查服务健康和软件版本", "Enroll nodes and check service health and software releases"],
  "https-endpoints": ["选择内部证书，核对 HTTPS 入口状态与各节点的换证进度", "Assign issued internal certificates and check HTTPS endpoint status and rollout"],
  "radius-settings": ["配置网络认证协议和 RADIUS 域", "Configure network authentication and RADIUS domains"],
  "tacacs-settings": ["配置设备管理认证与 TACACS+ 协议", "Configure device administration authentication with TACACS+"],
  compliance: ["查看安全配置检查与合规报告", "Inspect security configuration checks and compliance reports"],
  pki: ["检查服务 TLS 证书和证书链", "Inspect service TLS certificates and chains"],
  logging: ["配置 Syslog 日志转发", "Configure syslog forwarding"],
  backup: ["创建和下载配置快照，安排定时备份", "Create and download snapshots and schedule backups"],
  "general-settings": ["管理全局站点及系统通用配置", "Manage global site and system preferences"],
  "enrollment-settings": ["配置验证器注册与邮件通知", "Configure authenticator enrollment and email delivery"],
  "admin-access": ["配置管理台登录策略和身份验证", "Configure console sign-in policies and authentication"],
  admins: ["维护管理账号并分配角色", "Manage administrator accounts and assign roles"],
  rbac: ["检查管理员角色、权限与职责范围", "Review administrator roles and permissions"],
  portal: ["为每个门户设置独立域名、登录方式、外观和访问规则", "Configure each portal’s domain, sign-in methods, appearance and access rules"],
};

export function describeTask(route: string, english: boolean) {
  return descriptions[route]?.[english ? 1 : 0] || "";
}

const formerPageNames: Record<string, string> = {
  policy: "RADIUS 授权结果 应答属性 接入权限",
  "authorization-profiles": "Session-Timeout session_timeout Idle-Timeout Acct-Interim-Interval RADIUS 会话超时 会话时长上限 接入时长 在线时长 限制会话时长 空闲超时 会话与计费 授权档案",
  "user-groups": "Guest Employee Contractor PortalApprover 常用组 访客组 访客授权组 员工组 外包人员 审批组 本地组 local groups",
  "deployment-planner": "部署向导 Deployment planner 试点验收 站点巡检",
  devices: "设备对接 设备外置页 网关地址登记 网关回传地址 公开路径 外置页独立域名 Portal 跳转配置 Fortinet FortiGate FortiAP Cisco WLC Aruba UniFi Huawei H3C Ruijie 华为 锐捷",
  "general-settings": "共享访客入口 服务域名 Shared guest origin",
  portal: "访客接入 Portal 门户列表 企业应用对接 个人微信 企业微信 Teams Microsoft Entra Enterprise applications Guest Access Captive Portals 自助登记 审批待办 审批人 员工审批 访客申请 自定义域名 独立域名 自带设备 BYOD 统一入口 统一访客入口 网关配置包 思科集中式网页认证 Cisco CWA Wi-Fi URL 预览 gateway ingress visitor registration approval",
  "dhcp-service": "主备 DHCP HA hot standby 高可用",
  "authentication-log": "主机名 hostname 拒绝原因 认证失败 登录日志",
  endpoints: "终端识别 设备画像 终端与会话 Endpoint Identification Endpoint profiling",
  users: "用户身份 预发账号 预发访客账号 访客账号 旧访客凭证 User Identities Guest accounts Pre-issued accounts Legacy guest credentials",
  "active-sessions": "终端与会话 RADIUS 在线会话 Active Sessions RADIUS online sessions",
};

export function taskKeywords(route: string) {
  return [...(descriptions[route] || []), formerPageNames[route] || ""].join(" ");
}

export function taskMatches(query: string, route: string, ...labels: string[]) {
  const text = [...labels, taskKeywords(route)].join(" ").toLocaleLowerCase();
  return query.trim().toLocaleLowerCase().split(/\s+/).every(word => text.includes(word));
}
