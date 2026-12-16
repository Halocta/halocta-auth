const policySections = [
  { label: "Rules and schedules", pages: ["Access Rules", "Policy simulation", "Time Ranges"] },
  {
    label: "Permission settings",
    pages: ["RADIUS Access Permissions", "TACACS+ Login Permissions", "TACACS+ Command Rules"],
  },
];

const networkSections = [
  { label: "Access infrastructure", pages: ["Network Devices", "Wireless APs", "Network Device Groups"] },
  { label: "Network Services", pages: ["DHCP service"] },
];

const portalSections = [
  { label: "Network portals", pages: ["Portal management"] },
  { label: "Single sign-on", pages: ["SSO applications", "Upstream identity provider", "OIDC endpoints"] },
];
const systemSections = [
  {
    label: "System services",
    pages: [
      "Node management",
      "Site checks",
      "HTTPS service management",
      "RADIUS Settings",
      "TACACS+ Settings",
      "Certificates",
    ],
  },
  {
    label: "Admin Access",
    pages: ["Management Authentication", "Administrator Accounts", "RBAC", "Security Compliance"],
  },
  {
    label: "Operations and maintenance",
    pages: ["Logging", "Configuration backups", "General Settings", "Enrollment and email"],
  },
];

export const workspaces = [
  { area: "Operations", label: "Monitoring", icon: "pulse", pages: ["Dashboard", "Active Sessions", "Reports"] },
  {
    area: "Operations",
    label: "Log Center",
    icon: "list",
    pages: [
      "Authentication log",
      "RADIUS Authorization Log",
      "TACACS+ Authorization Log",
      "TACACS+ Accounting Log",
      "Audit Logs",
    ],
  },
  {
    area: "Network & endpoints",
    label: "Network Resources",
    icon: "server",
    sections: networkSections,
    pages: networkSections.flatMap((section) => section.pages),
  },
  {
    area: "Network & endpoints",
    label: "Endpoint management",
    icon: "grid",
    pages: [
      "Endpoint details",
      "Endpoint inventory",
      "Endpoint discovery",
      "Endpoint Groups",
      "MAC vendor registry",
    ],
  },
  {
    area: "Identity & access",
    label: "Identity Management",
    icon: "eye",
    pages: ["User Directory", "User Groups", "Identity Sources", "Identity Source Sequences"],
  },
  {
    area: "Identity & access",
    label: "Policy",
    icon: "sliders",
    sections: policySections,
    pages: policySections.flatMap((section) => section.pages),
  },
  {
    area: "Identity & access",
    label: "Portals and Applications",
    icon: "briefcase",
    sections: portalSections,
    pages: portalSections.flatMap((section) => section.pages),
  },
  {
    area: "Identity & access",
    label: "Certificate Management",
    icon: "shield",
    pages: [
      "Certificate workbench",
      "Certificate inventory",
      "Certificate requests",
      "Authorities and trust",
      "Certificate templates",
    ],
  },
  {
    area: "System administration",
    label: "Administration",
    icon: "settings",
    sections: systemSections,
    pages: systemSections.flatMap((section) => section.pages),
  },
];

export const childRoutes: Record<string, string> = {
  "Endpoint details": "endpoint-details",
  "Site checks": "deployment-planner",
  "Policy simulation": "policy-simulation",
  "Certificate workbench": "ca-workbench",
  "Authorities and trust": "ca",
  "Certificate templates": "ca-templates",
  "Certificate requests": "ca-requests",
  "Certificate inventory": "ca-inventory",
  "SSO applications": "sso",
  "OIDC endpoints": "sso-endpoints",
  "Upstream identity provider": "sso-adfs",
  "Portal management": "portal",
  Dashboard: "dashboard",
  "Endpoint inventory": "endpoints",
  "DHCP service": "dhcp-service",
  "Endpoint discovery": "endpoint-discovery",
  "MAC vendor registry": "oui",
  "Network Devices": "devices",
  "Wireless APs": "access-points",
  "Active Sessions": "active-sessions",
  "Authentication log": "authentication-log",
  "RADIUS Authentication Log": "logs",
  "RADIUS Authorization Log": "radius-authorization",
  "TACACS+ Authentication Log": "tacacs-logs",
  "TACACS+ Accounting Log": "tacacs-accounting",
  "TACACS+ Authorization Log": "tacacs-authorization",
  Reports: "reports",
  "Audit Logs": "audit-logs",
  "Access Rules": "policy",
  "Time Ranges": "conditions",
  "RADIUS Access Permissions": "authorization-profiles",
  "TACACS+ Command Rules": "command-sets",
  "TACACS+ Login Permissions": "shell-profiles",
  "User Directory": "users",
  "User Groups": "user-groups",
  "Endpoint Groups": "endpoint-groups",
  "Identity Sources": "identity-sources",
  "Identity Source Sequences": "identity-sequences",
  "Network Device Groups": "device-groups",
  "RADIUS Settings": "radius-settings",
  "TACACS+ Settings": "tacacs-settings",
  "Node management": "deployment",
  "HTTPS service management": "https-endpoints",
  "Security Compliance": "compliance",
  Certificates: "pki",
  "Management Authentication": "admin-access",
  "Administrator Accounts": "admins",
  RBAC: "rbac",
  Logging: "logging",
  "Configuration backups": "backup",
  "General Settings": "general-settings",
  "Enrollment and email": "enrollment-settings",
};

export function workspaceHref(label: string, query = "") {
  if (childRoutes[label] === "devices") {
    return /portal|跳转|外置页|网关地址|回传地址|公开路径|设备对接|forti(gate|ap|net)|aruba|unifi|ruijie|锐捷|huawei|华为|h3c|cisco wlc/i.test(query)
      ? "#/devices?view=portal" : "#/devices?view=manage";
  }
  if (childRoutes[label] === "portal") {
    if (/网关|统一入口|统一访客入口|cwa|gateway|ingress/i.test(query)) return "#/portal?tab=access";
  }
  if (childRoutes[label] === "general-settings" && /共享访客入口|服务域名|shared guest origin/i.test(query)) {
    return "#/general-settings?view=guest-ingress";
  }
  return "#/" + childRoutes[label];
}
