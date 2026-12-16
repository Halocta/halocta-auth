import { useState } from "react";
import { Avatar, Breadcrumb, Button, Dropdown, Input, Layout as AntLayout, Menu, Typography } from "antd";
import {
  DashboardOutlined, TeamOutlined, ClusterOutlined,
  SafetyCertificateOutlined, FileTextOutlined, LinkOutlined, ApiOutlined,
  AuditOutlined, ExperimentOutlined, CodeOutlined, DesktopOutlined,
  SettingOutlined, BarChartOutlined, KeyOutlined, LogoutOutlined,
  UserOutlined, RightOutlined, ProfileOutlined, ClockCircleOutlined,
  MenuFoldOutlined, MenuUnfoldOutlined, GlobalOutlined, SearchOutlined,
  BellOutlined,
} from "@ant-design/icons";
import { Outlet, useLocation, useNavigate } from "react-router-dom";
import { logout } from "../api";
import { useI18n } from "../i18n";

const { Sider, Header, Content } = AntLayout;

const itemIcons: Record<string, React.ReactNode> = {
  "/": <DashboardOutlined />, "/sessions": <LinkOutlined />, "/authlog": <KeyOutlined />,
  "/acct": <FileTextOutlined />, "/reports": <BarChartOutlined />,
  "/policies": <SafetyCertificateOutlined />, "/policies/tester": <ExperimentOutlined />,
  "/profiles": <ProfileOutlined />, "/command-sets": <CodeOutlined />,
  "/time-ranges": <ClockCircleOutlined />, "/devices": <ClusterOutlined />,
  "/endpoints": <DesktopOutlined />, "/users": <TeamOutlined />,
  "/identity-sources": <ApiOutlined />, "/audit": <AuditOutlined />,
  "/settings": <SettingOutlined />,
};

const navKeys = [
  { section: "dashboard", sectionKey: "仪表盘", items: [{ key: "/", label: "仪表盘" }] },
  { section: "operations", sectionKey: "在线会话", items: [
    { key: "/sessions", label: "在线会话" }, { key: "/authlog", label: "认证日志" },
    { key: "/acct", label: "计费记录" }, { key: "/reports", label: "报表" },
  ]},
  { section: "policy", sectionKey: "策略集", items: [
    { key: "/policies", label: "策略集" }, { key: "/policies/tester", label: "策略测试" },
    { key: "/profiles", label: "授权档案" }, { key: "/command-sets", label: "命令集" },
    { key: "/time-ranges", label: "时间范围" },
  ]},
  { section: "resources", sectionKey: "设备", items: [
    { key: "/devices", label: "设备" }, { key: "/endpoints", label: "终端" },
    { key: "/users", label: "用户" }, { key: "/identity-sources", label: "身份源" },
  ]},
  { section: "system", sectionKey: "系统设置", items: [
    { key: "/audit", label: "审计" }, { key: "/settings", label: "设置" },
  ]},
];

function findCrumb(pathname: string): string[] {
  for (const g of navKeys) for (const i of g.items) if (i.key === pathname) return [g.sectionKey, i.label];
  return [];
}

export default function Layout() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [collapsed, setCollapsed] = useState(false);
  const { lang, setLang, t } = useI18n();
  const crumbs = findCrumb(pathname);

  const menuItems = navKeys.map((g) => ({
    key: `s-${g.section}`,
    label: <span style={{ fontWeight: 600, fontSize: 12 }}>{t(g.section)}</span>,
    children: g.items.map((i) => ({ key: i.key, icon: itemIcons[i.key], label: t(i.label) })),
  }));

  const openKeys = navKeys
    .filter((g) => g.items.some((i) => i.key === pathname))
    .map((g) => `s-${g.section}`);

  return (
    <AntLayout style={{ minHeight: "100vh" }}>
      <Sider theme="dark" width={220} collapsedWidth={60} collapsed={collapsed} onCollapse={setCollapsed}
        trigger={null}
        style={{ height: "100vh", position: "fixed", left: 0, top: 0, bottom: 0 }}>
        {/* Brand */}
        <div style={{
          display: "flex", alignItems: "center", justifyContent: collapsed ? "center" : "space-between",
          padding: collapsed ? "12px 0" : "8px 10px 8px 12px", flexShrink: 0,
          borderBottom: "1px solid #294052",
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <img src="/halocta.svg" width="30" height="30" style={{background:"#f4f7ff",padding:3,borderRadius:6}} alt={collapsed?"Halocta Auth":""} />
            {!collapsed && (
              <div>
                <div style={{ color: "#fff", fontSize: 13, fontWeight: 700 }}>Halocta Auth</div>
                <div style={{ color: "#5e7a8e", fontSize: 10 }}>{lang==="zh"?"认证中心":"Authentication Center"}</div>
              </div>
            )}
          </div>
          {!collapsed && (
            <Button type="text" size="small" icon={<MenuFoldOutlined />}
              onClick={() => setCollapsed(true)}
              style={{ color: "#5e7a8e" }} />
          )}
        </div>

        {/* Menu */}
        <div style={{ flex: 1, overflow: "hidden auto", paddingTop: 4 }}>
          <Menu theme="dark" mode="inline" inlineCollapsed={collapsed}
            defaultOpenKeys={openKeys}
            selectedKeys={[pathname]} items={menuItems}
            onClick={({ key }) => navigate(key)}
            style={{ borderRight: 0, background: "transparent" }} />
        </div>

        {/* System Health (reference design pattern) */}
        {!collapsed && (
          <div style={{
            flexShrink: 0, padding: "8px 12px", borderTop: "1px solid #294052",
            display: "flex", alignItems: "center", gap: 6,
          }}>
            <span style={{
              width: 6, height: 6, borderRadius: "50%", background: "#15825f", flexShrink: 0,
            }} />
            <div style={{ minWidth: 0 }}>
              <div style={{ color: "#d7e4ec", fontSize: 11, fontWeight: 600 }}>System healthy</div>
              <div style={{ color: "#5e7a8e", fontSize: 10 }}>v1.0</div>
            </div>
          </div>
        )}
        {collapsed && (
          <Button type="text" block icon={<MenuUnfoldOutlined />}
            onClick={() => setCollapsed(false)}
            style={{ color: "#5e7a8e", position: "absolute", bottom: 0, left: 0, height: 36 }} />
        )}
      </Sider>

      <AntLayout style={{ marginLeft: collapsed ? 60 : 220, transition: "margin-left 0.2s" }}>
        <Header style={{
          display: "flex", justifyContent: "space-between", alignItems: "center",
          paddingInline: 16, height: 44, lineHeight: "44px",
          borderBottom: "1px solid var(--border)", background: "#fff",
          position: "sticky", top: 0, zIndex: 100,
        }}>
          <Breadcrumb
            separator={<RightOutlined style={{ fontSize: 9 }} />}
            items={crumbs.map((c, i) => ({
              key: i,
              title: i === crumbs.length - 1
                ? <Typography.Text strong style={{ fontSize: 13 }}>{t(c)}</Typography.Text>
                : <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t(c)}</Typography.Text>,
            }))}
          />
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <Input size="small" prefix={<SearchOutlined style={{ fontSize: 12 }} />}
              placeholder={lang === "zh" ? "搜索…" : "Search…"}
              style={{ width: 180, fontSize: 12 }} />
            <Button type="text" size="small"
              onClick={() => setLang(lang === "zh" ? "en" : "zh")}
              icon={<GlobalOutlined />}
              style={{ fontSize: 11, color: "var(--muted)" }}>
              {lang === "zh" ? "EN" : "中文"}
            </Button>
            <Button type="text" size="small" icon={<BellOutlined />}
              style={{ fontSize: 11, color: "var(--muted)" }} />
            <Dropdown menu={{
              items: [{ key: "logout", icon: <LogoutOutlined />, label: lang === "zh" ? "退出" : "Logout" }],
              onClick: ({ key }) => key === "logout" && logout(),
            }}>
              <span style={{ cursor: "pointer", display: "flex", alignItems: "center", gap: 6 }}>
                <Avatar size={24} style={{ background: "var(--blue)" }} icon={<UserOutlined />} />
                <Typography.Text style={{ fontSize: 12 }}>{localStorage.getItem("admin")}</Typography.Text>
              </span>
            </Dropdown>
          </div>
        </Header>
        <Content style={{ margin: 10, minHeight: "calc(100vh - 44px - 20px)" }}>
          <Outlet />
        </Content>
      </AntLayout>
    </AntLayout>
  );
}
