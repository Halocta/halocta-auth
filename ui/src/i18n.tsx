import { createContext, useContext, useState } from "react";

// ─── 中英文翻译 ───
type Lang = "zh" | "en";
type TransMap = Record<string, string>;

const translations: Record<Lang, TransMap> = {
  zh: {
    // Sidebar sections
    dashboard: "仪表盘",
    operations: "运营中心",
    policy: "策略中心",
    resources: "资源管理",
    system: "系统设置",
    // Sidebar items
    "仪表盘": "仪表盘",
    "在线会话": "在线会话",
    "认证日志": "认证日志",
    "计费记录": "计费记录",
    "报表": "报表",
    "策略集": "策略集",
    "策略测试": "策略测试",
    "授权档案": "授权档案",
    "命令集": "命令集",
    "时间范围": "时间范围",
    "设备": "设备",
    "终端": "终端",
    "用户": "用户",
    "身份源": "身份源",
    "审计": "管理审计",
    "设置": "系统设置",
  },
  en: {
    dashboard: "Dashboard",
    operations: "Operations",
    policy: "Policy",
    resources: "Resources",
    system: "System",
    "仪表盘": "Dashboard",
    "在线会话": "Live Sessions",
    "认证日志": "Auth Logs",
    "计费记录": "Accounting",
    "报表": "Reports",
    "策略集": "Policy Sets",
    "策略测试": "Policy Tester",
    "授权档案": "Profiles",
    "命令集": "Command Sets",
    "时间范围": "Time Ranges",
    "设备": "Devices",
    "终端": "Endpoints",
    "用户": "Users",
    "身份源": "Identity Sources",
    "审计": "Audit Log",
    "设置": "Settings",
  },
};

const LangContext = createContext<{ lang: Lang; setLang: (l: Lang) => void; t: (key: string) => string }>({
  lang: "zh",
  setLang: () => {},
  t: (k) => k,
});

export function LangProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLang] = useState<Lang>((localStorage.getItem("lang") as Lang) || "zh");
  const t = (key: string) => translations[lang][key] || key;
  return (
    <LangContext.Provider value={{ lang, setLang: (l) => { setLang(l); localStorage.setItem("lang", l); }, t }}>
      {children}
    </LangContext.Provider>
  );
}

export const useI18n = () => useContext(LangContext);
