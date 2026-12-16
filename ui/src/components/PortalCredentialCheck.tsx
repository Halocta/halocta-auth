import { useEffect, useState } from "react";
import { readPortalSites } from "./portalSite";
import { portalAppsPath, type PortalAPI } from "./PortalApplications";

type App = "wechat" | "wecom" | "teams";
type Methods = Record<App | "wecom_login" | "guest_pass", boolean>;
type Apps = Partial<Record<App, {has_secret: boolean}>>;
type Check = {
  site: string;
  apps?: Apps;
  passCount?: number;
};

export function PortalCredentialCheck({request, selectedSite, methods, english, scope}: {
  request: PortalAPI;
  scope: string | null;
  selectedSite: string;
  methods: Methods;
  english: boolean;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [report, setReport] = useState<Check>();
  const [attempt, retry] = useState(0);
  const usesApps = methods.wechat || methods.wecom || methods.wecom_login || methods.teams;
  const needApps = usesApps && scope !== null;
  const needPass = methods.guest_pass;
  useEffect(() => {
    if (!needPass) return;
    const refresh = () => retry(n => n + 1);
    window.addEventListener("focus", refresh);
    return () => window.removeEventListener("focus", refresh);
  }, [needPass]);
  useEffect(() => {
    if (!needApps && !needPass) return;
    let active = true;
    setReport(undefined);
    async function check() {
      const sites = await readPortalSites(request).catch(() => undefined);
      const site = selectedSite ? (sites?.names.includes(selectedSite) ? selectedSite : "") : sites?.preferred || "";
      if (!active) return;
      if (!site) {
        setReport({site});
        return;
      }
      const base = "/v1/sites/" + encodeURIComponent(site);
      const [apps, passCount] = await Promise.all([
        needApps ? request.get<Apps>(portalAppsPath(site, scope)).catch(() => undefined) : undefined,
        needPass ? request.get<{passes: {expires_at: string}[]}>(base + "/portal-passes")
          .then(data => (data.passes ?? []).filter(p => Date.parse(p.expires_at) > Date.now()).length)
          .catch(() => undefined) : undefined,
      ]);
      if (active) setReport({site, apps, passCount});
    }
    void check();
    return () => { active = false; };
  }, [request, selectedSite, needApps, needPass, scope, attempt]);

  const pending = usesApps && scope === null && t("请先保存门户，再配置企业应用。", "Save the portal before configuring enterprise apps.");
  if (!needApps && !needPass) return pending ? <p className="scope-note">{pending}</p> : null;
  if (!report) return <p role="status">{t("正在核对站点登录配置…", "Checking site sign-in settings…")}</p>;
  const {site, apps, passCount} = report;
  const missing = [
    methods.wechat && !apps?.wechat?.has_secret && t("个人微信", "WeChat"),
    (methods.wecom || methods.wecom_login) && !apps?.wecom?.has_secret && t("企业微信", "WeCom"),
    methods.teams && !apps?.teams?.has_secret && "Teams",
  ].filter(Boolean).join(t("、", ", "));
  const failed = !site || (needApps && !apps) || (needPass && passCount === undefined);
  return <div className="scope-note" aria-live="polite">
    <strong>{t("站点登录配置", "Site sign-in settings")}{site && " · " + site}</strong>
    {failed && <div>
      {t("未能核对全部配置，请选择有效的 Portal 站点并重试。", "Could not verify all settings. Select a valid Portal site and retry.")}{" "}
      <button type="button" className="link-button" onClick={() => retry(n => n + 1)}>{t("重新核对", "Recheck")}</button>
    </div>}
    {needApps && apps && <div>{missing ? <>
      {t("本站点尚未登记以下应用密钥", "Missing app credentials at this site")} · {missing}{t("。", ". ")}
      {t("可先保存。站点缺少凭据时，对应入口不会出现在实际访客页。", "You can save now. Options without credentials on the site will be hidden on the live guest page.")}
    </> : t("所选应用已登记密钥，仍需验证现场回调和网络连通性。", "Credentials registered. Verify callbacks and connectivity on site.")}</div>}
    {needPass && passCount !== undefined && <div>{t(
      `本站点有 ${passCount} 份未到期的旧访客凭证。`, `Unexpired legacy guest credentials at this site: ${passCount}.`,
    )}</div>}
    {pending && <div>{pending}</div>}
    {needPass && site && <div>
      <a href={"#/users?" + new URLSearchParams({view: "legacy-passes", site})} target="_blank" rel="noopener noreferrer">
        {t("查看旧访客凭证", "View legacy guest credentials")} ↗
      </a>{" "}
      <small>{t("在新标签页打开，保留当前门户草稿。", "Opens in a new tab. Your portal draft stays here.")}</small>
    </div>}
  </div>;
}
