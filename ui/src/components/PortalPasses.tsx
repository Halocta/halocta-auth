import { useEffect, useState } from "react";
import type { PortalAPI } from "./PortalApplications";
import { readPortalSites } from "./portalSite";
import "./portal-passes.css";

type Pass = { username: string; minutes: number; expires_at: string };
type Props = { request: PortalAPI; canWrite: boolean; english: boolean; selectedSite: string };

function legacyRoute(site: string) {
  return "#/users?" + new URLSearchParams({view: "legacy-passes", site});
}

export function LegacyPortalPasses({request, canWrite, english, selectedSite}: Props) {
  const t = (zh: string, en: string) => english ? en : zh;
  return <div className="guest-settings legacy-credentials">
    <div className="page-header">
      <h1>{t("旧访客凭证", "Legacy guest credentials")}</h1>
      <a href="#/users">← {t("返回用户目录", "Back to user directory")}</a>
    </div>
    {canWrite ? <LegacySites {...{request, english, selectedSite}} /> :
      <p role="status">{t("查看和撤销旧访客凭证需要管理员权限。", "Only administrators can view or revoke legacy credentials.")}</p>}
  </div>;
}

function LegacySites({request, english, selectedSite}: Omit<Props, "canWrite">) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [sites, setSites] = useState<string[]>();
  const [defaultSite, setDefaultSite] = useState("");
  const [siteError, setSiteError] = useState("");
  const [attempt, retry] = useState(0);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let current = true;
    setSiteError("");
    readPortalSites(request)
      .then(({ names, preferred }) => {
        if (!current) return;
        setSites(names);
        setDefaultSite(preferred);
      })
      .catch(err => { if (current) setSiteError(String(err.message ?? err)); });
    return () => { current = false; };
  }, [request, attempt]);
  const site = selectedSite || defaultSite;
  const activeSite = sites?.includes(site) ? site : "";
  useEffect(() => {
    if (!selectedSite && activeSite) history.replaceState(history.state, "", legacyRoute(activeSite));
  }, [selectedSite, activeSite]);

  return <section className="panel guest-passes">
    <header>
      <h2>{t("按站点查询与撤销", "Review and revoke by site")}</h2>
      <label>{t("账号所属站点", "Account site")}
        <select value={activeSite} disabled={busy || !sites?.length} onChange={e => { location.hash = legacyRoute(e.target.value); }}>
          {!activeSite && <option value="" disabled>{t("请选择站点", "Select a site")}</option>}
          {sites?.map(name => <option key={name} value={name}>{name}</option>)}
        </select>
      </label>
    </header>
    <p>{t(
      "这里仅保留此前按站点发放的访客凭证。凭证到期后自动失效，撤销不会影响同名本地用户。新账号请在用户目录中创建，并按需设置用户组和有效期。",
      "These credentials were issued for a specific site. They expire automatically. Revocation leaves local users with the same name unchanged. Create new accounts in the user directory and set their groups and expiry there.",
    )}</p>
    {siteError ? <p role="alert">{siteError} <button className="link-button" onClick={() => retry(n => n + 1)}>{t("重试", "Retry")}</button></p> :
      !sites ? <p role="status">{t("正在读取站点…", "Loading sites…")}</p> :
      !sites.length ? <p role="status">{t("请先创建站点。", "Create a site first.")}</p> :
      activeSite ? <SitePasses key={activeSite} site={activeSite} {...{request, english, busy, setBusy}} /> :
      <p role="status">{t("未找到指定站点，请重新选择。", "Site unavailable. Select another site.")} {selectedSite}</p>}
  </section>;
}

function SitePasses({request, english, site, busy, setBusy}: {
  request: PortalAPI; english: boolean; site: string; busy: boolean;
  setBusy(value: boolean): void;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const path = "/v1/sites/" + encodeURIComponent(site) + "/portal-passes";
  const [passes, setPasses] = useState<Pass[]>();
  const [revision, refresh] = useState(0);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [query, setQuery] = useState("");
  const [revoking, setRevoking] = useState("");
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 30000);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(() => {
    let current = true;
    setLoadError("");
    setPasses(undefined);
    request.get<{passes: Pass[]}>(path)
      .then(data => { if (current) setPasses(data.passes ?? []); })
      .catch(err => { if (current) setLoadError(String(err.message ?? err)); });
    return () => { current = false; };
  }, [request, path, revision]);

  function clearMessage() {
    setError("");
    setNotice("");
  }
  async function revoke() {
    if (busy || !revoking) return;
    setBusy(true);
    clearMessage();
    try {
      await request.post(path + "/revoke", { username: revoking });
      setNotice(t("旧访客凭证已撤销", "Legacy credential revoked") + " · " + revoking);
      setRevoking("");
      refresh(n => n + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally { setBusy(false); }
  }

  const matches = passes?.filter(p => p.username.toLowerCase().includes(query.trim().toLowerCase()));
  const date = new Intl.DateTimeFormat(english ? "en" : "zh-CN", { dateStyle: "medium", timeStyle: "short" });
  return <>
    {notice && <p role="status">{notice}</p>}
    {error && <p role="alert">{error}</p>}
    <section className="guest-pass-list">
      <header>
        <h3>{t("站点凭证", "Site credentials")} · {site} {passes && "(" + passes.length + ")"}</h3>
        <button className="link-button" disabled={busy || (!passes && !loadError)} onClick={() => {
          setRevoking("");
          refresh(n => n + 1);
        }}>{t("刷新列表", "Refresh list")}</button>
      </header>
      {loadError ? <p role="alert">{loadError}</p> : !passes ? <p role="status">{t("正在读取账号…", "Loading accounts…")}</p> :
        !passes.length ? <p>{t("该站点暂无旧访客凭证。", "No legacy credentials at this site.")}</p> :
        <>
          <input type="search" value={query} aria-label={t("搜索旧访客凭证", "Find legacy credentials")}
            placeholder={t("搜索旧访客凭证", "Find legacy credentials")} onChange={e => { setQuery(e.target.value); setRevoking(""); }}/>
          {!matches?.length && <p>{t("未找到匹配的凭证。", "No matching credentials.")}</p>}
          <ul>
            {matches?.map(p => {
              const expired = Date.parse(p.expires_at) <= now;
              return <li key={p.username}>
                <div>
                  <strong>{p.username}</strong> {expired && <span>{t("已失效", "Expired")}</span>}
                  <small>{p.minutes}{t(" 分钟/次", " min/session")} · {t("失效时间 ", "Expires ")}
                    <time dateTime={p.expires_at}>{date.format(new Date(p.expires_at))}</time>
                  </small>
                </div>
                {revoking !== p.username ? <button type="button" className="link-button" disabled={busy}
                  aria-label={t("撤销账号 ", "Revoke account ") + p.username}
                  onClick={() => { clearMessage(); setRevoking(p.username); }}>{t("撤销", "Revoke")}</button> :
                  <div className="guest-pass-confirm">
                    <span>{t("撤销后不能再用此凭证登录，确认撤销？", "This credential will no longer allow sign-in. Revoke it?")}</span>
                    <button type="button" disabled={busy} className="button secondary" onClick={() => setRevoking("")}>{t("取消", "Cancel")}</button>
                    <button type="button" disabled={busy} className="button danger" onClick={() => void revoke()}>{t("确认撤销", "Confirm revocation")}</button>
                  </div>}
              </li>;
            })}
          </ul>
        </>}
    </section>
  </>;
}
