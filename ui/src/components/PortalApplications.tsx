import { useEffect, useState, type FormEvent } from "react";
import { byteLength, siteIDPattern } from "../validation";
import { readPortalSites } from "./portalSite";
import { PortalAppAddresses } from "./PortalGatewayGuide";
import { useFieldValidation } from "./FormValidation";

type Provider = "wecom" | "teams" | "wechat";
type AppView = { organization: string; client_id: string; has_secret: boolean };
type Apps = Partial<Record<Provider, AppView>>;
export type PortalAPI = {
  downloadPlan(body: unknown): Promise<Blob>;
  get<T>(path: string): Promise<T>;
  put(path: string, body: unknown): Promise<unknown>;
  post(path: string, body: unknown): Promise<unknown>;
};
type Props = { request: PortalAPI; canWrite: boolean; english: boolean };
const guid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;

export function portalAppsPath(site: string, scope: string, provider?: Provider) {
  const path = "/v1/sites/" + encodeURIComponent(site) + "/portal-apps";
  return path + (provider ? "/" + provider : "") + (scope ? "?portal=" + encodeURIComponent(scope) : "");
}

export function PortalApplications({
  request,
  canWrite,
  english,
  initialSite,
  active,
  onSelect,
  scope,
  portalOrigin,
  onDirty,
}: Props & {
  initialSite: string; active: boolean; onSelect(site: string): void;
  scope: string; portalOrigin: string; onDirty(dirty: boolean): void;
}) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const [sites, setSites] = useState<string[]>([]);
  const [preferred, setPreferred] = useState("");
  const site = initialSite ? (sites.includes(initialSite) ? initialSite : "") : preferred;
  const [editing, setEditing] = useState<Partial<Record<Provider, boolean>>>({});
  const hasEdits = Object.values(editing).some(Boolean);
  useEffect(() => {
    onDirty(hasEdits);
    return () => onDirty(false);
  }, [hasEdits, onDirty]);
  const changeSite = (name: string) => {
    if (
      hasEdits &&
      !window.confirm(
        t(
          "切换站点会丢弃未保存的企业应用设置，继续切换吗？",
          "Discard unsaved application settings and switch sites?",
        ),
      )
    )
      return;
    setEditing({});
    onSelect(name);
  };
  useEffect(() => { setEditing({}); }, [site]);
  const [loading, setLoading] = useState(true);
  const [attempt, setAttempt] = useState(0);
  const [siteName, setSiteName] = useState("");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState("");
  const [error, setError] = useState("");
  const siteValidation = useFieldValidation(() => ({
    site:
      !siteIDPattern.test(siteName.trim()) &&
      t(
        "用 1 至 63 位小写字母、数字或连字符，以字母或数字开头。",
        "Use 1 to 63 lowercase letters, digits or hyphens, starting with a letter or digit.",
      ),
  }));
  useEffect(() => {
    let active = true;
    setError("");
    setLoading(true);
    readPortalSites(request)
      .then(({ names, preferred }) => {
        if (!active) return;
        setSites(names);
        setPreferred(preferred);
      })
      .catch((err) => {
        if (active) setError(String(err.message ?? err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [request, attempt]);
  return (
    <section className="portal-applications" hidden={!active}>
      <h2>{t("企业应用对接", "Enterprise applications")}</h2>
      <p>{t("应用凭据只用于当前门户和所选站点。请在工作流中启用相应的登录或审批方式。",
        "Credentials apply to this portal at the selected site. Enable the corresponding sign-in or approval method under Flows.")}</p>
      <label>
        {t("配置站点", "Configuration site")}
        <select value={site} disabled={!sites.length} onChange={(e) => changeSite(e.target.value)}>
          {!!sites.length && !site && (
            <option value="" disabled>
              {t("请选择站点", "Select a site")}
            </option>
          )}
          {!sites.length && (
            <option>{loading ? t("正在读取…", "Loading…") : t("暂无站点", "No sites")}</option>
          )}
          {sites.map((name) => (
            <option key={name}>{name}</option>
          ))}
        </select>
      </label>
      {error && (
        <p role="alert">
          {error}{" "}
          <button className="link-button" onClick={() => setAttempt((n) => n + 1)}>
            {t("重试", "Retry")}
          </button>
        </p>
      )}
      {!loading && !error && initialSite && !site && (
        <p role="alert">{t("未找到指定站点，请重新选择。", "The requested site was not found. Select a site.")}</p>
      )}
      {!loading &&
        !error &&
        !sites.length &&
        (canWrite ? (
          <form
            noValidate
            aria-label={t("创建首个站点", "Create first site")}
            onSubmit={async (e) => {
              e.preventDefault();
              if (creating || !siteValidation.check(e.currentTarget)) return;
              setCreating(true);
              setCreateError("");
              const name = siteName.trim();
              try {
                await request.post("/v1/sites?intent=create", { name });
                setSites([name]);
                changeSite(name);
              } catch (err) {
                setCreateError(err instanceof Error ? err.message : String(err));
              } finally {
                setCreating(false);
              }
            }}
          >
            <label>
              {t("首个站点名称", "First site name")}
              <input
                {...siteValidation.field("site")}
                value={siteName}
                placeholder="office-01"
                required
                maxLength={63}
                onChange={(e) => setSiteName(e.target.value)}
              />
              {siteValidation.error("site")}
            </label>
            <p>
              {t(
                "使用小写字母、数字或连字符。创建后即可登记这个站点的企业应用。",
                "Use lowercase letters, digits or hyphens. Then register the applications for this site.",
              )}
            </p>
            <button className="button primary" disabled={creating}>
              {t("创建站点", "Create site")}
            </button>
            {createError && <p role="alert">{createError}</p>}
          </form>
        ) : (
          <p>{t("请由管理员创建站点。", "An administrator must create the first site.")}</p>
        ))}
      {site && active && <PortalAppAddresses key={"callbacks-"+site} {...{ site, request, english, portalOrigin }} />}
      {site && <SiteApps key={"apps-"+site} {...{ site, scope, request, canWrite, english, setEditing }} />}
    </section>
  );
}

type EditState = React.Dispatch<React.SetStateAction<Partial<Record<Provider, boolean>>>>;
function SiteApps({
  site,
  scope,
  request,
  canWrite,
  english,
  setEditing,
}: Props & { site: string; scope: string; setEditing: EditState }) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const [apps, setApps] = useState<Apps>({});
  const [ready, setReady] = useState(false);
  const [retry, setRetry] = useState(0);
  const [error, setError] = useState("");
  const path = portalAppsPath(site, scope);
  useEffect(() => {
    if (!site) return;
    let active = true;
    setError("");
    request
      .get<Apps>(path)
      .then((data) => {
        if (active) {
          setApps(data);
          setReady(true);
        }
      })
      .catch((err) => {
        if (active) setError(String(err.message ?? err));
      });
    return () => {
      active = false;
    };
  }, [request, path, site, retry]);
  return (
    <>
      {error && (
        <p role="alert">
          {error}{" "}
          <button className="link-button" onClick={() => setRetry((n) => n + 1)}>
            {t("重试", "Retry")}
          </button>
        </p>
      )}
      <div className="portal-app-grid">
        {(["wechat", "wecom", "teams"] as const).map((provider) => (
          <ApplicationForm
            key={provider + String(ready)}
            {...{ provider, request, english, setEditing }}
            path={portalAppsPath(site, scope, provider)}
            app={apps[provider]}
            canEdit={ready && canWrite}
            statusKnown={ready}
            onSaved={(app) => setApps((prev) => ({ ...prev, [provider]: app }))}
          />
        ))}
      </div>
    </>
  );
}

function ApplicationForm({
  provider,
  request,
  path,
  english,
  app,
  canEdit,
  statusKnown,
  onSaved,
  setEditing,
}: {
  setEditing: EditState;
  provider: Provider;
  request: PortalAPI;
  path: string;
  english: boolean;
  app?: AppView;
  canEdit: boolean;
  statusKnown: boolean;
  onSaved(app: AppView): void;
}) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const wecom = provider === "wecom";
  const wechat = provider === "wechat";
  const title = wechat ? t("个人微信", "WeChat") : wecom ? t("企业微信", "WeCom") : "Microsoft Teams";
  const [org, setOrg] = useState(app?.organization ?? "");
  const [client, setClient] = useState(app?.client_id ?? "");
  const [secret, setSecret] = useState("");
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState("");
  const [saveError, setSaveError] = useState("");
  const dirty =
    org.trim() !== (app?.organization ?? "") || client.trim() !== (app?.client_id ?? "") || !!secret;
  useEffect(() => {
    setEditing((previous) => ({ ...previous, [provider]: dirty }));
  }, [dirty, provider, setEditing]);
  const sameApp = app?.has_secret && org.trim() === (app.organization ?? "") && client.trim() === app.client_id;
  const validation = useFieldValidation(() => ({
    organization: wechat ? false : wecom
      ? (!org.trim() || byteLength(org.trim()) > 128 || /[ \r\n\t]/.test(org.trim())) &&
        t(
          "请输入有效的企业 ID，最多 128 字节，不能包含空白。",
          "Enter a Corporation ID of up to 128 bytes without whitespace.",
        )
      : !guid.test(org.trim()) && t("请输入 GUID 格式的租户 ID。", "Enter the tenant ID in GUID format."),
    client_id: wechat
      ? !/^wx[0-9a-f]{16}$/.test(client.trim()) &&
        t("请填写以 wx 开头、后接 16 位小写十六进制字符的 AppID。", "Enter wx followed by 16 lowercase hexadecimal characters.")
      : wecom
      ? !/^\d{1,32}$/.test(client.trim()) &&
        t("AgentID 须为 1 至 32 位数字。", "Agent ID must contain 1 to 32 digits.")
      : !guid.test(client.trim()) && t("请输入 GUID 格式的应用 ID。", "Enter the client ID in GUID format."),
    secret:
      !sameApp && !secret
        ? t(
            "首次登记或修改应用标识时，请填写应用密钥。",
            "Enter the application secret when registering or changing the application IDs.",
          )
        : (byteLength(secret) > 4096 || secret !== secret.trim()) &&
          t(
            "密钥最多 4096 字节，且不能含首尾空白。",
            "Enter up to 4096 bytes without leading or trailing whitespace.",
          ),
  }));
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!canEdit || !dirty || saving || !validation.check(e.currentTarget)) return;
    setSaving(true);
    setNotice("");
    setSaveError("");
    try {
      const value = { organization: wechat ? "" : org.trim(), client_id: client.trim(), secret };
      await request.put(path, value);
      onSaved({ organization: value.organization, client_id: value.client_id, has_secret: true });
      setSecret("");
      setNotice(t("对接参数已保存。", "Application settings saved."));
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }
  return (
    <form noValidate onSubmit={submit} aria-label={title}>
      <div className="portal-app-title">
        <h3>{title}</h3>
        {statusKnown && (
          <span>{app?.has_secret ? t("已登记", "Configured") : t("未登记", "Unconfigured")}</span>
        )}
      </div>
      {wechat && <p>{t(
        "使用微信开放平台已审核的网站应用。授权回调域只填域名，不含协议、端口和路径。访客需用另一台设备扫码。",
        "Use an approved website application on WeChat Open Platform. Register the guest hostname from the sign-in callback above, without the scheme, port or path. Guests scan with WeChat on a second device.",
      )}</p>}
      {wecom && <p>{t(
        "使用企业微信自建应用，将网页授权回调域设为访客域名。在工作流中选择成员扫码登录或员工审批。",
        "Use a custom WeCom app. Set its web authorization callback domain to the guest hostname. Enable member QR sign-in or staff approval separately under Portal flows.",
      )}</p>}
      {provider === "teams" && <p>{t(
        "在 Microsoft Entra 登记完整的登录回调地址。使用 Teams 扫码审批时，还需配置上方的选项卡地址。",
        "Register the full callback URL in Microsoft Entra. For Teams QR approvals, also configure the scanning tab URL shown above.",
      )}</p>}
      <fieldset disabled={!canEdit || saving}>
        <div className={wechat ? undefined : "portal-app-ids"}>
          {!wechat && <label>
            {wecom
              ? t("企业 ID（CorpID）", "Corporation ID (CorpID)")
              : t("目录 ID（Tenant ID）", "Directory ID (Tenant ID)")}
            <input
              {...validation.field("organization")}
              required
              value={org}
              onChange={(e) => {
                setOrg(e.target.value);
                setNotice("");
              }}
            />
            {validation.error("organization")}
          </label>}
          <label>
            {wechat ? t("网站应用 ID（AppID）", "Website AppID") : wecom
              ? t("应用 ID（AgentID）", "Agent ID")
              : t("应用 ID（Client ID）", "Application ID (Client ID)")}
            <input
              {...validation.field("client_id")}
              required
              value={client}
              onChange={(e) => {
                setClient(e.target.value);
                setNotice("");
              }}
            />
            {validation.error("client_id")}
          </label>
        </div>
        <label>
          {wechat ? t("网站应用密钥（AppSecret）", "Website AppSecret") : wecom
            ? t("企业微信应用密钥（Secret）", "WeCom application secret")
            : t("客户端密钥值（Client Secret）", "Client secret value")}
          <input
            {...validation.field("secret")}
            type="password"
            autoComplete="new-password"
            value={secret}
            required={!sameApp}
            placeholder={sameApp ? t("已保存，留空保留原密钥", "Saved; leave blank to keep") : ""}
            onChange={(e) => {
              setSecret(e.target.value);
              setNotice("");
            }}
          />
          {validation.error("secret")}
        </label>
        {canEdit && (
          <button className="button primary" disabled={saving || !dirty}>
            {saving ? t("保存中…", "Saving…") : t("保存", "Save")} {title}
          </button>
        )}
      </fieldset>
      {saveError && <p role="alert">{saveError}</p>}
      {notice && <p role="status">{notice}</p>}
    </form>
  );
}
