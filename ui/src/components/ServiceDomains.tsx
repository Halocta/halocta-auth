import { useState } from "react";
import { guestOrigin, normalizeSystemOrigin } from "../systemOrigins";
import { useFieldValidation } from "./FormValidation";
import type { PortalAPI } from "./PortalApplications";
import { useReportedAddresses } from "./PortalGatewayGuide";
import "./serviceDomains.css";

export type SystemDomains = {
  management_origin?: string;
  employee_origin?: string;
  guest_origin?: string;
  certificate_names?: string[];
};

export function systemAddress(raw: string, domains?: SystemDomains) {
  const value = normalizeSystemOrigin(raw.replace(/\.(?=(:\d+)?\/?$)/, ""));
  return !!value && [location.origin, domains?.management_origin, domains?.employee_origin].includes(value);
}

export function guestDefault(domains?: SystemDomains) {
  const value = guestOrigin(domains?.guest_origin || "");
  return systemAddress(value, domains) ? "" : value;
}

function ManagementAddresses({ domains, english }: { domains?: SystemDomains; english: boolean }) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const names = domains?.certificate_names || [];
  return (
    <dl className="service-addresses">
      <dt>
        {domains?.management_origin
          ? t("管理台 · 安装配置", "Console · installation")
          : t("管理台 · 当前访问", "Console · browser")}
      </dt>
      <dd>{domains?.management_origin || location.origin}</dd>
      {domains?.employee_origin && (
        <>
          <dt>{t("员工登录域名", "Employee SSO")}</dt>
          <dd>{domains.employee_origin}</dd>
        </>
      )}
      {!!names.length && (
        <>
          <dt>{t("管理证书域名", "Certificate DNS names")}</dt>
          <dd>{names.join(" · ")}</dd>
        </>
      )}
    </dl>
  );
}

export function DeviceAddressGuide({
  request,
  domains,
  site,
  english,
  external,
  useOrigin,
}: {
  request: PortalAPI;
  domains?: SystemDomains;
  site: string;
  english: boolean;
  external: boolean;
  useOrigin: (value: string) => void;
}) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const reported = useReportedAddresses(request, site, english);
  const values = [...reported.addresses.values()];
  const guest = guestDefault(domains);
  const route = "#/portal?" + new URLSearchParams({ tab: "access", site: reported.site });
  return (
    <section className="service-guide" aria-label={t("Portal 地址指引", "Portal address guide")}>
      <div>
        <h3>{t("系统地址", "System addresses")}</h3>
        <ManagementAddresses {...{ domains, english }} />
      </div>
      <div>
        <header>
          <h3>{t("访客入口", "Guest entry")}</h3>
          <a href="#/general-settings?view=guest-ingress">{t("配置共享访客入口", "Configure shared guest origin")} →</a>
        </header>
        <dl className="service-addresses">
          <dt>{t("系统默认", "Default")}</dt>
          <dd>{guest || t("未设置", "Not set")}</dd>
          {reported.failed ? (
            <>
              <dt>{t("节点上报", "Node reports")}</dt>
              <dd>
                <a href={route}>{t("读取失败，查看站点", "Read failed. Check site")}</a>
              </dd>
            </>
          ) : !reported.inventory ? (
            <dd role="status">{t("正在读取站点…", "Reading site…")}</dd>
          ) : (
            <>
              <dt>
                <a href={route}>
                  {reported.site || t("站点", "Site")} · {t("节点上报", "Reports")}
                </a>
              </dt>
              <dd>
                {!values.length
                  ? t("暂无上报", "None reported")
                  : values.map((a) => (
                      <div key={a.origin}>
                        {a.origin}
                        {external &&
                          a.unified &&
                          !guest &&
                          guestOrigin(a.origin) &&
                          !systemAddress(a.origin, domains) && (
                            <button
                              type="button"
                              className="link-button"
                              onClick={() => useOrigin(guestOrigin(a.origin))}
                            >
                              {t("用于此方案", "Use in plan")}
                            </button>
                          )}
                      </div>
                    ))}
              </dd>
            </>
          )}
        </dl>
        <p>
          {external
            ? t(
                "部署独立入口和证书后，将下方完整的设备跳转地址填入设备。节点上报不能确认设备路径已生效。",
                "Deploy the ingress and certificate, then use the full redirect URL below. Node reports do not verify device routes.",
              )
            : t(
                "设备内置页无需 URL。使用外置页时，请为访客单独配置域名，勿填写管理台或员工登录地址。",
                "Built-in pages need no URL. Use a separate guest domain for external pages. Keep console and employee URLs private.",
              )}
        </p>
      </div>
    </section>
  );
}

export function ServiceDomains({
  request,
  domains,
  english,
  canWrite,
  onSaved,
}: {
  request: PortalAPI;
  domains: SystemDomains;
  english: boolean;
  canWrite: boolean;
  onSaved: (value: SystemDomains) => void;
}) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const [draft, setDraft] = useState(domains.guest_origin || "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const guest = guestOrigin(draft);
  const validation = useFieldValidation(() => ({
    guest_origin:
      draft &&
      (!guest
        ? t(
            "请输入 HTTPS 域名或单播 IP 地址，可带端口，不含路径、用户名或参数。",
            "Enter a DNS name or unicast IP address with an optional HTTPS port, without a path, credentials or query.",
          )
        : systemAddress(guest, domains) &&
          t(
            "访客入口不能使用管理台或员工登录地址。",
            "Use a guest origin separate from the console and employee sign-in.",
          )),
  }));
  return (
    <section className="panel service-domains" aria-labelledby="domain-heading">
      <h2 id="domain-heading">{t("共享地址与部署", "Shared address and deployment")}</h2>
      <p>
        {t(
          "此处设置网关、设备外置页和未指定独立域名的门户所用的默认地址。单个门户的域名请在“门户管理”中打开目标门户，进入“常规”设置。",
          "This default is used by gateways, external pages and portals without a domain. To set an individual domain, open the portal and select General.",
        )}
      </p>
      <div className="service-step">
        <h3>{t("1. 核对管理台和员工登录地址", "1. Check the console and employee sign-in")}</h3>
        <ManagementAddresses {...{ domains, english }} />
        <p>
          {t(
            "管理地址由部署主机配置。证书中的域名仅供核对，仍需确认 DNS 解析和实际服务。",
            "The deployment host sets the console URL. Certificate names alone do not confirm DNS or running services.",
          )}
        </p>
        {canWrite && (
          <div className="domain-links">
            <a href="#/https-endpoints">{t("管理 HTTPS 证书", "Manage HTTPS certificates")} →</a>
            <a href="#/sso-endpoints">{t("设置员工登录域名", "Configure employee sign-in")} →</a>
          </div>
        )}
      </div>
      <form
        className="service-step"
        noValidate
        onSubmit={async (e) => {
          e.preventDefault();
          if (!canWrite || busy || !validation.check(e.currentTarget)) return;
          setBusy(true);
          setError("");
          setSaved(false);
          try {
            const value = (await request.put("/v1/system/domains", { guest_origin: guest })) as SystemDomains;
            onSaved(value);
            setDraft(value.guest_origin || "");
            setSaved(true);
          } catch (e) {
            setError(String(e instanceof Error ? e.message : e));
          } finally {
            setBusy(false);
          }
        }}
      >
        <h3>{t("2. 设置访客入口", "2. Set the guest entry")}</h3>
        <p id="guest-domain-hint">
          {t(
            "设备内置页可跳过。外置页和通用网关会自动带入此地址，所有站点可共用。留空保存可清除默认值。",
            "Skip this for built-in pages. External pages and gateway plans use this default across sites. Save an empty value to clear it.",
          )}
        </p>
        <label htmlFor="guest-domain">
          {t("访客域名或 HTTPS 地址（可选）", "Guest domain or HTTPS origin (optional)")}
        </label>
        <div className="domain-edit">
          <input
            {...validation.field("guest_origin", "guest-domain-hint")}
            id="guest-domain"
            autoComplete="off"
            spellCheck={false}
            maxLength={161}
            placeholder="guest.example.org"
            value={draft}
            disabled={busy || !canWrite}
            onChange={(e) => {
              setDraft(e.target.value.trim());
              setError("");
              setSaved(false);
            }}
          />
          {canWrite && (
            <button className="button primary" disabled={busy || draft === (domains.guest_origin || "")}>
              {busy ? t("正在保存…", "Saving…") : t("保存访客入口", "Save guest entry")}
            </button>
          )}
        </div>
        {validation.error("guest_origin")}
        {error && <p role="alert">{error}</p>}
        {saved && (
          <p role="status">
            {guest
              ? t(
                  "已保存，新方案将自动带入此地址。已编辑的方案保持原值。",
                  "Saved. New plans use this default. Edited plans keep their values.",
                )
              : t("已清除访客默认地址。", "Guest default cleared.")}
          </p>
        )}
      </form>
      <div className="service-step">
        <h3>{t("3. 部署并验证", "3. Deploy and verify")}</h3>
        <ol>
          <li>
            {t(
              "在 DNS 中将访客域名指向独立的 HTTPS 入口，为该域名准备访客终端信任的证书。",
              "Point guest DNS to a dedicated HTTPS ingress with a certificate trusted by guest devices.",
            )}
          </li>
          <li>
            {t(
              "使用设备外置登录页时，在网络设备中核对跳转地址。保存域名不会创建 DNS 记录、签发证书或修改设备。",
              "For external sign-in pages, check the redirect URL under Network Devices. Saving this domain does not create DNS records, issue certificates or change devices.",
            )}
          </li>
          <li>
            {t(
              "允许认证前访问入口。从访客 Wi-Fi 发起登录，核对实际跳转和认证日志。",
              "Allow pre-authentication access and verify redirection and authentication logs from guest Wi-Fi.",
            )}
          </li>
        </ol>
        <div className="domain-links">
          <a href="#/devices?view=portal">{t("配置设备登录（可选）", "Set up device sign-in (optional)")} →</a>
          <a href="#/portal?tab=access">{t("检查站点上报", "Check site reports")} →</a>
        </div>
      </div>
    </section>
  );
}
