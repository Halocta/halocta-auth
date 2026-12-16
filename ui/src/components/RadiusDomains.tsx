import { isHostname } from "../validation";
import type { useFieldValidation } from "./FormValidation";

export type RadiusDomain = { realm: string; domain: string; source: string; join: string; default?: boolean };
export type ADSource = { name: string; base_dn?: string };

export function radiusDomainIssues(routes: RadiusDomain[], sources: ADSource[], english: boolean) {
  const t = (zh: string, en: string) => english ? en : zh;
  const seen = new Set<string>();
  const issues: Record<string, string | false> = {};
  routes.forEach((route, i) => {
    const realm = route.realm.toLowerCase(), domain = route.domain.toLowerCase();
    const duplicate = t("此域名或后缀已用于另一条域配置。", "This domain name or suffix already belongs to another route.");
    issues[`domain-source-${i}`] = !sources.some(source => source.name === route.source) && t("请选择已配置的 AD 身份源。", "Select a configured AD identity source.");
    issues[`domain-realm-${i}`] = !isHostname(realm) ? t("请输入有效的 DNS 后缀。", "Enter a valid DNS suffix.") : seen.has(realm) && duplicate;
    issues[`domain-netbios-${i}`] = domain.length > 15 || domain.includes(".") || !isHostname(domain)
      ? t("请输入最多 15 个字符的 NetBIOS 域名。", "Enter a NetBIOS domain of up to 15 characters.") : seen.has(domain) && duplicate;
    issues[`domain-join-${i}`] = !/^[a-z0-9][a-z0-9-]{0,31}$/.test(route.join) &&
      t("加入点标识须为 1 至 32 位小写字母、数字或连字符，以字母或数字开头。", "Use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit.");
    seen.add(realm); seen.add(domain);
  });
  return issues;
}

export function RadiusDomains({ routes, sources, english, change, initiallyOpen, validation }: {
  routes: RadiusDomain[];
  sources: ADSource[];
  english: boolean;
  initiallyOpen?: boolean;
  change: (next: RadiusDomain[]) => void;
  validation: ReturnType<typeof useFieldValidation>;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const update = (i: number, fields: Partial<RadiusDomain>) =>
    change(routes.map((r, index) => index === i ? { ...r, ...fields } : r));
  const setSource = (i: number, source: string) => {
    const dn = sources.find(s => s.name === source)?.base_dn ?? "";
    const realm = dn.split(",").map(x => x.trim()).filter(x => /^DC=/i.test(x))
      .map(x => x.slice(3).toLowerCase()).join(".");
    const short = realm.split(".")[0];
    const current = routes[i];
    update(i, { source, realm: current.realm || realm, domain: current.domain || short.toUpperCase().slice(0, 15),
      join: current.join || short.replace(/[^a-z0-9-]/g, "").slice(0, 32) });
  };
  return <details className="site-setting-fold" name="site-preference" open={initiallyOpen}>
    <summary><span>{t("RADIUS 多域认证", "RADIUS domain routing")}</span><span className="setting-value">
      {routes.length ? (english ? String(routes.length) : routes.length + " 个域") : t("未配置", "Not configured")}</span></summary>
    <p className="section-help">{t("按终端提交的域选择 AD 身份源。无线 PEAP 使用该域的站点加入点。", "The login domain selects the AD source. Wireless PEAP also uses the site's join point for that domain.")}</p>
    {routes.map((r, i) => <fieldset key={i} className="radius-domain-fields">
      <legend>{r.realm || t("新域", "New domain")}</legend>
      <div className="field-grid">
        <label><span>{t("AD 身份源", "AD identity source")}</span>
          <select {...validation.field(`domain-source-${i}`)} value={r.source} onChange={e => setSource(i, e.target.value)}>
            <option value="">{t("选择身份源", "Select a source")}</option>
            {r.source && !sources.some(s => s.name === r.source) && <option value={r.source}>{r.source}</option>}
            {sources.map(s => <option key={s.name} value={s.name}>{s.name}</option>)}
          </select>{validation.error(`domain-source-${i}`)}</label>
        <label><span>{t("UPN 后缀", "UPN suffix")}</span><input {...validation.field(`domain-realm-${i}`)} value={r.realm} placeholder="corp.example" onChange={e => update(i, { realm: e.target.value.trim() })}/>{validation.error(`domain-realm-${i}`)}</label>
        <label><span>{t("NetBIOS 域名", "NetBIOS domain")}</span><input {...validation.field(`domain-netbios-${i}`)} value={r.domain} placeholder="CORP" onChange={e => update(i, { domain: e.target.value.trim() })}/>{validation.error(`domain-netbios-${i}`)}</label>
        <label><span>{t("站点加入点 ID", "Site join point ID")}</span><input {...validation.field(`domain-join-${i}`)} list="site-join-ids" value={r.join} placeholder="corp" onChange={e => update(i, { join: e.target.value.trim() })}/>{validation.error(`domain-join-${i}`)}</label>
      </div>
      <button type="button" className="button secondary" onClick={() => change(routes.filter((_, index) => index !== i))}>{t("移除此域", "Remove domain")}</button>
    </fieldset>)}
    <datalist id="site-join-ids">{[...new Set(routes.map(r => r.join).filter(Boolean))].map(id => <option key={id} value={id}/>)}</datalist>
    <button type="button" className="button secondary" onClick={() => change([...routes, { source: "", realm: "", domain: "", join: "" }])}>{t("添加认证域", "Add authentication domain")}</button>
    {routes.length > 0 && <label className="chain-budget"><span>{t("未带域名的 AD 用户", "AD logins without a domain")}</span>
      <select value={routes.findIndex(r => r.default)} onChange={e => change(routes.map((r, i) => ({ ...r, default: i === Number(e.target.value) })))}>
        <option value={-1}>{t("要求输入域名", "Require a domain")}</option>
        {routes.map((r, i) => <option key={i} value={i}>{r.realm || t("新域", "New domain")}</option>)}
      </select></label>}
  </details>;
}
