import {useState} from "react";
import {readBrandLogo} from "./brandLogo";
import type {PortalAPI} from "./PortalApplications";
import type {PortalSettings} from "./GuestAccess";
import "./portal-page-editor.css";

type Appearance = NonNullable<PortalSettings["appearance"]>;

export function AppearanceFields({value, english, change, shared = false}: {
  value: Appearance;
  english: boolean;
  change(next: Appearance): void;
  shared?: boolean;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [error, setError] = useState("");
  const set = (field: keyof Appearance, next: string) => change({...value, [field]: next});
  const fields = [
    ["brand", t("显示名称", "Brand"), 64], ["title", t("页面标题", "Page title"), 96],
    ["welcome", t("欢迎语", "Welcome"), 480], ["success", t("认证成功提示", "Success message"), 480],
    ["footer", t("页脚", "Footer"), 240],
  ] as const;
  return <div className="portal-appearance-fields">
    {!shared && <small>{t("只修改当前门户。留空的项目沿用站点原有样式。", "Changes apply to this portal. Empty fields inherit the site defaults.")}</small>}
    <div className="appearance-logo">
      {value.logo && <img src={value.logo} alt={t("门户标志", "Portal logo")} height="44"/>}
      <label><span>{t("门户标志", "Portal logo")}</span>
        <input type="file" accept="image/png,image/jpeg" onChange={async e => {
          const file = e.target.files?.[0];
          if (!file) return;
          e.target.value = "";
          try {set("logo", await readBrandLogo(file, t)); setError("");}
          catch (err) {setError(String(err));}
        }}/>
      </label>
      {value.logo && <button type="button" className="link-button" onClick={()=>set("logo","")}>{t("移除", "Remove")}</button>}
    </div>
    <small>{t("PNG 或 JPEG，最大 64 KB，宽高不超过 1024 像素。", "PNG or JPEG up to 64 KB and 1024 × 1024 pixels.")}</small>
    {error && <small role="alert">{error}</small>}
    <div className="flow-grid">
      {fields.slice(0, 2).map(([key, label, max]) => <label key={key}><span>{label}</span>
        <input value={value[key] || ""} maxLength={max} onChange={e => set(key, e.target.value)}/>
      </label>)}
    </div>
    <div className="flow-grid">
      <label><span>{t("主题色", "Theme")}</span><select value={value.theme || ""} onChange={e=>set("theme",e.target.value)}>
        <option value="">{shared ? t("系统蓝","System blue") : t("沿用站点设置", "Inherit")}</option>
        <option value="ocean">{t("海蓝","Ocean")}</option><option value="forest">{t("松绿","Forest")}</option>
        <option value="plum">{t("梅紫","Plum")}</option><option value="graphite">{t("石墨","Graphite")}</option>
      </select></label>
      <label><span>{t("布局", "Layout")}</span><select value={value.layout || ""} onChange={e=>set("layout",e.target.value)}>
        <option value="">{shared ? t("标准","Standard") : t("沿用站点设置", "Inherit")}</option>
        <option value="classic">{t("经典 · 适用于传统账号登录","Classic · legacy sign-in")}</option>
      </select></label>
    </div>
    <div className="flow-grid">{(["primary","background"] as const).map((field,i)=>
      <div key={field}><label><span>{i ? t("背景色","Background") : t("主色","Primary")}</span>
        <input type="color" value={value[field] || (i?"#f3f6fa":"#155bb8")} onChange={e=>set(field, e.target.value)}/>
      </label>
      {value[field] && <button type="button" className="link-button" onClick={()=>set(field,"")}>{t("重置","Reset")} · {value[field]}</button>}
      </div>)}</div>
    {fields.slice(2).map(([key, label, max]) => <label key={key}><span>{label}</span>
      <textarea rows={key === "footer" ? 2 : 3} maxLength={max} value={value[key] || ""} onChange={e=>set(key, e.target.value)}/>
    </label>)}
  </div>;
}

// Some exported appliance forms and generic messages have no portal session.
// Keep their legacy defaults separately editable without presenting a second preview.
export function DevicePageDefaults({request, english}: {request: PortalAPI; english: boolean}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [value, setValue] = useState<Appearance>();
  const [initial, setInitial] = useState<Appearance>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  async function load() {
    setBusy(true);
    setError("");
    try {
      const {value} = await request.get<{value: Appearance}>("/v1/settings/portal-page");
      setValue(value || {}); setInitial(value || {});
    } catch (err) { setError(String(err)); }
    finally { setBusy(false); }
  }
  return <details className="panel device-page-defaults" onToggle={e=>{
    if(e.currentTarget.open && !value && !busy) void load();
  }}>
    <summary>{t("设备页面与站点默认样式", "Device pages and site defaults")}</summary>
    <p>{t("适用于设备外置登录页、通用提示和门户中留空的外观项。更新设备页面需要重新导出并部署配置包。", "Used for appliance pages, general messages and inherited portal fields. Re-export and deploy the bundle to update appliance pages.")}</p>
    {error && <p role="alert">{error} {!value && <button type="button" onClick={load}>{t("重试","Retry")}</button>}</p>}
    {value && <form onSubmit={async e=>{
      e.preventDefault();
      setBusy(true); setError(""); setNotice("");
      try {
        await request.put("/v1/settings/portal-page", value);
        setInitial(value); setNotice(t("已保存站点默认样式。", "Site defaults saved."));
      } catch(err) {setError(String(err));}
      finally {setBusy(false);}
    }}>
      <fieldset disabled={busy}>
        <AppearanceFields shared value={value} english={english} change={page=>{setValue(page); setNotice("");}}/>
        <button type="submit" className="button secondary" disabled={JSON.stringify(value)===JSON.stringify(initial)}>
          {t("保存站点默认样式", "Save site defaults")}
        </button>
        {notice && <span role="status">{notice}</span>}
      </fieldset>
    </form>}
  </details>;
}
