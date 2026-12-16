import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  ApartmentOutlined, CloseOutlined, CloudUploadOutlined, DeleteOutlined,
  DownloadOutlined, EditOutlined, EnvironmentOutlined, FileTextOutlined,
  LeftOutlined, PlusOutlined, RightOutlined, SearchOutlined, WifiOutlined,
} from "@ant-design/icons";
import { APCommandImport } from "./APCommandImport";
import type { AP } from "./apCommandOutput";
import { canonicalEndpointMAC } from "../radiusEndpoint";
import { readCSV } from "../csv";
import { byteLength } from "../validation";
import { useFieldValidation } from "./FormValidation";
import "./access-points.css";

type Observation = { controller: string; ap?: string; bssid?: string };
type API = {
  get(path: string): Promise<any>;
  post(path: string, body: unknown): Promise<unknown>;
  put(path: string, body: unknown): Promise<unknown>;
  delete(path: string): Promise<unknown>;
};
type Mode = "new" | "edit" | "import" | "delete";
const path = "/v1/access-points";
const header = "name,controller,site,reported_name,bssids";
const template = "data:text/csv;charset=utf-8," + encodeURIComponent("\uFEFF" + header + "\r\n");
const emptyAP: AP = { name: "", controller: "", site: "" };
const pageSize = 15;
const maxImportBytes = 2 * 1024 * 1024;

function apValidator(existing: AP[], t: (zh: string, en: string) => string) {
  const names = new Set<string>(), reported = new Set<string>(), radios = new Set<string>();
  const key = (controller: string, value: string) => JSON.stringify([controller, value]);
  function add(ap: AP) {
    names.add(ap.name);
    if (ap.reported_name) reported.add(key(ap.controller, ap.reported_name));
    ap.bssids?.forEach(value => {
      const mac = canonicalEndpointMAC(value);
      if (mac) radios.add(key(ap.controller, mac));
    });
  }
  existing.forEach(add);
  return (ap: AP) => {
    const observed = ap.reported_name || "";
    const macs = (ap.bssids || []).map(canonicalEndpointMAC);
    const invalidText = (value: string) => byteLength(value) > 253 || value.trim() !== value || /\p{Cc}/u.test(value);
    const issues = {
      name: !ap.name || invalidText(ap.name) ? t("请输入有效的 AP 名称，最多 253 字节。", "Enter an AP name of up to 253 bytes.")
        : names.has(ap.name) && t("此 AP 名称已登记。", "This AP name is already registered."),
      site: (!ap.site || invalidText(ap.site)) && t("请选择接入站点。", "Select an access site."),
      controller: (!ap.controller || invalidText(ap.controller)) && t("请选择控制器。", "Select a controller."),
      reported: invalidText(observed) ? t("上报名称最多 253 字节，且不能含首尾空格或控制字符。", "Enter up to 253 bytes without leading or trailing spaces or control characters.")
        : !observed && !macs.length ? t("请填写控制器上报名称或至少一个 BSSID。", "Enter the reported name or at least one BSSID.")
        : !!observed && reported.has(key(ap.controller, observed)) && t("该控制器已登记此上报名称。", "This reported name is already registered on the controller."),
      bssids: macs.includes(null) ? t("请输入有效的 BSSID，例如 00:11:22:33:44:55。", "Enter valid BSSIDs such as 00:11:22:33:44:55.")
        : (new Set(macs).size !== macs.length || macs.some(mac => mac && radios.has(key(ap.controller, mac)))) &&
          t("BSSID 重复，或已在该控制器下登记。", "A BSSID is repeated or already registered on this controller."),
    };
    if (!Object.values(issues).some(Boolean)) add(ap);
    return issues;
  };
}

export function AccessPoints({ api, english, canWrite }: { api: API; english: boolean; canWrite: boolean }) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [rows, setRows] = useState<AP[]>([]);
  const [sites, setSites] = useState<string[]>([]);
  const [commandOpen, setCommandOpen] = useState(false);
  const [vendors, setVendors] = useState<Record<string,string>>({});
  const [devices, setDevices] = useState<string[]>([]);
  const [observed, setObserved] = useState<Observation[]>([]);
  const [mode, setMode] = useState<Mode | null>(null);
  const [draft, setDraft] = useState<AP>(emptyAP);
  const [radios, setRadios] = useState("");
  const [query, setQuery] = useState("");
  const [site, setSite] = useState("");
  const [controller, setController] = useState("");
  const [page, setPage] = useState(1);
  const [csv, setCSV] = useState("");
  const [filename, setFilename] = useState("");
  const [dragging, setDragging] = useState(false);
  const [reading, setReading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [revision, setRevision] = useState(0);
  const dialog = useRef<HTMLDialogElement>(null);
  const fileRead = useRef(0);
  const opener = useRef<HTMLElement | null>(null);
  const ap = { ...draft, bssids: radios.split(/[;\s]+/).filter(Boolean) };
  const validation = useFieldValidation(() => {
    if (mode === "import") {
      if (byteLength(JSON.stringify({csv})) > maxImportBytes) return { csv: t("CSV 提交内容最大为 2 MiB。", "The CSV request can be at most 2 MiB.") };
      const {rows: records, errorLine} = readCSV(csv);
      if (errorLine) return {csv: t(`CSV 第 ${errorLine} 行引号格式无效。`, `Invalid CSV quoting on line ${errorLine}.`)};
      const [head, ...data] = records;
      if (head?.fields.length !== 5 || head.fields.join(",") !== header || !data.length) return {csv: t("请使用 CSV 模板表头，并至少填写一条 AP 记录。", "Use the CSV template header and include at least one AP.")};
      const check = apValidator(rows, t);
      for (const record of data) {
        const [name, controller, site, reported_name, bssids] = record.fields;
        const issue = record.fields.length !== 5 ? t("每条记录须有 5 列。", "Each record needs 5 columns.")
          : Object.values(check({name, controller, site, reported_name, bssids: bssids.split(/[; ]+/).filter(Boolean)})).find(Boolean)
            || (!sites.includes(site) && t("接入站点不存在。", "The access site does not exist."))
            || (!Object.prototype.hasOwnProperty.call(vendors, controller) && t("控制器不存在。", "The controller does not exist."));
        if (issue) return {csv: t(`CSV 第 ${record.line} 行 · `, `CSV line ${record.line} · `) + issue};
      }
      return {};
    }
    return mode === "new" || mode === "edit" ? apValidator(rows.filter(row => mode !== "edit" || row.name !== draft.name), t)(ap) : {};
  });

  useEffect(() => {
    let active = true;
    setLoading(true);
    setLoadError("");
    Promise.all([api.get(path), api.get("/v1/sites"), api.get("/v1/devices")]).then(([aps, s, d]) => {
      if (!active) return;
      setRows(aps.access_points || []);
      setSites((s.sites || []).map((v: { name: string }) => v.name));
      setVendors(Object.fromEntries((d.devices || []).map((v: {name:string;vendor?:string}) => [v.name,v.vendor || ""])));
      // A controller is a device, however many addresses it has.
      setDevices((d.devices || []).filter((v: { parent_device?: string }) => !v.parent_device).map((v: { name: string }) => v.name));
    }).catch(e => { if (active) setLoadError(e.message); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [api, revision]);

  useEffect(() => {
    if (mode !== "new" && mode !== "edit") return;
    let active = true;
    api.get("/v1/authlog?protocol=radius&limit=200").then(data => {
      if (active) setObserved((data.events || []).map((e: { endpoint?: Observation }) => e.endpoint).filter(Boolean));
    }).catch(() => { if (active) setObserved([]); });
    return () => { active = false; };
  }, [api, mode]);

  useEffect(() => {
    if (!mode) return;
    const el = dialog.current!;
    el.showModal();
    const old = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      el.close();
      document.body.style.overflow = old;
      opener.current?.focus();
    };
  }, [mode]);

  function open(next: Mode, ap: AP = emptyAP) {
    validation.reset();
    opener.current = document.activeElement as HTMLElement;
    fileRead.current++;
    setDraft(ap);
    setRadios((ap.bssids || []).join("; "));
    setCSV(""); setFilename(""); setReading(false); setDragging(false);
    setError(""); setMode(next);
  }

  async function readFile(file?: File) {
    if (!file) return;
    const id = ++fileRead.current;
    setReading(true); setError(""); setFilename(""); setCSV("");
    try {
      if (file.size > maxImportBytes) throw new Error(t("CSV 文件最大为 2 MiB。", "Choose a CSV file of up to 2 MiB."));
      const text = await file.text();
      if (fileRead.current === id) { setCSV(text); setFilename(file.name); }
    } catch (error) {
      if (fileRead.current === id) setError(file.size > maxImportBytes && error instanceof Error ? error.message : t("无法读取文件","Unable to read file"));
    } finally {
      if (fileRead.current === id) setReading(false);
    }
  }

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy || reading || !validation.check(e.currentTarget)) return;
    setBusy(true); setError("");
    try {
      const record = path + "/" + encodeURIComponent(ap.name);
      if (mode === "import") await api.post(path + "/import", { csv });
      if (mode === "new") await api.post(path, ap);
      if (mode === "edit") await api.put(record, ap);
      if (mode === "delete") await api.delete(record);
      setMode(null); setRevision(n => n + 1);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally { setBusy(false); }
  }

  const term = query.trim().toLowerCase();
  const filtered = rows.filter(a =>
    (!site || a.site === site) && (!controller || a.controller === controller) &&
    [a.name, a.controller, a.site, a.reported_name, ...(a.bssids || [])].some(v => v?.toLowerCase().includes(term)));
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, pages);
  const first = (currentPage - 1) * pageSize;
  const suggestions = observed.filter(a => a.controller === draft.controller);
  const activeFilter = !!(term || site || controller);
  const title = mode === "import" ? t("导入 AP","Import APs") : mode === "edit" ? t("编辑 AP","Edit AP") :
    mode === "delete" ? t("删除 AP","Delete AP") : t("添加 AP","Add AP");
  const setFilter = (setter: (v: string) => void, value: string) => { setter(value); setPage(1); };
  const count = (n: number) => loading || loadError ? "—" : n;

  return <section className="ap-screen">
    <header className="ap-heading">
      <div><h1>{t("无线 AP","Wireless APs")}</h1>
        <p>{t("管理无线接入点，以及它们在认证策略中对应的接入站点。","Manage the access points and physical sites used in wireless authorization policies.")}</p>
      </div>
      {canWrite && <div className="ap-actions">
        <button className="button secondary" onClick={() => setCommandOpen(true)}>{t("从命令输出导入","Import command output")}</button>
        <button className="button secondary" onClick={() => open("import")}><CloudUploadOutlined aria-hidden="true" />{t("导入 CSV","Import CSV")}</button>
        <button className="button primary" onClick={() => open("new")}><PlusOutlined aria-hidden="true" />{t("添加 AP","Add AP")}</button>
      </div>}
    </header>

    <dl className="ap-summary">
      <div className="ap-total"><dt><WifiOutlined aria-hidden="true" />{t("已登记 AP","Registered APs")}</dt><dd>{count(rows.length)}</dd></div>
      <div><dt><EnvironmentOutlined aria-hidden="true" />{t("覆盖站点","Sites covered")}</dt><dd>{count(new Set(rows.map(a => a.site)).size)}</dd></div>
      <div><dt><ApartmentOutlined aria-hidden="true" />{t("关联控制器","Controllers in use")}</dt><dd>{count(new Set(rows.map(a => a.controller)).size)}</dd></div>
    </dl>

    <section className="ap-register" aria-labelledby="ap-register-title">
      <div className="ap-register-head"><h2 id="ap-register-title">{t("接入点清单","Access point inventory")}</h2></div>
      <div className="ap-tools">
        <label className="ap-search"><SearchOutlined aria-hidden="true" /><input type="search" aria-label={t("搜索 AP","Search APs")} placeholder={t("搜索 AP 名称、站点、控制器或 BSSID","Search AP, site, controller or BSSID")} value={query} onChange={e => setFilter(setQuery, e.target.value)} /></label>
        <select aria-label={t("筛选站点","Filter by site")} value={site} onChange={e => setFilter(setSite, e.target.value)}>
          <option value="">{t("全部站点","All sites")}</option>{sites.map(v => <option key={v}>{v}</option>)}
        </select>
        <select aria-label={t("筛选控制器","Filter by controller")} value={controller} onChange={e => setFilter(setController, e.target.value)}>
          <option value="">{t("全部控制器","All controllers")}</option>{devices.map(v => <option key={v}>{v}</option>)}
        </select>
        {activeFilter && <button className="ap-text" onClick={() => { setQuery(""); setSite(""); setController(""); setPage(1); }}>{t("清除筛选","Clear filters")}</button>}
      </div>
      <div className="ap-table-scroll"><table className="ap-table"><thead><tr>
        <th>{t("AP 名称","AP name")}</th><th>{t("接入站点","Access site")}</th><th>{t("控制器","Controller")}</th><th>{t("上报名称","Reported name")}</th><th>BSSID</th>{canWrite && <th>{t("操作","Actions")}</th>}
      </tr></thead><tbody>{filtered.slice(first, first + pageSize).map(a =>
        <tr key={a.name}><td><span className="ap-device"><i><WifiOutlined aria-hidden="true" /></i><strong>{a.name}</strong></span></td>
          <td><span className="ap-site">{a.site}</span></td><td>{a.controller}</td><td>{a.reported_name || "—"}</td>
          <td>{a.bssids?.length ? a.bssids.map(b => <code key={b}>{b}</code>) : "—"}</td>
          {canWrite && <td><div className="ap-row-actions"><button title={t("编辑","Edit")} aria-label={t("编辑","Edit")} onClick={() => open("edit", a)}><EditOutlined aria-hidden="true" /></button>
            <button title={t("删除","Delete")} aria-label={t("删除","Delete")} onClick={() => open("delete", a)}><DeleteOutlined aria-hidden="true" /></button></div></td>}
        </tr>)}</tbody></table></div>
      {loadError ? <div className="ap-empty" role="alert"><strong>{t("清单载入失败","Unable to load inventory")}</strong><p>{loadError}</p><button className="button secondary" onClick={() => setRevision(n => n + 1)}>{t("重试","Retry")}</button></div>
        : !filtered.length && <div className="ap-empty" role="status">
          <span className="ap-empty-symbol">{activeFilter ? <SearchOutlined aria-hidden="true" /> : <WifiOutlined aria-hidden="true" />}</span>
          <h3>{loading ? t("正在读取清单…","Loading inventory…") : activeFilter ? t("没有符合条件的 AP","No matching APs") : t("尚未登记无线 AP","No access points registered")}</h3>
          {!loading && <p>{activeFilter ? t("试试其他关键词，或清除站点和控制器筛选。","Try another search or clear the site and controller filters.")
            : canWrite ? t("单台 AP 可直接添加；批量登记可使用 CSV 模板。","Add an individual AP or use the CSV template to register a batch.") : t("管理员登记的 AP 会显示在此处。","Registered access points will appear here.")}</p>}
          {!loading && !activeFilter && canWrite && <a className="ap-text" href={template} download="access-points.csv"><DownloadOutlined aria-hidden="true" />{t("下载 CSV 模板","Download CSV template")}</a>}
        </div>}
      <footer className="ap-register-foot"><span>{activeFilter ? t(`匹配 ${filtered.length} 台，共 ${rows.length} 台`,`${filtered.length} of ${rows.length} APs`) : t(`共 ${rows.length} 台 AP`,`${rows.length} APs`)}</span>
        {pages > 1 && <div className="ap-pager"><button disabled={currentPage === 1} aria-label={t("上一页","Previous page")} onClick={() => setPage(currentPage - 1)}><LeftOutlined aria-hidden="true" /></button>{currentPage} / {pages}
          <button disabled={currentPage === pages} aria-label={t("下一页","Next page")} onClick={() => setPage(currentPage + 1)}><RightOutlined aria-hidden="true" /></button></div>}</footer>
    </section>

    {commandOpen && <APCommandImport api={api} devices={devices} vendors={vendors} sites={sites} initialController={controller} t={t} close={() => setCommandOpen(false)} complete={() => {setCommandOpen(false);setRevision(n=>n+1);}} />}
    {mode && <dialog ref={dialog} className={mode === "delete" ? "ap-dialog ap-confirm" : "ap-dialog"} aria-labelledby="ap-dialog-title"
      onCancel={e => { e.preventDefault(); if (!busy) setMode(null); }}>
      <form noValidate onSubmit={submit}>
        <div className="ap-dialog-head"><span className="ap-dialog-icon">{mode === "import" ? <CloudUploadOutlined aria-hidden="true" /> : mode === "delete" ? <DeleteOutlined aria-hidden="true" /> : <WifiOutlined aria-hidden="true" />}</span>
          <h2 id="ap-dialog-title">{title}</h2><button className="ap-close" type="button" disabled={busy} aria-label={t("关闭","Close")} onClick={() => setMode(null)}><CloseOutlined aria-hidden="true" /></button></div>
        <div className="ap-dialog-body">
          {mode === "delete" ? <p>{t(`确认从清单中删除「${draft.name}」？依赖此登记的 AP 条件将无法匹配。`,`Delete “${draft.name}” from the inventory? Policies matching this registration will no longer recognize it.`)}</p>
            : mode === "import" ? <>
              <div className="ap-section-head"><h3>{t("上传文件","Upload file")}</h3><a className="ap-text" href={template} download="access-points.csv"><DownloadOutlined aria-hidden="true" />{t("下载 CSV 模板","Download CSV template")}</a></div>
              <label className={"ap-file" + (dragging ? " dragging" : "")} onDragOver={e => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={e => { e.preventDefault(); setDragging(false); void readFile(e.dataTransfer.files[0]); }}>
                <input type="file" aria-label={t("CSV 文件（UTF-8）","CSV file (UTF-8)")} accept=".csv,text/csv" onChange={e => void readFile(e.target.files?.[0])} />
                {filename ? <FileTextOutlined aria-hidden="true" /> : <CloudUploadOutlined aria-hidden="true" />}
                <strong>{filename || t("选择 CSV 文件，或拖放到这里","Choose a CSV file or drop it here")}</strong>
                <small>{t("UTF-8 编码，每行登记一台 AP","UTF-8 encoding, one access point per row")}</small>
              </label>
              <label className="ap-field"><span>{t("CSV 内容","CSV content")}</span><textarea {...validation.field("csv")} rows={6} required value={csv} placeholder={header} onChange={e => { fileRead.current++; setReading(false); setCSV(e.target.value); }} />{validation.error("csv")}</label>
              <p className="ap-hint">{t("可以直接粘贴或修改内容。多个 BSSID 用分号分隔；重复或无效的行会取消整批导入。","Paste or edit the content directly. Separate BSSIDs with semicolons. A duplicate or invalid row cancels the batch.")}</p>
            </> : <>
              <fieldset><legend>{t("资产归属","Inventory assignment")}</legend>
                <label className="ap-field"><span>{t("AP 名称","AP name")}</span><input {...validation.field("name")} required autoFocus={mode === "new"} readOnly={mode === "edit"} value={draft.name} onChange={e => setDraft({ ...draft, name: e.target.value })} />{validation.error("name")}</label>
                <div className="ap-pair">
                  <label className="ap-field"><span>{t("接入站点","Access site")}</span><select {...validation.field("site")} aria-label={t("接入站点","Access site")} required value={draft.site} onChange={e => setDraft({ ...draft, site: e.target.value })}><option value="">{t("选择站点","Select site")}</option>{sites.map(v => <option key={v}>{v}</option>)}</select>{validation.error("site")}</label>
                  <label className="ap-field"><span>{t("控制器","Controller")}</span><select {...validation.field("controller")} aria-label={t("控制器","Controller")} required value={draft.controller} onChange={e => setDraft({ ...draft, controller: e.target.value })}><option value="">{t("选择网络设备","Select network device")}</option>{devices.map(v => <option key={v}>{v}</option>)}</select>{validation.error("controller")}</label>
                </div>
              </fieldset>
              <fieldset><legend>{t("RADIUS 识别信息","RADIUS identification")}</legend>
                <p className="ap-hint">{t("上报名称和 BSSID 至少填写一项。选定控制器后，可从近期认证记录中选择。","Enter a reported name or BSSID. After selecting a controller, recent values are suggested.")}</p>
                <label className="ap-field"><span>{t("控制器上报的 AP 名称","Reported AP name")}</span><input {...validation.field("reported")} list="observed-ap-names" required={!radios.trim()} value={draft.reported_name || ""} onChange={e => setDraft({ ...draft, reported_name: e.target.value })} />{validation.error("reported")}</label>
                <datalist id="observed-ap-names">{Array.from(new Set(suggestions.map(v => v.ap).filter(Boolean))).map(v => <option key={v} value={v} />)}</datalist>
                <label className="ap-field"><span>BSSID</span><input {...validation.field("bssids")} className="ap-mono" list="observed-ap-radios" value={radios} placeholder="00:11:22:33:44:55" onChange={e => setRadios(e.target.value)} />{validation.error("bssids")}</label>
                <datalist id="observed-ap-radios">{Array.from(new Set(suggestions.map(v => v.bssid).filter(Boolean))).map(v => <option key={v} value={v} />)}</datalist>
                <p className="ap-hint">{t("多个 BSSID 用分号分隔。","Separate multiple BSSIDs with semicolons.")}</p>
              </fieldset>
            </>}
          {error && <p className="ap-error" role="alert">{error}</p>}
        </div>
        <div className="ap-dialog-foot"><button type="button" className="button secondary" disabled={busy} onClick={() => setMode(null)}>{t("取消","Cancel")}</button>
          <button className={"button " + (mode === "delete" ? "danger" : "primary")} disabled={busy || reading}>{mode === "import" ? t("导入","Import") : mode === "delete" ? t("删除","Delete") : t("保存","Save")}</button></div>
      </form>
    </dialog>}
  </section>;
}
