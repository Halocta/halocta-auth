import { useEffect, useRef, useState } from "react";
import { CloseOutlined, CodeOutlined, CopyOutlined } from "@ant-design/icons";
import { parseOutput, planImport, platforms, type AP, type Platform, type Proposal, type Translate } from "./apCommandOutput";

type Props = {
  api: { get(path: string): Promise<any>; post(path: string, body: unknown): Promise<unknown> };
  devices: string[]; vendors: Record<string, string>; sites: string[]; initialController: string;
  t: Translate; close(): void; complete(): void;
};

function suggestedPlatform(vendor = ""): Platform | "" {
  const key = vendor.toLowerCase();
  if (/forti/.test(key)) return "fortigate";
  return (["huawei","aruba","cisco"] as const).find(p => key.includes(p)) || "";
}

function Command({ command, t }: { command: string; t: Translate }) {
  const field = useRef<HTMLInputElement>(null);
  const [notice, setNotice] = useState("");
  useEffect(() => setNotice(""), [command]);
  async function copy() {
    try {
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(command);
      else {
        field.current?.select();
        if (!document.execCommand("copy")) throw Error();
      }
      setNotice(t("已复制","Copied"));
    } catch { field.current?.select(); setNotice(t("按 Ctrl+C 复制","Press Ctrl+C")); }
  }
  return <div className="ap-command"><input ref={field} aria-label={t("只读命令","Read-only command")} value={command} readOnly />
    <button type="button" className="ap-text" onClick={copy} aria-label={t("复制命令","Copy command")+" "+command}><CopyOutlined aria-hidden="true"/>{notice || t("复制","Copy")}</button></div>;
}

export function APCommandImport({ api, devices, vendors, sites, initialController, t, close, complete }: Props) {
  const [controller,setController] = useState(initialController);
  const [platform,setPlatform] = useState<Platform | "">(suggestedPlatform(vendors[initialController]));
  const [ciscoAP,setCiscoAP] = useState("");
  const [output,setOutput] = useState("");
  const [inventory,setInventory] = useState("");
  const [preview,setPreview] = useState<Proposal[] | null>(null);
  const [selected,setSelected] = useState<Set<string>>(new Set());
  const [bulk,setBulk] = useState("");
  const [error,setError] = useState("");
  const [busy,setBusy] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const title = t("从命令输出导入","Import command output");
  useEffect(() => {
    const el = dialog.current!;
    const opener = document.activeElement as HTMLElement;
    const overflow = document.body.style.overflow;
    el.showModal(); document.body.style.overflow = "hidden";
    return () => { el.close(); document.body.style.overflow = overflow; opener?.focus(); };
  }, []);
  const valid = (p: Proposal) => p.status === "new" || p.status === "updated";
  const eligible = preview?.filter(valid) || [];
  const picked = eligible.filter(p => selected.has(p.source.name));
  const allSelected = eligible.length > 0 && eligible.length === picked.length;
  const labels = { new: t("新增","New"), updated: t("补充标识","Update"), same: t("无变化","Unchanged"), conflict: t("冲突","Conflict") };
  async function review() {
    if (!controller || !platform) return;
    setBusy(true); setError("");
    try {
      const detected = parseOutput(platform,output,inventory,t);
      const current = await api.get("/v1/access-points");
      const rows = planImport(controller,detected,(current.access_points || []) as AP[],t);
      setPreview(rows); setSelected(new Set(rows.filter(valid).map(p => p.source.name))); setBulk("");
    } catch (err) { setError(String(err instanceof Error ? err.message : err)); }
    finally { setBusy(false); }
  }
  async function apply() {
    setError(""); setBusy(true);
    try {
      await api.post("/v1/access-points/command-import",{ controller, changes: picked.map(({before,after}) => ({before,after})) });
      complete();
    } catch (e) {
      setError((e instanceof Error ? e.message : String(e)) + " · " + t("返回上一步后重新预览可读取最新清单。","Return to the previous step and preview again to refresh inventory."));
    } finally { setBusy(false); }
  }
  function assign(names: Set<string>, site: string) {
    setPreview(prev => prev?.map(p => p.status === "new" && names.has(p.source.name) ? {...p, after:{...p.after,site}} : p) || null);
  }
  const apName = /^[\w.:-]+$/.test(ciscoAP) ? ciscoAP : "<AP-NAME>";
  const commands = platform === "cisco" ? [`show ap name ${apName} wlan dot11 24ghz`,`show ap name ${apName} wlan dot11 5ghz`] :
    platform === "aruba" ? ["show ap bss-table"] : platform === "fortigate" ? ["diagnose wireless-controller wlac -c vap"] : ["display vap all"];
  const copyOutput = (label: string, value: string, change: (s:string) => void) =>
    <label className="ap-field"><span>{label}</span><textarea required rows={6} value={value} spellCheck={false} onChange={e => change(e.target.value)} /></label>;
  return <dialog ref={dialog} className="ap-dialog ap-command-dialog" aria-labelledby="ap-command-title" onCancel={e => {e.preventDefault(); if (!busy) close();}}>
    <form onSubmit={e => {e.preventDefault(); if (!busy) void (preview ? apply() : review());}}>
      <header className="ap-dialog-head"><span className="ap-dialog-icon"><CodeOutlined aria-hidden="true"/></span><h2 id="ap-command-title">{title}</h2>
        <button type="button" className="ap-close" disabled={busy} onClick={close} aria-label={t("关闭","Close")}><CloseOutlined aria-hidden="true"/></button></header>
      <div className="ap-dialog-body" aria-busy={busy}>
        {!preview ? <fieldset disabled={busy}><legend>{t("选择控制器与命令格式","Controller and command format")}</legend>
          <div className="ap-pair">
            <label className="ap-field"><span>{t("控制器","Controller")}</span><select required aria-label={t("控制器","Controller")} value={controller} onChange={e => {setController(e.target.value);setPlatform(suggestedPlatform(vendors[e.target.value]));setOutput("");setInventory("");setError("");}}>
              <option value="">{t("选择网络设备","Select network device")}</option>{devices.map(n => <option key={n}>{n}</option>)}</select></label>
            <label className="ap-field"><span>{t("设备系列 / 版本","Platform / version")}</span><select required aria-label={t("设备系列 / 版本","Platform / version")} value={platform} onChange={e => {setPlatform(e.target.value as Platform);setOutput("");setInventory("");setError("");}}>
              <option value="">{t("选择命令格式","Select format")}</option>{Object.entries(platforms).map(([k,v]) => <option key={k} value={k}>{v}</option>)}</select></label>
          </div>
          {platform && <>
            {platform === "cisco" && <><p className="ap-hint">{t("从 show ap summary 获取 AP 名称。逐台执行下列命令，可将多个 AP、多个频段的结果连续粘贴，请包含每段的 show ap name 命令行。","Get AP names from show ap summary. Run per AP and band. Paste multiple blocks together, including each show ap name command line.")}</p>
              <label className="ap-field"><span>{t("生成命令使用的 AP 名称","AP name for command")}</span><input value={ciscoAP} onChange={e => setCiscoAP(e.target.value)} placeholder="AP01"/></label></>}
            {platform === "fortigate" && <><p className="ap-hint">{t("在同一个 VDOM 中连续读取两份输出。按 WTP 地址关联本次 VAP 表中出现的 AP。","Collect both outputs in the same VDOM. APs in this VAP table are matched by WTP address.")}</p>
              <Command command="diagnose wireless-controller wlac -c wtp" t={t}/>{copyOutput(t("WTP 清单输出","WTP inventory output"),inventory,setInventory)}</>}
            {commands.map(c => <Command key={c} command={c} t={t}/>)}
            {copyOutput(platform === "fortigate" ? t("VAP 输出","VAP output") : t("命令输出","Command output"),output,setOutput)}
          </>}
        </fieldset> : <>
          <div className="ap-section-head"><h3>{t("核对导入差异","Review inventory changes")}</h3><span>{controller}</span></div>
          <p className="ap-hint">{t("勾选要写入的 AP。已登记的站点和未出现在本次输出中的标识都会保留。","Select the APs to write. Existing sites and identifiers absent from this output are retained.")}</p>
          <div className="ap-command-bulk"><label><input type="checkbox" aria-label={t("全选可导入项","Select all eligible")} checked={allSelected} disabled={busy || !eligible.length} onChange={() => setSelected(new Set(allSelected ? [] : eligible.map(p => p.source.name)))}/>{t("全选可导入项","Select all eligible")}</label>
            <select aria-label={t("批量分配站点","Bulk site")} disabled={busy} value={bulk} onChange={e=>setBulk(e.target.value)}><option value="">{t("选择站点","Select site")}</option>{sites.map(n=><option key={n}>{n}</option>)}</select>
            <button type="button" className="ap-text" disabled={busy || !bulk || !picked.some(p=>p.status==="new")} onClick={()=>assign(selected,bulk)}>{t("应用到勾选的新增 AP","Assign to selected new APs")}</button></div>
          <div className="ap-command-list">{preview.map(p => <article key={p.source.name}>
            <div className="ap-command-row"><label><input type="checkbox" aria-label={p.source.name} disabled={busy || !valid(p)} checked={selected.has(p.source.name)} onChange={e => {
              const next=new Set(selected);if(e.target.checked) next.add(p.source.name); else next.delete(p.source.name);setSelected(next);
            }}/><strong>{p.after.name}</strong></label><span className={"ap-import-state "+p.status}>{labels[p.status]}</span></div>
            {p.reason && <p role="alert">{p.reason}</p>}
            <small>{t("上报名称","Reported name")} · {p.after.reported_name || "—"}　{t("输出行","Output lines")} · {p.source.lines.slice(0,8).join(", ")}{p.source.lines.length>8?" …":""}</small>
            <details><summary>{t("BSSID 明细","BSSID details")} · {p.source.radios.size}　(+{p.added.length})</summary>
              {Array.from(p.source.radios).map(b=><code key={b}>{p.added.includes(b)?"+ ":"  "}{b}</code>)}
              {!!p.before?.bssids?.length && <small>{t("已登记","Registered")} · {p.before.bssids.join(", ")}</small>}
            </details>
            {p.status==="new" ? <select aria-label={t("接入站点","Access site")+" "+p.source.name} disabled={busy || !selected.has(p.source.name)} value={p.after.site} onChange={e=>assign(new Set([p.source.name]),e.target.value)}>
              <option value="">{t("选择接入站点","Choose access site")}</option>{sites.map(n=><option key={n}>{n}</option>)}</select> :
              p.before && <span>{t("接入站点","Access site")} · {p.before.site}</span>}
          </article>)}</div>
        </>}
        {error && <p className="ap-error" role="alert">{error}</p>}
      </div>
      <footer className="ap-dialog-foot">{preview && <button type="button" className="button secondary" disabled={busy} onClick={()=>{setPreview(null);setError("");}}>{t("上一步","Back")}</button>}
        <button type="button" className="button secondary" disabled={busy} onClick={close}>{t("取消","Cancel")}</button>
        <button className="button primary" disabled={busy || (preview ? !picked.length || picked.some(p=>!p.after.site) : !platform || !controller || !output.trim() || (platform==="fortigate"&&!inventory.trim()))}>
          {preview ? t(`确认导入（${picked.length}）`,`Confirm import (${picked.length})`) : t("解析并预览","Parse and preview")}</button>
      </footer>
    </form>
  </dialog>;
}
