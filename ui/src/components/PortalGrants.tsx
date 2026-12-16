import {Fragment, useEffect, useState} from "react";
import {canonicalEndpointMAC} from "../radiusEndpoint";
import type {PortalAPI} from "./PortalApplications";
import {readPortalSites} from "./portalSite";
import "./portal-grants.css";

type Props = {
  request: PortalAPI;
  english: boolean;
  site: string;
  portal: string;
  appsDirty: boolean; canRevoke?: boolean; delegated?:boolean;
  onSelect(site:string): void;
};
type Grant = {
  id:string; portal:string; mac:string; flow:string; method:string; actor:string; subject:string; source:string;
  endpoint_group:string; policy:string; state:string; created_at:string; expires_at:string; remember_until?:string;
};

export function PortalGrants({request, english, site, portal, appsDirty, onSelect, canRevoke=true, delegated=false}: Props) {
  const t = (zh:string, en:string) => english ? en : zh;
  const [sites, setSites] = useState<Awaited<ReturnType<typeof readPortalSites>> | null>();
  const [attempt, refresh] = useState(0);
  useEffect(() => {
    let current = true;
    setSites(undefined);
    readPortalSites(request,delegated).then(value => {if (current) setSites(value);})
      .catch(() => {if (current) setSites(null);});
    return () => {current=false;};
  }, [request, attempt, delegated]);
  const selected = site || sites?.preferred || "";
  const valid = !!selected && sites?.names.includes(selected);
  return <section className="portal-grants" aria-label={t("终端授权记录","Device grant records")}>
    <header>
      <div>
        <h2>{t("终端授权记录", "Device grant records")}</h2>
        <small>{t("已保存门户", "Saved portal")} · <bdi>{portal}</bdi> · {t("生效中及待生效优先", "Active and pending grants first")}</small>
      </div>
      {sites?.names.length ? <label>
        <span>{t("站点", "Site")}</span>
        <select aria-label={t("授权站点", "Grant site")} value={valid ? selected : ""} disabled={appsDirty}
          onChange={e=>onSelect(e.target.value)}>
          {!valid && <option value="" disabled>{t("选择站点", "Choose a site")}</option>}
          {sites.names.map(name=><option key={name} value={name}>{name}</option>)}
        </select>
      </label> : null}
    </header>
    {appsDirty && <small>{t("请先保存或撤销企业应用更改，再切换站点。", "Save or discard app changes before switching sites.")}</small>}
    {sites === undefined ? <p role="status">{t("正在读取站点…","Loading sites…")}</p>
      : !sites || !sites.names.length ? <p role="alert">
        {!sites ? t("无法读取站点。", "Could not load sites.") : t("没有可用站点。", "No sites available.")}
        <button type="button" className="link-button" onClick={()=>refresh(n=>n+1)}>{t("重试","Retry")}</button>
      </p>
      : !valid ? <p role="alert">{t("指定站点不可用，请重新选择。","Requested site is unavailable. Choose another site.")}</p>
      : <GrantList key={selected} {...{request, english, portal,canRevoke,delegated}} site={selected}/>}
  </section>;
}

function GrantList({request, english, portal, site,canRevoke,delegated}: Pick<Props, "request" | "english" | "portal" | "site" | "canRevoke" | "delegated">) {
  const t = (zh:string, en:string) => english ? en : zh;
  const states: Record<string,string> = {
    active:t("生效中", "Active"), reserved:t("待生效", "Pending"), revoked:t("已撤销","Revoked"),
    expired:t("已到期", "Expired"), stale:t("配置已变更", "Configuration changed"),
  };
  const flows: Record<string,string> = {
    registration:t("访客登记", "Registration"), password:t("账号登录", "Account sign-in"),
    byod:"BYOD", signup:t("自助注册", "Self-registration"),
  };
  const [result, setResult] = useState<{mac:string | null; rows:Grant[] | null; truncated:boolean}>();
  const [revision, refresh] = useState(0);
  const [search, setSearch] = useState("");
  const [state, setState] = useState("");
  const [pending, setPending] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [revoked, setRevoked] = useState("");
  const path = "/v1/sites/" + encodeURIComponent(site) + "/portal-grants";
  // Only a full MAC can search beyond the displayed page. Never offer a
  // revoke action for stale results while switching between exact queries.
  const mac = canonicalEndpointMAC(search);
  const rows = result?.mac === mac ? result.rows : undefined;
  useEffect(() => {
    let current = true;
    setResult(undefined);
    setPending("");
    setFailed(false);
    const params = new URLSearchParams({portal});
    if (mac) params.set("mac", mac);
    request.get<{grants:Grant[]; truncated?:boolean}>(path+"?"+params).then(({grants, truncated})=>{
      const rows = (grants ?? []).filter(row=>row.portal === portal && (!mac || canonicalEndpointMAC(row.mac) === mac));
      if (current) setResult({mac, rows, truncated:!!truncated});
    }).catch(()=>{if (current) setResult({mac, rows:null, truncated:false});});
    return () => {current=false;};
  }, [request, path, portal, mac, revision]);
  async function revoke(row: Grant) {
    if (!canRevoke || busy || pending !== row.id) return;
    setBusy(true);
    setFailed(false);
    try {
      await request.post(path + "/revoke", {portal, id:row.id});
      setPending("");
      setRevoked(row.mac);
      refresh(n=>n+1);
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }
  function confirm(id:string) {
    setPending(id);
    setFailed(false);
    setRevoked("");
  }
  const format = new Intl.DateTimeFormat(english ? "en" : "zh-CN", {dateStyle:"short", timeStyle:"short"});
  function date(raw?:string) {
    return raw && Date.parse(raw)>0 ? <time dateTime={raw}>{format.format(new Date(raw))}</time> : "—";
  }
  const query = search.trim().toLowerCase();
  const normalize = (s:string) => s.toLowerCase().replace(/[:.\-]/g, "");
  const visible = (rows ?? []).filter(row => (!state || row.state === state) && (mac || !query ||
    [row.mac, row.actor, row.subject, row.source, row.endpoint_group, row.policy, flows[row.flow], row.method]
      .some(v=>v?.toLowerCase().includes(query)) ||
    /^[0-9a-f]+$/.test(normalize(query)) && normalize(row.mac).includes(normalize(query))));
  const headers = [t("终端与身份","Device and identity"), t("入口与终端组","Flow and group"),
    t("授权起止","Grant period"), t("免登截止","Remembered until"), t("状态","Status"), t("操作","Action")];
  return <>
    <div className="grant-filters">
      <input type="search" value={search} aria-label={t("搜索终端授权", "Search device grants")}
        placeholder={t("MAC、用户、终端组或策略", "MAC, user, group or policy")} disabled={busy}
        onChange={e=>{setSearch(e.target.value); confirm("");}}/>
      <select aria-label={t("授权状态", "Grant status")} value={state} disabled={busy}
        onChange={e=>{setState(e.target.value); confirm("");}}>
        <option value="">{t("全部状态","All statuses")}</option>
        {Object.entries(states).map(([key,label])=><option key={key} value={key}>{label}</option>)}
      </select>
      <button type="button" className="button secondary" disabled={busy || rows === undefined}
        onClick={()=>{confirm(""); refresh(n=>n+1);}}>{t("刷新", "Refresh")}</button>
    </div>
    {rows && result?.truncated && <small role="status" className="grant-limit">
      {mac ? t("此 MAC 仍有更多记录，当前最多显示 500 条。", "More records exist for this MAC. Showing up to 500.")
        : t("当前仅显示前 500 条。输入完整 MAC 地址可查询列表之外的授权，其他筛选仅作用于已加载的记录。",
          "Showing the first 500. Enter a full MAC address to find grants beyond this list. Other filters apply to loaded records only.")}
    </small>}
    {revoked && <p role="status">{revoked} · {t("已撤销授权，在线终端是否下线仍需在网络设备上确认。",
      "Grant revoked. Verify disconnection on the network device.")}</p>}
    {rows === undefined ? <p role="status">{t("正在读取授权…", "Loading grants…")}</p>
      : rows === null ? <p role="alert">{t("授权记录读取失败，请刷新重试。", "Could not load grants. Refresh to retry.")}</p>
      : !rows.length && !mac ? <p role="status">{delegated?t("当前站点暂无授权记录。","No grants at this site."):t("当前站点暂无授权记录。可在工作流中为接入方式配置临时终端组。", "No grants at this site. Configure temporary endpoint groups under Flows.")}</p>
      : !visible.length ? <p role="status">{t("没有匹配的授权。","No matching grants.")}</p>
      : <table>
        <thead><tr>{headers.map(title=><th key={title} scope="col">{title}</th>)}</tr></thead>
        <tbody>{visible.map(row => <Fragment key={row.id}>
          <tr>
            <td data-label={headers[0]}><bdi>{row.mac}</bdi>
              <small>{[row.subject, row.actor !== row.subject && row.actor, row.source].filter(Boolean).join(" · ")}</small>
            </td>
            <td data-label={headers[1]}>{flows[row.flow] || row.method || row.flow}
              <small>{[row.endpoint_group,row.policy].filter(Boolean).join(" · ")}</small>
            </td>
            <td data-label={headers[2]}>{date(row.created_at)}<br/>{date(row.expires_at)}</td>
            <td data-label={headers[3]}>{date(row.remember_until)}</td>
            <td data-label={headers[4]}><span data-state={row.state}>{states[row.state] || row.state}</span>
              {row.state === "revoked" && <small>{t("下线待确认", "Verify disconnection")}</small>}
            </td>
            <td data-label={headers[5]}>{canRevoke && (row.state === "active" || row.state === "reserved") ?
              <button type="button" className="link-button" disabled={busy || pending === row.id}
                onClick={()=>confirm(row.id)}>{t("撤销","Revoke")}</button> : "—"}</td>
          </tr>
          {pending === row.id && <tr className="grant-confirm"><td colSpan={6}>
            <div>
              <span>{row.mac} · {t("撤销后不能再复用这条授权。已在线的终端可能需要手动下线。", "This grant cannot be reused. Connected devices may require manual disconnection.")}</span>
              <button type="button" className="button secondary" disabled={busy} onClick={()=>confirm("")}>{t("取消","Cancel")}</button>
              <button type="button" className="button danger" disabled={busy} onClick={()=>revoke(row)}>{t("确认撤销","Confirm revocation")}</button>
            </div>
            {failed && <p role="alert">{t("无法确认撤销结果，请刷新后重试。","Revocation could not be confirmed. Refresh and try again.")}</p>}
          </td></tr>}
        </Fragment>)}</tbody>
      </table>}
  </>;
}
