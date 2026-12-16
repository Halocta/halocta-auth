import { FormEvent, ReactNode, useEffect, useMemo, useRef, useState } from "react";

import { Dropdown } from "antd";
import { CloseOutlined, DownOutlined, SafetyCertificateOutlined, SearchOutlined, UserOutlined } from "@ant-design/icons";
import { DirectoryAccount, type AccountAction } from "./DirectoryAccount";
import type { UserGroupCatalog } from "./UserGroupSelect";
export type DirectoryAPI = {
  put(path:string,data:unknown):Promise<unknown>;
  get(path: string): Promise<any>;
  post(path: string, data: unknown): Promise<any>;
  delete(path: string): Promise<unknown>;
};
type LocalUser = { tz?:string; email?:string; username: string; full_name?: string; groups?: string[]; disabled?: boolean; expires_at?: string; mfa_enabled?: boolean };
type Account = { email?:string; email_manual?:boolean; disabled?:boolean; expires_at?:string; source: string; principal: string; username: string; login_name?: string; phase: string; revision:number; pending_nodes: string[] };
type DirectoryView = "all" | "unbound" | "pending" | "disabled" | "expired" | "revoked";
type Candidate = { email?:string; username: string; display_name?: string; dn: string; principal?: string };
export type DirectoryRow = { source: string; username: string; account?: Account; local?: LocalUser };
type Props = {
  initialSearch?: string;
  group: string;
  api: DirectoryAPI;
  english: boolean;
  canWrite: boolean;
  manageMFA: boolean;
  exportCSV(name: string, columns: string[], rows: string[][]): void;
  localEditor(name: string | null, close: () => void, saved: () => void, groups: UserGroupCatalog): ReactNode;
};

export function UserDirectory({ initialSearch = "", group, api, english, canWrite, manageMFA, exportCSV, localEditor }: Props) {
  const tr = (zh: string, en: string) => english ? en : zh;
  const [users, setUsers] = useState<LocalUser[]>([]);
  const [groupNames, setGroupNames] = useState<string[] | null>(null);
  const groups = useMemo(() => Array.from(new Set([...(groupNames ?? []), ...users.flatMap(u => u.groups ?? [])]))
    .filter(Boolean).sort((a, b) => a.localeCompare(b)), [groupNames, users]);
  const [accounts, setAccounts] = useState<Account[] | null>(null);
  const [sources, setSources] = useState<string[]>([]);
  const [revision, setRevision] = useState(0);
  const refresh = () => setRevision(n => n + 1);
  const [loading, setLoading] = useState(true);
  const [loadErrors, setLoadErrors] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [search, setSearch] = useState(initialSearch);
  const [filter, setFilter] = useState("");
  const [view, setView] = useState<DirectoryView>("all");
  const [page, setPage] = useState(1);
  const [editor, setEditor] = useState<string | null | undefined>();
  const [importing, setImporting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [managed,setManaged]=useState<{key:string;action:AccountAction}|null>(null);
  const [notice,setNotice]=useState("");
  const catalog: UserGroupCatalog = {names:groupNames, loading, retry:refresh};

  useEffect(() => {
    let active = true;
    setLoading(true);
    Promise.allSettled([api.get("/v1/users"), api.get("/v1/mfa/accounts"), api.get("/v1/identity-sources"), api.get("/v1/groups/user")])
      .then(([local, factors, directories, catalog]) => {
        if (!active) return;
        setUsers(local.status === "fulfilled" ? local.value.users ?? [] : []);
        // Existing memberships remain filterable if the group catalog is unavailable.
        setGroupNames(catalog.status === "fulfilled"
          ? Array.from(new Set<string>((catalog.value.groups ?? []).map((g: {name: string}) => g.name))).sort((a,b) => a.localeCompare(b))
          : null);
        setAccounts(factors.status === "fulfilled" ? factors.value : null);
        setSources(directories.status === "fulfilled" ? (directories.value.identity_sources ?? [])
          .filter((s: {type: string}) => s.type === "ad").map((s: {name: string}) => s.name) : []);
        setLoadErrors([local, factors, directories].flatMap(result =>
          result.status === "rejected" ? [String(result.reason?.message ?? result.reason)] : []));
        setLoading(false);
      });
    return () => { active = false; };
  }, [api, revision]);
  useEffect(() => { setPage(1); }, [group]);
  function selectGroup(name: string) {
    const params = new URLSearchParams(location.hash.split("?")[1]);
    if (name) params.set("group", name);
    else params.delete("group");
    window.location.hash = "/users" + (params.size ? "?" + params : "");
  }

  useEffect(()=>{
    if(!accounts?.some(a=>a.phase==="retiring" || a.phase==="preparing" || a.pending_nodes?.length))return;
    const timer=setInterval(refresh,15000);return()=>clearInterval(timer);
  },[accounts]);
  const sourceName = (s: string) => s === "local" ? tr("本地", "Local") : s;
  const localFactors = new Map(accounts?.filter(a => a.source === "local").map(a => [a.username, a]));
  const rows: DirectoryRow[] = users.map(local => ({ username: local.username, source: "local", local, account: localFactors.get(local.username) }));
  for (const account of accounts ?? []) {
    if (account.source !== "local") rows.push({ username: account.username, source: account.source, account });
  }
  const phases: Record<string, string> = {
    unbound: tr("未绑定", "Not enrolled"), waiting: tr("待绑定", "Awaiting enrollment"),
    preparing: tr("换机已确认，等待站点就绪", "Replacement confirmed · waiting for sites"), retiring: tr("绑定已确认，等待站点启用", "Confirmed · awaiting site activation"),
    active: tr("已绑定", "Enrolled"), revoked: tr("已吊销", "Revoked"),
  };
  const phase = (r: DirectoryRow) => r.account?.phase ?? (accounts === null ? "unknown" : r.local?.mfa_enabled ? "active" : "unbound");
  const phaseLabel = (r: DirectoryRow) => phases[phase(r)] ?? tr("未知", "Unknown");
  const sync = (r: DirectoryRow) => !r.account || r.account.phase === "unbound" ? "—" :
    r.account.pending_nodes?.length ? tr("等待 ", "Pending ") + r.account.pending_nodes.join(", ") : tr("已同步", "Synchronized");
  const access = (r:DirectoryRow) => r.local ?? r.account;
  const status = (r:DirectoryRow) => {
    const a=access(r);
    if(a?.disabled)return tr("已禁用","Disabled");
    if(a?.expires_at && Date.parse(a.expires_at)<=Date.now())return tr("已到期","Expired");
    return tr("已启用","Enabled");
  };
  const emailOf = (r:DirectoryRow) => (r.local ?? r.account)?.email || "";
  const columns = [tr("用户名", "Username"), tr("身份源", "Identity source"), tr("显示名称", "Display name"),
    tr("用户组", "User groups"), tr("账号状态", "Account status"), tr("有效期至", "Expires at"), tr("双因素验证", "Two-factor status"), tr("节点同步", "Node sync"),tr("邮箱","Email")];
  const cells = (r: DirectoryRow) => [r.username, sourceName(r.source), r.local?.full_name || "—", r.local?.groups?.join(", ") || "—", status(r), access(r)?.expires_at ? new Date(access(r)!.expires_at!).toLocaleString(english?"en":"zh-CN") : tr("长期有效","No expiry"), phaseLabel(r), sync(r), emailOf(r)];
  const query = search.trim().toLowerCase();
  const matching = rows.filter(r => (!group || r.local?.groups?.includes(group)) && (!filter || r.source === filter) && (!query ||
    [...cells(r), r.account?.login_name ?? "", r.account?.principal ?? ""].some(v => v.toLowerCase().includes(query))));
  const views: {id: DirectoryView; label: string; matches(r: DirectoryRow): boolean}[] = [
    {id: "all", label: tr("全部用户", "All users"), matches: () => true},
    {id: "unbound", label: tr("未绑定验证器", "Not enrolled"), matches: r => phase(r) === "unbound"},
    {id: "pending", label: tr("绑定处理中", "Enrollment in progress"), matches: r => ["waiting", "preparing", "retiring"].includes(phase(r))},
    {id: "revoked", label: tr("验证器已吊销", "Revoked authenticators"), matches: r => phase(r) === "revoked"},
    {id: "disabled", label: tr("已禁用", "Disabled"), matches: r => !!access(r)?.disabled},
    {id: "expired", label: tr("已到期", "Expired"), matches: r => !!access(r)?.expires_at && Date.parse(access(r)!.expires_at!) <= Date.now()},
  ];
  const filtered = matching.filter(views.find(v => v.id === view)!.matches);
  const directorySources = Array.from(new Set([...sources, ...rows.filter(r => !r.local).map(r => r.source)]));
  const pageSize = 25;
  const lastPage = Math.max(1, Math.ceil(filtered.length / pageSize));
  const pageShown = Math.min(page, lastPage);
  const start = (pageShown - 1) * pageSize;
  const selfService = location.origin + location.pathname + "#/mfa-enroll";

  async function run(action: () => Promise<void>) {
    setError(""); setNotice(""); setBusy(true);
    try { await action(); refresh(); }
    catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  const rowKey = (row: DirectoryRow) => JSON.stringify([row.source, row.account?.principal ?? row.username]);
  const managedRow = managed && rows.find(r=>rowKey(r)===managed.key);
  function importUser(source: string, user: Candidate) {
    void run(async () => {
      await api.post("/v1/directory-users", { source, username: user.username, principal: user.principal });
      if (group) selectGroup("");
      setFilter(source); setSearch(""); setView("all"); setPage(1); setImporting(false);
      setNotice(tr("已导入", "Imported") + " · " + source + " / " + user.username);
    });
  }
  return <>
    <div className="page-header">
      <div><h1>{tr("用户目录", "User Directory")}</h1></div>
      <div className="header-actions">
        <a className="button secondary" href={selfService} target="_blank" rel="noreferrer">{tr("自助换机", "Replace my authenticator")}</a>
        <button className="button secondary" onClick={() => exportCSV("halocta-users.csv", columns, filtered.map(cells))}>{tr("导出", "Export")}</button>
        {manageMFA && <button className="button secondary" disabled={!sources.length || busy} title={!sources.length ? tr("请先配置 AD 身份源", "Configure an AD identity source first") : undefined}
          onClick={() => { setError(""); setImporting(!importing); }}>{tr("导入 AD 用户", "Import AD user")}</button>}
        {canWrite && <button className="button primary" onClick={() => setEditor(null)}>{tr("新增本地用户", "Add local user")}</button>}
      </div>
    </div>
    {importing && <DirectoryImport api={api} tr={tr} sources={sources} initialSource={sources.includes(filter) ? filter : sources[0]}
      accounts={accounts ?? []} busy={busy} saveError={error} confirm={importUser} cancel={() => {setImporting(false);setError("")}} />}
    {notice && <p role="status">{notice}</p>}
    {(error || loadErrors.length > 0) && <p role="alert">{[error, ...loadErrors].filter(Boolean).join(" · ")}</p>}
    <div className="panel table-panel directory-workspace">
      <nav className="directory-views" aria-label={tr("目录视图","Directory views")}>
        {views.map(v => <button key={v.id} aria-pressed={view===v.id} onClick={() => {setView(v.id); setPage(1);}}>
          {v.label}<span>{loading || loadErrors.length ? "—" : matching.filter(v.matches).length}</span>
        </button>)}
      </nav>
      <div className="table-toolbar">
        <div className="table-search"><SearchOutlined aria-hidden="true"/><input type="search" aria-label={tr("搜索用户", "Search users")} placeholder={tr("搜索用户名、邮箱、用户组或 SID", "Search username, email, group or SID")} value={search} onChange={e => { setSearch(e.target.value); setPage(1); }} /></div>
        <select className="toolbar-select" aria-label={tr("身份源", "Identity source")} value={filter} onChange={e => { setFilter(e.target.value); setPage(1); }}>
          <option value="">{tr("全部身份源", "All identity sources")}</option>
          <option value="local">{sourceName("local")}</option>
          {directorySources.map(s => <option key={s}>{s}</option>)}
        </select>
        <select className="toolbar-select" aria-label={tr("按用户组筛选", "Filter by user group")}
          title={tr("按本地用户直接所属的组筛选", "Match a local user's direct group membership")}
          value={group} onChange={e => selectGroup(e.target.value)}>
          <option value="">{tr("全部用户组", "All user groups")}</option>
          {group && !groups.includes(group) && <option value={group}>{group}</option>}
          {groups.map(name => <option key={name} value={name}>{name}</option>)}
        </select><span className="toolbar-spacer" />
        <button className="button secondary compact" disabled={loading || busy} onClick={refresh}>{tr("刷新", "Refresh")}</button>
      </div>
      <div className="table-scroll" role="region" aria-label={tr("用户目录","User directory")} tabIndex={0}><table className="data-table resource-table directory-table"><thead><tr>
        {[columns[0], columns[1], columns[3], columns[4], tr("有效期", "Expiry"), columns[6]].map(c => <th key={c}>{c}</th>)}<th className="directory-actions">{tr("操作", "Actions")}</th>
      </tr></thead><tbody>{filtered.slice(start, start + pageSize).map(r => {
        const key = rowKey(r);
        const canChange = manageMFA;
        const open=(action:AccountAction)=>setManaged({key,action});
        const statusLabel = status(r);
        const toggleLabel = access(r)?.disabled ? tr("启用", "Enable") : tr("禁用", "Disable");
        const hasFactor = ["active","preparing","retiring","waiting"].includes(phase(r));
        const allowEnroll = canChange && statusLabel === tr("已启用","Enabled") && phase(r) !== "unknown";
        const menu = [
          {key:"activity",label:tr("查找认证记录","Find authentication records"),onClick:()=>open("activity")},
          ...(allowEnroll && hasFactor ? [{key:"recover",label:phase(r)==="waiting"?tr("重新签发邀请","Reissue invitation"):tr("挂失换机","Replace authenticator"),onClick:()=>open("factor")}] : []),
          ...(canWrite && r.local ? [{key:"delete",label:tr("删除本地用户","Delete local user"),danger:true,onClick:()=>open("delete")}] : [])
        ];
        return <tr key={key}>
        <td className="directory-name"><div className="directory-person"><span className={"directory-avatar" + (r.local ? "" : " directory-domain")} aria-hidden="true"><UserOutlined/></span>
          <div><button className="link-button" onClick={()=>open("profile")}>{r.username}</button>{r.local?.full_name && <small className="cell-sub">{r.local.full_name}</small>}{emailOf(r) && <small className="cell-sub">{emailOf(r)}</small>}</div></div></td>
        <td className="directory-source"><span className="directory-cell-label" aria-hidden="true">{columns[1]}</span>{sourceName(r.source)}</td>
        <td className="directory-groups"><span className="directory-cell-label" aria-hidden="true">{columns[3]}</span>{r.local?.groups?.join(", ") || "—"}</td>
        <td className="directory-status"><div className="directory-state"><span className={"status-badge " + (access(r)?.disabled ? "inactive" : statusLabel===tr("已到期","Expired") ? "expiring" : "active")}>{statusLabel}</span>
          </div></td>
        <td className="directory-expiry"><span className="directory-cell-label" aria-hidden="true">{tr("有效期","Expiry")}</span>{cells(r)[5]}</td>
        <td className="directory-mfa"><span className="directory-cell-label" aria-hidden="true">{columns[6]}</span><span className={"directory-factor " + (phase(r)==="active" ? "bound" : "")}>{phase(r)==="active" && <SafetyCertificateOutlined aria-hidden="true"/>}{phaseLabel(r)}</span>{sync(r) !== "—" && <small className="cell-sub">{sync(r)}</small>}</td>
        <td className="directory-actions"><div>
          <button className="link-button" onClick={()=>open("profile")}>{(r.local?canWrite:manageMFA)?tr("编辑","Edit"):tr("查看","View")}</button>
          {canChange && <button className="link-button" disabled={busy || loading} onClick={()=>open("status")}>{toggleLabel}</button>}
          {canChange && hasFactor ? <button className="link-button delete-action" disabled={busy || loading} onClick={()=>open("revoke")}>{tr("吊销验证器","Revoke authenticator")}</button> :
            allowEnroll && <button className="link-button" disabled={busy || loading} onClick={()=>open("factor")}>{phase(r)==="revoked" ? tr("重新绑定","Re-enroll") : tr("绑定验证器","Enroll authenticator")}</button>}
          <Dropdown menu={{items:menu}} trigger={["click"]} placement="bottomRight" disabled={busy || loading}>
            <button className="link-button" aria-haspopup="menu">{tr("更多","More")} <DownOutlined aria-hidden="true"/></button>
          </Dropdown>
        </div></td>
      </tr>;
      })}</tbody></table></div>
      {!filtered.length && <p className="empty-state">{loading ? tr("正在加载…", "Loading…") : loadErrors.length ? tr("目录数据未完整加载", "Directory data is incomplete") : tr("没有符合条件的用户", "No matching users")}{!loading && !loadErrors.length && (query || filter || group || view !== "all") && <button className="button secondary compact" onClick={()=>{setSearch("");setFilter("");setView("all");setPage(1);window.location.hash="/users";}}>{tr("清除筛选","Clear filters")}</button>}</p>}
      <div className="pagination"><span>{filtered.length ? start + 1 : 0}–{Math.min(start + pageSize, filtered.length)} / {filtered.length}</span>
        <button aria-label={tr("上一页", "Previous page")} disabled={pageShown <= 1} onClick={() => setPage(pageShown - 1)}>‹</button>
        <span className="current" aria-current="page">{pageShown}</span><button aria-label={tr("下一页", "Next page")} disabled={pageShown >= lastPage} onClick={() => setPage(pageShown + 1)}>›</button></div>
    </div>
    {manageMFA && <a className="directory-legacy" href="#/users?view=legacy-passes">{tr("旧访客凭证", "Legacy guest credentials")}</a>}
    {managedRow && managed && <DirectoryAccount key={managed.key} row={managedRow} action={managed.action} api={api} english={english}
      groupCatalog={catalog} canWrite={canWrite} manageMFA={manageMFA} phase={phase(managedRow)} phaseText={phaseLabel(managedRow)} sync={sync(managedRow)}
      close={()=>setManaged(null)} refresh={refresh}/>}
    {editor !== undefined && localEditor(editor, () => setEditor(undefined), refresh, catalog)}
  </>;
}

function DirectoryImport({ api, tr, sources, initialSource, accounts, busy, saveError, confirm, cancel }: {
  api: DirectoryAPI; tr(zh: string, en: string): string; sources: string[]; initialSource: string; accounts: Account[];
  busy: boolean; saveError:string; confirm(source: string, user: Candidate): void; cancel(): void;
}) {
  const [source, setSource] = useState(initialSource);
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<Candidate[] | null>(null);
  const [selected, setSelected] = useState<Candidate | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const request = useRef(0);
  function reset() {
    request.current++;
    setResults(null); setSelected(null); setError(""); setLoading(false);
  }
  async function search(e: FormEvent) {
    e.preventDefault();
    if (!query.trim() || !source || busy || loading) return;
    reset();
    const current = request.current;
    setLoading(true);
    try {
      const data = await api.post("/v1/identity-sources/" + encodeURIComponent(source) + "/search", {query: query.trim()});
      if (request.current !== current) return;
      if (data.error) throw new Error(data.error);
      setResults(data.users ?? []);
    } catch (e) {
      if (request.current === current) setError((e as Error).message);
    } finally {
      if (request.current === current) setLoading(false);
    }
  }
  const imported = new Set(accounts.filter(a => a.source === source).map(a => a.principal));
  const dialog=useRef<HTMLDialogElement>(null);
  useEffect(()=>{const el=dialog.current;el?.showModal();return()=>el?.close()},[]);
  return <dialog ref={dialog} className="user-management-dialog" aria-label={tr("导入 AD 用户","Import AD user")} onCancel={e=>{e.preventDefault();if(!busy)cancel()}}>
    <header><h2>{tr("导入 AD 用户","Import AD user")}</h2><button className="directory-close" disabled={busy} onClick={cancel} aria-label={tr("关闭","Close")}><CloseOutlined/></button></header>
    <section className="directory-import-panel" aria-label={tr("导入 AD 用户", "Import AD user")}>
    <form className="directory-import" onSubmit={search}>
      <label>{tr("AD 身份源", "AD identity source")}<select disabled={busy} value={source} onChange={e => { setSource(e.target.value); reset(); }}>
        {sources.map(s => <option key={s}>{s}</option>)}</select></label>
      <label>{tr("AD 登录名", "AD login name")}<input autoFocus required disabled={busy} value={query} placeholder={tr("输入全部或部分登录名", "Enter all or part of a login name")} onChange={e => { setQuery(e.target.value); reset(); }} /></label>
      <button className="button secondary" disabled={busy || loading || !source || !query.trim()}>{loading ? tr("查找中…", "Searching…") : tr("查找用户", "Search users")}</button>
    </form>
    {error && <p role="alert">{error}</p>}
    {saveError && <p role="alert">{saveError}</p>}
    {results && (results.length === 0 ? <p role="status">{tr("没有找到匹配的 AD 用户", "No matching AD users")}</p> :
      <fieldset className="directory-candidates"><legend>{tr("查找结果", "Search results")} · {results.length}</legend>
        {results.map(user => {
          const exists = !!user.principal && imported.has(user.principal);
          return <label key={user.dn}>
            <input type="radio" name="directory-candidate" checked={selected === user} disabled={busy || exists || !user.principal} onChange={() => setSelected(user)} />
            <span><strong>{user.username}</strong>{user.display_name && " · " + user.display_name}{user.email && " · " + user.email}
              {exists && " · " + tr("已在用户目录", "Already in directory")}
              {!user.principal && " · " + tr("缺少 AD 身份标识", "AD identity unavailable")}
              <small title={user.dn}>{user.dn}</small></span>
          </label>;
        })}
        {results.length >= 20 && <p>{tr("最多显示 20 个结果，可输入更完整的登录名缩小范围。", "Showing up to 20 matches. Refine the login name to narrow the search.")}</p>}
      </fieldset>)}
    <div className="directory-import-actions">
      <button className="button primary" disabled={busy || !selected?.principal || imported.has(selected.principal)} onClick={() => selected && confirm(source, selected)}>{tr("确认导入", "Import selected user")}</button>
      <button className="button secondary" disabled={busy} onClick={cancel}>{tr("取消", "Cancel")}</button>
    </div>
  </section></dialog>;
}
