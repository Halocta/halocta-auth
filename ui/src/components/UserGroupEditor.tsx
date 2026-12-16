import { useEffect, useState } from "react";
import "./user-group-editor.css";
import { DraftNotice,useFormDraft } from "./FormDraft";
import { useModalDialog } from "./useModalDialog";
import { GroupParentPicker } from "./GroupParentPicker";
import { useFieldValidation } from "./FormValidation";
import { isTimeZone } from "../validation";

type DirectoryGroup = { name: string; dn: string; path: string };
export type ADLink = DirectoryGroup & { source: string };
type Group = { name: string; parent?: string; description?: string; tz?: string; ad_groups?: ADLink[] };
type Source = { name: string; type: string };
type API = {
  get<T>(path: string): Promise<T>;
  post<T>(path: string, body: unknown): Promise<T>;
  put(path: string, body: unknown): Promise<unknown>;
};
type Props = { api: API; english: boolean; editName: string | null; zones: string[]; close(): void; saved(): void };
const linkKey = (link: ADLink) => JSON.stringify([link.source, link.dn]);

export function UserGroupEditor({ api, english, editName, zones, close, saved }: Props) {
  const tr = (zh: string, en: string) => english ? en : zh;
  const dialog = useModalDialog();
  const [original, setOriginal] = useState<Group | null>(null);
  const [groups,setGroups]=useState<Group[]>([]);
  const [group, setGroup] = useState<Group>({ name: "" });
  const [links, setLinks] = useState<ADLink[]>([]);
  const [showAD, setShowAD] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [saveError, setSaveError] = useState("");
  const [retry, setRetry] = useState(0);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let active = true;
    setLoadError("");
    api.get<{groups: Group[]}>("/v1/groups/user").then(list => {
      if (!active) return;
      const item = editName ? list.groups?.find(row => row.name === editName) : {name: ""};
      if (!item) throw new Error(english ? "Group no longer exists." : "这个用户组已不存在。");
      const existing = item.ad_groups ?? [];
      setGroups(list.groups ?? []);
      setGroup(item); setOriginal(item); setLinks(existing);
    }).catch(e => { if (active) setLoadError(String(e.message || e)); });
    return () => { active = false; };
  }, [api, editName, retry, english]);

  // Offer missing names on older deployments. Only Save creates a group.
  const existingNames = new Set(groups.map(g => g.name.trim().toLowerCase()));
  const presets = [
    {name:"Guest", description:tr("访客账号","Guest accounts")},
    {name:"Employee", description:tr("内部员工账号","Employees")},
    {name:"Contractor", description:tr("外包及合作人员账号","Contractors and partners")},
    {name:"PortalApprover", description:tr("可在门户中指定的员工审批组","Employees eligible for portal approval assignments")},
  ].filter(p => !existingNames.has(p.name.toLowerCase()));
  const chosen = presets.find(p => p.name === group.name);
  function selectPreset(name:string) {
    const preset = presets.find(p => p.name === name);
    const useDescription = !group.description || group.description === chosen?.description;
    setGroup({...group, name, description:useDescription ? preset?.description ?? "" : group.description});
  }
  const previous = original?.ad_groups ?? [];
  const before = new Set(previous.map(linkKey));
  const after = new Set(links.map(linkKey));
  const changes = [
    ...previous.filter(l => !after.has(linkKey(l))).map(l => ({source:l.source, dn:l.dn, linked:false})),
    ...links.filter(l => !before.has(linkKey(l))).map(l => ({source:l.source, dn:l.dn, linked:true})),
  ];
  const dirty = changes.length > 0 || (["name", "parent", "description", "tz"] as const).some(k => (group[k] ?? "") !== (original?.[k] ?? ""));
  const workingCopy = original && !dirty ? {group: original, links: previous} : {group, links};
  const draft = useFormDraft("user-group", editName, workingCopy, !!original, value => {
    setGroup(value.group);
    setLinks(value.links);
  });
  const requestClose=()=>draft.requestClose(close);
  const validation = useFieldValidation(() => ({
    name: !editName && (!group.name.trim() ? tr("请输入用户组名称。","Enter a group name.")
      : groups.some(item=>item.name===group.name.trim()) && tr("该用户组名称已存在。","This group name already exists.")),
    tz: group.tz !== original?.tz && !isTimeZone(group.tz ?? "") &&
      tr("请输入有效的 IANA 时区，例如 Asia/Shanghai。","Enter an IANA time zone such as Asia/Shanghai."),
  }));
  async function submit(form: HTMLFormElement) {
    if (draft.blocked || !original || (editName && !dirty) || saving || !validation.check(form)) return;
    setSaving(true); setSaveError("");
    const body = {name: group.name.trim(), parent: group.parent, description: group.description, tz: group.tz, ad_changes: changes};
    try {
      if (editName) await api.put("/v1/groups/user/" + encodeURIComponent(editName), body);
      else await api.post("/v1/groups/user", {...body, create_only: true});
      draft.forget();saved(); close();
    } catch (e) { setSaveError(String(e instanceof Error ? e.message : e)); setSaving(false); }
  }
  const remove = (l: ADLink) => setLinks(current => current.filter(entry => linkKey(entry) !== linkKey(l)));
  return <dialog ref={dialog} className="ad-group-dialog" aria-labelledby="ad-group-title" onCancel={e => { e.preventDefault(); if (!saving) requestClose(); }}>
    <form noValidate onSubmit={e => { e.preventDefault(); void submit(e.currentTarget); }}>
      <header><div>{editName && <small>{editName}</small>}<h2 id="ad-group-title">{editName ? tr("编辑用户组", "Edit user group") : tr("新建用户组", "New user group")}</h2></div>
        <button className="icon-button" type="button" aria-label={tr("关闭","Close")} disabled={saving} onClick={requestClose}>×</button></header>
      <DraftNotice state={draft.controls} english={english} close={close}/>
      <div className="ad-group-body">
        {loadError ? <p role="alert">{loadError} <button type="button" className="link-button" onClick={() => setRetry(r => r+1)}>{tr("重试","Retry")}</button></p> : !original ? <p role="status">{tr("正在读取用户组…","Loading group…")}</p> :
          <fieldset disabled={saving || draft.blocked}>
            {!editName && presets.length > 0 && <label className="ad-group-field">
              {tr("常用组（可选）","Common groups (optional)")}
              <select value={chosen?.name ?? ""} disabled={!!group.name && !chosen}
                onChange={e=>selectPreset(e.target.value)}>
                <option value="">{tr("自定义用户组","Custom group")}</option>
                {presets.map(p=><option key={p.name} value={p.name}>{p.name} · {p.description}</option>)}
              </select>
            </label>}
            {!editName && <label className="ad-group-field">{tr("用户组名称","Group name")}<input {...validation.field("name")} required value={group.name} onChange={e => setGroup({...group,name:e.target.value})} />{validation.error("name")}</label>}
            <GroupParentPicker groups={groups} name={group.name.trim()} value={group.parent || ""} originalParent={original.parent} onChange={parent=>setGroup({...group,parent})} english={english}/>
            {(["description","tz"] as const).map((k,i) => <label key={k} className="ad-group-field">{[tr("说明","Description"),tr("时区","Time zone")][i]}
              <input {...validation.field(k)} list={k==="tz" ? "user-group-zones" : undefined} value={group[k] ?? ""} onChange={e => setGroup({...group,[k]:e.target.value})} />{validation.error(k)}</label>)}
            <datalist id="user-group-zones">{zones.map(z => <option key={z}>{z}</option>)}</datalist>
            <small>{group.name.trim().toLowerCase() === "guest"
              ? tr("Guest 组成员不能审批访客申请。","Guest group members cannot review visitor requests.")
              : group.name === "PortalApprover"
              ? tr("在目标门户的访客登记中指定此组，员工才可按组审批。访客组成员始终排除。","Assign this group in the portal’s registration settings to enable approval. Guest group members remain excluded.")
              : tr("在用户目录中添加成员。联网权限由访问规则决定。","Assign members in the user directory. Access rules determine network permissions.")}</small>
            <details onToggle={e => setShowAD(e.currentTarget.open)}>
              <summary>{tr("关联 AD 组（可选）","Link AD groups (optional)")}{links.length > 0 && " · " + links.length}</summary>
              {showAD && <OptionalADLinks api={api} english={english} links={links}
                onAdd={link => setLinks(current => [...current, link])} onRemove={remove}/>}
            </details>
          </fieldset>}
        {saveError && <p role="alert">{saveError}</p>}
      </div>
      <footer><button className="button secondary compact" type="button" onClick={requestClose} disabled={saving}>{tr("取消","Cancel")}</button>
        <button className="button primary compact" disabled={draft.blocked || !original || (!!editName && !dirty) || saving}>{saving ? tr("正在保存…","Saving…") : tr("保存","Save")}</button></footer>
    </form>
  </dialog>;
}

function OptionalADLinks(props: Omit<Parameters<typeof ADSourceGroups>[0], "sources">) {
  const { api, english } = props;
  const tr = (zh: string, en: string) => english ? en : zh;
  const [sources, setSources] = useState<string[] | null>();
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    let active = true;
    setSources(undefined);
    api.get<{identity_sources: Source[]}>("/v1/identity-sources").then(data => {
      if (active) setSources((data.identity_sources ?? []).filter(s => s.type === "ad").map(s => s.name));
    }).catch(() => { if (active) setSources(null); });
    return () => { active = false; };
  }, [api, retry]);
  if (sources === undefined) return <p role="status">{tr("正在读取身份源…","Loading identity sources…")}</p>;
  if (!sources) return <p role="alert">{tr("无法读取身份源。","Could not load identity sources. ")}
    <button type="button" className="link-button" onClick={() => setRetry(n => n+1)}>{tr("重试","Retry")}</button></p>;
  if (!sources.length && !props.links.length) return <p>{tr("尚未配置 AD 身份源。","No AD identity source configured. ")}
    <a href="#/identity-sources" target="_blank" rel="noreferrer">{tr("查看身份源","View identity sources")}</a></p>;
  return <ADSourceGroups {...props} sources={sources}/>;
}

export function ADSourceGroups({ api, english, sources, links, onAdd, onRemove }: {
  api: API; english: boolean; sources: string[]; links: ADLink[];
  onAdd(link: ADLink): void; onRemove(link: ADLink): void;
}) {
  const [pickedSource, setSource] = useState("");
  const source = sources.includes(pickedSource) ? pickedSource : sources.length === 1 ? sources[0] : "";
  const tr = (zh: string, en: string) => english ? en : zh;
  return <>
    <label className="ad-group-field">{tr("AD 身份源","AD source")}
      <select value={source} onChange={e => setSource(e.target.value)}>
        <option value="">{tr("请选择 AD 身份源","Choose an AD source")}</option>
        {sources.map(s => {
          const count = links.filter(link => link.source === s).length;
          return <option key={s} value={s}>{s}{count > 0 && (english ? ` (${count} linked)` : `（已关联 ${count} 个组）`)}</option>;
        })}
      </select>
    </label>
    {source && <ADGroupPicker key={source} api={api} english={english} source={source}
      links={links.filter(link => link.source === source)} onAdd={onAdd} onRemove={onRemove} />}
    {links.filter(l => !sources.includes(l.source)).map(l => <button type="button" className="link-button" key={linkKey(l)} onClick={() => onRemove(l)}>{l.source} / {l.name || l.dn} ×</button>)}
  </>;
}

function ADGroupPicker({ api, english, source, links, onAdd, onRemove }: {
  api: API; english: boolean; source: string; links: ADLink[];
  onAdd(link: ADLink): void; onRemove(link: ADLink): void;
}) {
  const tr = (zh: string, en: string) => english ? en : zh;
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<DirectoryGroup[]>([]);
  const [more, setMore] = useState(false);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState("");
  const [searchRetry, setSearchRetry] = useState(0);
  useEffect(() => {
    let active = true;
    setSearching(true); setSearchError(""); setResults([]); setMore(false);
    const timer = window.setTimeout(() => {
      api.post<{groups: DirectoryGroup[]; more: boolean}>(
        "/v1/identity-sources/" + encodeURIComponent(source) + "/search", {kind: "group", query}
      ).then(data => {
        if (active) { setResults(data.groups); setMore(data.more); }
      }).catch(e => { if (active) setSearchError(String(e.message || e)); })
        .finally(() => { if (active) setSearching(false); });
    }, 220);
    return () => { active = false; window.clearTimeout(timer); };
  }, [api, source, query, searchRetry]);

  return <>
    <div className="ad-group-heading"><strong>{tr("已关联","Linked groups")}</strong><small>{links.length}</small></div>
    <div className="ad-group-chips">{links.length === 0 ? <small>{tr("尚未关联 AD 组","No AD groups linked")}</small> :
      links.map(l => <button type="button" key={linkKey(l)} title={l.source+" · "+l.dn} aria-label={tr("移除 ","Remove ")+l.source+" · "+l.dn} onClick={() => onRemove(l)}>
        {l.name}{links.some(other => other.name===l.name && other.dn!==l.dn) && " · "+l.path} ×</button>)}</div>
    <label className="ad-group-field">{tr("搜索 AD 组","Search AD groups")}<input type="search" placeholder={tr("输入组名","Enter a group name")} value={query} onKeyDown={e => { if (e.key === "Enter") e.preventDefault(); }} onChange={e => setQuery(e.target.value)} /></label>
    <div className="ad-group-results" aria-label={tr("AD 组搜索结果","AD group search results")} aria-busy={searching}>
      {searching ? <small role="status">{tr("正在查询目录…","Searching directory…")}</small> :
        searchError ? <div role="alert">{tr("目录查询失败","Directory search failed")} · {searchError} <button type="button" className="link-button" onClick={() => setSearchRetry(r => r+1)}>{tr("重试","Retry")}</button></div> :
        results.length === 0 ? <small>{tr("没有匹配的 AD 组","No matching AD groups")}</small> :
        results.map(entry => {
          const link = {...entry,source};
          return <label key={entry.dn} title={entry.dn}><input type="checkbox" checked={links.some(l => l.dn === entry.dn)}
            onChange={e => e.target.checked ? onAdd(link) : onRemove(link)} /><span>{entry.name}</span>
            {results.some(other => other.dn!==entry.dn && other.name===entry.name) && <small>{entry.path}</small>}</label>;
        })}
    </div>
    {more && <small>{tr("仅显示前 25 条，请输入组名缩小范围。","Showing the first 25. Refine your search for more.")}</small>}
  </>;
}
