import { useEffect, useMemo, useState } from "react";
import type { PortalAPI } from "./PortalApplications";
import type { useFieldValidation } from "./FormValidation";
import { byteLength, isEmailAddress } from "../validation";
import "./portal-approvers.css";

type User = {
  username: string;
  full_name?: string;
  login_name?: string;
  email?: string;
  groups?: string[] | null;
  disabled?: boolean;
  expires_at?: string;
};
export type DirectorySponsor = { source: string; principal: string };
type Person = string | DirectorySponsor;
type Imported = User & DirectorySponsor;
function personKey(person: Person) {
  return typeof person === "string" ? JSON.stringify(["local", person]) : JSON.stringify([person.source, person.principal]);
}
// Match PortalSettings.Validate for stale or malformed directory records.
function validDirectorySponsor({source, principal}: DirectorySponsor) {
  if (!source || source === "local" || source !== source.trim() || byteLength(source) > 512 || /\p{Cc}/u.test(source)) return false;
  if (!principal?.startsWith("S-1-") || principal.length > 184) return false;
  const parts = principal.slice(4).split("-");
  return parts.length >= 2 && parts.length <= 16 && parts.every((n,i) =>
    /^(0|[1-9][0-9]*)$/.test(n) && Number(n) < 2 ** (i === 0 ? 48 : 32)
  );
}
type DirectoryGroup = { name: string; ad_groups?: unknown[] | null };
type DirectorySource = { name: string; type: string; default_groups?: string[] | null };
type Directory = {
  users: User[] | null;
  imported: Imported[] | null;
  groups: DirectoryGroup[] | null;
  defaultGroups: Map<string, string[]> | null;
};
export const maxApprovers = 100;

export function useApproverDirectory(request: PortalAPI, active: boolean, guestGroups: string[]) {
  const excluded = new Set(["guest", ...guestGroups.map(g => g.trim().toLowerCase()).filter(Boolean)]);
  const isGuestGroup = (name: string) => excluded.has(name.trim().toLowerCase());
  const [directory, setDirectory] = useState<Directory>();
  const [attempt, retry] = useState(0);
  useEffect(() => {
    if (!active) return;
    let current = true;
    setDirectory(undefined);
    // Match UserDirectory. An imported AD identity need not be enrolled in MFA.
    Promise.allSettled([
      request.get<{ users: User[] }>("/v1/users"),
      request.get<{ groups: DirectoryGroup[] | null }>("/v1/groups/user"),
      request.get<Imported[]>("/v1/mfa/accounts"),
      request.get<{identity_sources: DirectorySource[]}>("/v1/identity-sources"),
    ]).then(([accounts, groups, identities, sources]) => {
      if (!current) return;
      const catalog = sources.status === "fulfilled" ? sources.value?.identity_sources : null;
      setDirectory({
        users: accounts.status === "fulfilled" ? accounts.value.users ?? [] : null,
        imported: identities.status === "fulfilled" && Array.isArray(identities.value)
          ? identities.value.filter(a => a.source && a.source !== "local") : null,
        groups: groups.status === "fulfilled" ? groups.value.groups ?? [] : null,
        // Only defaults apply to all imported employees. AD mappings are evaluated at sign-in.
        defaultGroups: Array.isArray(catalog)
          ? new Map(catalog.filter(s => s.type === "ad").map(s => [s.name, s.default_groups ?? []])) : null,
      });
    });
    return () => { current = false; };
  }, [request, active, attempt]);

  const users = useMemo(() => {
    const people = new Map<string, User & {person: Person}>();
    for (const u of directory?.users ?? []) people.set(personKey(u.username), {...u, person: u.username});
    for (const u of directory?.imported ?? []) {
      // The directory response also includes login aliases and MFA metadata.
      // Persist only the stable source and SID when making a selection.
      const person = { source: u.source, principal: u.principal };
      people.set(personKey(person), {...u, person});
    }
    return people;
  }, [directory]);
  const groups = useMemo(() => {
    const names = new Set(directory?.groups?.map(g => g.name) ?? []);
    // User records can also reference groups without a separate group record.
    for (const u of users.values()) for (const group of u.groups ?? []) names.add(group);
    return [...names].sort((a,b) => a.localeCompare(b));
  }, [directory, users]);
  function issue(person: Person): "" | "missing" | "disabled" | "expired" | "guest" | "identity" {
    if (typeof person !== "string" && !validDirectorySponsor(person)) return "identity";
    if (!(typeof person === "string" ? directory?.users : directory?.imported)) return "";
    const u = users.get(personKey(person));
    if (!u) return "missing";
    if (u.disabled) return "disabled";
    if (u.expires_at && Date.parse(u.expires_at) <= Date.now()) return "expired";
    if (typeof person !== "string" && (!u.login_name || !u.username)) return "identity";
    if (u.groups?.some(isGuestGroup)) return "guest";
    if (typeof person !== "string" && directory?.defaultGroups?.get(person.source)?.some(isGuestGroup)) return "guest";
    return "";
  }
  return {
    users, groups, issue, isGuestGroup,
    canNotify(person: Person) {
      const address = users.get(personKey(person))?.email?.trim();
      return !!address && !issue(person) && isEmailAddress(address);
    },
    localGroups: (directory?.groups ?? []).map(g => g.name).sort((a,b) => a.localeCompare(b)),
    mappedGroups: new Set(directory?.groups?.filter(g => g.ad_groups?.length).map(g => g.name)),
    loading: !directory,
    userError: directory?.users === null,
    directoryError: directory?.imported === null,
    sourceError: directory?.defaultGroups === null && !!directory.imported?.length,
    groupError: directory?.groups === null,
    refresh: () => retry(i => i + 1),
  };
}

type Props = {
  english: boolean;
  notify?: boolean;
  directory: ReturnType<typeof useApproverDirectory>;
  validation: ReturnType<typeof useFieldValidation>;
  group: string;
  selected: string[];
  selectedDirectory: DirectorySponsor[];
  onGroup: (name: string) => void;
  onSelect: (names: string[]) => void;
  onDirectory: (refs: DirectorySponsor[]) => void;
};

export function PortalApprovers({ english, notify, directory, validation, group, selected, selectedDirectory, onGroup, onSelect, onDirectory }: Props) {
  const t = (zh: string, en: string) => english ? en : zh;
  const { users, groups, issue, loading, userError, directoryError, sourceError, groupError } = directory;
  const chosen = [...selected, ...selectedDirectory];
  const chosenKeys = new Set(chosen.map(personKey));
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("");
  const [limit, setLimit] = useState(8);
  const query = search.trim().toLowerCase();
  const sources = useMemo(() => new Set([...users.values()].map(u =>
    typeof u.person === "string" ? "local" : u.person.source
  )), [users]);
  const source = sources.has(filter) ? filter : "";
  const matches = useMemo(() => [...users.values()].filter(u => {
    const origin = typeof u.person === "string" ? "local" : u.person.source;
    if (source && source !== origin) return false;
    return !query || [u.username, u.full_name, u.login_name, u.email, ...(u.groups ?? []),
      origin, origin + "\\" + u.username,
      ...(typeof u.person === "string" ? ["本地"] : ["AD", u.person.principal]),
    ].some(v => v?.toLowerCase().includes(query));
  }), [users, query, source]);
  const status = {
    "": "",
    disabled: t("已禁用", "Disabled"),
    expired: t("已到期", "Expired"),
    missing: t("账号不存在", "Missing account"),
    guest: t("属于访客组", "Guest group member"),
    identity: t("缺少有效 AD 标识", "Missing AD identity"),
  };
  function remove(person: Person) {
    if (typeof person === "string") onSelect(selected.filter(n => n !== person));
    else onDirectory(selectedDirectory.filter(p => personKey(p) !== personKey(person)));
  }
  function toggle(person: Person, checked: boolean) {
    if (!checked) return remove(person);
    if (chosen.length >= maxApprovers || issue(person) || chosenKeys.has(personKey(person))) return;
    if (typeof person === "string") onSelect([...selected, person]);
    else onDirectory([...selectedDirectory, person]);
  }
  const groupMissing = group && !groups.includes(group);
  return (
    <section className="portal-approvers" aria-label={t("员工审批权限", "Employee approval permissions")}>
      <div className="approver-heading">
        <label htmlFor="portal-approval-group">{t("员工审批组", "Employee approver group")}</label>
        <button type="button" className="link-button" onClick={directory.refresh} disabled={loading}>
          {t("刷新账号与组", "Refresh accounts and groups")}
        </button>
      </div>
      {(userError || directoryError || sourceError || groupError) && <p role="alert">
        {userError && t("无法读取本地站点账号。", "Could not load local accounts. ")}
        {directoryError && t("无法读取已导入的 AD 账号。", "Could not load imported AD accounts. ")}
        {sourceError && t("无法核对 AD 身份源的默认组。", "Could not verify default groups for AD sources. ")}
        {groupError && t("无法读取用户组。", "Could not load groups. ")}
        {t("已保留当前选择，请刷新重试。", "Your selection has been kept. Refresh to retry.")}
      </p>}
      <div>
        <select {...validation.field("sponsor_group", "approver-rule")} id="portal-approval-group" value={group} onChange={e => onGroup(e.target.value)}>
          <option value="">{t("不指定组", "No group selected")}</option>
          {groupMissing && <option value={group} disabled={directory.isGuestGroup(group)}>{group}</option>}
          {groups.map(name => <option key={name} value={name} disabled={directory.isGuestGroup(name)}>{name}{directory.isGuestGroup(name) && t("（访客组）", " (guest group)")}</option>)}
        </select>
      </div>
      <p id="approver-rule">{t(
        "审批组成员和指定员工可审批。属于 Guest 或任一门户访客授权组的账号不能审批，即使同时属于员工组。",
        "Group members and selected employees can approve. Membership in Guest or any portal’s guest group always blocks approval.",
      )}</p>
      {validation.error("sponsor_group")}
      {groupMissing && !loading && !groupError && <small role="status">
        {t("未在当前用户组中找到此组。已保留原设置，请核对成员。", "Group not listed. The existing setting is retained. Verify membership.")}
      </small>}
      {!loading && !groupError && !groups.length && <small>
        {t("尚无可选的组。可直接指定个人，或另开页面", "No groups available. Choose individuals or ")}
        <a href="#/user-groups" target="_blank" rel="noreferrer">{t("管理用户组", "manage groups")} ↗</a>
      </small>}
      <details className="approver-individuals" open={!group || !!chosen.length || notify}>
        <summary>{t("指定个人", "Individual approvers")} · {t("已选 ", "Selected ")}{chosen.length} / {maxApprovers}</summary>
      {chosen.length > 0 && <ul className="approver-selected" aria-label={t("已选审批人", "Selected approvers")}>
        {chosen.map(person => {
          const key = personKey(person);
          const reason = issue(person);
          const local = typeof person === "string";
          const name = local ? person : person.source + " · " + (users.get(key)?.username || person.principal);
          return <li key={key} data-invalid={reason || undefined}>
            <span>{local ? t("本地", "Local") : "AD"} · {name}{reason && " · " + status[reason]}
              {notify && !reason && " · " + (directory.canNotify(person) ? t("邮件通知", "Email") : t("仅系统待办", "Inbox only"))}</span>
            <button type="button" aria-label={t("移除审批人 ", "Remove approver ") + name} onClick={() => remove(person)}>×</button>
          </li>;
        })}
      </ul>}
      {chosen.length > 0 && <small id="approver-signin">
        {t("员工审批登录时可用", "Approvers can sign in with")}{" "}
        <code>{t("身份源名\\用户名", "source\\username")}</code>{" "}
        {t("区分同名账号。请在站点认证顺序中启用对应身份源。", "to distinguish duplicate names. Enable the identity source in the site's authentication sequence.")}
      </small>}
      <div className="approver-filters">
        {sources.size > 1 && <select aria-label={t("按身份源筛选审批人", "Filter approvers by source")}
          value={source} onChange={e => { setFilter(e.target.value); setLimit(8); }}>
          <option value="">{t("全部身份源", "All sources")}</option>
          {[...sources].map(name => <option key={name} value={name}>
            {name === "local" ? t("本地", "Local") : "AD · " + name}
          </option>)}
        </select>}
        <input type="search" aria-label={t("指定个人", "Individual approvers")} id="approver-search" {...validation.field("sponsor_users", chosen.length ? "approver-rule approver-signin" : "approver-rule")}
          placeholder={t("搜索账号、姓名、登录名、身份源或组", "Search accounts, names, sign-ins, sources or groups")}
          value={search} autoComplete="off" spellCheck={false}
          onKeyDown={e => { if (e.key === "Enter") e.preventDefault(); }}
          onChange={e => { setSearch(e.target.value); setLimit(8); }} />
      </div>
      {validation.error("sponsor_users")}
      {chosen.length >= maxApprovers && <small role="status">
        {t("最多指定 100 人，请移除一人后再添加。", "Remove someone before adding another. The limit is 100.")}
      </small>}
      {loading && <small role="status">{t("正在读取账号和用户组…", "Loading accounts and groups…")}</small>}
      {!loading && (matches.length ?
        <div className="approver-options">
          {matches.slice(0,limit).map(u => {
            const key = personKey(u.person);
            const local = typeof u.person === "string";
            const checked = chosenKeys.has(key);
            const reason = issue(u.person);
            const secondary = local ? (u.full_name ? u.username : "") : u.login_name !== u.username ? u.login_name : "";
            return <label key={key}>
              <input type="checkbox" checked={checked}
                disabled={!checked && (!!reason || chosen.length >= maxApprovers)}
                onChange={e => toggle(u.person, e.target.checked)} />
              <span>{u.full_name || u.username}{secondary && <small>{secondary}</small>}
                {notify && !reason && <small>{directory.canNotify(u.person) ? u.email : t("仅系统待办", "Inbox only")}</small>}</span>
              <small>{typeof u.person === "string" ? t("本地", "Local") : "AD · " + u.person.source}
                {reason ? " · " + status[reason] : u.groups?.length ? " · " + u.groups.join(" · ") : ""}</small>
            </label>;
          })}
          {matches.length > limit && <button type="button" className="link-button" onClick={() => setLimit(n => n+20)}>
            {t("显示更多账号", "Show more accounts")} ({limit}/{matches.length})
          </button>}
        </div> :
        <small role="status">{query ? t("未找到匹配账号。", "No matching accounts.") : t("暂无可选账号。", "No accounts available.")}{" "}
          {t("请在用户目录添加本地账号或导入 AD 用户，再刷新。", "Create a local account or import an AD user in the directory, then refresh.")}{" "}
          <a href="#/users" target="_blank" rel="noreferrer">{t("打开用户目录", "Open user directory")} ↗</a>
        </small>
      )}
      </details>
    </section>
  );
}
