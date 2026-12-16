import { lazy, Suspense, useId } from "react";

const Select = lazy(() => import("antd/es/select"));

export type UserGroupCatalog = {
  names: string[] | null;
  loading: boolean;
  retry(): void;
};

type Props = {
  catalog: UserGroupCatalog;
  value: string[];
  onChange(groups: string[]): void;
  english: boolean;
  disabled: boolean;
};

export function UserGroupSelect({ catalog, value, onChange, english, disabled }: Props) {
  const id = useId();
  const tr = (zh: string, en: string) => english ? en : zh;
  const { names, loading, retry } = catalog;
  const missing = names ? value.filter(group => !names.includes(group)) : [];
  const pending = tr("正在读取用户组…", "Loading groups…");
  // rc-select normally toggles the highlighted option on Tab, including a
  // role the operator never chose. Tab should only move keyboard focus.
  return <div className="local-group-select" onKeyDownCapture={e => { if (e.key === "Tab") e.stopPropagation(); }}>
    <label htmlFor={id}>{tr("用户组", "User groups")}</label>
    <Suspense fallback={<small role="status">{pending}</small>}>
      <Select id={id} mode="multiple" showSearch allowClear style={{ width: "100%" }}
        getPopupContainer={trigger => trigger.parentElement!}
        loading={loading} disabled={disabled || !names || (!names.length && !value.length)}
        value={value} onChange={next => { if (Array.isArray(next)) onChange(next); }}
        options={names?.map(name => ({ value: name, label: name }))}
        placeholder={loading ? pending : tr("选择用户组，可多选", "Select one or more groups")}
        notFoundContent={tr("没有匹配的用户组", "No matching groups")} />
    </Suspense>
    {!disabled && !loading && (names === null
      ? <small role="alert">{tr("无法读取用户组。", "Could not load groups. ")}
          <button type="button" className="link-button" onClick={retry}>{tr("重试", "Retry")}</button></small>
      : !names.length && <small>{tr("尚未创建用户组。", "No groups yet. ")}
          <a href="#/user-groups" target="_blank" rel="noreferrer">{tr("管理用户组", "Manage groups")} ↗</a>{" "}
          <button type="button" className="link-button" onClick={retry}>{tr("刷新", "Refresh")}</button></small>)}
    {missing.length > 0 && <small>{tr("保留未列出的原有组", "Existing unlisted groups retained")} · {missing.join("、")}</small>}
  </div>;
}
