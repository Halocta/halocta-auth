import { useId, useState } from "react";

export type GroupNode = { name: string; parent?: string };

type Props = {
  groups: GroupNode[];
  name: string;
  value: string;
  originalParent?: string;
  english: boolean;
  onChange(value: string): void;
};

function eligibleParents(groups: GroupNode[], name: string) {
  const parents = new Map(groups.map(group => [group.name, group.parent || ""]));
  // Reuse completed branches. A usable parent must lead to the root without
  // crossing the edited group, an orphaned link, or a pre-existing cycle.
  const valid = new Map([["", true]]);
  if (name) valid.set(name, false);
  return groups.map(group => group.name).filter(start => {
    const path = new Set<string>();
    let node = start;
    while (!valid.has(node) && parents.has(node) && !path.has(node)) {
      path.add(node);
      node = parents.get(node)!;
    }
    const allowed = valid.get(node) === true;
    for (const entry of path) valid.set(entry, allowed);
    return allowed;
  });
}

export function GroupParentPicker({ groups, name, value, onChange, english, originalParent }: Props) {
  const id = useId();
  const [filter, setFilter] = useState("");
  const options = eligibleParents(groups, name);
  const unavailable = !!value && !options.includes(value);
  const invalid = unavailable && value !== originalParent;
  const query = filter.trim().toLowerCase();
  const prompt = english ? "Choose an available parent group." : "请选择可用的父组。";
  const savedHint = english
    ? "The saved parent is unavailable or forms a cycle. Choose a group to repair this link."
    : "原父组已缺失或存在循环，可重新选择父组来修复。";

  return <div className="group-parent-field">
    <label htmlFor={id}>{english ? "Parent group" : "父组"}</label>
    {groups.length > 8 && <input type="search" aria-label={english ? "Filter parent groups" : "筛选父组"}
      placeholder={english ? "Filter groups…" : "筛选组名…"} value={filter}
      onChange={event => setFilter(event.target.value)} />}
    <select id={id} name="parent" value={value} aria-invalid={invalid || undefined}
      aria-describedby={unavailable ? id + "-hint" : undefined}
      ref={element => element?.setCustomValidity(invalid ? prompt : "")}
      onInvalid={event => { const section = event.currentTarget.closest("details"); if (section) section.open = true; }}
      onChange={event => onChange(event.target.value)}>
      <option value="">{english ? "Top level (no parent)" : "顶级组（无父组）"}</option>
      {unavailable && <option value={value} disabled>{value}</option>}
      {options.filter(option => option === value || option.toLowerCase().includes(query)).map(option =>
        <option key={option} value={option}>{option}</option>)}
    </select>
    {unavailable && <small id={id + "-hint"}>{invalid ? prompt : savedHint}</small>}
  </div>;
}
