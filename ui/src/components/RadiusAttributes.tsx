import { useEffect, useRef, type ReactNode } from "react";

import Select, { type RefSelectProps } from "antd/es/select";

type PickerOption = { label: string; value?: string; keywords?: string; disabled?: boolean; options?: PickerOption[] };
type Translate = (text: string) => string;
type Choice = {
  name: string;
  label: string;
  vendor: string;
  help: string;
  options?: Record<string, string>;
  example?: string;
  repeatable?: boolean;
};

const catalog: Choice[] = [
  {
    name: "Termination-Action",
    label: "Action at session timeout",
    vendor: "*",
    help: "Choose what the device does when Session-Timeout expires.",
    options: { Default: "Default session handling", "RADIUS-Request": "Request RADIUS authentication again" },
  },
  {
    name: "Framed-Protocol",
    label: "Framing protocol",
    vendor: "*",
    help: "Choose the link protocol for framed access, such as PPP for dial-in or PPPoE.",
    options: { PPP: "PPP", SLIP: "SLIP" },
  },
  {
    name: "Framed-Route",
    label: "IPv4 route for the session",
    vendor: "*",
    help: "Enter a destination prefix, gateway and metric.",
    example: "192.0.2.0/24 198.51.100.1 1",
    repeatable: true,
  },
  {
    name: "Cisco-AVPair",
    label: "Cisco attribute-value pair",
    vendor: "cisco",
    help: "Enter a key and value supported by the target Cisco device.",
    example: "key=value",
    repeatable: true,
  },
  {
    name: "H3C-User-Role",
    label: "H3C device user role",
    vendor: "h3c",
    help: "Enter a role name configured on the H3C device.",
    example: "network-operator",
    repeatable: true,
  },
  {
    name: "Fortinet-Group-Name",
    label: "FortiGate remote group",
    vendor: "fortinet",
    help: "Enter the group name expected by the FortiGate remote group rule.",
    example: "Guest",
    repeatable: true,
  },
];

type Templates = Record<string, Record<string, string[] | null> | null>;
type Entry = { scope: string; name: string; values: string[] };
export type AttributeDraft = Entry & { original?: Entry };

const sameName = (left: string, right: string) => left.toLowerCase() === right.toLowerCase();
const findChoice = (name: string) => catalog.find((choice) => sameName(choice.name, name));

export function parseRadiusAttributeTemplates(value: string): Templates | null {
  try {
    const parsed: unknown = JSON.parse(value.trim() || "{}");
    if (parsed === null) return {};
    if (typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const valid = Object.values(parsed).every((group: unknown) =>
      group === null || (typeof group === "object" && !Array.isArray(group) &&
        Object.values(group).every((values: unknown) =>
          values === null || (Array.isArray(values) && values.every((item) => typeof item === "string")),
        )),
    );
    return valid ? parsed as Templates : null;
  } catch {
    return null;
  }
}

function withoutEntry(templates: Templates, { scope, name }: Entry): Templates {
  const group = { ...templates[scope] };
  delete group[name];
  const next = { ...templates, [scope]: group };
  if (!Object.keys(group).length) delete next[scope];
  return next;
}

function valueLabel(choice: Choice | undefined, value: string, t: Translate) {
  const label = choice?.options && Object.entries(choice.options).find(([key]) => key === value)?.[1];
  return label && label !== value ? `${t(label)} (${value})` : value;
}

export function isChanged(draft: AttributeDraft) {
  if (!draft.original) return draft.values.some((value) => value.trim());
  return draft.scope !== draft.original.scope ||
    draft.values.length !== draft.original.values.length ||
    draft.values.some((value, index) => value !== draft.original?.values[index]);
}

export function RadiusAttributesEditor({ value, change, draft, setDraft, translate: t, vendorNames, options, addItem, children, shortcuts }: {
  options: PickerOption[];
  addItem: (key: string) => void;
  children: ReactNode;
  shortcuts: ReactNode;
  value: string;
  change: (value: string) => void;
  draft?:AttributeDraft;
  setDraft:(draft?:AttributeDraft)=>void;
  translate: Translate;
  vendorNames: Readonly<Record<string, string>>;
}) {
  const templates = parseRadiusAttributeTemplates(value);
  const entries = Object.entries(templates ?? {}).flatMap(([scope, group]) =>
    Object.entries(group ?? {}).map(([name, values]) => ({ scope, name, values: values ?? [] })),
  );

  const picker = useRef<RefSelectProps>(null);
  const editorHeading = useRef<HTMLHeadingElement>(null);

  const scopeName = (scope: string) => {
    if (scope === "*") return t("All devices");
    return Object.prototype.hasOwnProperty.call(vendorNames, scope) ? vendorNames[scope] : scope;
  };
  const scopes = ["*", ...Object.keys(vendorNames)];

  const customScope=!!draft && !scopes.includes(draft.scope);
  const editingAttribute = Boolean(draft);
  useEffect(() => {
    if (editingAttribute) editorHeading.current?.focus();
  }, [editingAttribute]);

  const choose = (entry: Entry, existing = true) => {
    setDraft({ ...entry, values: entry.values.length ? entry.values : [""], original: existing ? entry : undefined });
  };
  const close = () => {
    requestAnimationFrame(() => picker.current?.focus());
    setDraft(undefined);
  };
  const update = (fields: Partial<Entry>) => {
    if (!draft) return;
    const next = { ...draft, ...fields };
    setDraft(next);
  };
  const choice = draft && findChoice(draft.name);
  const duplicate = draft && entries.some((entry) =>
    entry.scope === draft.scope.trim() && sameName(entry.name, draft.name) &&
    !(entry.scope === draft.original?.scope && entry.name === draft.original.name),
  );
  const isValid = draft && draft.scope.trim() && !duplicate && draft.values.length > 0 &&
    draft.values.every((item) => item.trim() || draft.original?.values.includes(item));
  const apply = () => {
    if (!templates || !draft || !isValid) return;
    const scope = draft.scope.trim();
    const next = draft.original && draft.original.scope !== scope ? withoutEntry(templates, draft.original) : templates;
    change(JSON.stringify({ ...next, [scope]: { ...next[scope], [draft.name]: draft.values } }, null, 2));
    close();
  };
  const editing = Boolean(draft?.original);

  return (
    <section className="radius-attribute-editor" aria-label={t("Device reply settings")}>
      <div className="radius-attribute-heading">
        <h3>{t("Device reply settings")}</h3>
        <Select<string | null, PickerOption> getPopupContainer={trigger=>trigger.closest("dialog") ?? trigger.parentElement!} ref={picker} className="radius-reply-picker" aria-label={t("Add reply item")}
          placeholder={t("Add reply item")} showSearch value={null} disabled={editingAttribute}
          virtual={false} notFoundContent={t("No matching attributes")}
          options={[...options, ...[true, false].map((standard) => ({
            label: t(standard ? "Standard RADIUS attributes" : "Vendor-specific attributes"),
            options: catalog.filter((item) => (item.vendor === "*") === standard).map((item) => ({
              value: item.name, label: t(item.label), keywords: [item.name, t(item.help), scopeName(item.vendor)].join(" "), disabled: !templates,
            })),
          }))]}
          filterOption={(query, option) => {
            if (!option || "options" in option) return false;
            const text = `${option.label} ${option.keywords ?? ""}`.toLowerCase();
            return query.toLowerCase().trim().split(/\s+/).every((word) => text.includes(word));
          }}
          onChange={(key) => {
            if (!key) return;
            const selected = findChoice(key);
            if (selected) choose({ scope: selected.vendor, name: selected.name, values: [] }, false);
            else addItem(key);
          }} />
      </div>
      {children}
      {!entries.length && !draft && shortcuts}
      {templates && entries.length > 0 && (
        <ul className="radius-attribute-list">
          {entries.map((entry) => {
            const attribute = findChoice(entry.name);
            return (
              <li key={JSON.stringify([entry.scope, entry.name])}>
                <div className="radius-attribute-name">
                  <strong>{attribute ? t(attribute.label) : entry.name}</strong>
                  {attribute && <code>{entry.name}</code>}
                </div>
                <small className="radius-attribute-scope">{scopeName(entry.scope)}</small>
                <div className="radius-attribute-values">
                  {entry.values.map((item, index) => <span key={index}>{valueLabel(attribute, item, t) || "—"}</span>)}
                  {!entry.values.length && <span>—</span>}
                </div>
                <div className="radius-attribute-row-actions">
                  <button type="button" className="link-button" aria-label={`${t("Edit attribute")} ${entry.name} · ${scopeName(entry.scope)}`}
                    disabled={editingAttribute} onClick={() => choose(entry)}>
                    {t("Edit")}
                  </button>
                  <button type="button" className="link-button remove" aria-label={`${t("Remove attribute")} ${entry.name} · ${scopeName(entry.scope)}`}
                    disabled={editingAttribute} onClick={() => change(JSON.stringify(withoutEntry(templates, entry), null, 2))}>
                    {t("Remove")}
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {draft && (
        <div className="radius-attribute-workspace">
          <div className="radius-attribute-detail">
            <h4 ref={editorHeading} tabIndex={-1}>{choice ? t(choice.label) : draft.name}</h4>
            {choice && <code className="radius-attribute-wire">{draft.name}</code>}
            {choice && <p className="radius-attribute-help">{t(choice.help)}</p>}
            <label>
              <span>{t("Send to")}</span>
              <select value={customScope ? "" : draft.scope} onChange={(event) => {
                update({ scope: event.target.value });
              }}>
                {scopes.map((scope) => <option key={scope} value={scope}>{scopeName(scope)}</option>)}
                <option value="">{t("Custom vendor key")}</option>
              </select>
            </label>
            {customScope && (
              <label>
                <span>{t("Custom vendor key")}</span>
                <input value={draft.scope} spellCheck={false} onChange={(event) => update({ scope: event.target.value })} />
                <small>{t("Use the exact vendor key from the device record.")}</small>
              </label>
            )}
            {draft.values.map((item, index) => {
              const editValue = (value: string) => update({ values: draft.values.map((old, i) => i === index ? value : old) });
              return (
                <div className="radius-attribute-value-field" key={index}>
                  <label>
                    <span>{t("Attribute value")}{draft.values.length > 1 ? ` ${index + 1}` : ""}</span>
                    {choice?.options ? (
                      <select aria-label={t("Attribute value") + (draft.values.length > 1 ? ` ${index + 1}` : "")} value={item} onChange={(event) => editValue(event.target.value)}>
                        <option value="">{t("Choose a value")}</option>
                        {!Object.keys(choice.options).includes(item) && item && <option value={item}>{item}</option>}
                        {Object.keys(choice.options).map((key) => <option key={key} value={key}>{valueLabel(choice, key, t)}</option>)}
                      </select>
                    ) : item.includes("\n") ? (
                      <textarea rows={2} value={item} onChange={(event) => editValue(event.target.value)} spellCheck={false} />
                    ) : (
                      <input value={item} onChange={(event) => editValue(event.target.value)} placeholder={choice?.example} spellCheck={false} />
                    )}
                  </label>
                  {draft.values.length > 1 && (
                    <button type="button" className="link-button remove" aria-label={`${t("Remove value")} ${index + 1}`}
                      onClick={() => update({ values: draft.values.filter((_, i) => i !== index) })}>
                      {t("Remove")}
                    </button>
                  )}
                </div>
              );
            })}
            {(!choice || choice.repeatable) && (
              <button type="button" className="link-button radius-attribute-add-value" onClick={() => update({ values: [...draft.values, ""] })}>
                {t("Add another value")}
              </button>
            )}
            {duplicate && <p className="radius-attribute-error" role="alert">{t("This attribute already exists for the selected scope. Edit the existing entry instead.")}</p>}
            <div className="radius-attribute-actions">
              <button type="button" className="button secondary compact" onClick={close}>{t("Cancel attribute edit")}</button>
              <button type="button" className="button primary compact" disabled={!isValid} onClick={apply}>
                {t(editing ? "Apply attribute change" : "Add to profile")}
              </button>
            </div>
          </div>
        </div>
      )}
      {!templates && <p className="radius-attribute-error">{t("Fix the advanced attribute JSON to use the picker.")}</p>}
      {!draft && (
        <details>
          <summary>{t("Advanced attributes (JSON)")}</summary>
          <label>
            <span>{t("Vendor attributes (JSON)")}</span>
            <textarea rows={6} spellCheck={false} value={value} placeholder={'{"cisco":{"Cisco-AVPair":["key=value"]}}'}
              onChange={(event) => change(event.target.value)} />
            <small>{t("Match a device vendor or use * as the default. Each attribute takes an array of values.")}</small>
          </label>
        </details>
      )}
    </section>
  );
}
