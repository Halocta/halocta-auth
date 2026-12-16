import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { DraftNotice,useFormDraft } from "./FormDraft";
import { useModalDialog } from "./useModalDialog";
import { byteLength, integerInRange, ipv4Value } from "../validation";
import { useFieldValidation } from "./FormValidation";
import type { RadiusProfile } from "../api";
import { describeSeconds, validSeconds } from "../radiusSession";
import { parseRadiusAttributeTemplates, RadiusAttributesEditor, type AttributeDraft, isChanged } from "./RadiusAttributes";

type Translate = (label: string) => string;
type ACLFormat = NonNullable<RadiusProfile["acl"]>["format"];
type ACLChoice = "none" | "named" | ACLFormat;

const aclChoices: Record<ACLFormat, string> = {
  "nas-filter-rule": "Standard ACL rules (RFC 4849)",
  "cisco-ingress": "Cisco inbound rules",
  "cisco-egress": "Cisco outbound rules",
};

const inlineACL = (choice: ACLChoice): choice is ACLFormat => choice !== "none" && choice !== "named";

const serviceTypes: Readonly<Record<string, string>> = {
  "Framed-User": "Framed network access",
  "Login-User": "Login to the device",
  "Administrative-User": "Device administration",
  "Authenticate-Only": "Authentication only",
};

function profileDraft(profile?: RadiusProfile) {
  return {
    name: profile?.name ?? "",
    description: profile?.description ?? "",
    vlan: profile?.vlan ?? "",
    acl: (profile?.acl?.format ?? (profile?.filter_id ? "named" : "none")) as ACLChoice,
    namedACL: profile?.filter_id ?? "",
    rules: profile?.acl?.rules.join("\n") ?? "",
    addressing: profile?.framed_ip_address ? "static" : profile?.framed_pool ? "pool" : "default",
    framedIP: profile?.framed_ip_address ?? "",
    accountingGroup: profile?.accounting_group ?? "",
    framedPool: profile?.framed_pool ?? "",
    serviceType: profile?.service_type ?? "",
    sessionTimeout: profile?.session_timeout ?? "",
    idleTimeout: profile?.idle_timeout ? String(profile.idle_timeout) : "",
    interval: profile?.acct_interim_interval ? String(profile.acct_interim_interval) : "",
    extra: JSON.stringify(profile?.vendor_attributes ?? {}, null, 2),
  };
}

type Draft = ReturnType<typeof profileDraft>;
const aclRules = (rules: string) => rules.split(/\r?\n/).map((rule) => rule.trim()).filter(Boolean);

function aclIssue(format: ACLFormat, rules: string[], tr: (zh: string, en: string) => string) {
  if (!rules.length) return tr("请至少填写一条 ACL 规则。", "Enter at least one ACL rule.");
  let wireBytes = 0;
  for (const [index, rule] of rules.entries()) {
    const fields = rule.split(/\s+/);
    const line = tr(`第 ${index+1} 条规则 · `, `Rule ${index+1} · `);
    if (fields.length < 2 || !["permit", "deny"].includes(fields[0]) || /[^\t -~]/.test(rule))
      return line + tr("以 permit 或 deny 开头，使用可打印的 ASCII 字符。", "Start with permit or deny and use printable ASCII.");
    if (format === "nas-filter-rule") {
      const protocol = fields[2];
      if (fields.length < 7 || !["in", "out"].includes(fields[1]) || fields[3] !== "from" || !fields.slice(5, -1).includes("to") ||
          (protocol !== "ip" && (!/^\d+$/.test(protocol) || !integerInRange(Number(protocol), 0, 255))))
        return line + tr("请输入完整的 IPFilterRule，例如 deny in ip from any to any。", "Enter a complete IPFilterRule, such as deny in ip from any to any.");
      if (rule.length > 253) return line + tr("此格式每条规则最多 253 字节。", "This format allows up to 253 bytes per rule.");
      wireBytes += rule.length + 1;
    } else {
      const prefix = format === "cisco-ingress" ? "ip:inacl#" : "ip:outacl#";
      const size = prefix.length + String(index+1).length + 1 + rule.length;
      if (size > 247) return line + tr("Cisco-AVPair 负载最多 247 字节。", "The Cisco-AVPair payload can contain at most 247 bytes.");
      wireBytes += size + 8;
    }
  }
  if (format === "nas-filter-rule") {
    wireBytes--;
    if (wireBytes % 253 === 0) return tr("请调整 ACL 规则长度，使总负载不等于 253 字节的整数倍。", "Adjust the rule lengths so the payload is not a multiple of 253 bytes.");
    wireBytes += 2 * Math.ceil(wireBytes / 253);
  }
  return wireBytes > 3072 ? tr("ACL 超出 RADIUS 应答包容量。", "The ACL exceeds the RADIUS reply budget.") : "";
}

const replyItems = {
  vlan: { label: "Assign a VLAN", group: "Network access", keywords: "Tunnel-Type Tunnel-Medium-Type Tunnel-Private-Group-ID" },
  acl: { label: "Network access rules (ACL)", group: "Network access", keywords: "Filter-Id NAS-Filter-Rule Cisco-AVPair" },
  addressing: { label: "Assign an IPv4 address", group: "Network access", keywords: "Framed-IP-Address Framed-Pool" },
  serviceType: { label: "Service type", group: "Network access", keywords: "Service-Type" },
  accountingGroup: { label: "Accounting group (Class)", group: "Session and accounting", keywords: "RSSO Class 计费组" },
  sessionTimeout: { label: "Limit session duration", group: "Session and accounting", keywords: "Session-Timeout" },
  idleTimeout: { label: "Disconnect idle sessions", group: "Session and accounting", keywords: "Idle-Timeout" },
  interval: { label: "Send accounting updates", group: "Session and accounting", keywords: "Acct-Interim-Interval" },
} as const;
type Item = keyof typeof replyItems;
const itemKeys = Object.keys(replyItems) as Item[];
function selectedItems(draft: Draft) {
  return itemKeys.filter((key) => {
    if (key === "acl") return draft.acl !== "none";
    if (key === "addressing") return draft.addressing !== "default";
    return Boolean(draft[key]);
  });
}

type Reply = { label: string; value: string; attributes: string; rules?: string[] };

function standardReplies(draft: Draft, t: Translate) {
  const items: Reply[] = [];
  const include = (label: string, value: string, attributes: string) => {
    if (value.trim()) items.push({ label: t(label), value, attributes });
  };
  const seconds = (value: string) => value.trim() ? t("{n} seconds").replace("{n}", value) : "";
  const rules = aclRules(draft.rules);
  include("Access VLAN", draft.vlan, "Tunnel-Type · Tunnel-Medium-Type · Tunnel-Private-Group-ID");
  if (draft.acl === "named") include("ACL", draft.namedACL.trim(), "Filter-Id");
  if (inlineACL(draft.acl) && rules.length)
    items.push({ label: "ACL", value: t(aclChoices[draft.acl]), attributes: draft.acl === "nas-filter-rule" ? "NAS-Filter-Rule" : "Cisco-AVPair", rules });
  if (draft.addressing === "static") include("Framed IPv4 address", draft.framedIP, "Framed-IP-Address");
  if (draft.addressing === "pool") include("Framed address pool", draft.framedPool, "Framed-Pool");
  include("Service type", Object.prototype.hasOwnProperty.call(serviceTypes, draft.serviceType) ? t(serviceTypes[draft.serviceType]) : draft.serviceType, "Service-Type");
  include("Accounting group (Class)", draft.accountingGroup, "Class");
  include("Session timeout", seconds(draft.sessionTimeout), "Session-Timeout");
  if (Number(draft.idleTimeout)) include("Idle timeout", seconds(draft.idleTimeout), "Idle-Timeout");
  if (Number(draft.interval)) include("Accounting interval", seconds(draft.interval), "Acct-Interim-Interval");
  return items;
}

function attributeReplies(extra: string) {
  return Object.entries(parseRadiusAttributeTemplates(extra) ?? {}).flatMap(([scope, group]) =>
    Object.entries(group ?? {}).flatMap(([name, values]) => values?.length ? [{ name, scope, values }] : []),
  );
}

function ReplyPreview({ draft, extra, t }: { draft: Draft; extra: ReturnType<typeof attributeReplies>; t: Translate }) {
  const replies = standardReplies(draft, t);
  return (
    <>
      <h3>{t("Reply attributes")}</h3>
      {replies.length || extra.length ? (
        <>
          <dl>
            {replies.map(({ label, value, attributes, rules }) => (
              <div key={label}>
                <dt>{label}<code>{attributes}</code></dt>
                <dd>{value}{rules && <ol>{rules.map((rule, index) => <li key={index}><code>{rule}</code></li>)}</ol>}</dd>
              </div>
            ))}
            {extra.map(({ name, scope, values }) => (
              <div key={JSON.stringify([name, scope])}>
                <dt>{name}<small>{scope === "*" ? t("All devices") : scope}</small></dt>
                <dd>{values.map((item, index) => <code key={index}>{item}</code>)}</dd>
              </div>
            ))}
          </dl>
          <p>{t("These RADIUS attributes are returned when an access rule grants these permissions.")}</p>
          {extra.length > 0 && <p>{t("Additional attributes follow the configured device vendor scope.")}</p>}
        </>
      ) : <p>{t("No reply attributes configured")}</p>}
    </>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return <label><span>{label}</span>{children}{hint && <small>{hint}</small>}</label>;
}

type EditorProps = {
  editName: string | null;
  close: () => void;
  saved: () => void;
  translate: Translate;
  vendorNames: Readonly<Record<string, string>>;
  load: (name: string) => Promise<RadiusProfile | undefined>;
  persist: (name: string | null, payload: object) => Promise<unknown>;
};

export default function RadiusProfileEditor({ editName, close, saved, translate: t, vendorNames, load, persist }: EditorProps) {
  const id = useId();
  const [draft, setDraft] = useState(profileDraft);
  const [loaded, setLoaded] = useState(!editName);
  const [showReply, setShowReply] = useState(false);
  const [otherService, setOtherService] = useState(false);
  const [attribute,setAttribute]=useState<AttributeDraft>();
  const pending=!!attribute && (!attribute.original || isChanged(attribute));
  const dialog=useModalDialog();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const nameInput = useRef<HTMLInputElement>(null);
  const errorNotice = useRef<HTMLParagraphElement>(null);
  const [items, setItems] = useState<Item[]>([]);
  const form=useFormDraft("radius-profile",editName,{draft,items,otherService,attribute:pending?attribute:undefined},loaded,v=>{
    setDraft(v.draft);setItems(v.items);setOtherService(v.otherService);setAttribute(v.attribute);
  });
  const requestClose=()=>{if(!busy)form.requestClose(close);};
  const itemList = useRef<HTMLDivElement>(null);
  const replyNotice = useRef<HTMLElement>(null);
  const tr = (zh: string, en: string) => document.documentElement.lang === "en" ? en : zh;
  const validation = useFieldValidation(() => {
    const requiredValue = (item: Item) => t("Enter a value for {item}, or remove it.").replace("{item}", t(replyItems[item].label));
    const timeout = (item: "sessionTimeout" | "idleTimeout" | "interval") => items.includes(item) &&
      (!draft[item].trim() ? requiredValue(item)
        : !validSeconds(draft[item]) &&
          t("Use a whole number of seconds from 0 to 4294967295."));
    const group = draft.accountingGroup.trim(), pool = draft.framedPool.trim();
    return {
      name: !draft.name.trim() && t("Enter a name for these permissions."),
      ...Object.fromEntries(items.filter(item => ["vlan", "serviceType", "accountingGroup"].includes(item)).map(item => [
        item, !String(draft[item as "vlan" | "serviceType" | "accountingGroup"]).trim() && requiredValue(item),
      ])),
      namedACL: draft.acl === "named" && !draft.namedACL.trim() && t("Enter the ACL name."),
      rules: inlineACL(draft.acl) && aclIssue(draft.acl, aclRules(draft.rules), tr),
      framedIP: draft.addressing === "static" && ipv4Value(draft.framedIP.trim()) === undefined &&
        tr("请输入有效的 IPv4 地址。", "Enter a valid IPv4 address."),
      framedPool: draft.addressing === "pool" && (!pool || byteLength(pool) > 253 || /[\u0000-\u001f]/.test(pool)) &&
        tr("请输入有效的地址池名，最多 253 字节。", "Enter a valid address pool name of up to 253 bytes."),
      ...(group && (byteLength(group) > 253 || /[\u0000-\u001f\u007f]/.test(group)) ? {
        accountingGroup: tr("Class 组名最多 253 字节，且不能包含控制字符。", "Use up to 253 bytes without control characters for the Class group."),
      } : {}),
      sessionTimeout: timeout("sessionTimeout"), idleTimeout: timeout("idleTimeout"), interval: timeout("interval"),
    };
  });

  useEffect(() => {
    if (!editName) return;
    let current = true;
    load(editName).then((profile) => {
      if (!current) return;
      if (!profile) setError(t("Object could not be loaded"));
      else {
        const initial = profileDraft(profile);
        setDraft(initial);
        setItems(selectedItems(initial));
        const service = profile.service_type;
        setOtherService(Boolean(service && !Object.keys(serviceTypes).includes(service)));
        setLoaded(true);
      }
    }).catch((err) => { if (current) setError(String(err?.message ?? err)); });
    return () => { current = false; };
  }, [editName, load, t]);

  useEffect(() => { if (loaded && !editName) nameInput.current?.focus(); }, [loaded, editName]);
  useEffect(() => { if (error) errorNotice.current?.focus(); }, [error]);
  useEffect(() => { if (showReply) replyNotice.current?.focus(); }, [showReply]);

  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => {
    setDraft((old) => ({ ...old, [key]: value }));
    setError("");
  };
  const addItem = (key: string) => {
    if (!itemKeys.includes(key as Item)) return;
    const item = key as Item;
    if (items.includes(item)) return;
    setItems([...items, item]);
    if (item === "acl") set("acl", "named");
    if (item === "addressing") set("addressing", "static");
    requestAnimationFrame(() => itemList.current?.querySelector<HTMLElement>(
      `[data-item="${item}"] :is(input,select,textarea)`,
    )?.focus());
  };
  const removeItem = (item: Item) => {
    setItems(items.filter((key) => key !== item));
    setError("");
    if (item === "acl") setDraft((old) => ({ ...old, acl: "none", namedACL: "", rules: "" }));
    else if (item === "addressing") setDraft((old) => ({ ...old, addressing: "default", framedIP: "", framedPool: "" }));
    else {
      if (item === "serviceType") setOtherService(false);
      set(item, "");
    }
  };
  const showError = (message: string) => setError(t(message));

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!loaded || busy || form.blocked) return;
    setError("");
    if (!validation.check(event.currentTarget)) return;
    if (pending) return showError("Apply or cancel the attribute change before saving permissions.");
    const rules = aclRules(draft.rules);
    const extra = parseRadiusAttributeTemplates(draft.extra);
    if (extra === null) return showError("Advanced attribute JSON must contain vendor keys and arrays of values.");

    const idleTimeout = Number(draft.idleTimeout);
    const interval = Number(draft.interval);
    setBusy(true);
    try {
      await persist(editName, {
        name: editName ?? draft.name,
        description: draft.description,
        vlan: draft.vlan,
        filter_id: draft.acl === "named" ? draft.namedACL.trim() : undefined,
        acl: inlineACL(draft.acl) ? { format: draft.acl, rules } : undefined,
        framed_ip_address: draft.addressing === "static" ? draft.framedIP.trim() : undefined,
        accounting_group: draft.accountingGroup.trim() || undefined,
        framed_pool: draft.addressing === "pool" ? draft.framedPool.trim() : undefined,
        service_type: draft.serviceType.trim(),
        session_timeout: draft.sessionTimeout.trim(),
        idle_timeout: idleTimeout || undefined,
        acct_interim_interval: interval || undefined,
        vendor_attributes: extra,
      });
      form.forget();close();
      saved();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const extra = attributeReplies(draft.extra);
  const fieldsFor = (item: Item) => {
    switch (item) {
      case "accountingGroup":
        return <input {...validation.field("accountingGroup")} aria-label={t("Accounting group (Class)")} value={draft.accountingGroup} placeholder="VPN-Staff" onChange={e => set("accountingGroup",e.target.value)} />;
      case "vlan":
        return <input {...validation.field("vlan")} aria-label={t("Access VLAN")} value={draft.vlan} placeholder={t("VLAN ID or name")}
          onChange={(event) => set("vlan", event.target.value)} />;
      case "acl":
        return <>
          <Field label={t("ACL method")}>
            <select value={draft.acl} onChange={(event) => set("acl", event.target.value as ACLChoice)}>
              <option value="named">{t("Use a named ACL on the device")}</option>
              <optgroup label={t("Send inline ACL rules")}>
                {Object.entries(aclChoices).map(([key, label]) => <option key={key} value={key}>{t(label)}</option>)}
              </optgroup>
            </select>
          </Field>
          {draft.acl === "named" && <Field label={t("ACL name")}>
            <input {...validation.field("namedACL")} placeholder={t("Name already configured on the device")} value={draft.namedACL}
              onChange={(event) => set("namedACL", event.target.value)} spellCheck={false} />{validation.error("namedACL")}</Field>}
          {inlineACL(draft.acl) && <Field label={t("ACL rules")} hint={t("One rule per line, evaluated in order.")}>
            <textarea {...validation.field("rules")} rows={3} value={draft.rules} onChange={(event) => set("rules", event.target.value)} spellCheck={false}
              placeholder={draft.acl === "nas-filter-rule" ? "deny in ip from any to any" : "deny ip any any"} />{validation.error("rules")}</Field>}
        </>;
      case "addressing":
        return <>
          <Field label={t("Address assignment")}><select value={draft.addressing} onChange={(event) => set("addressing", event.target.value)}>
            <option value="static">{t("Assign a static IPv4 address")}</option>
            <option value="pool">{t("Choose a device address pool")}</option>
          </select></Field>
          {draft.addressing === "static" ? <Field label={t("Framed IPv4 address")}><input {...validation.field("framedIP")} value={draft.framedIP}
            onChange={(event) => set("framedIP", event.target.value)} placeholder="192.0.2.20" />{validation.error("framedIP")}</Field>
            : <Field label={t("Framed address pool")}><input {...validation.field("framedPool")} value={draft.framedPool} onChange={(event) => set("framedPool", event.target.value)} />{validation.error("framedPool")}</Field>}
        </>;
      case "serviceType":
        return <>
          <Field label={t("Service type")}><select {...(!otherService && validation.field("serviceType"))} value={otherService ? "other" : draft.serviceType} onChange={(event) => {
            const option = event.target.value;
            setOtherService(option === "other");
            set("serviceType", option === "other" ? "" : option);
          }}>
            <option value="" disabled>{t("Choose a value")}</option>
            {Object.entries(serviceTypes).map(([key, label]) => <option key={key} value={key}>{t(label)}</option>)}
            <option value="other">{t("Other RADIUS value…")}</option>
          </select></Field>
          {otherService && <Field label={t("Service-Type value")}><input {...validation.field("serviceType")} value={draft.serviceType}
            onChange={(event) => set("serviceType", event.target.value)} /></Field>}
        </>;
      default: {
        const label = { sessionTimeout: "Session timeout (seconds)", idleTimeout: "Idle timeout (seconds)", interval: "Accounting interval (seconds)" }[item];
        return <div className="radius-duration"><input {...validation.field(item)} aria-label={t(label)} type={item === "sessionTimeout" ? "text" : "number"}
          min="0" inputMode="numeric" value={draft[item]} onChange={(event) => set(item, event.target.value)} /><span>{t("seconds")}</span></div>;
      }
    }
  };

  return (
    <dialog ref={dialog} onCancel={e=>{e.preventDefault();requestClose();}} className="modal resource-dialog radius-profile-dialog" aria-labelledby={`${id}-heading`}>
      <form onSubmit={submit} noValidate>
        <div className="modal-header">
          <h2 id={`${id}-heading`}>{t(editName ? "Edit RADIUS access permissions" : "New RADIUS access permissions")}</h2>
          <button type="button" className="icon-button radius-profile-close" disabled={busy} onClick={requestClose} aria-label={t("Close editor")}>×</button>
        </div>
        <DraftNotice state={form.controls} english={document.documentElement.lang==="en"} close={close}/>
        <fieldset className="modal-body radius-profile-body draft-fields" disabled={busy || form.blocked}>
          {error && <p role="alert" tabIndex={-1} ref={errorNotice} className="radius-profile-error">{error}</p>}
          {!loaded && !error && <p className="section-help">{t("Loading…")}</p>}
          {loaded && (
            <>
              <div className="radius-profile-identity">
                <label><span>{t("Permission name")} <b>*</b></span><input {...validation.field("name")} ref={nameInput} value={draft.name} readOnly={Boolean(editName)}
                  required onChange={(event) => set("name", event.target.value)} />{validation.error("name")}</label>
                <Field label={t("Description")}><input value={draft.description} onChange={(event) => set("description", event.target.value)} /></Field>
              </div>
              <RadiusAttributesEditor value={draft.extra} change={(value) => set("extra", value)} draft={attribute} setDraft={v=>{setAttribute(v);setError("");}}
                translate={t} vendorNames={vendorNames} addItem={addItem}
                options={["Network access", "Session and accounting"].map((group) => ({
                  label: t(group), options: itemKeys.filter((item) => replyItems[item].group === group).map((item) => ({
                    value: item, label: t(replyItems[item].label), keywords: replyItems[item].keywords, disabled: items.includes(item),
                  })),
                }))}
                shortcuts={!items.length && <div className="radius-profile-start">
                  <p>{t("Which settings should the device apply?")}</p>
                  <div>{(["vlan", "acl", "sessionTimeout"] as const).map((key) => (
                    <button key={key} type="button" className="button secondary compact" onClick={() => addItem(key)}>
                      <span aria-hidden="true">＋</span>{t(replyItems[key].label)}
                    </button>
                  ))}</div>
                </div>}>
                <div className="radius-profile-items" ref={itemList}>
                  {items.map((item) => <section key={item} data-item={item} className={["vlan", "sessionTimeout", "idleTimeout", "interval"].includes(item) ? "radius-item-inline" : undefined} aria-labelledby={`${id}-${item}`}>
                    <div className="radius-item-title">
                      <h4 id={`${id}-${item}`}>{t(replyItems[item].label)}</h4>
                      <button type="button" className="link-button remove" onClick={() => removeItem(item)}
                        aria-label={`${t("Remove")} ${t(replyItems[item].label)}`}>{t("Remove")}</button>
                    </div>
                    <div className="radius-item-fields">{fieldsFor(item)}{validation.error(item)}
                      {item === "sessionTimeout" && <small>
                        Session-Timeout{validSeconds(draft[item]) && Number(draft[item]) >= 60 &&
                          " · " + describeSeconds(draft[item], document.documentElement.lang === "en")}
                        {validSeconds(draft[item]) && Number(draft[item]) === 0 &&
                          tr(" · 填 0 会下发 0 秒。如需取消下发，请移除此项。", " · Zero sends 0 seconds. Remove this item to omit the attribute.")}
                      </small>}
                    </div>
                  </section>)}
                </div>
              </RadiusAttributesEditor>
              <section id={`${id}-reply`} hidden={!showReply} className="radius-profile-preview" aria-label={t("Reply attributes")}
                tabIndex={-1} ref={replyNotice}>
                {showReply && <ReplyPreview draft={draft} extra={extra} t={t} />}
              </section>
            </>
          )}
        </fieldset>
        <div className="modal-footer">
          <button type="button" className="link-button radius-profile-view-reply" disabled={!loaded}
            aria-controls={`${id}-reply`} aria-expanded={showReply} onClick={() => setShowReply((open) => !open)}>
            {t(showReply ? "Hide reply attributes" : "View reply attributes")}
          </button>
          <div>
            <button type="button" className="button secondary" disabled={busy} onClick={requestClose}>{t("Cancel")}</button>
            <button type="submit" className="button primary" disabled={!loaded || busy || form.blocked}>{t("Save permissions")}</button>
          </div>
        </div>
      </form>
    </dialog>
  );
}
