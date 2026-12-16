import {CheckOutlined, CloseOutlined, ExclamationCircleOutlined, KeyOutlined, PlusOutlined} from "@ant-design/icons";
import {useEffect, useId, useRef, useState} from "react";
import {type AddressFault, type AddressProtocol, type AddressRow} from "../deviceAddresses";

const protocols = [{id: "radius", label: "RADIUS"}, {id: "tacacs", label: "TACACS+"}] as const;

// DeviceAddressRows is a device's authentication addresses as the editor
// shows them: one block for each — where the device sends its requests from,
// the protocols it serves there, and what the administrator calls it. What
// cannot be saved is said in the block it is about, and that block is gone
// to; the others keep what was typed in them.
export function DeviceAddressRows({rows, faults, focus, english, generateKey, keyWhy, day, onChange, onRemove, onAdd}: {
  rows: AddressRow[];
  faults: AddressFault[];
  // focus is the block to go to, and which attempt sent it there.
  focus: {index: number; attempt: number} | null;
  english: boolean;
  generateKey: () => Promise<string>;
  keyWhy: (error: string) => string;
  day: (when: string) => string;
  onChange: (index: number, row: AddressRow) => void;
  onRemove: (index: number) => void;
  onAdd: () => void;
}) {
  const tr = (zh: string, en: string) => (english ? en : zh);
  return <div className="address-list">
    {rows.map((row, index) => <AddressCard key={row.key} row={row} index={index} fault={faults.find((f) => f.index === index)}
      focus={focus} english={english} generateKey={generateKey} keyWhy={keyWhy} day={day} onChange={onChange} onRemove={onRemove}/>)}
    <button type="button" className="address-add" onClick={onAdd}>
      <PlusOutlined aria-hidden="true"/>{tr("添加认证地址", "Add address")}
    </button>
  </div>;
}

function AddressCard({row, index, fault, focus, english, generateKey, keyWhy, day, onChange, onRemove}: {
  row: AddressRow; index: number; fault?: AddressFault;
  focus: {index: number; attempt: number} | null; english: boolean;
  generateKey: () => Promise<string>; keyWhy: (error: string) => string; day: (when: string) => string;
  onChange: (index: number, row: AddressRow) => void; onRemove: (index: number) => void;
}) {
  const tr = (zh: string, en: string) => (english ? en : zh);
  const change = (patch: Partial<AddressRow>) => onChange(index, {...row, ...patch});
  const ip = useRef<HTMLInputElement>(null);
  const firstProtocol = useRef<HTMLInputElement>(null);
  const radiusSecret = useRef<HTMLInputElement>(null);
  const tacacsKey = useRef<HTMLInputElement>(null);
  const description = useRef<HTMLInputElement>(null);
  const faultID = useId();
  const faultProps = (field: AddressFault["field"]) => ({
    "aria-invalid": fault?.field === field,
    "aria-describedby": fault?.field === field ? faultID : undefined,
  });
  const fields = {ip, protocols: firstProtocol, radius_secret: radiusSecret, tacacs_key: tacacsKey, description};
  // The field that cannot be saved is the one gone to.
  useEffect(() => {
    if (!focus || focus.index !== index) return;
    (fields[fault?.field ?? "ip"].current ?? ip.current)?.focus();
  }, [focus?.attempt]);
  const name = (protocol: AddressProtocol) => (protocol === "radius" ? tr("RADIUS 共享密钥", "RADIUS secret") : tr("TACACS+ 共享密钥", "TACACS+ key"));
  return <article className={"address-card" + (fault ? " has-fault" : "")}>
    <header className="address-card-head">
      <span className="address-index" aria-hidden="true">{index + 1}</span>
      <h5>{tr("认证地址", "Address")}</h5>
      <button type="button" className="address-remove" aria-label={tr("移除此认证地址", "Remove this address")} onClick={() => onRemove(index)}>
        <CloseOutlined aria-hidden="true"/><span>{tr("移除", "Remove")}</span>
      </button>
    </header>
    <div className="address-fields">
      <label className="field">
        <span>{tr("IP 地址或网段", "IP address or network")}</span>
        <input ref={ip} value={row.ip} spellCheck={false} autoComplete="off" placeholder="192.0.2.10 · 10.1.0.0/16"
          aria-label={tr("IP 地址或网段", "IP address or network")} {...faultProps("ip")}
          className={fault?.field === "ip" ? "invalid" : undefined} onChange={(e) => change({ip: e.target.value})}/>
      </label>
      <div className="field a-protocols">
        <span className="field-label" id={`address-${row.key}-protocols`}>{tr("认证协议", "Authentication protocols")}</span>
        <div className="choice-row" role="group" aria-labelledby={`address-${row.key}-protocols`}>
          {protocols.map(({id, label}, at) => <label key={id} className={"choice-chip" + (row[id] ? " on" : "") + (fault?.field === "protocols" ? " invalid" : "")}>
            <input ref={at === 0 ? firstProtocol : undefined} type="checkbox" checked={row[id]} {...faultProps("protocols")}
              onChange={(e) => change({[id]: e.target.checked})}/>
            <CheckOutlined className="choice-mark" aria-hidden="true"/><span>{label}</span>
          </label>)}
        </div>
        {protocols.filter(({id}) => row[id]).map(({id}) =>
          <KeySlot key={id} row={row} protocol={id} name={name(id)}
            faultID={faultProps(id === "radius" ? "radius_secret" : "tacacs_key")["aria-describedby"]}
            inputRef={id === "radius" ? radiusSecret : tacacsKey} english={english} generateKey={generateKey} keyWhy={keyWhy} day={day}
            value={id === "radius" ? row.radiusSecret || "" : row.tacacsKey || ""}
            onChange={(value, replace) => change(id === "radius"
              ? {radiusSecret: value, ...(replace ? {replaceRadius: true} : {})}
              : {tacacsKey: value, ...(replace ? {replaceTacacs: true} : {})})}/>)}
      </div>
      <label className="field a-description">
        <span>
          {tr("描述", "Description")}
          {row.vdom && <em className="address-vdom">VDOM · {row.vdom}</em>}
        </span>
        <input ref={description} value={row.description} maxLength={512} placeholder={tr("例如：办公网 VDOM、运维 VRF", "For example: office VDOM, operations VRF")}
          aria-label={tr("描述", "Description")} {...faultProps("description")}
          onChange={(e) => change({description: e.target.value})}/>
      </label>
    </div>
    {fault && <p className="address-fault" role="alert" id={faultID}><ExclamationCircleOutlined aria-hidden="true"/>{fault.message}</p>}
  </article>;
}

// KeySlot is a protocol's secret of one address: asked for when the address
// is to serve the protocol and has no secret of its own — or when the stored
// one is being replaced — and otherwise only said to be kept.
function KeySlot({row, protocol, name, value, faultID, inputRef, english, generateKey, keyWhy, day, onChange}: {
  row: AddressRow; protocol: AddressProtocol; name: string; value: string; faultID?: string;
  inputRef: React.RefObject<HTMLInputElement>; english: boolean; generateKey: () => Promise<string>;
  keyWhy: (error: string) => string; day: (when: string) => string;
  onChange: (value: string, replace: boolean) => void;
}) {
  const tr = (zh: string, en: string) => (english ? en : zh);
  const [show, setShow] = useState(false);
  const stored = protocol === "radius" ? row.radiusSet : row.tacacsSet;
  const replacing = protocol === "radius" ? row.replaceRadius : row.replaceTacacs;
  if (stored && !replacing) return <p className="address-key-state">
    <KeyOutlined aria-hidden="true"/>
    <span>
      {protocol === "radius" ? tr("RADIUS 共享密钥已配置", "RADIUS secret kept") : tr("TACACS+ 共享密钥已配置", "TACACS+ key kept")}
      {protocol === "tacacs" && row.keySetAt ? ` · ${day(row.keySetAt)}` : ""}
    </span>
    <button type="button" className="link-button" onClick={() => onChange("", true)}>{tr("更换", "Replace")}</button>
  </p>;
  const notes: string[] = [];
  if (protocol === "tacacs" && row.previousHeld) {
    notes.push(tr("密钥更换进行中：旧密钥仍被接受", "A change is under way: the key before this one is still accepted") +
      (row.previousUntil ? " " + tr("至", "until") + " " + day(row.previousUntil) : ""));
    if (row.keySavedAt) notes.push(tr("新密钥已写入设备。", "The new key is written into the device."));
  }
  if (protocol === "tacacs" && row.keyError) notes.push(keyWhy(row.keyError));
  return <div className="address-key">
    <label>
      <span>{name}</span>
      <span className="secret-input">
        <input ref={inputRef} type={show ? "text" : "password"} autoComplete="new-password" value={value} aria-label={name} aria-invalid={!!faultID} aria-describedby={faultID}
          className={faultID ? "invalid" : undefined} placeholder={tr("输入该地址的密钥", "Enter this address's key")}
          onChange={(e) => onChange(e.target.value, true)}/>
        <button type="button" aria-pressed={show} onClick={() => setShow(!show)}>{show ? tr("隐藏", "Hide") : tr("显示", "Show")}</button>
        {protocol === "tacacs" && <button type="button" onClick={() => generateKey().then((key) => onChange(key, true))}>{tr("生成", "Generate")}</button>}
      </span>
    </label>
    {notes.length > 0 && <small className="warning-text">{notes.join(" ")}</small>}
  </div>;
}
