import { useId, useLayoutEffect, useRef, useState } from "react";

type LanguagePair = readonly [string, string];
const formats = {
  "ipv4-address": ["IPv4 地址", "IPv4 address"],
  "ipv4-address-list": ["IPv4 地址列表", "IPv4 address list"],
  string: ["文本", "Text"],
  uint8: ["8 位无符号整数", "8-bit unsigned integer"],
  uint16: ["16 位无符号整数", "16-bit unsigned integer"],
  uint32: ["32 位无符号整数", "32-bit unsigned integer"],
  hex: ["十六进制字节", "Hex bytes"],
} as const;
type OptionType = keyof typeof formats;
export type DHCPOption = { code: number; type: OptionType; value: string };
export type OptionRow = DHCPOption & { key: number; custom: boolean };
type Preset = { name: LanguagePair; type: OptionType; example: string };
const presets: Record<number, Preset> = {
  15: { name: ["DNS 域名", "DNS domain name"], type: "string", example: "office.example" },
  42: { name: ["NTP 服务器", "NTP servers"], type: "ipv4-address-list", example: "192.0.2.20, 192.0.2.21" },
  43: { name: ["厂商专用信息", "Vendor-specific information"], type: "hex", example: "01:04:C0:00:02:01" },
  66: { name: ["TFTP 服务器名称", "TFTP server name"], type: "string", example: "tftp.office.example" },
  67: { name: ["启动文件名", "Boot file name"], type: "string", example: "boot/bootx64.efi" },
  150: { name: ["TFTP 服务器地址", "TFTP server addresses"], type: "ipv4-address-list", example: "192.0.2.30, 192.0.2.31" },
};
const examples: Record<OptionType, string> = {
  "ipv4-address": "192.0.2.10", "ipv4-address-list": "192.0.2.10, 192.0.2.11",
  string: "office.example", uint8: "10", uint16: "300", uint32: "86400", hex: "01:04:C0:00:02:01",
};

export function optionRows(options: DHCPOption[] = []): OptionRow[] {
  return options.map((opt, key) => ({ ...opt, key, custom: !presets[opt.code] }));
}

export function optionPayload({ code, type, value }: OptionRow): DHCPOption {
  return { code, type: presets[code]?.type || type, value };
}

function codeIssue(code: number, duplicate: boolean): LanguagePair | undefined {
  if (!Number.isInteger(code) || code < 1 || code > 254) return ["请输入 1 至 254 的整数。", "Enter a whole number between 1 and 254."];
  if ([1, 3, 6, 51].includes(code)) return ["此选项由子网、网关、DNS 或租期设置管理。", "Set this option in the subnet, gateway, DNS or lease fields."];
  if ((code >= 50 && code <= 59) || code === 61 || code === 82) return ["该编号由 DHCP 协议或中继管理。", "This code is managed by the DHCP protocol or relay."];
  if (duplicate) return ["此网络已使用该选项编号。", "This network already uses this option code."];
}

export function validIPv4(value: string) {
  const parts = value.split(".");
  return parts.length === 4 && parts.every(part => /^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255);
}

function valueIssue({ code, type, value }: DHCPOption): LanguagePair | undefined {
  if (!value.trim()) return ["请填写选项值。", "Enter an option value."];
  if (type === "string") {
    if (new TextEncoder().encode(value).length > 255 || /[^\p{L}\p{M}\p{N}\p{P}\p{S} ]/u.test(value)) return ["请输入 255 字节以内的可打印文本。", "Enter up to 255 bytes of printable text."];
    if (code === 15) {
      const domain = value.replace(/\.$/, "");
      if (domain.length > 253 || !domain.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) {
        return ["请输入一个有效的 DNS 域名。", "Enter one valid DNS domain name."];
      }
    }
  } else if (type === "ipv4-address" || type === "ipv4-address-list") {
    const list = value.trim().split(/[,，\s]+/).filter(Boolean);
    if (!list.length || (type === "ipv4-address" && list.length !== 1) || !list.every(validIPv4)) return ["请输入完整的 IPv4 地址。", "Enter complete IPv4 addresses."];
    if ((code === 42 || code === 150) && list.some(ip => {
      const [first, second] = ip.split(".").map(Number);
      return first === 0 || first === 127 || first >= 224 || (first === 169 && second === 254);
    })) return ["请输入有效的单播服务器地址。", "Enter unicast server addresses."];
    if (list.length > 63 || new Set(list).size !== list.length) return ["最多可填 63 个地址，且地址不能重复。", "Enter up to 63 distinct addresses."];
  } else if (type === "hex") {
    const raw = value.trim().replace(/^0x/i, "");
    const parts = raw.split(/[:\s]+/).filter(Boolean);
    if (!/^(?:[\da-f]{2})+$/i.test(raw) && !(parts.length > 1 && parts.every(octet => /^[\da-f]{2}$/i.test(octet)))) {
      return ["每个字节用两位十六进制表示，可用冒号或空格分隔。", "Use two hex digits per byte, optionally separated by colons or spaces."];
    }
    if (raw.replace(/[:\s]/g, "").length > 510) return ["选项值最多 255 字节。", "The value can contain up to 255 bytes."];
  } else {
    const max = { uint8: 255, uint16: 65535, uint32: 4294967295 }[type];
    if (!/^\d+$/.test(value.trim()) || Number(value) > max) return [`请输入 0 至 ${max} 的整数。`, `Enter a whole number between 0 and ${max}.`];
  }
}

function OptionFields({ row, duplicate, english, update, remove, focusOnMount }: {
  row: OptionRow; duplicate: boolean; english: boolean; update: (patch: Partial<DHCPOption>) => void; remove: () => void; focusOnMount: boolean;
}) {
  const lang = english ? 1 : 0;
  const t = (zh: string, en: string) => english ? en : zh;
  const id = useId();
  const group = useRef<HTMLDivElement>(null);
  const [touchedCode, setTouchedCode] = useState(false);
  const [touchedValue, setTouchedValue] = useState(false);
  useLayoutEffect(() => {
    if (focusOnMount) group.current?.querySelector("input")?.focus();
  }, [focusOnMount]);
  const preset = presets[row.code];
  const option = optionPayload(row);
  const name = preset?.name[lang] || t("自定义选项", "Custom option");
  const codeError = codeIssue(row.code, duplicate)?.[lang];
  const valueError = valueIssue(option)?.[lang];
  const showCodeError = (touchedCode || duplicate) && !!codeError;
  const showValueError = touchedValue && !!valueError;
  const hint = option.type === "ipv4-address-list" ? t("多个地址用逗号或空格分隔。", "Separate addresses with commas or spaces.")
    : option.type === "hex" ? t("每个字节填两位十六进制数。", "Enter two hex digits per byte.")
    : undefined;
  return <div ref={group} className="dhcp-option-row" role="group" aria-label={row.code ? `Option ${row.code} · ${name}` : name}>
    <div className="dhcp-option-heading">
      <strong>{row.code > 0 && <span className="dhcp-code">Option {row.code}</span>}{name}</strong>
      <button type="button" className="link-button" aria-label={row.code ? t(`移除 Option ${row.code}`, `Remove Option ${row.code}`) : t("移除自定义选项", "Remove custom option")} onClick={remove}>{t("移除", "Remove")}</button>
    </div>
    <div className="dhcp-fields">
      {row.custom && <>
        <div className="dhcp-option-field">
          <label htmlFor={id+"-code"}>{t("选项编号", "Option code")}</label>
          <input id={id+"-code"} type="number" inputMode="numeric" min="1" max="254" required placeholder="224" value={row.code || ""}
            ref={el => el?.setCustomValidity(codeError || "")} aria-invalid={showCodeError} aria-describedby={showCodeError ? id+"-code-error" : undefined}
            onBlur={() => setTouchedCode(true)} onInvalid={() => setTouchedCode(true)} onChange={e => update({ code: Number(e.target.value) })}/>
          {showCodeError && <small className="dhcp-option-error" id={id+"-code-error"}>{codeError}</small>}
        </div>
        <label>{t("值类型", "Value type")}<select value={option.type} disabled={!!preset} onChange={e => update({ type: e.target.value as OptionType })}>
          {Object.entries(formats).map(([type, label]) => <option key={type} value={type}>{label[lang]}</option>)}
        </select></label>
      </>}
      <div className="dhcp-option-field dhcp-option-value">
        <label htmlFor={id+"-value"}>{t("选项值", "Option value")}</label>
        <input id={id+"-value"} required value={row.value} placeholder={preset?.example || examples[row.type]} spellCheck={false}
          ref={el => el?.setCustomValidity(valueError || "")} aria-invalid={showValueError}
          aria-describedby={showValueError ? id+"-value-error" : hint ? id+"-hint" : undefined}
          onBlur={() => setTouchedValue(true)} onInvalid={() => setTouchedValue(true)} onChange={e => update({ value: e.target.value })}/>
        {showValueError ? <small className="dhcp-option-error" id={id+"-value-error"}>{valueError}</small> : hint && <small id={id+"-hint"}>{hint}</small>}
      </div>
    </div>
  </div>;
}

export function DHCPOptionsEditor({ rows, onChange, english, busy }: {
  rows: OptionRow[]; onChange: (rows: OptionRow[]) => void; english: boolean; busy: boolean;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [choice, setChoice] = useState("");
  const [focusKey, setFocusKey] = useState<number>();
  const picker = useRef<HTMLSelectElement>(null);
  const canAdd = choice !== "" && (choice === "custom" || !rows.some(row => row.code === Number(choice)));
  function add() {
    if (!canAdd) return;
    const custom = choice === "custom";
    const code = custom ? 0 : Number(choice);
    const key = (rows[rows.length - 1]?.key ?? -1) + 1;
    onChange([...rows, { key, custom, code, type: presets[code]?.type || "hex", value: "" }]);
    setChoice("");
    setFocusKey(key);
  }
  return <fieldset className="dhcp-options" disabled={busy}><legend>{t("DHCP 选项", "DHCP options")}</legend>
    {rows.map((row, index) => <OptionFields key={row.key} row={row} english={english} focusOnMount={row.key === focusKey}
      duplicate={row.code !== 0 && rows.some((other, i) => i !== index && other.code === row.code)}
      update={patch => onChange(rows.map((other, i) => i === index ? { ...other, ...patch } : other))}
      remove={() => { onChange(rows.filter((_, i) => i !== index)); picker.current?.focus(); }}/>)}
    <div className="dhcp-option-add dhcp-fields">
      <label>{t("选择 DHCP 选项", "Select DHCP option")}<select ref={picker} value={choice} onChange={e => setChoice(e.target.value)}>
        <option value="">{t("选择常用或自定义选项", "Choose a preset or custom option")}</option>
        {Object.entries(presets).map(([code, preset]) => <option key={code} value={code} disabled={rows.some(row => row.code === Number(code))}>
          {code} · {preset.name[english ? 1 : 0]}</option>)}
        <option value="custom">{t("自定义选项编号", "Custom option code")}</option>
      </select></label>
      <button type="button" className="button secondary" disabled={!canAdd} onClick={add}>{t("添加选项", "Add option")}</button>
    </div>
  </fieldset>;
}
