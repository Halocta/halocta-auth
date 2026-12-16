import {isIPAddress, ipv4Value} from "./validation";

export type AddressProtocol = "radius" | "tacacs";

export function validAddressRange(value: string) {
  const [host, prefix, extra] = value.split("/");
  return isIPAddress(host) && extra === undefined && (prefix === undefined ||
    (/^(0|[1-9][0-9]{0,2})$/.test(prefix) && Number(prefix) <= (host.includes(":") ? 128 : 32)));
}

export function validRadiusClientSecret(secret: string): boolean {
  return !/[\r\n\0]/.test(secret) && (!(secret.includes("\\'") || secret.endsWith("\\")) || !secret.includes("${"));
}

export type DeviceAddress = { name: string; ip: string; parent_device?: string; vdom?: string; address_description?: string; auth_protocols?: AddressProtocol[] };

export function addressLabel(device: DeviceAddress) {
  const name = device.parent_device || device.name;
  return device.vdom ? name + " / " + device.vdom : device.parent_device ? name + " / " + device.ip : name;
}

export function deviceAddressGroups<T extends DeviceAddress>(devices: T[]) {
  const children = new Map<string, T[]>();
  for (const device of devices) {
    if (!device.parent_device) continue;
    const group = children.get(device.parent_device) || [];
    group.push(device);
    children.set(device.parent_device, group);
  }
  return devices.filter(device => !device.parent_device).map(root => ({
    root, addresses: [root, ...(children.get(root.name) || [])],
  }));
}

// ─── the editor: a device's authentication addresses as rows ───

export type AddressRow = {
  // key tells the rows apart while editing: the entry's name, or one made
  // for an address that is new.
  key: string;
  // name is the entry the address stands on; a new address has none.
  name?: string;
  ip: string;
  description: string;
  // vdom stands as it is and is shown: where the address is said to be is
  // said in the description now.
  vdom: string;
  radius: boolean;
  tacacs: boolean;
  // served is what the entry serves as it stands — the protocols spoken
  // for it or, where none were, those it has a secret for — and spoken
  // says which. An entry they were not spoken for keeps them unspoken for
  // unless the selection changes.
  served: AddressProtocol[];
  spoken: boolean;
  // A secret is never shown back: set says one is stored, and what is
  // typed in this edit replaces it; left blank, the stored one is kept.
  radiusSet: boolean;
  tacacsSet: boolean;
  radiusSecret?: string;
  tacacsKey?: string;
  replaceRadius?: boolean;
  replaceTacacs?: boolean;
  keySetAt?: string;
  previousHeld?: boolean;
  previousUntil?: string;
  keyError?: string;
  keySavedAt?: string;
};

type Entry = DeviceAddress & {
  radius?: boolean; tacacs?: boolean;
  keySetAt?: string; previousHeld?: boolean; previousUntil?: string; keyError?: string; keySavedAt?: string;
};

// addressRows is a device's entries as the editor starts on them.
export function addressRows(entries: Entry[]): AddressRow[] {
  return entries.map(entry => {
    const radiusSet = !!entry.radius, tacacsSet = !!entry.tacacs;
    const spoken = entry.auth_protocols != null;
    const served: AddressProtocol[] = spoken ? [...entry.auth_protocols!] : (["radius", "tacacs"] as AddressProtocol[])
      .filter(p => p === "radius" ? radiusSet : tacacsSet);
    return {key: entry.name, name: entry.name, ip: entry.ip, description: entry.address_description || "", vdom: entry.vdom || "",
      radius: served.includes("radius"), tacacs: served.includes("tacacs"), served, spoken, radiusSet, tacacsSet,
      keySetAt: entry.keySetAt, previousHeld: entry.previousHeld, previousUntil: entry.previousUntil,
      keyError: entry.keyError, keySavedAt: entry.keySavedAt};
  });
}

let made = 0;
// newAddressRow is an address the device does not have yet.
export function newAddressRow(): AddressRow {
  return {key: "new-" + ++made, ip: "", description: "", vdom: "", radius: false, tacacs: false, served: [], spoken: false, radiusSet: false, tacacsSet: false};
}

export type AddressFault = {
  index: number;
  field: "ip" | "protocols" | "radius_secret" | "tacacs_key" | "description";
  message: string;
};

// addressKey is an address as the service tells by it: the address itself
// in one spelling, or the network of a range.
function addressKey(value: string): string {
  const [host, bits] = value.trim().split("/");
  if (!host.includes(":")) {
    const prefix = Number(bits ?? 32);
    return `v4/${prefix}/${Math.floor(ipv4Value(host)! / 2 ** (32 - prefix))}`;
  }
  const ipv6 = new URL(`http://[${host}]/`).hostname.slice(1, -1);
  const [head, tail] = ipv6.split("::");
  const left = head ? head.split(":") : [], right = tail ? tail.split(":") : [];
  const parts = tail === undefined ? left : [...left, ...Array<string>(8 - left.length - right.length).fill("0"), ...right];
  const number = BigInt("0x" + parts.map(part => part.padStart(4, "0")).join(""));
  const prefix = Number(bits ?? 128);
  return `v6/${prefix}/${number >> BigInt(128 - prefix)}`;
}

// addressFaults is everything that cannot be saved about the rows, in
// order; the first is where the editor goes.
export function addressFaults(rows: AddressRow[], english: boolean): AddressFault[] {
  const tr = (zh: string, en: string) => english ? en : zh;
  const faults: AddressFault[] = [];
  const seen = new Map<string, number>();
  rows.forEach((row, index) => {
    if (!row.ip.trim())
      faults.push({index, field: "ip", message: tr("请输入 IP 地址或网段。", "Enter the IP address or network.")});
    else if (!validAddressRange(row.ip.trim()))
      faults.push({index, field: "ip", message: tr("请输入有效的 IPv4/IPv6 地址或 CIDR 网段。", "Enter a valid IPv4/IPv6 address or CIDR network.")});
    else {
      const key = addressKey(row.ip);
      if (seen.has(key))
        faults.push({index, field: "ip", message: tr("此地址已在上面输入过。", "This address is already entered above.")});
      seen.set(key, index);
    }
    if (!row.radius && !row.tacacs)
      faults.push({index, field: "protocols", message: tr("请至少选择一种认证协议。", "Select at least one protocol.")});
    const secret = row.radiusSecret || "";
    if (row.radius && !row.radiusSet && !secret.trim())
      faults.push({index, field: "radius_secret", message: tr("请输入此地址的 RADIUS 共享密钥。", "Enter the RADIUS shared secret for this address.")});
    else if (row.radius && secret.trim() && !validRadiusClientSecret(secret))
      faults.push({index, field: "radius_secret", message: tr("此密钥的字符组合无法用于 RADIUS，请修改密钥。", "This combination of characters cannot be used in a RADIUS secret. Change the secret.")});
    if (row.tacacs && !row.tacacsSet && !(row.tacacsKey || "").trim())
      faults.push({index, field: "tacacs_key", message: tr("请输入此地址的 TACACS+ 共享密钥。", "Enter the TACACS+ shared key for this address.")});
    if ([...row.description.trim()].length > 256)
      faults.push({index, field: "description", message: tr("认证地址描述最多 256 个字符。", "Enter at most 256 characters for the address description.")});
  });
  return faults;
}

export type AddressInput = {
  name?: string; ip: string; address_description: string; vdom?: string;
  auth_protocols?: AddressProtocol[];
  radius_secret?: string; tacacs_key?: string;
};

const sameProtocols = (a: AddressProtocol[], b: AddressProtocol[]) => a.length === b.length && a.every(p => b.includes(p));

// addressPayload is a row as it is sent: what is left out is kept — the
// stored secrets, and the protocols of an entry they were not spoken for
// and were not touched.
export function addressPayload(row: AddressRow): AddressInput {
  const selected = (["radius", "tacacs"] as AddressProtocol[]).filter(p => row[p]);
  const out: AddressInput = {ip: row.ip.trim(), address_description: row.description.trim()};
  if (row.name) out.name = row.name;
  if (row.vdom) out.vdom = row.vdom;
  if (row.spoken || !sameProtocols(selected, row.served)) out.auth_protocols = selected;
  if (row.radiusSecret?.trim()) out.radius_secret = row.radiusSecret;
  if (row.tacacsKey?.trim()) out.tacacs_key = row.tacacsKey;
  return out;
}
