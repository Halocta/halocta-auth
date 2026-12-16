const encoder = new TextEncoder();

export const byteLength = (value: string) => encoder.encode(value).length;
export const siteIDPattern = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const integerInRange = (value: number, min: number, max: number) =>
  Number.isInteger(value) && value >= min && value <= max;

export function ipv4Value(value: string): number | undefined {
  const octets = value.split(".");
  if (octets.length !== 4 || octets.some(part => !/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255)) return;
  return octets.reduce((result, part) => result * 256 + Number(part), 0);
}

export function isIPAddress(value: string): boolean {
  if (!value.includes(":")) return ipv4Value(value) !== undefined;
  if (!/^[0-9a-f:.]+$/i.test(value)) return false;
  try { return Boolean(new URL(`http://[${value}]/`).hostname); }
  catch { return false; }
}

export function isUnicastIPv4(value: string): boolean {
  const ip = ipv4Value(value);
  if (ip === undefined || ip === 0) return false;
  const first = ip >>> 24, second = (ip >>> 16) & 255;
  return first !== 127 && (first !== 169 || second !== 254) && (first < 224 || first >= 240) && ip !== 0xffffffff;
}

export function isDHCPIPv4(value: string): boolean {
  const first = Number(value.split(".", 1)[0]);
  return first > 0 && first < 224 && isUnicastIPv4(value);
}

export function dhcpSubnet(value: string): { first: number; last: number } | undefined {
  const [host, mask, extra] = value.split("/");
  if (extra !== undefined || !isDHCPIPv4(host) || !/^[1-9][0-9]?$/.test(mask) || Number(mask) > 30) return;
  const first = ipv4Value(host)!;
  const size = 2 ** (32 - Number(mask));
  if (first % size === 0) return { first, last: first + size - 1 };
}

export function isHostname(value: string): boolean {
  return value.length <= 253 && value.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

export function isEmailAddress(value: string): boolean {
  const input = document.createElement("input");
  input.type = "email";
  input.required = true;
  input.value = value;
  return input.validity.valid;
}

export function isTimeZone(value: string): boolean {
  const timeZone = value.trim();
  if (!timeZone || timeZone === "Local" || timeZone === "Factory") return true;
  if (!/^[A-Za-z]/.test(timeZone)) return false;
  try { new Intl.DateTimeFormat("en", {timeZone}); return true; }
  catch { return false; }
}

export function httpsURL(value: string): URL | undefined {
  const authority = /^https:\/\/([^/?#]+)/i.exec(value)?.[1];
  if (!authority || authority.includes("@") || /[\\#*\u0000-\u0020\u007f]/.test(value) || byteLength(value) > 2048) return;
  try { return new URL(value); }
  catch { return; }
}

export function isSSOPublicDomain(value: string): boolean {
  const match = /^(?:https:\/\/)?(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([0-9]+))?\/?$/i.exec(value.trim());
  if (!match) return false;
  const [, host, port] = match;
  const validHost = host.startsWith("[") ? host.includes(":") && isIPAddress(host.slice(1, -1)) : isHostname(host);
  return validHost && (!port || integerInRange(Number(port), 1, 65535));
}

export function isCertificateBundle(value: string, single = false): boolean {
  const certificate = /-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END CERTIFICATE-----/g;
  const blocks = [...value.matchAll(certificate)];
  if (!blocks.length || (single && blocks.length !== 1) || value.replace(certificate, "").trim()) return false;
  try { return blocks.every(block => atob(block[1].replace(/\s/g, "")).charCodeAt(0) === 0x30); }
  catch { return false; }
}
