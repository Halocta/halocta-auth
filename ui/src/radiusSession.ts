import type { RadiusProfile } from "./api";

export function validSeconds(raw: string) {
  const value = raw.trim();
  return /^\d+$/.test(value) && Number(value) <= 4294967295;
}

// The API uses seconds as strings. In particular, "0" is a configured value.
export function describeSeconds(raw: string, english: boolean) {
  if (!validSeconds(raw)) return "";
  const seconds = Number(raw);
  const units: [number, string, string][] = [
    [86400,"天","d"], [3600,"小时","h"], [60,"分钟","min"], [1,"秒","s"],
  ];
  const parts: string[] = [];
  let remaining = seconds;
  for (const [size, zh, en] of units) {
    const count = Math.floor(remaining / size);
    if (count || (size === 1 && !seconds)) parts.push(count + " " + (english ? en : zh));
    remaining %= size;
  }
  return parts.join(" ");
}

export function vendorSetsTimeout(attrs?: RadiusProfile["vendor_attributes"]) {
  return Object.values(attrs ?? {}).some(template =>
    Object.entries(template ?? {}).some(([key, values]) => key.toLowerCase() === "session-timeout" && values?.length > 0));
}
