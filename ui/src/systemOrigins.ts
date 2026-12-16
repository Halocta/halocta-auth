import { httpsURL, isDHCPIPv4, isHostname, isIPAddress } from "./validation";

// Accept a pasted HTTPS origin or just its authority. Check the original host
// before accepting URL's automatic conversions of shorthand and octal IPs.
export function normalizeSystemOrigin(raw: string): string {
  if (typeof raw !== "string") return "";
  const parts = /^(?:https:\/\/)?(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?\/?$/i.exec(raw.trim());
  if (!parts) return "";
  const [, host, port] = parts;
  const url = httpsURL("https://" + host + (port ? ":" + port : ""));
  if (!url) return "";
  if (!host.startsWith("[") && !isIPAddress(host)) {
    if (!isHostname(host) || url.hostname !== host.toLowerCase() || /(^|\.)(?:[0-9]+|0x[^.]*)$/i.test(host))
      return "";
  }
  return url.origin;
}

// Match portaldevice.ValidHost after URL has canonicalized the IP literal.
export function guestOrigin(raw: string): string {
  const origin = normalizeSystemOrigin(raw);
  if (!origin || origin.length > 160) return "";
  const host = new URL(origin).hostname;
  if (host === "localhost") return "";
  if (host.startsWith("[")) {
    const ip = host.slice(1, -1);
    if (ip === "::" || ip === "::1" || /^(::ffff:|ff[0-9a-f]{2}:|fe[89ab][0-9a-f]:)/.test(ip)) return "";
  } else if (isIPAddress(host) && !isDHCPIPv4(host)) return "";
  return origin;
}

export function validPortalPath(path: string, selected = 0) {
  return !(selected > 0 && path === "default") && path.length !== 32 &&
    !["teams","sponsors","callback","api","device","network"].includes(path) &&
    /^[a-z0-9][a-z0-9_-]{0,62}$/.test(path);
}
