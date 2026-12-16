type Status = {
  services?: string[];
  service_revision?: number;
  status?: {
    details?: Record<string, unknown>;
    service_status?: Partial<Record<"radius" | "tacacs", { reporting?: boolean }>>;
  };
};

export function hasHeartbeat(node: { last_seen?: string }, now = Date.now()) {
  const age = now - Date.parse(node.last_seen || "");
  return age >= 0 && age < 120_000;
}

export const protocolName = (name: string) =>
  ({ radius: "RADIUS", tacacs: "TACACS+", dhcp: "DHCP", sso: "SSO" })[name] ?? name;

// A protocol change is acknowledged separately from the configuration snapshot.
// Ignore errors belonging to an earlier change and revisions already applied.
export function protocolChange(node: Status) {
  const requested = node.service_revision ?? 0;
  const details = node.status?.details;
  const applied = details?.service_revision;
  if (requested <= 0 || (typeof applied === "number" && applied >= requested)) return;
  return details?.service_error_revision === requested ? "failed" : "pending";
}

// A live agent can report a failed protocol process or a missing report.
// Only evaluate protocols with a service heartbeat in the management API.
export function protocolIssue(node: Status, english: boolean) {
  const change = protocolChange(node);
  if (change === "failed") return english ? "Protocol change failed" : "协议变更应用失败";
  if (change === "pending") return english ? "Protocol change pending" : "协议变更待应用";
  const protocols = (["radius", "tacacs"] as const).filter((key) => node.services?.includes(key));
  const problems = protocols.filter((key) => node.status?.service_status?.[key]?.reporting === false);
  const missing = protocols.filter((key) => node.status?.service_status?.[key]?.reporting == null);
  return [
    problems.length && problems.map(protocolName).join(" / ") + (english ? " unresponsive" : " 无响应"),
    missing.length && missing.map(protocolName).join(" / ") + (english ? " awaiting report" : " 等待上报"),
  ]
    .filter(Boolean)
    .join(" · ");
}
