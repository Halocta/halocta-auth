import axios from "axios";

import { consoleHeaders, signedIn, signedOut } from "./browserSession";

export const api = axios.create({ baseURL: "/v1", headers: consoleHeaders });

api.interceptors.response.use(
  (r) => r,
  (err) => {
    if (err.response?.status === 401) {
      signedOut();
      if (window.location.pathname !== "/login") window.location.href = "/login";
    }
    return Promise.reject(err);
  },
);

export function errMsg(e: unknown): string {
  if (axios.isAxiosError(e)) {
    return e.response?.data?.error ?? e.message;
  }
  return String(e);
}

// --- view models matching adminapi responses ---

export interface UserView {
  username: string;
  full_name: string;
  groups: string[] | null;
  disabled: boolean;
  mfa_enabled?: boolean;
  nt_hash_set?: boolean;
}

export interface Device {
  name: string;
  ip: string;
  groups: string[] | null;
  radius_secret?: string;
  tacacs_key?: string;
  vendor?: string;
}

export interface Match {
  user_groups?: string[];
  endpoint_groups?: string[];
  usernames?: string[];
  device_groups?: string[];
  devices?: string[];
  protocol?: string;
  time?: Record<string, unknown>;
}

export interface RadiusNetworkGrant {
  acl?: {
    format: "nas-filter-rule" | "cisco-ingress" | "cisco-egress";
    rules: string[];
  };
  idle_timeout?: number;
  acct_interim_interval?: number;
  service_type?: string;
  framed_ip_address?: string;
  accounting_group?: string;
  framed_pool?: string;
}

interface RadiusAttributes extends RadiusNetworkGrant {
  vlan?: string;
  session_timeout?: string;
  filter_id?: string;
  vendor_attributes?: Record<string, Record<string, string[]>>;
}

export interface Outputs {
  priv_lvl?: number;
  cmd_deny?: string[];
  cmd_allow?: string[];
  args?: string[];
  radius_profile?: string;
  radius?: RadiusAttributes;
}

export interface Policy {
  name: string;
  priority: number;
  enabled: boolean;
  allow: boolean;
  match: Match;
  outputs: Outputs;
}

export interface AcctEvent {
  time: string;
  node: string;
  protocol: string;
  session: string;
  kind: string;
  username: string;
  source: string;
  cmd?: string;
  session_sec?: number;
  in_octets?: number;
  out_octets?: number;
}

export interface CommandRule {
  action: "permit" | "deny";
  pattern: string;
  comment?: string;
}

export interface CommandSet {
  name: string;
  description?: string;
  default_action: "permit" | "deny";
  entries: CommandRule[];
}

export interface TacacsProfile {
  name: string;
  description?: string;
  priv_lvl?: number | null;
  command_set?: string;
  idle_timeout?: string;
  session_timeout?: string;
  args?: string[] | null;
  enable_password?: string;
}

export interface RadiusProfile extends RadiusAttributes {
  name: string;
  description?: string;
}

export interface TimeRange {
  name: string;
  weekdays?: string[] | null;
  start: string;
  end: string;
  tz?: string;
}

export interface AuthEvent {
  time: string;
  node: string;
  protocol: string;
  username: string;
  nas_ip: string;
  port: string;
  rem_addr?: string;
  method: string;
  result: string;
  reason?: string;
}

export interface TestStep {
  policy: string;
  matched: boolean;
  reason: string;
}

export interface TestResult {
  allowed: boolean;
  policy: string;
  outputs: Record<string, unknown>;
  chain: TestStep[];
  command_allowed: boolean;
  skipped_rules?: string[];
}

export async function login(username: string, password: string): Promise<void> {
  const { data } = await api.post<{ username: string }>("/login", { username, password });
  signedIn(data.username);
}

export async function logout() {
  try {
    await api.post("/logout");
  } finally {
    signedOut();
    window.location.href = "/login";
  }
}
