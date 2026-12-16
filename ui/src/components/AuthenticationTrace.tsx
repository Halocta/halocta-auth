import {useAccess} from "../managementAccess";
import { accessOptions, detectedAccessType, AccessTag } from "../accessTypes";
import { lazy, Suspense, useEffect, useState } from "react";
import { t, getLang } from "../consoleI18n";
import type { RadiusEndpoint } from "../radiusEndpoint";
import { isIPAddress } from "../validation";
import { radiusPolicyMethods } from "../radiusMethods";
import { endpointHref } from "./EndpointDetails";

const tr = (zh: string, en: string) => (getLang() === "zh" ? zh : en);
type Step = { label: string; value: string; failed?: boolean };
function Trace({ steps }: { steps: Step[] }) {
  return (
    <ol className="op-steps">
      {steps.map((step, i) => (
        <li key={i} data-state={step.failed ? "bad" : step.value ? "good" : "missing"}>
          <strong>{step.label}</strong>
          <span>{step.value || t("Not recorded")}</span>
        </li>
      ))}
    </ol>
  );
}

export function AuthenticationTrace({
  event,
  policy,
  close,
}: {
  event: Record<string, unknown>;
  policy?: string;
  close: () => void;
}) {
  const access=useAccess();
  const value = (key: string) => String(event[key] || "");
  const endpoint = event.endpoint as RadiusEndpoint | undefined;
  const local = !event.instance || event.instance === "local";
  const radius = event.protocol === "radius";
  const success = event.result === "success";
  const steps: Step[] = [
    {
      label: tr("接入请求", "Request"),
      value: [event.application, event.site, event.node, event.nas_ip].filter(Boolean).join(" · "),
    },
    {
      label: tr("身份来源", "Identity source"),
      value: event.source === "local" ? t("Local users") : value("source") || (radius && event.method === "mab" ? t("Endpoint inventory") : ""),
    },
    {
      label: tr("认证结果", "Authentication"),
      value: [event.result ? t(success ? "Success" : "Failed") : "", value("method")]
        .filter(Boolean)
        .join(" · "),
      failed: !!event.result && !success,
    },
  ];
  if (event.protocol !== "sso") steps.push({ label: tr("关联策略", "Related rule"), value: policy || "" });
  if (radius && success) {
    steps.push({
      label: tr("计费回报 IP", "Accounting IP"),
      value: event.client_ip_source === "accounting" ? value("client_ip") : "",
    });
    const d = endpoint?.dhcp;
    steps.push({
      label: tr("DHCP 关联", "DHCP evidence"),
      value: [d?.network, d?.hostname, d?.platform || d?.os_family].filter(Boolean).join(" · "),
    });
  }
  const query = new URLSearchParams({
    protocol: value("protocol"),
    username: value("username"),
    device_ip: value("nas_ip"),
    time: value("time"),
  });
  if (radius)
    for (const [name, field] of Object.entries({
      ssid: endpoint?.ssid,
      bssid: endpoint?.bssid,
      ap_name: endpoint?.ap,
      nas_port_type: endpoint?.port_type,
      access_type: detectedAccessType(event),
      radius_method: value("method"),
    })) {
      if (field) query.set(name, field);
    }
  return (
    <section className="op-trace">
      <h3>{tr("认证诊断", "Authentication diagnostics")}</h3>
      <Trace steps={steps} />
      {radius && success && (
        <p className="op-note">
          {tr(
            "认证已通过。计费和 DHCP 记录可辅助核对地址，实际联网情况需在网关或终端确认。",
            "Authentication passed. Accounting and DHCP help verify addressing. Check connectivity at the gateway or client.",
          )}
        </p>
      )}
      {local && (
        <div className="op-actions">
          {access.canOpen("endpoint-details")&&radius && endpoint?.mac && (
            <a href={endpointHref(endpoint.mac, value("site"))} onClick={close}>
              {t("Endpoint details")}
            </a>
          )}
          {access.canOpen("policy-simulation")&&(radius || event.protocol === "tacacs") && (
            <a href={"#/policy-simulation?" + query} onClick={close}>
              {tr("用当前策略模拟", "Simulate current policy")}
            </a>
          )}
        </div>
      )}
    </section>
  );
}

type Result = {
  endpoint_status?: "unavailable" | "registered" | "simulated";
  access_type?: string;
  allowed: boolean;
  policy?: string;
  chain?: { policy: string; matched: boolean; reason?: string }[];
  skipped_rules?: string[];
  outputs?: Record<string, unknown>;
};
const Select = lazy(() => import("antd/es/select"));
type Props = {
  api: {
    get(path: string): Promise<{ groups?: { name: string }[] }>;
    post(path: string, data: unknown): Promise<Result>;
  };
  params: URLSearchParams;
};
export function PolicySimulation({ api, params }: Props) {
  const [protocol, setProtocol] = useState(params.get("protocol") === "tacacs" ? "tacacs" : "radius");
  const [method, setMethod] = useState(params.get("radius_method") || "");
  const mab = protocol === "radius" && method.trim().toLowerCase() === "mab";
  const [endpointGroups, setEndpointGroups] = useState<string[]>([]);
  const [groupChoices, setGroupChoices] = useState<string[] | null>();
  useEffect(() => {
    if (protocol !== "radius") return;
    let active = true;
    api.get("/v1/groups/endpoint").then(({groups}) => {
      if (active) setGroupChoices((groups ?? []).map(g => g.name));
    }).catch(() => { if (active) setGroupChoices(null); });
    return () => { active = false; };
  }, [api, protocol]);
  const [result, setResult] = useState<Result>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const fromLog = params.get("time") || "";
  const field = (name: string, label: string, required = false) => (
    <label>
      {label}
      <input name={name} required={required} maxLength={255} defaultValue={params.get(name) || ""} />
    </label>
  );
  return (
    <div className="op-page">
      <section className="panel op-pane">
        <div className="op-heading">
          <h2>{t("Policy simulation")}</h2>
          <a href="#/policy">{t("Access Rules")} ↗</a>
        </div>
        <p className="op-note">
          {tr(
            "使用当前管理端的策略和登记分组进行试算。不会发起登录或下发权限。历史分组、外部目录组和未记录的条件可能影响结果。",
            "Uses current rules and registered groups without authenticating or granting access. Past group membership, external groups and missing request fields may change the outcome.",
          )}
        </p>
        <form
          onChange={() => {
            setResult(undefined);
            setError("");
          }}
          onSubmit={async (e) => {
            e.preventDefault();
            const values = Object.fromEntries(new FormData(e.currentTarget));
            const body = Object.fromEntries(Object.entries(values).map(([k, v]) => [k, String(v).trim()]));
            if (mab) body.radius_method = "mab";
            if (!body.username || !isIPAddress(body.device_ip)) {
              setError(mab ? tr("请输入终端 MAC 地址和有效的接入设备 IP。", "Enter the endpoint MAC and a valid NAS IP.") : tr("请输入用户名和有效的接入设备 IP。", "Enter a username and a valid NAS IP."));
              return;
            }
            setBusy(true);
            setResult(undefined);
            setError("");
            try {
              setResult(await api.post("/v1/policies/test", protocol === "radius" && endpointGroups.length
                ? { ...body, endpoint_groups: endpointGroups } : body));
            } catch (e) {
              setError(String(e));
            } finally {
              setBusy(false);
            }
          }}
        >
          <fieldset className="op-fields" disabled={busy}>
            <label>
              {t("Protocol")}
              <select name="protocol" value={protocol} onChange={(e) => { setProtocol(e.target.value); setEndpointGroups([]); setMethod(""); }}>
                <option value="radius">RADIUS</option>
                <option value="tacacs">TACACS+</option>
              </select>
            </label>
            {field("username", mab ? tr("终端 MAC 地址", "Endpoint MAC address") : t("Username"), true)}
            {field("device_ip", tr("接入设备 IP", "NAS IP"), true)}
            {protocol === "radius" && (
              <>
                {field("ssid", "SSID")}
                {field("ap_name", tr("上报的 AP 名称", "Reported AP"))}
                {field("bssid", "BSSID")}
                <label>{tr("认证方法", "Authentication method")}
                  <input name="radius_method" list="simulation-methods" maxLength={255} value={method}
                    onChange={e => setMethod(e.target.value)}/>
                  <datalist id="simulation-methods">
                    {Object.entries(radiusPolicyMethods).map(([key, label]) =>
                      <option key={key} value={key}>{key === "mab" ? t("MAC Authentication (MAB)") : label}</option>)}
                  </datalist>
                </label>
                <label>{t("Access type")}
                  <select name="access_type" defaultValue={params.get("access_type") || ""}>
                    <option value="">{tr("未指定","Not specified")}</option>
                    {accessOptions(getLang()==="en",true)}
                  </select>
                </label>
                {field("nas_port_type", "NAS-Port-Type")}
                {mab ? <label>{tr("身份来源", "Identity source")}
                  <input value={t("Endpoint inventory")} readOnly/>
                </label> : field("radius_source", tr("RADIUS 身份源", "RADIUS identity source"))}
                <label className="policy-condition-picker">{t("Endpoint Group")}
                  <Suspense fallback={<span>{t("Loading…")}</span>}>
                    <Select aria-label={t("Endpoint Group")} mode="multiple" showSearch allowClear
                      loading={groupChoices === undefined} disabled={busy || !groupChoices?.length}
                      placeholder={groupChoices === null ? tr("终端组读取失败", "Endpoint groups unavailable")
                        : mab ? tr("留空按 MAC 查询终端台账", "Use inventory if empty")
                        : groupChoices?.length === 0 ? tr("暂无终端组", "No endpoint groups")
                        : tr("留空表示未加入终端组", "Leave empty for no membership")}
                      value={endpointGroups} options={(groupChoices ?? []).map(value => ({ value, label: value }))}
                      onChange={groups => { setEndpointGroups(Array.isArray(groups) ? groups : []); setResult(undefined); setError(""); }} />
                  </Suspense>
                  {mab && <small>{tr("留空查询实际登记，手选组仅模拟分组。", "Leave empty to look up registration. Selecting groups simulates membership.")}</small>}
                </label>
              </>
            )}
            {fromLog && (
              <label>
                {tr("模拟时间", "Evaluation time")}
                <select name="time">
                  <option value={fromLog}>{new Date(fromLog).toLocaleString()}</option>
                  <option value="">{tr("当前时间", "Now")}</option>
                </select>
              </label>
            )}
          </fieldset>
          <button className="button primary" disabled={busy}>
            {busy ? t("Loading…") : tr("运行模拟", "Run simulation")}
          </button>
        </form>
        {error && <p role="alert">{error}</p>}
      </section>
      {result && (
        <section className="panel op-pane" aria-live="polite">
          <div className="op-heading">
            <h3 data-state={result.allowed ? "good" : "bad"}>
              {result.allowed
                ? tr("模拟结果 · 允许", "Simulation · Allow")
                : tr("模拟结果 · 拒绝", "Simulation · Deny")}
            </h3>
            {result.policy && (
              <a href={"#/policy?" + new URLSearchParams({ source: "local", rule: result.policy })}>
                {result.policy} ↗
              </a>
            )}
          </div>
          {result.endpoint_status && <p className="op-note">{{
            unavailable: tr("终端未登记或已停用，未进入策略匹配。", "The endpoint is unregistered or disabled. No rules evaluated."),
            registered: tr("使用终端台账中的当前分组。", "Used the endpoint’s current inventory groups."),
            simulated: tr("使用手选分组试算，未验证终端登记状态。", "Used the selected groups without checking registration."),
          }[result.endpoint_status]}</p>}
          {protocol === "radius" && <p className="op-note">
            {result.outputs?.access_type ? tr("策略指定的接入类型","Policy classification") : tr("自动识别的接入类型","Detected access type")}{" "}
            <AccessTag type={result.access_type || "unknown"} english={getLang()==="en"}/>
          </p>}
          {result.chain?.length ? (
            <Trace
              steps={result.chain.map((step) => ({
                label: step.policy,
                value: step.matched ? tr("命中", "Matched") : step.reason || tr("未命中", "No match"),
                failed: !step.matched,
              }))}
            />
          ) : (
            <p>{tr("没有可评估的规则", "No rules evaluated")}</p>
          )}
          {result.skipped_rules?.map((msg, i) => (
            <p role="alert" key={i}>
              {tr("跳过规则", "Skipped")} · {msg}
            </p>
          ))}
          {result.outputs && Object.keys(result.outputs).some(k=>k!=="access_type") && (
            <details>
              <summary>{tr("授权属性", "Authorization attributes")}</summary>
              <pre>{JSON.stringify(result.outputs, (k,v)=>k==="access_type"?undefined:v, 2)}</pre>
            </details>
          )}
        </section>
      )}
    </div>
  );
}
