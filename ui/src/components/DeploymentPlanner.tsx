import { useEffect, useState } from "react";
import { getLang, t } from "../consoleI18n";
import { hasHeartbeat, protocolChange, protocolIssue, protocolName } from "../siteHealth";
import type { DHCPNode, SiteDHCP } from "./DHCPNetworkEditor";
import { dhcpRuntime } from "./DHCPStatus";
import { PilotReport } from "./PilotReport";
import "./site-checks.css";

const tr = (zh: string, en: string) => (getLang() === "zh" ? zh : en);
type PilotNode = DHCPNode & {
  services?: string[];
  service_revision?: number;
  version?: string;
  config_version?: number;
  status?: {
    details?: Record<string, unknown>;
    service_status?: {
      radius?: { reporting?: boolean; portal?: { gateway_enabled?: boolean; gateways?: unknown[] } };
      tacacs?: { reporting?: boolean };
    };
  };
};
type Nodes = { nodes: PilotNode[]; management?: { site?: string; config_version?: number } };
type Site = { name: string; global?: boolean; description?: string };
type API = { get<T>(path: string): Promise<T> };

export function DeploymentPlanner({
  api,
  admin,
  initialSite,
  onRefresh,
}: {
  api: API;
  admin: boolean;
  initialSite: string;
  onRefresh?: () => void;
}) {
  const [snapshot, setSnapshot] = useState<{ sites: Site[]; inventory: Nodes; at: Date }>();
  const [revision, refresh] = useState(0);
  const [failure, setFailure] = useState("");
  const [answers, setAnswers] = useState(new Map<string, number[]>());
  const [scope, setScope] = useState<{ site: string; revision: number; value: SiteDHCP | null }>();
  useEffect(() => {
    let current = true;
    setFailure("");
    setSnapshot(undefined);
    Promise.all([api.get<Nodes>("/v1/nodes"), api.get<{ sites: Site[] }>("/v1/sites")])
      .then(([inventory, catalog]) => {
        if (current) setSnapshot({ sites: catalog.sites || [], inventory, at: new Date() });
      })
      .catch((err) => {
        if (current) setFailure(String(err));
      });
    return () => {
      current = false;
    };
  }, [api, revision]);
  const sites = snapshot?.sites ?? [];
  const site = initialSite || sites.find((s) => s.global)?.name || sites[0]?.name || "";
  const known = sites.some((s) => s.name === site);
  useEffect(() => {
    let active = true;
    setScope(undefined);
    if (known)
      api
        .get<SiteDHCP>("/v1/sites/" + encodeURIComponent(site) + "/dhcp")
        .then((value) => {
          if (active) setScope({ site, revision, value });
        })
        .catch(() => {
          if (active) setScope({ site, revision, value: null });
        });
    return () => {
      active = false;
    };
  }, [api, site, known, revision]);
  const dhcp = scope?.site === site && scope.revision === revision ? scope.value : undefined;
  const nodes = snapshot?.inventory.nodes?.filter((n) => n.site === site) || [];
  const version = snapshot?.inventory.management?.config_version;
  const networks = dhcp?.networks?.filter((net) => net.mode === "server") || [];
  const standby = networks.filter((net) => net.standby_node);
  const ready = standby.filter(
    (net) =>
      dhcpRuntime(
        nodes.find((n) => n.id === net.primary_node),
        getLang() === "en",
        dhcp?.revision,
        "primary",
      ).tone === "healthy" &&
      dhcpRuntime(
        nodes.find((n) => n.id === net.standby_node),
        getLang() === "en",
        dhcp?.revision,
        "standby",
      ).tone === "healthy",
  );
  const enabled = nodes.filter((n) => n.enrolled && !n.disabled);
  const online = enabled.filter((n) => hasHeartbeat(n, snapshot?.at.getTime()));
  const synced = online.filter((n) => version != null && n.config_version === version);
  const gateways = online.filter((n) => {
    const radius = n.status?.service_status?.radius;
    return (
      n.services?.includes("radius") &&
      radius?.reporting &&
      radius.portal?.gateway_enabled &&
      radius.portal.gateways?.length
    );
  });
  const nodeLink = (node?: string) =>
    "#/deployment?" + new URLSearchParams({ site, ...(node ? { node } : {}) });
  const checks = nodes.map((node) => {
    const live = online.includes(node);
    const change = live ? protocolChange(node) : undefined;
    const issue = node.disabled
      ? tr("已停用", "Disabled")
      : !node.enrolled
        ? tr("待注册", "Awaiting enrollment")
        : !live
          ? tr("未收到近期心跳", "No recent heartbeat")
          : protocolIssue(node, getLang() === "en") ||
            (version == null || node.config_version == null
              ? tr("缺少配置版本", "Version unavailable")
              : !synced.includes(node)
                ? tr("配置未同步", "Configuration out of sync")
                : "");
    const protocols = node.services?.map(protocolName).join(" / ");
    const target = change
      ? protocols
        ? tr("目标协议 ", "Requested ") + protocols
        : tr("计划停用所有认证协议", "Disable all authentication protocols")
      : protocols;
    const off = !issue && node.services?.length === 0 && (node.service_revision ?? 0) > 0;
    const tone = node.disabled || off ? "inactive" : change === "pending" ? "pending" : issue ? "bad" : "good";
    const label = issue || (off
      ? tr("在线，认证协议已停用", "Online, protocols off")
      : tr("在线且配置同步", "Online and in sync"));
    return { node, issue, target, tone, label, change };
  });
  const concerns = checks.filter((c) => c.issue && !c.node.disabled);
  const selectSite = (value: string) => {
    location.hash = "/deployment-planner?" + new URLSearchParams({ site: value });
  };
  return (
    <div className="op-page site-checks">
      <header className="page-header">
        <div>
          <h1>{t("Site checks")}</h1>
          <p>
            {tr(
              "核对站点上报和配置差异，点击节点查看服务详情。",
              "Review reported status and configuration differences. Open a node for service details.",
            )}
          </p>
        </div>
        <button
          className="button secondary"
          disabled={!snapshot && !failure}
          onClick={() => {
            refresh((r) => r + 1);
            onRefresh?.();
          }}
        >
          {t("Refresh")}
        </button>
      </header>
      {failure ? (
        <p role="alert">{failure}</p>
      ) : !snapshot ? (
        <p role="status">{t("Loading…")}</p>
      ) : (
        <>
          <section className="panel op-pane">
            <div className="op-bar site-chooser">
              <label>
                {tr("检查站点", "Inspect site")}
                <select value={known ? site : ""} onChange={(e) => selectSite(e.target.value)}>
                  {!known && (
                    <option disabled value="">
                      {tr("选择站点", "Select a site")}
                    </option>
                  )}
                  {sites.map((s) => (
                    <option key={s.name} value={s.name}>
                      {s.description && s.description !== s.name ? s.description + " · " + s.name : s.name}
                    </option>
                  ))}
                </select>
              </label>
              <span>
                {tr("快照时间", "Snapshot at")} {snapshot.at.toLocaleTimeString(getLang(), { hour12: false })}
              </span>
            </div>
            {!known ? (
              <p role="alert">
                {tr("未找到该站点，请重新选择。", "Site not found. Choose another site.")}{" "}
                <a href="#/deployment">{t("Node management")}</a>
              </p>
            ) : (
              <>
                <div className="check-summary">
                  <div>
                    <span>{tr("在线 / 已启用节点", "Online / enabled nodes")}</span>
                    <strong>
                      {online.length} / {enabled.length}
                    </strong>
                  </div>
                  <div>
                    <span>{tr("配置版本一致 / 在线节点", "Matching configuration / online nodes")}</span>
                    <strong>{version == null ? "—" : synced.length + " / " + online.length}</strong>
                  </div>
                  <div>
                    <span>{tr("需要处理的节点", "Nodes to review")}</span>
                    <strong data-state={concerns.length ? "bad" : undefined}>
                      {nodes.length ? concerns.length : "—"}
                    </strong>
                  </div>
                </div>
                <div className="op-heading">
                  <h2>{tr("节点与服务", "Nodes and services")}</h2>
                  <a href={nodeLink()}>{t("Node management")} →</a>
                </div>
                <p className="op-note">
                  {tr("管理端配置版本", "Management configuration")} {version ?? "—"} ·{" "}
                  {tr(
                    "在线统计仅含两分钟内有心跳的已注册启用节点。",
                    "Online counts include enabled, enrolled nodes reporting within two minutes.",
                  )}
                </p>
                {!nodes.length && (
                  <p>
                    {tr(
                      "本站点还没有代理节点。请在节点管理中登记并完成注册。",
                      "No agents are registered here. Add and enroll a node in Node management.",
                    )}
                  </p>
                )}
                {checks.map(({ node: n, target, tone, label }) => (
                  <div className="op-row" key={n.id}>
                    <a href={nodeLink(n.id)}>{n.name || n.id} →</a>
                    <span>
                      {[
                        target,
                        n.version,
                        tr("配置", "Config") + " " + (n.config_version ?? "—"),
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </span>
                    <strong data-state={tone}>{label}</strong>
                  </div>
                ))}
              </>
            )}
          </section>
          {known && (
            <>
              <section className="panel op-pane">
                <div className="op-row">
                  <strong>{tr("DHCP 冗余", "DHCP redundancy")}</strong>
                  <span>
                    {dhcp === null
                      ? tr("无法读取站点配置，请刷新重试。", "Configuration unavailable. Refresh to retry.")
                      : !dhcp
                        ? t("Loading…")
                        : networks.length
                          ? standby.length +
                            " / " +
                            networks.length +
                            tr(" 个发址网络已设备用节点。", " serving networks have a standby.") +
                            (standby.length
                              ? tr("双方均上报热备就绪 ", " Both peers report ready on ") +
                                ready.length +
                                " / " +
                                standby.length +
                                tr("。仍需验证实际切换。", ". Verify failover separately.")
                              : "")
                          : tr("未配置发址网络", "No serving networks")}
                  </span>
                  <a href={"#/dhcp-service?" + new URLSearchParams({ site })}>{t("DHCP service")} →</a>
                </div>
                <div className="op-row">
                  <strong>{tr("通用访客网关", "Guest gateway")}</strong>
                  <span>
                    {gateways.length
                      ? gateways.length + tr(" 个在线节点上报了网关。", " online nodes report gateways.")
                      : tr(
                          "暂无在线节点上报网关。仅使用设备内置登录时无需配置。",
                          "No gateway reports. Optional for device-hosted sign-in.",
                        )}
                  </span>
                  <a href={"#/portal?" + new URLSearchParams({ tab: "access", site })}>
                    {tr("查看入口地址", "View Portal URLs")} →
                  </a>
                </div>
              </section>
              <PilotReport
                key={site + "-" + revision}
                api={api}
                nodes={nodes.length}
                online={online.length}
                synced={version == null ? null : synced.length}
                pendingChanges={checks.filter((c) => c.change === "pending").length}
                failedChanges={checks.filter((c) => c.change === "failed").length}
                gateways={gateways.length}
                networks={dhcp ? networks.length : null}
                redundant={standby.length}
                admin={admin}
                busy={dhcp === undefined}
                answers={answers.get(site) ?? []}
                onAnswers={(values) => setAnswers((previous) => new Map(previous).set(site, values))}
              />
            </>
          )}
        </>
      )}
    </div>
  );
}
