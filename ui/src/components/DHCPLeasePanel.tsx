import {useEffect, useId, useState, type ReactNode} from "react";
import type {DHCPClient, DHCPNetwork, SiteDHCP} from "./DHCPNetworkEditor";
import type {DHCPNodeRuntime} from "./DHCPStatus";
import {Icon} from "./Icon";

type LeasePage = {
  network: string;
  state: "ready" | "unavailable" | "conflict" | "truncated";
  sampled_at?: string;
  capacity: number;
  allocated?: number;
  available?: number;
  declined?: number;
  leases: {ip: string; mac?: string; expires_at: string}[];
};

export type DHCPServingNode = {
  id: string;
  role: "primary" | "standby";
  name: string;
  interface: string;
  ip?: string;
  runtime?: DHCPNodeRuntime;
};

const pageSize = 25;

export function DHCPLeasePanel({api, base, site, english, scope, expanded, onToggle, tick, nodes, vlan, actions, retirements}: {
  api: DHCPClient; base: string; english: boolean; scope: DHCPNetwork;
  site: string; retirements?: SiteDHCP["retirements"];
  expanded: boolean; onToggle: () => void; tick: number;
  nodes: DHCPServingNode[]; vlan: string; actions?: ReactNode;
}) {
  const t = (zh: string, en: string) => english ? en : zh;
  const leaseListId = useId();
  const [pageOffset, setOffset] = useState(0);
  const offset = expanded ? pageOffset : 0;
  const limit = expanded ? pageSize : 1;
  const [result, setResult] = useState<{offset: number; limit: number; data: LeasePage}>();
  const [error, setError] = useState("");
  const serving = scope.mode === "server";

  useEffect(() => {
    if (!serving) return;
    let current = true;
    setError("");
    const params = new URLSearchParams({network: scope.id, offset: String(offset), limit: String(limit)});
    api.get<LeasePage>(base + "/leases?" + params).then(data => {
      if (!current) return;
      if (data.state === "ready" && offset > 0 && data.allocated !== undefined && offset >= data.allocated) {
        setOffset(Math.floor(Math.max(0, data.allocated - 1) / pageSize) * pageSize);
        return;
      }
      setResult({offset, limit, data});
    }).catch(err => {
      if (current) { setResult(undefined); setError(err instanceof Error ? err.message : String(err)); }
    });
    return () => { current = false; };
  }, [api, base, scope.id, scope.generation, serving, offset, limit, tick]);

  const data = serving && result?.data.network === scope.id ? result.data : undefined;
  const page = result?.offset === offset && result.limit === limit ? data : undefined;
  const allocated = data?.state === "ready" ? data.allocated : undefined;
  const available = data?.state === "ready" ? data.available : undefined;
  const usage = data && data.capacity > 0 && available !== undefined ? (data.capacity - available) / data.capacity : undefined;
  const formatTime = (date: string) => new Date(date).toLocaleString(english ? "en-GB" : "zh-CN", {hour12: false});
  const sample = allocated && data?.leases[0]?.ip;
  const hotStandby = !!scope.standby_node;
  const nodeIssue = nodes.find(node => node.runtime?.takeover)?.runtime?.label ||
    nodes.find(node => node.runtime?.tone === "warning")?.runtime?.label;
  const pending = nodes.find(node => node.runtime?.tone === "neutral")?.runtime?.label;
  const stopping = retirements?.some(item => !item.release_after);
  const releasing = !!retirements?.length && !stopping;
  const toggle = () => { setOffset(0); onToggle(); };
  const toggleLabel = serving
    ? expanded ? t("收起租约","Hide leases") : t("查看租约","View leases")
    : expanded ? t("收起详情","Hide details") : t("查看详情","View details");
  const status = !serving ? stopping ? t("待确认停用","Stop pending") : releasing ? t("等待旧租约到期","Leases expiring") : t("停用","Disabled") : error ? t("读取失败","Read failed")
    : data?.state === "conflict" ? t("主备不一致","Peer conflict") : data?.state === "truncated" ? t("快照不完整","Partial snapshot")
    : nodeIssue || pending || (data?.state === "unavailable" ? t("待上报","Awaiting report") : data?.declined ? t("地址冲突","Address conflict") : "");
  const sampleTitle = t("客户端 IPv4 ", "Client IPv4 ") + sample + " · " + toggleLabel;
  const sampleButton = !!sample && <button type="button" className="dhcp-client-sample" title={sampleTitle}
    aria-label={sampleTitle} aria-expanded={expanded} aria-controls={leaseListId} onClick={toggle}>
    {sample}{allocated !== undefined && allocated>1 && <span> +{allocated-1}</span>}</button>;

  return <section className="dhcp-scope-entry" aria-label={t("地址分配情况", "Address allocation") + " · " + (scope.name || scope.id)}>
    <div className="dhcp-scope-line">
      <div className="dhcp-scope-identity">
        <button type="button" className="dhcp-open-scope" title={toggleLabel} aria-label={toggleLabel} aria-expanded={expanded}
          aria-controls={leaseListId} onClick={toggle}>
          <Icon name={expanded ? "down" : "chevron"} size={16}/>
          <span><strong>{scope.name || scope.id}</strong><small className="dhcp-scope-subtitle">{scope.cidr || "—"}
            {scope.primary_node && <span className={"dhcp-scope-deployment" + (hotStandby ? " has-standby" : "")}>
              {hotStandby ? t("主备热备", "Hot standby") : t("单节点", "Single node")}</span>}
          </small></span>
        </button>
      </div>
      <div className="dhcp-pool-range" aria-label={t("动态地址池", "Dynamic address pool")}>
        <span className="dhcp-range-value">{scope.pool_start && scope.pool_end ? <><span>{scope.pool_start}</span>{" – "}<span>{scope.pool_end}</span></> : "—"}</span>
        {sampleButton && <span className="dhcp-mobile-sample">{t("客户端","Client")} {sampleButton}</span>}
        {status && <small className={serving || stopping ? "dhcp-state-warning" : "dhcp-state-paused"}>{status}</small>}
      </div>
      <dl className="dhcp-scope-metrics">
      <div><dt>{t("地址总数", "Capacity")}</dt><dd>{data?.capacity ?? "—"}</dd></div>
      <div><dt>{t("已分配", "Allocated")}</dt><dd><span className="dhcp-count">{allocated ?? "—"}</span>
        {sampleButton}
      </dd></div>
      <div><dt>{t("可用", "Available")}</dt><dd>{available ?? "—"}</dd></div>
      <div><dt>{t("使用率", "Utilization")}</dt><dd className="dhcp-utilization">{usage === undefined ? "—" : <>
        {usage.toLocaleString(english ? "en-GB" : "zh-CN", {style: "percent", maximumFractionDigits: 1})}
        <meter aria-label={t("地址池使用率", "Pool utilization")} min={0} max={100} value={usage*100}/>
      </>}</dd></div>
      </dl>
      {actions && <div className="dhcp-scope-actions">{actions}</div>}
    </div>
    <div id={leaseListId} hidden={!expanded} className="dhcp-scope-detail">
    {expanded && <>
    {!!nodes.length && <div className="dhcp-serving-nodes">
      {nodes.map(node => {
        const role = node.role === "standby" ? t("备用节点", "Standby node") : hotStandby ? t("主节点", "Primary node") : t("发址节点", "Serving node");
        return <section key={node.id} className="dhcp-serving-node" aria-label={role}>
          <div className="dhcp-serving-node-top">
            <span>{role}</span>
            {node.runtime && <span className="dhcp-runtime" data-tone={node.runtime.tone}>{node.runtime.label}</span>}
          </div>
          <strong><a href={"#/deployment?"+new URLSearchParams({site,node:node.id})}>{node.name}</a></strong>
          <dl><div><dt>{t("接口", "Interface")}</dt><dd>{node.interface || "—"}</dd></div>
            {node.ip && <div><dt>{t("通信 IPv4", "Peer IPv4")}</dt><dd>{node.ip}</dd></div>}
          </dl>
          {node.runtime?.detail && <p>{node.runtime.detail}</p>}
        </section>;
      })}
    </div>}
    <dl className="dhcp-node-summary">
      <div><dt>{t("接入网络","Access network")}</dt><dd>{vlan}</dd></div>
      {data?.sampled_at && <div><dt>{t("采样时间","Sampled")}</dt><dd>{formatTime(data.sampled_at)}</dd></div>}
    </dl>
    {data?.state === "ready" && !!data.declined && <p className="dhcp-lease-held">
      {t(`有 ${data.declined} 个地址因冲突暂时无法分配。`, `${data.declined} addresses are held after a reported conflict.`)}
    </p>}
    {!serving ? <p role="status">{stopping ? t("尚有节点未确认停用，可能继续发址。请查看上方待回收网段。","Some nodes have not confirmed the stop and may still assign addresses. Check the subnets awaiting release above.")
      : releasing ? t("已确认停止发址，旧租约到期后可重新使用此网段。","Address assignment has stopped. Reuse this subnet after the old leases expire.")
      : t("此作用域已停用。","This scope is disabled.")}</p> : error ? <p role="alert" className="dhcp-error">{t("读取租约失败", "Could not read leases")} · {error}</p>
      : !data ? <p role="status">{t("正在读取租约…", "Loading leases…")}</p>
      : data.state !== "ready" ? <p role="status">{
        data.state === "conflict" ? t("主备节点的租约记录尚未一致，暂时无法确认分配数量。", "The DHCP peers report different leases. Allocation counts are unavailable.")
        : data.state === "truncated" ? t("节点上报的租约快照不完整，暂时无法确认分配数量。", "The node reported an incomplete lease snapshot. Allocation counts are unavailable.")
        : t("等待发址节点上报当前作用域的有效租约快照。", "Waiting for a current lease snapshot from the serving node.")
      }</p> : null}
      {data?.state === "ready" && (page ? <>
        <div className="dhcp-lease-caption"><h4>{t("有效租约", "Active leases")}</h4></div>
        {page.leases.length ? <div className="dhcp-table"><table><thead><tr>
          <th>{t("客户端 IPv4", "Client IPv4")}</th><th>{t("终端 MAC", "Client MAC")}</th><th>{t("到期时间", "Expires")}</th>
        </tr></thead><tbody>{page.leases.map(lease => <tr key={lease.ip}>
          <td>{lease.ip}</td><td>{lease.mac ? <a href={"#/endpoint-details?"+new URLSearchParams({site,mac:lease.mac})}>{lease.mac}</a> : "—"}</td><td>{formatTime(lease.expires_at)}</td>
        </tr>)}</tbody></table></div> : <p>{t("当前没有有效租约。", "No active leases.")}</p>}
        {allocated !== undefined && allocated > pageSize && <div className="dhcp-paging">
          <button type="button" className="button secondary" disabled={!offset} onClick={() => setOffset(v => Math.max(0,v-pageSize))}>{t("上一页", "Previous")}</button>
          <span>{Math.floor(offset / pageSize) + 1} / {Math.ceil(allocated / pageSize)}</span>
          <button type="button" className="button secondary" disabled={offset+pageSize>=allocated} onClick={() => setOffset(v => v+pageSize)}>{t("下一页", "Next")}</button>
        </div>}
      </> : <p role="status">{t("正在读取租约…", "Loading leases…")}</p>)}
    </>}</div>
  </section>;
}
