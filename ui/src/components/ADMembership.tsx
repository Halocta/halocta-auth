import {NodeUpgradeDownload} from "./NodeUpgradeDownload";
import { useEffect, useState } from "react";

type Member = { id: string; realm: string; machine: string; account?: string; source: string; state: string; seen: string; phase: string; result?: string };
type Node = { id: string; site: string; enrolled?: boolean; disabled?: boolean; services: string[]; status?: {details?: { native_domain_members?: boolean }} };
type Site = { name: string; settings?: { radius_domains?: {source: string}[] } };
type API = { get<T>(path: string): Promise<T>; post(path: string, body: unknown): Promise<unknown> };
type Props = { api: API; english: boolean; initialNode?: string; source?: string; canJoin: boolean; close(): void };

export function ADMembership({ api, english, initialNode, source, canJoin, close }: Props) {
  const t = (zh: string, en: string) => english ? en : zh;
  const [nodes, setNodes] = useState<Node[]>([]);
  const [nativeInstaller, setNativeInstaller] = useState(false);
  const [sites, setSites] = useState<Site[]>([]);
  const [node, setNode] = useState(initialNode ?? "");
  const [members, setMembers] = useState<Member[] | null>(null);
  const [error, setError] = useState("");
  const [reportError, setReportError] = useState("");
  const [pending, setPending] = useState("");
  const [revision, refresh] = useState(0);

  useEffect(() => {
    let active = true;
    api.get<{ sites: Site[] }>("/v1/sites").then(response => { if (active) setSites(response.sites ?? []); }).catch(() => {});
    api.get<{ nodes: Node[]; management?: {native_installer?: boolean} }>("/v1/nodes").then(response => {
      if (!active) return;
      const choices = (response.nodes ?? []).filter(n => n.enrolled && !n.disabled && n.services?.includes("radius"));
      setNativeInstaller(!!response.management?.native_installer);
      setNodes(choices);
      setNode(choices.find(n => n.id === initialNode)?.id ?? choices[0]?.id ?? "");
      if (!choices.length) setMembers([]);
    }).catch(e => { if (active) setError(String(e.message || e)); });
    return () => { active = false; };
  }, [api, initialNode]);
  useEffect(() => {
    if (!node) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const load = async () => {
      try {
        const d = await api.get<{ members: Member[] }>(`/v1/nodes/${encodeURIComponent(node)}/ad-members`);
        if (active) {
          setMembers((d.members ?? []).filter(m => !source || m.source === source));
          setReportError("");
        }
      } catch (e) { if (active) { setReportError(String(e)); setMembers(null); } }
      if (active) timer = setTimeout(load, 3000);
    };
    void load();
    return () => { active = false; clearTimeout(timer); };
  }, [api, node, source, revision]);

  const join = async (m: Member) => {
    const message = t(`使用 ${m.account} 将计算机 ${m.machine} 加入 ${m.realm}？`, `Use ${m.account} to join computer ${m.machine} to ${m.realm}?`);
    if (!window.confirm(message)) return;
    setPending(m.id); setError("");
    try {
      await api.post(`/v1/nodes/${encodeURIComponent(node)}/ad-members/${encodeURIComponent(m.id)}/join`,
        { realm: m.realm, machine: m.machine, source: m.source, account: m.account });
      setMembers(list => list?.map(item => item.id === m.id ? { ...item, phase: "pending" } : item) ?? []);
      refresh(n => n + 1);
    } catch (e) { setError(String(e)); }
    finally { setPending(""); }
  };
  const selected = nodes.find(item => item.id === node);
  const selectedSite = selected?.site;
  const site = sites.find(item => item.name === selectedSite);
  const routes = site?.settings?.radius_domains ?? [];
  const hasRoute = routes.some(route => !source || route.source === source);
  const needsUpgrade = !!selected && nativeInstaller && !selected.status?.details?.native_domain_members && hasRoute && members?.length === 0;
  const joinLabel = t("加入域", "Join domain");
  let reason = "";
  if (!canJoin) reason = t("此操作需要管理员权限。", "An administrator is required to join a domain.");
  else if (!node && members) reason = t("没有可用的已注册 RADIUS 节点。", "No enrolled RADIUS node is available.");
  else if (members?.length === 0 && site && !hasRoute) reason = source
    ? t(`站点 ${site.name} 尚未配置身份源 ${source} 对应的域。`, `Site ${site.name} has no domain configured for ${source}.`)
    : t(`站点 ${site.name} 尚未配置 RADIUS 认证域。`, `Site ${site.name} has no RADIUS authentication domain configured.`);
  else if (needsUpgrade) reason = t("本站已配置认证域，节点尚未上报域成员。使用原生安装包的节点请下载升级包，在原节点执行一次。", "The site domain is configured. For a native installation, download and run the upgrade once on the existing node.");
  else if (members?.length === 0) reason = t("节点尚未上报匹配的域成员。请确认站点的域成员服务已运行。", "No matching domain member has reported. Check the site's domain member service.");
  const resultText: Record<string, string> = {
    joined: t("已验证机器信任", "Machine trust verified"),
    permission_denied: t("AD 拒绝加域，请检查账号的计算机加入权限。", "AD denied the join. Check the account's delegated computer permissions."),
    credentials_or_permissions: t("请检查绑定凭据和计算机加入权限。", "Check the service credential and delegated join permissions."),
    trust_error: t("已登记的机器信任验证失败，请检查域控或计算机对象。", "Existing trust failed verification. Check the domain controller and computer account."),
    account_unavailable: t("无法解析 AD 绑定账号。", "Could not resolve the AD service account."),
    configuration_changed: t("目标配置已变更，请刷新后重试。", "The target changed. Refresh before retrying."),
    join_failed: t("加域失败，请检查域 DNS、时间同步、绑定账号权限及同名计算机对象。", "Join failed. Check domain DNS, clock, account permissions and the computer object."),
  };
  return <div role="dialog" aria-modal="true" aria-label={t("AD 加域", "Join Active Directory")} className="modal-layer">
    <section className="modal resource-editor">
      <div className="modal-header"><div><h2>{t("AD 加域", "Join Active Directory")}</h2>
        <p>{t("使用身份源已保存的绑定账号，为 RADIUS 节点建立机器信任。", "Use the saved directory service account to establish trust for this RADIUS node.")}</p></div>
        <button className="icon-button" onClick={close} aria-label={t("关闭", "Close")}>×</button></div>
      <div className="modal-body"><label><span>{t("站点 / RADIUS 节点", "Site / RADIUS node")}</span>
        <select value={node} onChange={e => {setMembers(null); setNode(e.target.value); setReportError(""); setError("");}}>
          {nodes.map(n => <option key={n.id} value={n.id}>{n.site} / {n.id}</option>)}
        </select></label>
        {(error || reportError) && <p className="warning-banner" role="alert">{error || reportError}</p>}
        {!members && !error && !reportError && <p>{t("读取节点成员状态…", "Reading node membership…")}</p>}
        {reason && <p id="ad-join-reason" role="status">{reason}</p>}
        {needsUpgrade && canJoin && <code>sudo bash ./halocta-{node}-upgrade.run</code>}
        {members?.map(m => {
          const offline = !Number.isFinite(Date.parse(m.seen)) || Date.now() - Date.parse(m.seen) > 60000;
          const running = m.phase === "pending" || m.phase === "working";
          const state = offline ? t("状态已过期", "Stale report") : m.state === "joined" ? t("已加域", "Joined") :
            m.state === "checking" ? t("检查中", "Checking") : m.state === "check_timeout" ? t("信任检查超时", "Trust check timed out") : m.state === "trust_error" ? t("信任异常", "Trust failure") : t("待加域", "Not joined");
          return <fieldset key={m.id} className="radius-domain-fields"><legend>{m.realm}</legend>
            <p><strong>{state}</strong> · {t("计算机", "Computer")} {m.machine}</p>
            <p>{t("AD 身份源", "AD source")}　{m.source || "—"}<br/>{t("绑定账号", "Service account")}　{m.account || "—"}</p>
            <small>{t("节点检查于", "Node checked at")} {new Date(m.seen).toLocaleString()}</small>
            <p aria-live="polite">{running ? t("正在等待节点执行并核验…", "Waiting for the node to complete verification…") :
              m.phase === "expired" ? t("请求已超时，请依据最新节点状态确认结果。", "Request expired. Check the latest node state.") : resultText[m.result ?? ""]}</p>
            {m.state === "unjoined" && !m.account && <p>{t("未取得此域成员的绑定账号，请检查站点域与 AD 身份源的关联。", "No service account was reported. Check the site's domain and AD source mapping.")}</p>}
            <button type="button" className="button primary" disabled={!canJoin || m.state !== "unjoined" || offline || running || !m.source || !m.account || !!pending} onClick={() => join(m)}>{m.state === "joined" ? t("已加入域", "Already joined") : joinLabel}</button>
          </fieldset>;
        })}
      </div>
      {!members?.length && <div className="modal-footer"><span/><div>
        {canJoin && selectedSite && members?.length === 0 && <a className="button secondary" href={"#/deployment?domains=" + encodeURIComponent(selectedSite)} onClick={close}>
          {t("配置站点域", "Configure site domains")}
        </a>}
        {needsUpgrade && canJoin && <NodeUpgradeDownload node={node} english={english}/>}
        <button type="button" className="button primary" disabled aria-describedby={reason ? "ad-join-reason" : undefined}>{joinLabel}</button>
      </div></div>}
    </section>
  </div>;
}
