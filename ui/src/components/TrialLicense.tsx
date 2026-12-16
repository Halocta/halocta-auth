import { useEffect, useState } from "react";
import "./trialLicense.css";

type Status = {
  state: "missing" | "invalid" | "mismatch" | "future" | "active" | "grace" | "expired";
  installation: string;
  nodes: number;
  claims?: { customer: string; expires_at: number; grace_until: number; max_nodes: number };
};

type Props = {
  api: { get: (path: string) => Promise<Status>; put: (path: string, body: unknown) => Promise<Status> };
  english: boolean;
  admin: boolean;
};

export function TrialLicense({ api, english, admin }: Props) {
  const tr = (zh: string, en: string) => english ? en : zh;
  const [status, setStatus] = useState<Status>();
  const [offline, setOffline] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [failed, setFailed] = useState(false);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    let active = true;
    const refresh = async () => {
      try {
        const next = await api.get("/v1/trial");
        if (active) { setStatus(next); setOffline(false); }
      } catch { if (active) setOffline(true); }
    };
    refresh();
    const timer = setInterval(refresh, 60000);
    window.addEventListener("focus", refresh);
    return () => { active = false; clearInterval(timer); window.removeEventListener("focus", refresh); };
  }, [api, revision, admin]);

  async function activate(file: File) {
    setBusy(true);
    setMessage("");
    try {
      if (!file.size || file.size > 4096) throw new Error(tr("请选择有效的授权文件。", "Choose a valid license file."));
      const license = (await file.text()).trim();
      if (!license.startsWith("halocta-trial-v1.")) throw new Error(tr("文件格式不正确。", "Invalid license format."));
      const next = await api.put("/v1/trial", { license });
      setStatus(next);
      setRevision(v => v + 1);
      setFailed(false);
      setMessage(tr("授权已更新。", "License updated."));
    } catch (e) {
      setFailed(true);
      setMessage(e instanceof Error ? e.message : tr("授权导入失败。", "Could not import the license."));
    } finally { setBusy(false); }
  }

  if (offline) return <div className="trial-notice" role="alert">
    {tr("暂时无法读取试用授权。", "Trial status is unavailable.")}
    <button className="text-button" onClick={() => setRevision(v => v + 1)}>{tr("重试", "Retry")}</button>
  </div>;
  if (!status) return null;
  const { claims, state, nodes } = status;
  const date = (seconds: number) => new Date(seconds * 1000).toLocaleString(english ? "en-GB" : "zh-CN", { dateStyle: "medium", timeStyle: "short" });
  const labels = {
    missing: tr("待激活", "Activation required"), invalid: tr("签名无效", "Invalid signature"),
    mismatch: tr("安装编号不匹配", "Installation mismatch"), future: tr("尚未生效", "Not yet valid"),
    active: tr("已激活", "Active"), grace: tr("宽限期内", "Grace period"), expired: tr("已到期", "Expired"),
  };
  const restricted = state !== "active" && state !== "grace";
  const soon = claims && state === "active" && claims.expires_at * 1000 - Date.now() < 7 * 86400000;
  return <details className="trial-notice" data-attention={!!(restricted || soon || state === "grace")}>
    <summary>
      <strong>{tr("试用授权", "Trial license")}</strong>
      <span>{labels[state]}</span>
      {claims && <>
        <span>{tr("站点节点", "Site nodes")} {nodes} / {claims.max_nodes}</span>
        <span>{state === "grace" ? tr("宽限至 ", "Grace ends ") + date(claims.grace_until) : tr("到期时间 ", "Expiry ") + date(claims.expires_at)}</span>
      </>}
      <span className="trial-action">{admin ? tr("管理授权", "Manage license") : tr("查看详情", "Details")}</span>
    </summary>
    <div className="trial-body">
      {restricted
        ? <p>{tr("新增设备和站点节点需要有效授权。已有认证、DHCP、备份和导出继续可用。", "Activation is required to add devices or nodes. Existing authentication, DHCP, backups and exports remain available.")}</p>
        : <p>{tr("宽限期结束后将暂停新增设备和站点节点。已注册节点包含停用的节点。", "New devices and nodes are restricted after the grace period. Disabled nodes count toward the limit.")}</p>}
      {claims && <p>{admin && claims.customer && <strong>{claims.customer} · </strong>}{tr("宽限截止 ", "Grace ends ") + date(claims.grace_until)}</p>}
      {admin && <>
        <label>{tr("安装编号", "Installation ID")}
          <input value={status.installation} readOnly onFocus={e => e.target.select()} />
        </label>
        <p>{tr("将安装编号提供给发行方，收到 .license 文件后在这里导入。授权在本地验证。", "Send this ID to the issuer, then import the .license file here for offline verification.")}</p>
        <label className="trial-import">{tr("导入授权文件", "Import license")}
          <input type="file" aria-label={tr("导入授权文件", "Import license")} accept=".license" disabled={busy} onChange={e => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (file) void activate(file);
          }} />
        </label>
      </>}
      {message && <p role={failed ? "alert" : "status"}>{message}</p>}
    </div>
  </details>;
}
