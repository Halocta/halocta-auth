import { useEffect, useState } from "react";

type Backup = { id: number; created_at: string; created_by: string; config_version: number; size: number };
type API = {
  get<T>(path: string): Promise<T>;
  put(path: string, body: unknown): Promise<unknown>;
  post(path: string, body: unknown): Promise<Backup>;
  downloadFile(path: string): Promise<Blob>;
};

export function ConfigurationBackups({
  api,
  admin,
  english,
}: {
  api: API;
  admin: boolean;
  english: boolean;
}) {
  const tr = (zh: string, en: string) => (english ? en : zh);
  const [rows, setRows] = useState<Backup[] | null>(null);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  const [search, setSearch] = useState("");
  const term = search.trim().toLowerCase();
  const visible = (rows ?? []).filter((row) =>
    [`halocta-config-${row.id}.json`, row.created_by, String(row.config_version)].some((value) =>
      value.toLowerCase().includes(term),
    ),
  );
  useEffect(() => {
    if (!admin) return;
    let active = true;
    setError("");
    api
      .get<{ backups: Backup[] }>("/v1/backups")
      .then((data) => {
        if (active) setRows(data.backups ?? []);
      })
      .catch((e) => {
        if (active) setError(String(e.message || e));
      });
    return () => {
      active = false;
    };
  }, [api, admin, revision]);

  async function saveFile(backup: Backup) {
    const blob = await api.downloadFile(`/v1/backups/${backup.id}/download`);
    if (blob.size !== backup.size || !blob.type.startsWith("application/json"))
      throw new Error(tr("文件校验失败，请重新下载。", "The file could not be verified. Download it again."));
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `halocta-config-${backup.id}.json`;
    document.body.appendChild(link);
    try {
      link.click();
    } finally {
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 60000);
    }
  }
  async function submit(existing?: Backup) {
    if (busy) return;
    let created: Backup | undefined;
    setBusy(true);
    setError("");
    setStatus("");
    try {
      const backup = existing ?? (await api.post("/v1/backups", {}));
      if (!existing) {
        created = backup;
        setRows((old) => [backup, ...(old ?? [])]);
        setStatus(tr("备份已保存。", "Backup saved."));
      }
      await saveFile(backup);
      setStatus(tr("已请求下载", "Download requested") + " · halocta-config-" + backup.id + ".json");
    } catch (e) {
      if (created)
        setStatus(
          tr(
            "备份已创建，下载失败。请在下方列表重新下载，无需重复创建。",
            "Backup created. Download failed. Retry from the list below without creating another backup.",
          ) +
            " · halocta-config-" +
            created.id +
            ".json",
        );
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section>
      <div className="page-header">
        <div>
          <h1>{tr("配置备份", "Configuration backups")}</h1>
          <p>
            {tr(
              "保存用户、设备、身份源和认证策略等配置的 JSON 快照。下载后请妥善保管，文件含设备密钥等敏感配置。此备份不含运行日志和完整数据库。",
              "Save a JSON snapshot of users, devices, identity sources and authentication policies. Store downloads securely because they contain sensitive configuration, including device secrets. Operational logs and full database backups are outside this export.",
            )}
          </p>
        </div>
        {admin && (
          <button className="button primary" disabled={busy || rows === null} onClick={() => void submit()}>
            {tr("创建并下载备份", "Create and download backup")}
          </button>
        )}
      </div>
      {!admin ? (
        <p>{tr("仅系统管理员可管理配置备份。", "System administrators can manage configuration backups.")}</p>
      ) : (
        <>
          <BackupSchedule api={api} english={english} />
          {status && <p role="status">{status}</p>}
          {error && (
            <p role="alert">
              {error}{" "}
              {rows === null && (
                <button className="button secondary compact" onClick={() => setRevision((v) => v + 1)}>
                  {tr("重试", "Retry")}
                </button>
              )}
            </p>
          )}
          <div className="panel table-panel">
            <div className="table-toolbar">
              <label className="table-search">
                <input
                  type="search"
                  value={search}
                  aria-label={tr("搜索备份", "Search backups")}
                  placeholder={tr(
                    "搜索文件名、创建人或配置版本",
                    "Search file, creator or configuration version",
                  )}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </label>
              <span className="toolbar-spacer" />
              <span role="status">{rows ? visible.length + " / " + rows.length : ""}</span>
              <button className="button secondary" disabled={busy} onClick={() => setRevision((n) => n + 1)}>
                {tr("刷新", "Refresh")}
              </button>
            </div>
            <div
              className="table-scroll"
              role="region"
              tabIndex={0}
              aria-label={tr("配置备份", "Configuration backups")}
            >
              <table className="data-table">
                <thead>
                  <tr>
                    {[
                      tr("备份文件", "Backup file"),
                      tr("创建时间", "Created"),
                      tr("创建人", "Created by"),
                      tr("配置版本", "Configuration version"),
                      tr("大小", "Size"),
                      tr("操作", "Actions"),
                    ].map((h) => (
                      <th key={h}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {visible.map((b) => (
                    <tr key={b.id}>
                      <td>halocta-config-{b.id}.json</td>
                      <td>{new Date(b.created_at).toLocaleString(english ? "en" : "zh-CN")}</td>
                      <td>{b.created_by}</td>
                      <td>{b.config_version}</td>
                      <td>{(b.size / 1024).toFixed(1)} KB</td>
                      <td>
                        <button
                          className="button secondary compact"
                          disabled={busy}
                          onClick={() => void submit(b)}
                        >
                          {tr("下载", "Download")}
                        </button>
                      </td>
                    </tr>
                  ))}
                  {!visible.length && !error && (
                    <tr>
                      <td colSpan={6} className="empty-row">
                        {rows === null ? (
                          tr("正在读取…", "Loading…")
                        ) : rows.length ? (
                          <>
                            {tr("没有匹配的备份", "No matching backups")}{" "}
                            <button className="link-button" onClick={() => setSearch("")}>
                              {tr("清除搜索", "Clear search")}
                            </button>
                          </>
                        ) : (
                          tr("尚无已保存的配置备份。", "No saved configuration backups.")
                        )}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </section>
  );
}

type Schedule = { enabled: boolean; hour: number; keep: number };
type ScheduleInfo = {
  value: Partial<Schedule>;
  configured: boolean;
  timezone: string;
  latest?: string;
  directory_error?: boolean;
};

function BackupSchedule({ api, english }: { api: API; english: boolean }) {
  const [revision, reload] = useState(0);
  const tr = (zh: string, en: string) => (english ? en : zh);
  const [info, setInfo] = useState<ScheduleInfo>();
  const [enabled, setEnabled] = useState(false);
  const [hour, setHour] = useState(2);
  const [keep, setKeep] = useState("7");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    setError("");
    setSaved(false);
    api
      .get<ScheduleInfo>("/v1/settings/backup")
      .then((data) => {
        if (!active) return;
        setInfo(data);
        setEnabled(data.value.enabled ?? false);
        setHour(data.value.hour ?? 2);
        setKeep(String(data.value.keep ?? 7));
      })
      .catch((e) => {
        if (active) setError(String(e));
      });
    return () => {
      active = false;
    };
  }, [api, revision]);
  const dirty =
    !!info &&
    ((info.value.enabled ?? false) !== enabled ||
      (info.value.hour ?? 2) !== hour ||
      String(info.value.keep ?? 7) !== keep);
  function discard() {
    setEnabled(info?.value.enabled ?? false);
    setHour(info?.value.hour ?? 2);
    setKeep(String(info?.value.keep ?? 7));
    setError("");
    setSaved(false);
  }
  return (
    <section className="panel op-pane op-schedule">
      <div className="op-heading">
        <h2>{tr("定时备份", "Scheduled backups")}</h2>
        {info && (
          <span>
            {tr("服务器时区", "Server time")} · {info.timezone}
          </span>
        )}
      </div>
      {info && (
        <>
          <form
            className="op-bar"
            onChange={() => {
              setSaved(false);
              setError("");
            }}
            onSubmit={async (e) => {
              e.preventDefault();
              if (!dirty || busy) return;
              if (!/^[1-9]\d{0,2}$/.test(keep) || Number(keep) > 365) {
                setError(tr("保留数量应为 1 到 365。", "Keep between 1 and 365 files."));
                return;
              }
              setBusy(true);
              setError("");
              setSaved(false);
              try {
                await api.put("/v1/settings/backup", { enabled, hour, keep: Number(keep) });
                setInfo({ ...info, value: { enabled, hour, keep: Number(keep) } });
                setSaved(true);
              } catch (e) {
                setError(String(e));
              } finally {
                setBusy(false);
              }
            }}
          >
            <label>
              {tr("执行计划", "Schedule")}
              <select
                disabled={busy}
                value={enabled ? "on" : "off"}
                onChange={(e) => setEnabled(e.target.value === "on")}
              >
                <option value="off">{tr("停用", "Off")}</option>
                <option value="on">{tr("每天", "Daily")}</option>
              </select>
            </label>
            <label>
              {tr("执行时间", "Run at")}
              <select disabled={busy} value={hour} onChange={(e) => setHour(Number(e.target.value))}>
                {Array.from({ length: 24 }, (_, h) => (
                  <option key={h} value={h}>
                    {String(h).padStart(2, "0")}:00
                  </option>
                ))}
              </select>
            </label>
            <label>
              {tr("保留文件数", "Files to keep")}
              <input
                type="number"
                required
                min="1"
                max="365"
                step="1"
                value={keep}
                disabled={busy}
                onChange={(e) => setKeep(e.target.value)}
              />
            </label>
            {dirty && (
              <button type="button" className="link-button" disabled={busy} onClick={discard}>
                {tr("撤销更改", "Discard changes")}
              </button>
            )}
            <button className="button secondary" disabled={!dirty || busy}>
              {busy ? tr("保存中…", "Saving…") : tr("保存计划", "Save schedule")}
            </button>
          </form>
          {saved && (
            <p role="status">
              {enabled && (!info.configured || info.directory_error)
                ? tr(
                    "计划已保存，定时备份暂不可用。请检查下方的目录设置。",
                    "Schedule saved. Scheduled backups are unavailable. Check the directory settings below.",
                  )
                : tr("计划已保存。", "Schedule saved.")}
            </p>
          )}
          <p className="op-note">
            {!info.configured
              ? tr(
                  "服务端未配置 HALOCTA_BACKUP_DIR。可先保存计划，配置目录并重启管理 API 后才能生成文件。",
                  "Set HALOCTA_BACKUP_DIR and restart the management API to run saved schedules.",
                )
              : info.directory_error
                ? tr(
                    "备份目录无法读取，请检查服务权限。",
                    "Backup directory unavailable. Check service permissions.",
                  )
                : tr("文件保存在服务器独立目录。最近文件", "Server directory · Latest file") +
                  "  " +
                  (info.latest || tr("暂无", "None"))}
          </p>
        </>
      )}
      {error && (
        <p role="alert">
          {error}{" "}
          {!info && (
            <button className="link-button" onClick={() => reload((v) => v + 1)}>
              {tr("重试", "Retry")}
            </button>
          )}
        </p>
      )}
    </section>
  );
}
