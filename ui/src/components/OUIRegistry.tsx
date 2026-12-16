import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

type Status = {
  automatic: boolean;
  interval_days: number;
  next_run: string | null;
  last_attempt: string | null;
  last_success: string | null;
  last_source: string;
  last_error: string;
  entries: number;
};
export type Vendor = { kind: string; organization?: string; prefix?: string };
export function vendorName(v: Vendor | undefined, english: boolean) {
  if (v?.organization) return v.organization;
  if (v?.kind === "local") return english ? "Locally administered" : "本地管理地址";
  if (v?.kind === "multicast") return english ? "Multicast" : "组播地址";
  return english ? "Unknown" : "未知";
}
type Client = {
  get<T>(path: string): Promise<T>;
  put(path: string, body: unknown): Promise<Status>;
  post(path: string, body: unknown): Promise<Status>;
  upload(path: string, files: FormData): Promise<Status>;
};

export function OUIRegistry({
  api,
  english,
  canWrite,
  initialMAC = "",
}: {
  api: Client;
  english: boolean;
  canWrite: boolean;
  initialMAC?: string;
}) {
  const t = (zh: string, en: string) => (english ? en : zh);
  const [status, setStatus] = useState<Status | null>(null);
  const [schedule, setSchedule] = useState<string | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [mac, setMAC] = useState(initialMAC);
  const lookupRequest = useRef(0);
  const [lookup, setLookup] = useState<Vendor | null>(null);
  const [lookupError, setLookupError] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const refresh = useCallback(() => api.get<Status>("/v1/oui"), [api]);
  useEffect(() => {
    let active = true;
    const update = () =>
      refresh()
        .then((value) => {
          if (active) setStatus(value);
        })
        .catch((e) => {
          if (active) setError(e.message);
        });
    void update();
    const id = window.setInterval(update, 30000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, [refresh]);
  async function run(label: string, action: () => Promise<Status>, message: string) {
    setBusy(label);
    setError("");
    setNotice("");
    try {
      setStatus(await action());
      setNotice(message);
      setLookup(null);
      if (label === "schedule") setSchedule(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      try {
        setStatus(await refresh());
      } catch {
        /* Preserve the original error. */
      }
    } finally {
      setBusy("");
    }
  }
  const lookupAddress = useCallback(async (address: string) => {
    const request = ++lookupRequest.current;
    setLookupError("");
    setLookup(null);
    setBusy("lookup");
    try {
      const match = await api.get<Vendor>("/v1/oui/lookup?mac=" + encodeURIComponent(address.trim()));
      if (request === lookupRequest.current) setLookup(match);
    } catch (e) {
      if (request === lookupRequest.current) setLookupError(e instanceof Error ? e.message : String(e));
    } finally {
      if (request === lookupRequest.current) setBusy("");
    }
  }, [api]);

  useEffect(() => {
    if (initialMAC) void lookupAddress(initialMAC);
    return () => { ++lookupRequest.current; };
  }, [initialMAC, lookupAddress]);

  function search(e: FormEvent) {
    e.preventDefault();
    void lookupAddress(mac);
  }
  const current = status?.automatic ? String(status.interval_days) : "off";
  const selected = schedule ?? current;
  const when = (value?: string | null) =>
    value ? new Date(value).toLocaleString(english ? "en-GB" : "zh-CN", { hour12: false }) : "—";
  return (
    <div className="oui-page">
      <header className="oui-head">
        <div>
          <h1>{t("MAC 厂商库", "MAC vendor registry")}</h1>
          <p>
            {t(
              "按 MAC 地址前缀查询 IEEE 登记的组织。",
              "Look up the IEEE assignment holder for a MAC address.",
            )}
          </p>
        </div>
        {canWrite && (
          <button
            className="button primary"
            disabled={!!busy || !status}
            onClick={() =>
              run("update", () => api.post("/v1/oui/update", {}), t("已从 IEEE 更新。", "Updated from IEEE."))
            }
          >
            {busy === "update" ? t("正在下载…", "Downloading…") : t("立即更新", "Update now")}
          </button>
        )}
      </header>
      {error && (
        <p role="alert" className="oui-error">
          {error}
        </p>
      )}
      {notice && <p role="status">{notice}</p>}
      <section className="panel oui-summary" aria-label={t("库状态", "Registry status")}>
        <div>
          <span>{t("已收录前缀", "Registered prefixes")}</span>
          <strong>{status ? status.entries.toLocaleString() : "—"}</strong>
        </div>
        <div>
          <span>{t("上次成功更新", "Last successful update")}</span>
          <b>{when(status?.last_success)}</b>
          <small>
            {
              (
                {
                  automatic: t("自动更新", "Automatic"),
                  manual: t("手动更新", "Manual"),
                  import: t("离线导入", "Offline import"),
                } as Record<string, string>
              )[status?.last_source ?? ""]
            }
          </small>
        </div>
        <div>
          <span>{t("下次自动更新", "Next automatic update")}</span>
          <b>{status && !status.automatic ? t("已关闭", "Disabled") : when(status?.next_run)}</b>
        </div>
      </section>
      {status?.last_error && (
        <p className="oui-error">
          {t("最近尝试", "Last attempt")} · {when(status.last_attempt)} · {status.last_error}
        </p>
      )}
      <div className="oui-grid">
        <section className="panel">
          <h2>{t("查询 MAC 地址", "MAC address lookup")}</h2>
          <form onSubmit={search}>
            <label>
              {t("终端 MAC 地址", "Endpoint MAC address")}
              <input
                value={mac}
                disabled={busy === "lookup"}
                onChange={(e) => {
                  setMAC(e.target.value);
                  setLookup(null);
                  setLookupError("");
                }}
                placeholder="00:00:0C:12:34:56"
                required
              />
            </label>
            <button className="button" disabled={!mac.trim() || !!busy}>
              {t("查询厂商", "Look up vendor")}
            </button>
          </form>
          {lookupError && <p role="alert">{lookupError}</p>}
          {lookup && (
            <div className="oui-match" role="status">
              <strong>{vendorName(lookup, english)}</strong>
              {lookup.prefix && (
                <code>
                  {lookup.prefix} / {lookup.prefix.length * 4} bit
                </code>
              )}
            </div>
          )}
        </section>
        <section className="panel">
          <h2>{t("更新计划", "Update schedule")}</h2>
          <label>
            {t("自动更新频率", "Automatic update interval")}
            <select
              value={selected}
              disabled={!canWrite || !status || !!busy}
              onChange={(e) => setSchedule(e.target.value)}
            >
              <option value="1">{t("每天", "Daily")}</option>
              <option value="7">{t("每 7 天", "Every 7 days")}</option>
              <option value="30">{t("每 30 天", "Every 30 days")}</option>
              <option value="off">{t("关闭自动更新", "Disable automatic updates")}</option>
            </select>
          </label>
          {canWrite && (
            <button
              className="button"
              disabled={!!busy || !status || selected === current}
              onClick={() =>
                run(
                  "schedule",
                  () =>
                    api.put("/v1/oui/schedule", {
                      automatic: selected !== "off",
                      interval_days: selected === "off" ? status?.interval_days : Number(selected),
                    }),
                  t("更新计划已保存。", "Schedule saved."),
                )
              }
            >
              {t("保存计划", "Save schedule")}
            </button>
          )}
        </section>
      </div>
      {canWrite && (
        <details className="panel oui-import">
          <summary>{t("离线导入 IEEE 文件", "Import IEEE files offline")}</summary>
          <p>
            {t(
              "选择 MA-L、MA-M、MA-S 和 IAB 四份原始 CSV。验证通过后整批替换本机库。",
              "Select the four original MA-L, MA-M, MA-S and IAB CSV files. A validated import replaces the registry.",
            )}{" "}
            <a href="https://standards.ieee.org/products-programs/regauth/" target="_blank" rel="noreferrer">
              {t("IEEE 下载页", "IEEE downloads")}
            </a>
          </p>
          <label>
            {t("登记文件", "Registry files")}
            <input
              type="file"
              multiple
              accept=".csv,text/csv"
              onChange={(e) => setFiles(Array.from(e.target.files ?? []))}
            />
          </label>
          <button
            className="button"
            disabled={files.length !== 4 || !!busy || !status}
            onClick={() =>
              run(
                "import",
                () => {
                  const form = new FormData();
                  files.forEach((f) => form.append("files", f));
                  return api.upload("/v1/oui/import", form);
                },
                t("离线库已导入。", "Registry imported."),
              )
            }
          >
            {t("导入四份文件", "Import four files")}
          </button>
        </details>
      )}
    </div>
  );
}
