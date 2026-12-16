import { useEffect, useState } from "react";
import { getLang } from "../consoleI18n";

type Props = {
  api: { get<T>(path: string): Promise<T> };
  nodes: number;
  online: number;
  synced: number | null;
  pendingChanges: number;
  failedChanges: number;
  gateways: number;
  networks: number | null;
  redundant: number;
  admin: boolean;
  busy: boolean;
  answers: number[];
  onAnswers: (values: number[]) => void;
};
type Stats = { authn_24h: number; failures_24h: number; success_rate_24h: number; policies: number };
type Backup = {
  configured: boolean;
  latest?: string;
  directory_error?: boolean;
  value: { enabled?: boolean };
};
const tr = (zh: string, en: string) => (getLang() === "en" ? en : zh);

// Build the offline report from a fixed set of counts and controlled labels.
// Never copy DOM, addresses, inventory names or authentication log rows.
function downloadReport(title: string, groups: [string, string[][]][], note: string) {
  const escape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const content = groups
    .map(
      ([heading, rows]) =>
        "<h2>" +
        escape(heading) +
        "</h2><table>" +
        rows.map(([k, v]) => "<tr><th>" + escape(k) + "</th><td>" + escape(v) + "</td></tr>").join("") +
        "</table>",
    )
    .join("");
  const doc =
    '<!doctype html><html lang="' +
    (getLang() === "en" ? "en" : "zh") +
    '"><meta charset="UTF-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' +
    escape(title) +
    "</title><style>body{max-width:760px;margin:30px auto;padding:0 5%;font:15px/1.6 system-ui;color:#19396b}h1{border-top:5px solid;padding-top:12px;font-size:24px}h2{font-size:16px;margin:22px 0 5px}table{border-collapse:collapse;width:100%;break-inside:avoid}th,td{border-bottom:1px solid #d8e1ee;padding:7px;text-align:left}th{width:60%;font-weight:400}td{font-weight:600}p{font-size:13px;color:#475e77}footer{margin-top:32px;border-top:1px solid;padding-top:18px}@media print{body{margin:0;font-size:12px}h2{break-after:avoid}}</style><h1>" +
    escape(title) +
    "</h1><p>" +
    escape(note) +
    "</p>" +
    content +
    "<footer>" +
    tr(
      "试点编号 __________　客户确认 __________　交付人 __________",
      "Pilot ID __________　Customer __________　Delivered by __________",
    ) +
    "</footer></html>";
  const url = URL.createObjectURL(new Blob([doc], { type: "text/html;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "halocta-pilot-" + new Date().toISOString().slice(0, 10) + ".html";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 30000);
}

export function PilotReport({
  api,
  nodes,
  online,
  synced,
  pendingChanges,
  failedChanges,
  gateways,
  networks,
  redundant,
  admin,
  busy,
  answers,
  onAnswers,
}: Props) {
  const [stats, setStats] = useState<Stats | null>();
  const [backup, setBackup] = useState<Backup | null>();
  const [asOf] = useState(() =>
    new Date().toLocaleString(getLang() === "zh" ? "zh-CN" : "en-GB", { timeZoneName: "short" }),
  );
  useEffect(() => {
    let current = true;
    api
      .get<Stats>("/v1/stats")
      .then((v) => {
        if (current) setStats(v);
      })
      .catch(() => {
        if (current) setStats(null);
      });
    if (admin)
      api
        .get<Backup>("/v1/settings/backup")
        .then((v) => {
          if (current) setBackup(v);
        })
        .catch(() => {
          if (current) setBackup(null);
        });
    return () => {
      current = false;
    };
  }, [api, admin]);
  const statuses = [
    tr("待验证", "Pending"),
    tr("已通过", "Passed"),
    tr("需整改", "Needs work"),
    tr("本次不涉及", "Out of scope"),
  ];
  const tests = [
    tr("员工登录与应用单点登录", "Employee sign-in and SSO"),
    tr("授权账号接入与未授权账号拒绝", "Allowed and denied network access"),
    tr("核对终端、认证和计费记录", "Endpoint, login and accounting correlation"),
    tr("终端获取地址并访问指定资源", "Client addressing and access to test resource"),
    tr("访客审批、联网与到期回收", "Guest approval, connectivity and expiry"),
    tr("DHCP 双机切换与租约恢复", "DHCP failover and lease recovery"),
    tr("隔离还原与回退演练", "Isolated restore and rollback"),
  ];
  const na = tr("未获取", "Unavailable");
  const report: [string, string[][]][] = [
    [
      tr("所选站点 · 当前快照", "Selected site · Snapshot"),
      [
        [tr("在线节点 / 登记节点", "Online / listed nodes"), online + " / " + nodes],
        [
          tr("配置版本一致的在线节点", "Online nodes on current configuration"),
          synced === null ? na : String(synced),
        ],
        [
          tr("在线节点协议变更待应用 / 失败", "Online nodes with protocol changes pending / failed"),
          pendingChanges + " / " + failedChanges,
        ],
        [tr("已收到网关回报的在线节点", "Online nodes with gateway reports"), String(gateways)],
        [
          tr("已配备用节点 / 发址网络", "Standby configured / serving networks"),
          networks === null ? na : redundant + " / " + networks,
        ],
      ],
    ],
    [
      tr("管理端全局 · 近 24 小时", "All sites · Last 24 hours"),
      [
        [tr("认证总数", "Authentication attempts"), String(stats?.authn_24h ?? na)],
        [tr("失败次数", "Failures"), String(stats?.failures_24h ?? na)],
        [
          tr("认证成功率", "Success rate"),
          stats?.authn_24h
            ? (100 * stats.success_rate_24h).toFixed(2) + "%"
            : stats
              ? tr("无样本", "No samples")
              : na,
        ],
        [
          tr("定时备份 · 当前设置", "Scheduled export · Current setting"),
          !backup
            ? na
            : !backup.configured
              ? tr("未配置目录", "Directory unset")
              : backup.directory_error
                ? tr("目录不可读", "Directory unavailable")
                : !backup.value.enabled
                  ? tr("未启用", "Disabled")
                  : backup.latest
                    ? tr("已启用，有文件", "Enabled, files present")
                    : tr("已启用，尚无文件", "Enabled, no files yet"),
        ],
      ],
    ],
    [
      tr("现场验收 · 人工记录", "On-site checks · Manually recorded"),
      tests.map((k, i) => [k, statuses[answers[i] || 0]]),
    ],
  ];
  const note =
    asOf +
    " · " +
    tr(
      "配置同步、网关回报与备用节点登记均不能证明实际可用。请另附现场测试记录。",
      "Configuration and heartbeats alone cannot establish availability. Attach the on-site test results.",
    );
  return (
    <details className="panel op-pane op-pilot">
      <summary>{tr("现场验收与报告导出", "On-site checks and report")}</summary>
      <p className="op-note">{note}</p>
      {report.slice(0, 2).map(([title, rows]) => (
        <section key={title}>
          <h3>{title}</h3>
          {rows.map(([k, v]) => (
            <div className="op-fact" key={k}>
              <span>{k}</span>
              <strong>{v}</strong>
            </div>
          ))}
        </section>
      ))}
      {admin && (
        <p className="op-note">
          <a href="#/backup">{tr("查看备份计划", "View backup schedule")} →</a>
        </p>
      )}
      <h3>{report[2][0]}</h3>
      <div className="op-fields">
        {tests.map((k, i) => (
          <label key={k}>
            {k}
            <select
              value={answers[i] || 0}
              onChange={(e) => {
                const next = answers.slice();
                next[i] = Number(e.target.value);
                onAnswers(next);
              }}
            >
              {statuses.map((s, j) => (
                <option key={j} value={j}>
                  {s}
                </option>
              ))}
            </select>
          </label>
        ))}
      </div>
      <div className="op-actions">
        <button
          className="button primary"
          disabled={busy || stats === undefined || (admin && backup === undefined)}
          onClick={() =>
            downloadReport(tr("Halocta Auth · 试点验收报告", "Halocta Auth · Pilot acceptance"), report, note)
          }
        >
          {tr("导出脱敏报告", "Export redacted report")}
        </button>
        <span className="op-note">
          {tr(
            "仅导出汇总数字、检查项和时间。人工记录按站点暂存。离开本页或重新加载浏览器前请导出。",
            "Only totals, check results and time are included. Selections are kept per site until you leave or reload this page.",
          )}
        </span>
      </div>
    </details>
  );
}
