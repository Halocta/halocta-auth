import { useEffect, useState } from "react";
import { Avatar, Button, Card, Col, Input, Row, Select, Space, Switch, Table, Tag, Tooltip, message } from "antd";
import { ReloadOutlined, SearchOutlined, CheckCircleOutlined, CloseCircleOutlined, LockOutlined, SyncOutlined } from "@ant-design/icons";
import { api, errMsg, AuthEvent } from "../api";

const RESULT_META: Record<string, { label: string; color: string }> = {
  success: { label: "成功", color: "success" },
  invalid: { label: "密码错误", color: "error" },
  locked: { label: "已锁定", color: "warning" },
  denied: { label: "策略拒绝", color: "error" },
  mfa_fail: { label: "动态码错误", color: "error" },
  error: { label: "服务错误", color: "default" },
};

function MiniStat({ icon, color, label, value }: { icon: React.ReactNode; color: string; label: string; value: number }) {
  return (
    <Card styles={{ body: { padding: "10px 14px" } }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <Avatar size={32} style={{ background: color, fontSize: 14 }}>{icon}</Avatar>
        <div>
          <div style={{ color: "#8a8f99", fontSize: 11 }}>{label}</div>
          <div style={{ fontSize: 18, fontWeight: 700 }}>{value}</div>
        </div>
      </div>
    </Card>
  );
}

export default function AuthLogPage() {
  const [rows, setRows] = useState<AuthEvent[]>([]);
  const [username, setUsername] = useState("");
  const [result, setResult] = useState("all");
  const [loading, setLoading] = useState(false);
  const [stats, setStats] = useState({ success: 0, fail: 0, locked: 0 });
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [refreshInterval, setRefreshInterval] = useState(10);

  const load = async (u = username, res = result) => {
    setLoading(true);
    try {
      const { data } = await api.get<{ events: AuthEvent[] | null }>("/authlog", {
        params: { username: u || undefined, result: res === "all" ? undefined : res, limit: 200 },
      });
      const evts = data.events ?? [];
      setRows(evts);
      setStats({
        success: evts.filter((e) => e.result === "success").length,
        fail: evts.filter((e) => ["invalid", "denied", "mfa_fail", "error"].includes(e.result)).length,
        locked: evts.filter((e) => e.result === "locked").length,
      });
    } catch (e) { message.error(errMsg(e)); } finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);

  // ISE-style auto-refresh
  useEffect(() => {
    if (!autoRefresh) return;
    const t = setInterval(() => load(), refreshInterval * 1000);
    return () => clearInterval(t);
  }, [autoRefresh, refreshInterval]);

  return (
    <div>
      <Row gutter={[12, 12]} style={{ marginBottom: 12 }}>
        <Col span={8}><MiniStat icon={<CheckCircleOutlined />} color="#52c41a" label="成功" value={stats.success} /></Col>
        <Col span={8}><MiniStat icon={<CloseCircleOutlined />} color="#ff4d4f" label="失败" value={stats.fail} /></Col>
        <Col span={8}><MiniStat icon={<LockOutlined />} color="#fa8c16" label="锁定" value={stats.locked} /></Col>
      </Row>
      <Card
        title={
          <Space>
            <span>认证日志</span>
            {autoRefresh && <Tag color="processing" icon={<SyncOutlined spin />} style={{ fontSize: 11 }}>
              {refreshInterval}s
            </Tag>}
          </Space>
        }
        extra={<>
        <Tooltip title="自动刷新">
          <Switch
            checkedChildren={<SyncOutlined spin />}
            unCheckedChildren={<SyncOutlined />}
            checked={autoRefresh}
            onChange={setAutoRefresh}
            style={{ marginRight: 8 }}
          />
        </Tooltip>
        <Select
          value={refreshInterval}
          onChange={setRefreshInterval}
          size="small"
          style={{ width: 80, marginRight: 8 }}
          options={[
            { value: 5, label: "5s" },
            { value: 10, label: "10s" },
            { value: 30, label: "30s" },
            { value: 60, label: "1m" },
          ]}
        />
        <Input placeholder="按用户过滤" prefix={<SearchOutlined />} style={{ width: 170, marginRight: 8 }}
          value={username} onChange={(e) => setUsername(e.target.value)} onPressEnter={() => load()} allowClear />
        <Select value={result} onChange={(v) => { setResult(v); load(username, v); }} style={{ width: 120, marginRight: 8 }}
          options={[{ value: "all", label: "全部" }, ...Object.entries(RESULT_META).map(([v, m]) => ({ value: v, label: m.label }))]} />
        <Button icon={<ReloadOutlined />} onClick={() => load()} loading={loading} />
      </>}>
        <Table<AuthEvent> rowKey={(e) => `${e.time}-${e.username}-${e.result}-${e.method}`}
          loading={loading} dataSource={rows} pagination={{ pageSize: 15, showSizeChanger: false }} size="small"
          columns={[
            { title: "时间", dataIndex: "time", width: 170, render: (t: string) => new Date(t).toLocaleString("zh-CN", { hour12: false }) },
            { title: "用户", dataIndex: "username", width: 120 },
            { title: "协议", dataIndex: "protocol", width: 85, render: (p: string) => p === "tacacs" ? <Tag color="blue">T+</Tag> : <Tag color="green">R</Tag> },
            { title: "方式", dataIndex: "method", width: 80, render: (m: string) => m === "mab" ? <Tag color="cyan">MAB</Tag> : m?.toUpperCase() || "-" },
            { title: "结果", dataIndex: "result", width: 100, render: (r: string) => { const m = RESULT_META[r]; return m ? <Tag color={m.color}>{m.label}</Tag> : <Tag>{r}</Tag>; } },
            { title: "原因", dataIndex: "reason", ellipsis: true, render: (r: string) => r || "-" },
            { title: "节点", dataIndex: "node", width: 100 },
          ]} />
      </Card>
    </div>
  );
}
