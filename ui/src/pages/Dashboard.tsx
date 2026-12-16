import { useEffect, useState } from "react";
import { Avatar, Button, Card, Col, Row, Table, Tag, message } from "antd";
import {
  ReloadOutlined, TeamOutlined, ClusterOutlined, SafetyCertificateOutlined,
  CheckCircleOutlined, CloseCircleOutlined, LockOutlined, LinkOutlined,
} from "@ant-design/icons";
import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Legend,
  CartesianGrid, PieChart, Pie, Cell,
} from "recharts";
import { api, errMsg, AcctEvent } from "../api";

interface Stats {
  users: number;
  devices: number;
  policies: number;
  events_today: number;
  active_users_24h: number;
  activity_24h: { hour: string; tacacs: number; radius: number }[];
}

const PIE_COLORS = ["#1668dc", "#52c41a", "#722ed1", "#fa8c16"];

function KPI({ icon, color, label, value, sub }: {
  icon: React.ReactNode; color: string; label: string; value: React.ReactNode; sub?: string;
}) {
  return (
    <Card styles={{ body: { padding: "14px 16px" } }}>
      <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
        <Avatar size={40} style={{ background: color, fontSize: 18 }}>{icon}</Avatar>
        <div>
          <div style={{ color: "#8a8f99", fontSize: 12 }}>{label}</div>
          <div style={{ fontSize: 22, fontWeight: 700, lineHeight: 1.2 }}>{value}</div>
          {sub && <div style={{ color: "#b0b5be", fontSize: 11 }}>{sub}</div>}
        </div>
      </div>
    </Card>
  );
}

export default function DashboardPage() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [recent, setRecent] = useState<AcctEvent[]>([]);
  const [authStats, setAuthStats] = useState<{ success: number; fail: number; locked: number }>({ success: 0, fail: 0, locked: 0 });
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const [st, acct, alog] = await Promise.all([
        api.get<Stats>("/stats"),
        api.get<{ events: AcctEvent[] | null }>("/acct", { params: { limit: 10 } }),
        api.get<{ events: { result: string }[] | null }>("/authlog", { params: { limit: 200 } }),
      ]);
      setStats(st.data);
      setRecent(acct.data.events ?? []);
      const evts = alog.data.events ?? [];
      setAuthStats({
        success: evts.filter((e) => e.result === "success").length,
        fail: evts.filter((e) => ["invalid", "denied", "mfa_fail", "error"].includes(e.result)).length,
        locked: evts.filter((e) => e.result === "locked").length,
      });
    } catch (e) {
      message.error(errMsg(e));
    } finally { setLoading(false); }
  };
  useEffect(() => {
    void load();
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, []);

  const pieData = stats ? [
    { name: "TACACS+", value: stats.activity_24h?.reduce((s, h) => s + h.tacacs, 0) || 0 },
    { name: "RADIUS", value: stats.activity_24h?.reduce((s, h) => s + h.radius, 0) || 0 },
  ] : [];

  const totalAuth = authStats.success + authStats.fail + authStats.locked;
  const successRate = totalAuth > 0 ? Math.round((authStats.success / totalAuth) * 100) : 100;

  return (
    <div>
      {/* KPI row (ISE-style) */}
      <Row gutter={[12, 12]}>
        <Col span={4}><KPI icon={<TeamOutlined />} color="#1668dc" label="有效用户" value={stats?.users ?? "-"} /></Col>
        <Col span={4}><KPI icon={<ClusterOutlined />} color="#13c2c2" label="接入设备" value={stats?.devices ?? "-"} /></Col>
        <Col span={4}><KPI icon={<SafetyCertificateOutlined />} color="#722ed1" label="策略" value={stats?.policies ?? "-"} /></Col>
        <Col span={4}><KPI icon={<CheckCircleOutlined />} color="#52c41a" label="认证成功" value={authStats.success} sub={`${successRate}% 成功率`} /></Col>
        <Col span={4}><KPI icon={<CloseCircleOutlined />} color="#ff4d4f" label="认证失败" value={authStats.fail} /></Col>
        <Col span={4}><KPI icon={<LockOutlined />} color="#fa8c16" label="账户锁定" value={authStats.locked} /></Col>
      </Row>

      {/* Charts row */}
      <Row gutter={[12, 12]} style={{ marginTop: 12 }}>
        <Col span={17}>
          <Card title="24 小时认证活动" extra={<Button icon={<ReloadOutlined />} onClick={load} loading={loading} size="small" />}>
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={stats?.activity_24h ?? []} margin={{ top: 4, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#eef0f4" />
                <XAxis dataKey="hour" tick={{ fontSize: 10 }} interval={3} />
                <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
                <Tooltip />
                <Legend />
                <Bar dataKey="tacacs" name="TACACS+" fill="#1668dc" radius={[2, 2, 0, 0]} />
                <Bar dataKey="radius" name="RADIUS" fill="#52c41a" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </Card>
        </Col>
        <Col span={7}>
          <Card title="协议分布" styles={{ body: { display: "flex", alignItems: "center", justifyContent: "center" } }}>
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={45} outerRadius={75} paddingAngle={4}>
                  {pieData.map((_, i) => <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />)}
                </Pie>
                <Tooltip />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </Card>
        </Col>
      </Row>

      {/* Recent events (ISE-style compact table) */}
      <Card title="最近认证与计费" styles={{ body: { padding: 0 } }} style={{ marginTop: 12 }}
        extra={<Tag color="processing"><LinkOutlined /> {stats?.active_users_24h ?? 0} 活跃用户 (24h)</Tag>}>
        <Table<AcctEvent>
          rowKey={(e) => `${e.time}-${e.session}-${e.kind}-${e.username}`}
          dataSource={recent}
          pagination={false}
          size="small"
          columns={[
            { title: "时间", dataIndex: "time", width: 170, render: (t: string) => new Date(t).toLocaleString("zh-CN", { hour12: false }) },
            { title: "用户", dataIndex: "username", width: 100 },
            { title: "协议", dataIndex: "protocol", width: 90, render: (p: string) => p === "tacacs" ? <Tag color="blue">T+</Tag> : <Tag color="green">R</Tag> },
            { title: "事件", dataIndex: "kind", width: 70, render: (k: string) => k === "start" ? <Tag color="success">上线</Tag> : <Tag>下线</Tag> },
            { title: "来源", dataIndex: "source", ellipsis: true, render: (v: string) => v || "-" },
            { title: "命令", dataIndex: "cmd", ellipsis: true, render: (c: string, e) => c || e.source || "-" },
          ]}
        />
      </Card>
    </div>
  );
}
