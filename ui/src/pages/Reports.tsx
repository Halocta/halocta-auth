import { useEffect, useState } from "react";
import { Card, Col, Progress, Row, Segmented, Table, Tag, Typography, message } from "antd";

import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, CartesianGrid } from "recharts";
import { api, errMsg } from "../api";

interface UserCount { username: string; count: number; success: number }
interface FailureEntry { username: string; result: string; count: number }
interface MethodCount { method: string; count: number }
interface Summary {
  total_auths: number;
  success_rate: number;
  top_users: UserCount[];
  top_failures: FailureEntry[];
  method_dist: MethodCount[];
}

const METHOD_COLORS: Record<string, string> = {
  pap: "#1668dc", ascii: "#722ed1", mschapv2: "#13c2c2", mab: "#fa8c16",
};

export default function ReportsPage() {
  const [data, setData] = useState<Summary | null>(null);
  const [period, setPeriod] = useState(168); // 7 days
  

  const load = async (h = period) => {
    void 0;
    try {
      const { data: d } = await api.get<Summary>("/reports/summary", { params: { hours: h } });
      setData(d);
    } catch (e) { message.error(errMsg(e)); } finally { void 0; }
  };
  useEffect(() => { void load(); }, []);

  const periodLabel = period === 24 ? "24 小时" : period === 168 ? "7 天" : "30 天";

  return (
    <div>
      <Card
        title="认证报表"
        extra={
          <Segmented
            value={period}
            onChange={(v) => { const h = v as number; setPeriod(h); load(h); }}
            options={[
              { value: 24, label: "24 小时" },
              { value: 168, label: "7 天" },
              { value: 720, label: "30 天" },
            ]}
          />
        }
      >
        <Row gutter={[16, 16]}>
          <Col span={6}>
            <Card size="small">
              <Typography.Text type="secondary">总认证次数</Typography.Text>
              <div style={{ fontSize: 32, fontWeight: 700 }}>{data?.total_auths ?? "-"}</div>
            </Card>
          </Col>
          <Col span={6}>
            <Card size="small">
              <Typography.Text type="secondary">成功率</Typography.Text>
              <Progress
                type="circle" percent={data?.success_rate ?? 0} size={80}
                strokeColor={(data?.success_rate ?? 0) > 90 ? "#52c41a" : (data?.success_rate ?? 0) > 70 ? "#faad14" : "#ff4d4f"}
              />
            </Card>
          </Col>
          <Col span={12}>
            <Card size="small" title="认证方式分布">
              <ResponsiveContainer width="100%" height={100}>
                <BarChart data={data?.method_dist ?? []} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#eef0f4" />
                  <XAxis type="number" tick={{ fontSize: 11 }} />
                  <YAxis dataKey="method" type="category" tick={{ fontSize: 11 }} width={70} />
                  <Tooltip />
                  <Bar dataKey="count" name="次数">
                    {(data?.method_dist ?? []).map((m, i) => (
                      <Bar key={i} dataKey="count" fill={METHOD_COLORS[m.method] ?? "#8c8c8c"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </Card>
          </Col>
        </Row>
      </Card>

      <Row gutter={[16, 16]} style={{ marginTop: 12 }}>
        <Col span={12}>
          <Card title={`活跃用户 Top 10（${periodLabel}）`} size="small" styles={{ body: { padding: 0 } }}>
            <Table<UserCount>
              rowKey="username"
              dataSource={data?.top_users ?? []}
              pagination={false}
              size="small"
              columns={[
                { title: "用户", dataIndex: "username" },
                { title: "总次数", dataIndex: "count", width: 90, sorter: (a, b) => b.count - a.count },
                { title: "成功", dataIndex: "success", width: 80,
                  render: (s: number, r) => (
                    <span>
                      <Tag color={s === r.count ? "success" : "warning"}>{s}</Tag>
                      <span style={{ color: "#999", fontSize: 11 }}>({Math.round(s / r.count * 100)}%)</span>
                    </span>
                  ) },
              ]}
            />
          </Card>
        </Col>
        <Col span={12}>
          <Card title={`失败热点 Top 10（${periodLabel}）`} size="small" styles={{ body: { padding: 0 } }}>
            <Table<FailureEntry>
              rowKey={(f) => `${f.username}-${f.result}`}
              dataSource={data?.top_failures ?? []}
              pagination={false}
              size="small"
              locale={{ emptyText: "无失败记录 🎉" }}
              columns={[
                { title: "用户", dataIndex: "username" },
                { title: "结果", dataIndex: "result", width: 100,
                  render: (r: string) => {
                    const map: Record<string, { label: string; color: string }> = {
                      invalid: { label: "密码错误", color: "error" },
                      locked: { label: "锁定", color: "warning" },
                      denied: { label: "策略拒绝", color: "error" },
                      mfa_fail: { label: "MFA 失败", color: "error" },
                    };
                    const m = map[r];
                    return m ? <Tag color={m.color}>{m.label}</Tag> : <Tag>{r}</Tag>;
                  } },
                { title: "次数", dataIndex: "count", width: 70, sorter: (a, b) => b.count - a.count },
              ]}
            />
          </Card>
        </Col>
      </Row>
    </div>
  );
}
