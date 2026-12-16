import { useEffect, useState } from "react";
import { Button, Card, Table, Tag, Typography, message } from "antd";
import { ReloadOutlined } from "@ant-design/icons";
import { api, errMsg } from "../api";

interface AuditRow {
  time: string;
  username: string;
  action: string;
  detail: string;
}

const ACTION_LABEL: Record<string, { label: string; color: string }> = {
  "user.create": { label: "创建用户", color: "green" },
  "user.update": { label: "修改用户", color: "blue" },
  "user.delete": { label: "删除用户", color: "red" },
  "user.unlock": { label: "解除锁定", color: "orange" },
  "device.upsert": { label: "保存设备", color: "cyan" },
  "device.update": { label: "修改设备", color: "cyan" },
  "device.delete": { label: "删除设备", color: "red" },
  "policy.upsert": { label: "保存策略", color: "purple" },
  "policy.delete": { label: "删除策略", color: "red" },
  "identity_source.upsert": { label: "保存身份源", color: "geekblue" },
  "identity_source.delete": { label: "删除身份源", color: "red" },
};

export default function AuditPage() {
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ entries: AuditRow[] }>("/audit", { params: { limit: 200 } });
      setRows(data.entries ?? []);
    } catch (e) {
      message.error(errMsg(e));
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => {
    void load();
  }, []);

  return (
    <Card
      title="管理审计"
      extra={<Button icon={<ReloadOutlined />} onClick={load} loading={loading} size="small" />}
    >
      <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
        管理面的每一次写操作（建删改、解锁）都会记录，不可篡改。
      </Typography.Paragraph>
      <Table<AuditRow>
        rowKey={(r) => `${r.time}-${r.action}-${r.username}`}
        dataSource={rows}
        loading={loading}
        pagination={{ pageSize: 15, showSizeChanger: false }}
        columns={[
          { title: "时间", dataIndex: "time", width: 190, render: (t: string) => new Date(t).toLocaleString("zh-CN", { hour12: false }) },
          { title: "管理员", dataIndex: "username", width: 120 },
          {
            title: "操作", dataIndex: "action", width: 130,
            render: (a: string) => {
              const m = ACTION_LABEL[a];
              return m ? <Tag color={m.color}>{m.label}</Tag> : <Tag>{a}</Tag>;
            },
          },
          { title: "对象", render: (_, r) => detailOf(r) },
        ]}
      />
    </Card>
  );
}

function detailOf(r: AuditRow): string {
  try {
    const d = JSON.parse(r.detail || "{}");
    return d.username ?? d.name ?? Object.values(d).join(", ") ?? "-";
  } catch {
    return "-";
  }
}
