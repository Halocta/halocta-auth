import { useEffect, useState } from "react";
import { Button, Card, Table, Tag, message } from "antd";
import { ReloadOutlined } from "@ant-design/icons";
import { api, errMsg } from "../api";
import SessionTimelineDrawer from "../components/SessionTimeline";

interface SessionEntry {
  protocol: string;
  id: string;
  username: string;
  nas?: string;
  port?: string;
  started_at: string;
}

export default function SessionsPage() {
  const [rows, setRows] = useState<SessionEntry[]>([]);
  const [timelineId, setTimelineId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [supported, setSupported] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ sessions: SessionEntry[] }>("/sessions");
      setRows(data.sessions ?? []);
      setSupported(true);
    } catch (e) {
      if (String(e).includes("501")) setSupported(false);
      else message.error(errMsg(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    const t = setInterval(load, 5000); // live view while sessions come and go
    return () => clearInterval(t);
  }, []);

  return (
    <>
      <SessionTimelineDrawer sessionId={timelineId} onClose={() => setTimelineId(null)} />
      <Card
        title="在线会话"
      extra={<Button icon={<ReloadOutlined />} onClick={load} loading={loading} size="small" />}
    >
      {supported ? (
        <Table<SessionEntry>
          rowKey={(e) => `${e.protocol}-${e.id}`}
          dataSource={rows}
          loading={loading}
          pagination={false}
          onRow={(record) => ({
            onClick: () => record.protocol === "tacacs" && setTimelineId(record.id),
            style: { cursor: record.protocol === "tacacs" ? "pointer" : "default" },
          })}
          locale={{ emptyText: "当前没有在线会话" }}
          columns={[
            {
              title: "协议",
              dataIndex: "protocol",
              width: 100,
              render: (p: string) =>
                p === "tacacs" ? <Tag color="blue">TACACS+</Tag> : <Tag color="green">RADIUS</Tag>,
            },
            { title: "用户", dataIndex: "username", width: 140 },
            { title: "会话 ID", dataIndex: "id", width: 140 },
            { title: "设备 / NAS", dataIndex: "nas" },
            { title: "端口", dataIndex: "port", width: 100 },
            {
              title: "上线时间",
              dataIndex: "started_at",
              width: 180,
              render: (t: string) => (t ? new Date(t).toLocaleString("zh-CN", { hour12: false }) : "-"),
            },
          ]}
        />
      ) : (
        <div style={{ padding: "40px 0", textAlign: "center", color: "#8a8f99" }}>
          会话注册表需要 Redis：管理面加 <code>-redis-addr</code> 启动后此页展示实时在线会话。
        </div>
      )}
      </Card>
    </>
  );
}
