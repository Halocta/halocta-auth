import { useEffect, useState } from "react";
import { Button, Card, Input, Segmented, Select, Table, Tag, message } from "antd";
import { ReloadOutlined, SearchOutlined } from "@ant-design/icons";

function fmtKB(n: number): string {
  return n >= 1048576 ? `${(n / 1048576).toFixed(1)}MB` : `${Math.round(n / 1024)}KB`;
}
import { api, errMsg, AcctEvent } from "../api";
import SessionTimelineDrawer from "../components/SessionTimeline";

export default function AcctPage() {
  const [rows, setRows] = useState<AcctEvent[]>([]);
  const [timelineId, setTimelineId] = useState<string | null>(null);
  const [username, setUsername] = useState("");
  const [limit, setLimit] = useState(50);
  const [loading, setLoading] = useState(false);
  const [proto, setProto] = useState<"all" | "tacacs" | "radius">("all");

  const load = async (u = username) => {
    setLoading(true);
    try {
      const { data } = await api.get<{ events: AcctEvent[] | null }>("/acct", {
        params: { username: u || undefined, limit },
      });
      setRows(data.events ?? []);
    } catch (e) {
      message.error(errMsg(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <>
      <SessionTimelineDrawer sessionId={timelineId} onClose={() => setTimelineId(null)} />
      <Card
      title="计费记录"
      extra={
        <>
          <Input
            placeholder="按用户名过滤"
            prefix={<SearchOutlined />}
            style={{ width: 200, marginRight: 8 }}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            onPressEnter={() => load()}
            allowClear
          />
          <Select
            value={limit}
            onChange={setLimit}
            style={{ width: 110, marginRight: 8 }}
            options={[20, 50, 100, 200, 500].map((n) => ({ value: n, label: `${n} 条` }))}
          />
          <Button icon={<ReloadOutlined />} onClick={() => load()} loading={loading} />
        </>
      }
    >
      <Segmented
        value={proto}
        onChange={(v) => setProto(v as typeof proto)}
        options={[
          { value: "all", label: "全部" },
          { value: "tacacs", label: "TACACS+" },
          { value: "radius", label: "RADIUS" },
        ]}
        style={{ marginBottom: 12 }}
      />
      <Table<AcctEvent>
        rowKey={(e) => `${e.time}-${e.session}-${e.kind}-${e.username}`}
        loading={loading}
        dataSource={rows.filter((e) => proto === "all" || e.protocol === proto)}
        pagination={{ pageSize: 15, showSizeChanger: false }}
        columns={[
          {
            title: "时间",
            dataIndex: "time",
            width: 180,
            render: (t: string) => new Date(t).toLocaleString("zh-CN", { hour12: false }),
          },
          { title: "用户", dataIndex: "username" },
          {
            title: "协议",
            dataIndex: "protocol",
            width: 90,
            render: (p: string) =>
              p === "tacacs" ? <Tag color="blue">TACACS+</Tag> : <Tag color="green">RADIUS</Tag>,
          },
          {
            title: "类型",
            dataIndex: "kind",
            width: 70,
            render: (k: string) =>
              k === "start" ? <Tag color="green">开始</Tag> : k === "stop" ? <Tag>结束</Tag> : <Tag color="blue">更新</Tag>,
          },
          { title: "会话", dataIndex: "session", width: 110 },
          { title: "来源", dataIndex: "source", render: (v: string) => v || "-" },
          {
            title: "流量 (↓/↑)",
            width: 150,
            render: (_, e) =>
              e.in_octets != null ? `${fmtKB(e.in_octets)} / ${fmtKB(e.out_octets ?? 0)}` : "-",
          },
          { title: "命令", dataIndex: "cmd", ellipsis: true, render: (c: string) => c || "-" },
          { title: "节点", dataIndex: "node", width: 110 },
        ]}
      />
      </Card>
    </>
  );
}

