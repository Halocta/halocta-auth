import { useEffect, useState } from "react";
import { Descriptions, Drawer, Spin, Tag, Timeline, Typography } from "antd";
import { ClockCircleOutlined, CodeOutlined, UserOutlined } from "@ant-design/icons";
import { api } from "../api";

export interface SessionDetail {
  session_id: string;
  username: string;
  port: string;
  rem_addr: string;
  start_time: string;
  stop_time?: string;
  duration?: string;
  commands: { time: string; cmd: string }[];
}

export default function SessionTimelineDrawer({
  sessionId,
  onClose,
}: {
  sessionId: string | null;
  onClose: () => void;
}) {
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!sessionId) {
      setDetail(null);
      return;
    }
    setLoading(true);
    api
      .get<SessionDetail>(`/sessions/${sessionId}/timeline`)
      .then(({ data }) => setDetail(data))
      .catch(() => setDetail(null))
      .finally(() => setLoading(false));
  }, [sessionId]);

  return (
    <Drawer
      title={`会话详情 · ${sessionId ?? ""}`}
      open={!!sessionId}
      onClose={onClose}
      width={520}
    >
      {loading ? (
        <div style={{ textAlign: "center", padding: 60 }}>
          <Spin size="large" />
        </div>
      ) : detail ? (
        <>
          <Descriptions column={1} size="small" bordered style={{ marginBottom: 20 }}>
            <Descriptions.Item label={<><UserOutlined /> 用户</>}>
              {detail.username}
            </Descriptions.Item>
            <Descriptions.Item label="端口">{detail.port || "-"}</Descriptions.Item>
            <Descriptions.Item label="来源">{detail.rem_addr || "-"}</Descriptions.Item>
            <Descriptions.Item label={<><ClockCircleOutlined /> 开始</>}>
              {detail.start_time ? new Date(detail.start_time).toLocaleString("zh-CN", { hour12: false }) : "-"}
            </Descriptions.Item>
            {detail.stop_time && (
              <Descriptions.Item label="结束">
                {new Date(detail.stop_time).toLocaleString("zh-CN", { hour12: false })}
              </Descriptions.Item>
            )}
            {detail.duration && (
              <Descriptions.Item label="时长">
                <Tag color="blue">{detail.duration}</Tag>
              </Descriptions.Item>
            )}
          </Descriptions>

          <Typography.Title level={5}>
            <CodeOutlined /> 命令时间线
          </Typography.Title>
          {detail.commands?.length > 0 ? (
            <Timeline
              items={detail.commands.map((c, i) => ({
                key: i,
                color: i === detail.commands.length - 1 ? "green" : "blue",
                children: (
                  <div>
                    <Typography.Text type="secondary" style={{ fontSize: 11, display: "block" }}>
                      {new Date(c.time).toLocaleTimeString("zh-CN", { hour12: false })}
                    </Typography.Text>
                    <code style={{
                      background: "#f5f5f5", padding: "2px 8px", borderRadius: 4,
                      fontSize: 13, display: "inline-block", marginTop: 2,
                    }}>
                      {c.cmd}
                    </code>
                  </div>
                ),
              }))}
            />
          ) : (
            <Typography.Text type="secondary">
              此会话没有记录到命令（可能是一次纯登录/登出）
            </Typography.Text>
          )}
        </>
      ) : (
        <Typography.Text type="secondary">会话数据已过期或不存在</Typography.Text>
      )}
    </Drawer>
  );
}
