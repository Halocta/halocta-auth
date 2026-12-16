import { useEffect, useState } from "react";
import {
  Button, Card, Col, Descriptions, Divider, Drawer, Form, Input,
  Row, Select, Space, Spin, Table, Tabs, Tag, Typography, message,
} from "antd";
import {
  ArrowLeftOutlined, EditOutlined, KeyOutlined,
  SafetyCertificateOutlined,
} from "@ant-design/icons";
import { useNavigate, useParams } from "react-router-dom";
import { api, errMsg, Device, AuthEvent } from "../api";
import SessionTimelineDrawer from "../components/SessionTimeline";
import VendorGuide from "../components/VendorGuide";

export default function DeviceDetailPage() {
  const { name } = useParams<{ name: string }>();
  const navigate = useNavigate();
  const [device, setDevice] = useState<Device | null>(null);
  const [loading, setLoading] = useState(true);
  const [editOpen, setEditOpen] = useState(false);
  const [timelineId, setTimelineId] = useState<string | null>(null);
  const [authEvents, setAuthEvents] = useState<AuthEvent[]>([]);
  const [sessions, setSessions] = useState<{ protocol: string; id: string; username: string; nas?: string; port?: string; started_at: string }[]>([]);
  const [form] = Form.useForm();

  const load = async () => {
    if (!name) return;
    setLoading(true);
    try {
      const { data } = await api.get<{ devices: Device[] }>("/devices");
      const d = data.devices?.find((x) => x.name === name);
      if (d) {
        setDevice(d);
        // Load auth events for this device
        const [ae, ss] = await Promise.all([
          api.get<{ events: AuthEvent[] | null }>("/authlog", { params: { limit: 50 } }),
          api.get<{ sessions: typeof sessions | null }>("/sessions"),
        ]);
        setAuthEvents((ae.data.events ?? []).filter((e) => e.nas_ip === d.ip));
        setSessions(ss.data.sessions ?? []);
      }
    } catch (e) {
      message.error(errMsg(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { void load(); }, [name]);

  const saveEdit = async () => {
    const v = await form.validateFields();
    try {
      await api.put(`/devices/${encodeURIComponent(name!)}`, {
        name, ...v,
        radius_secret: v.radius_secret || undefined,
        tacacs_key: v.tacacs_key || undefined,
      });
      message.success("已保存");
      setEditOpen(false);
      await load();
    } catch (e) { message.error(errMsg(e)); }
  };

  if (loading) return <div style={{ textAlign: "center", padding: 80 }}><Spin size="large" /></div>;
  if (!device) return <Card><Typography.Text type="secondary">设备不存在</Typography.Text></Card>;

  const tacacsKeySet = !!device.tacacs_key;
  const radiusSecretSet = !!device.radius_secret;

  const items = [
    {
      key: "overview",
      label: "概览",
      children: (
        <Row gutter={[16, 16]}>
          <Col span={12}>
            <Card size="small" title="基本信息">
              <Descriptions column={1} size="small">
                <Descriptions.Item label="设备名">{device.name}</Descriptions.Item>
                <Descriptions.Item label="IP / 网段">
                  <code>{device.ip}</code>
                </Descriptions.Item>
                <Descriptions.Item label="厂商">
                  {device.vendor ? <Tag color="blue">{device.vendor.toUpperCase()}</Tag> : <Tag>默认 (Cisco)</Tag>}
                </Descriptions.Item>
                <Descriptions.Item label="设备组">
                  {device.groups?.length
                    ? device.groups.map((g) => <Tag key={g} color="cyan">{g}</Tag>)
                    : <Tag>未分组</Tag>}
                </Descriptions.Item>
              </Descriptions>
            </Card>
          </Col>
          <Col span={12}>
            <Card size="small" title="协议状态"
              extra={<Button size="small" icon={<EditOutlined />} onClick={() => { form.setFieldsValue(device); setEditOpen(true); }}>编辑</Button>}>
              <Space direction="vertical" style={{ width: "100%" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <Space>
                    <SafetyCertificateOutlined style={{ color: tacacsKeySet ? "#049fd9" : "#ccc" }} />
                    <span>TACACS+ 设备管理</span>
                  </Space>
                  <Tag color={tacacsKeySet ? "success" : "default"}>
                    {tacacsKeySet ? "独立密钥" : "使用全局密钥"}
                  </Tag>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <Space>
                    <KeyOutlined style={{ color: radiusSecretSet ? "#4caf50" : "#ccc" }} />
                    <span>RADIUS 用户接入</span>
                  </Space>
                  <Tag color={radiusSecretSet ? "success" : "default"}>
                    {radiusSecretSet ? "已配置" : "未配置"}
                  </Tag>
                </div>
              </Space>
            </Card>
          </Col>
        </Row>
      ),
    },
    {
      key: "auth-history",
      label: "认证历史",
      children: (
        <Table<AuthEvent>
          rowKey={(e) => `${e.time}-${e.username}-${e.result}`}
          dataSource={authEvents}
          pagination={{ pageSize: 10, showSizeChanger: false }}
          size="small"
          locale={{ emptyText: "此设备暂无认证记录" }}
          columns={[
            { title: "时间", dataIndex: "time", width: 170,
              render: (t: string) => new Date(t).toLocaleString("zh-CN", { hour12: false }) },
            { title: "用户", dataIndex: "username", width: 120 },
            { title: "方式", dataIndex: "method", width: 80 },
            { title: "结果", dataIndex: "result", width: 100,
              render: (r: string) => r === "success" ? <Tag color="success">成功</Tag> : <Tag color="error">{r}</Tag> },
            { title: "原因", dataIndex: "reason", ellipsis: true },
          ]}
        />
      ),
    },
    {
      key: "config-guide",
      label: "配置指导",
      children: <VendorGuide vendor={device.vendor || "cisco"} server={device.ip} key={device.tacacs_key || "<全局密钥>"} />,
    },
    {
      key: "sessions",
      label: "活跃会话",
      children: (
        <Table
          rowKey={(s: typeof sessions[0]) => `${s.protocol}-${s.id}`}
          dataSource={sessions}
          pagination={false}
          size="small"
          locale={{ emptyText: "此设备当前无在线会话" }}
          columns={[
            { title: "协议", dataIndex: "protocol", width: 90,
              render: (p: string) => p === "tacacs" ? <Tag color="blue">TACACS+</Tag> : <Tag color="green">RADIUS</Tag> },
            { title: "用户", dataIndex: "username", width: 130 },
            { title: "会话 ID", dataIndex: "id", width: 140 },
            { title: "上线时间", dataIndex: "started_at", width: 170,
              render: (t: string) => t ? new Date(t).toLocaleString("zh-CN", { hour12: false }) : "-" },
          ]}
        />
      ),
    },
  ];

  return (
    <div>
      <SessionTimelineDrawer sessionId={timelineId} onClose={() => setTimelineId(null)} />

      {/* Header with back button */}
      <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 16 }}>
        <Button icon={<ArrowLeftOutlined />} onClick={() => navigate("/devices")} type="text" />
        <Typography.Title level={4} style={{ margin: 0 }}>{device.name}</Typography.Title>
        <Tag color="blue">{device.ip}</Tag>
        {device.vendor && <Tag color="geekblue">{device.vendor.toUpperCase()}</Tag>}
      </div>

      <Card styles={{ body: { padding: "0 16px 16px" } }}>
        <Tabs items={items} size="small" />
      </Card>

      {/* Edit Drawer */}
      <Drawer title={`编辑设备 · ${name}`} open={editOpen} onClose={() => setEditOpen(false)} width={420}>
        <Form form={form} layout="vertical">
          <Form.Item name="ip" label="IP / 网段" rules={[{ required: true }]}>
            <Input placeholder="192.0.2.3 或 192.0.2.0/24" />
          </Form.Item>
          <Form.Item name="vendor" label="设备厂商">
            <Select allowClear placeholder="自动（Cisco 兼容）" showSearch optionFilterProp="label"
              options={[
                { value: "cisco", label: "Cisco IOS/IOS-XE" },
                { value: "cisco-asa", label: "Cisco ASA" },
                { value: "cisco-nxos", label: "Cisco NX-OS" },
                { value: "cisco-iosxr", label: "Cisco IOS-XR" },
                { value: "huawei", label: "Huawei 华为" },
                { value: "h3c", label: "H3C 新华三" },
                { value: "zte", label: "ZTE 中兴" },
                { value: "juniper", label: "Juniper" },
                { value: "fortinet", label: "Fortinet" },
                { value: "paloalto", label: "Palo Alto" },
                { value: "f5", label: "F5 BIG-IP" },
                { value: "arista", label: "Arista EOS" },
                { value: "aruba", label: "Aruba / HPE" },
                { value: "ruckus", label: "Ruckus / Brocade" },
                { value: "nokia", label: "Nokia SR OS" },
                { value: "mikrotik", label: "MikroTik" },
              ]} />
          </Form.Item>
          <Form.Item name="groups" label="设备组">
            <Select mode="tags" open={false} placeholder="按标签添加" />
          </Form.Item>
          <Divider>TACACS+ 配置</Divider>
          <Form.Item name="tacacs_key" label="TACACS+ 共享密钥"
            tooltip="留空保持不变；新建设备时留空则使用全局密钥">
            <Input.Password placeholder="留空保持不变" />
          </Form.Item>
          <Divider>RADIUS 配置</Divider>
          <Form.Item name="radius_secret" label="RADIUS 共享密钥">
            <Input.Password placeholder="留空保持不变" />
          </Form.Item>
          <Button type="primary" onClick={saveEdit} block>保存</Button>
        </Form>
      </Drawer>
    </div>
  );
}
