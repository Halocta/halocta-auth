import { useEffect, useState } from "react";
import {
  Button, Card, Col, Form, Input, InputNumber, Modal, Row, Select,
  Space, Table, Tabs, Tag, Typography, message,
} from "antd";
import { PlusOutlined, ReloadOutlined, KeyOutlined, SafetyCertificateOutlined } from "@ant-design/icons";
import { api, errMsg, TacacsProfile, RadiusProfile, CommandSet } from "../api";

// ─── TACACS+ Profiles Tab ───
function TacacsTab() {
  const [rows, setRows] = useState<TacacsProfile[]>([]);
  const [cmdSets, setCmdSets] = useState<CommandSet[]>([]);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form] = Form.useForm();

  const load = async () => {
    setLoading(true);
    try {
      const [p, c] = await Promise.all([
        api.get<{ tacacs_profiles: TacacsProfile[] }>("/tacacs-profiles"),
        api.get<{ command_sets: CommandSet[] }>("/command-sets"),
      ]);
      setRows(p.data.tacacs_profiles ?? []);
      setCmdSets(c.data.command_sets ?? []);
    } catch (e) { message.error(errMsg(e)); } finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);

  const openEdit = (pr?: TacacsProfile) => {
    if (pr) { setEditing(pr.name); form.setFieldsValue(pr); }
    else { setEditing(null); form.resetFields(); }
    setOpen(true);
  };

  const submit = async () => {
    const v = await form.validateFields();
    try {
      await api.post("/tacacs-profiles", { ...v, priv_lvl: v.priv_lvl ?? null });
      message.success("已保存"); setOpen(false); await load();
    } catch (e) { message.error(errMsg(e)); }
  };

  return (
    <>
      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 12 }}>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          设备管理登录的授权内容：特权级、命令集、超时、Enable 密码
        </Typography.Text>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={load} size="small" />
          <Button type="primary" size="small" icon={<PlusOutlined />} onClick={() => openEdit()}>新建</Button>
        </Space>
      </div>
      <Table<TacacsProfile> rowKey="name" loading={loading} dataSource={rows} size="small" pagination={false}
        onRow={(r) => ({ onClick: () => openEdit(r), style: { cursor: "pointer" } })}
        locale={{ emptyText: "暂无 TACACS+ 档案" }}
        columns={[
          { title: "名称", dataIndex: "name", width: 150, render: (n: string) => <strong>{n}</strong> },
          { title: "说明", dataIndex: "description", ellipsis: true },
          { title: "特权级", width: 70, align: "center", render: (_, p) => p.priv_lvl ?? "-" },
          { title: "命令集", dataIndex: "command_set", width: 130,
            render: (c: string) => c ? <Tag color="blue">{c}</Tag> : <Tag>无限制</Tag> },
          { title: "Enable", dataIndex: "enable_password", width: 70, align: "center",
            render: (v: string) => v ? <Tag color="orange">独立</Tag> : <Tag>用户密码</Tag> },
          { title: "空闲超时", dataIndex: "idle_timeout", width: 80, render: (v: string) => v ? `${v}s` : "-" },
        ]} />
      <Modal title={editing ? `编辑 · ${editing}` : "新建 TACACS+ 档案"} open={open} onOk={submit}
        onCancel={() => setOpen(false)} destroyOnClose>
        <Form form={form} layout="vertical" size="small">
          <Form.Item name="name" label="名称" rules={[{ required: true }]}>
            <Input disabled={!!editing} placeholder="netadmin" />
          </Form.Item>
          <Form.Item name="description" label="说明"><Input placeholder="网络管理员" /></Form.Item>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="priv_lvl" label="特权级 (0-15)">
                <InputNumber min={0} max={15} style={{ width: "100%" }} placeholder="默认 1" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="command_set" label="命令集">
                <Select allowClear placeholder="不限制"
                  options={cmdSets.map((c) => ({ value: c.name, label: `${c.name} (${c.entries?.length ?? 0}条)` }))} />
              </Form.Item>
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="idle_timeout" label="空闲超时（秒）"><Input placeholder="600" /></Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="enable_password" label="Enable 密码"
                tooltip="留空则用户登录密码兼作 Enable 密码">
                <Input.Password placeholder="留空 = 用户密码" />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>
    </>
  );
}

// ─── RADIUS Profiles Tab ───
function RadiusTab() {
  const [rows, setRows] = useState<RadiusProfile[]>([]);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form] = Form.useForm();

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ radius_profiles: RadiusProfile[] }>("/radius-profiles");
      setRows(data.radius_profiles ?? []);
    } catch (e) { message.error(errMsg(e)); } finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);

  const openEdit = (pr?: RadiusProfile) => {
    if (pr) { setEditing(pr.name); form.setFieldsValue(pr); }
    else { setEditing(null); form.resetFields(); }
    setOpen(true);
  };

  const submit = async () => {
    const v = await form.validateFields();
    try {
      await api.post("/radius-profiles", v);
      message.success("已保存"); setOpen(false); await load();
    } catch (e) { message.error(errMsg(e)); }
  };

  return (
    <>
      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 12 }}>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          网络接入的授权属性：VLAN、会话限制
        </Typography.Text>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={load} size="small" />
          <Button type="primary" size="small" icon={<PlusOutlined />} onClick={() => openEdit()}>新建</Button>
        </Space>
      </div>
      <Table<RadiusProfile> rowKey="name" loading={loading} dataSource={rows} size="small" pagination={false}
        onRow={(r) => ({ onClick: () => openEdit(r), style: { cursor: "pointer" } })}
        locale={{ emptyText: "暂无 RADIUS 档案" }}
        columns={[
          { title: "名称", dataIndex: "name", width: 150, render: (n: string) => <strong>{n}</strong> },
          { title: "说明", dataIndex: "description", ellipsis: true },
          { title: "VLAN", dataIndex: "vlan", width: 80, align: "center",
            render: (v: string) => v ? <Tag color="green">{v}</Tag> : "-" },
          { title: "超时", dataIndex: "session_timeout", width: 70, align: "center",
            render: (v: string) => v ? `${v}s` : "-" },
          { title: "过滤器", dataIndex: "filter_id", width: 120 },
        ]} />
      <Modal title={editing ? `编辑 · ${editing}` : "新建 RADIUS 档案"} open={open} onOk={submit}
        onCancel={() => setOpen(false)} destroyOnClose>
        <Form form={form} layout="vertical" size="small">
          <Form.Item name="name" label="名称" rules={[{ required: true }]}>
            <Input disabled={!!editing} placeholder="wired-access" />
          </Form.Item>
          <Form.Item name="description" label="说明"><Input placeholder="有线接入" /></Form.Item>
          <Row gutter={12}>
            <Col span={8}><Form.Item name="vlan" label="VLAN"><Input placeholder="100" /></Form.Item></Col>
            <Col span={8}><Form.Item name="session_timeout" label="超时（秒）"><Input placeholder="3600" /></Form.Item></Col>
            <Col span={8}><Form.Item name="filter_id" label="过滤器"><Input /></Form.Item></Col>
          </Row>
        </Form>
      </Modal>
    </>
  );
}

export default function ProfilesPage() {
  return (
    <Card styles={{ body: { padding: "12px 16px" } }}>
      <Tabs
        size="small"
        items={[
          {
            key: "tacacs",
            label: <Space size={4}><SafetyCertificateOutlined />TACACS+ 设备管理</Space>,
            children: <TacacsTab />,
          },
          {
            key: "radius",
            label: <Space size={4}><KeyOutlined />RADIUS 用户接入</Space>,
            children: <RadiusTab />,
          },
        ]}
      />
    </Card>
  );
}
