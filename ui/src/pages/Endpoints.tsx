import { useEffect, useState } from "react";
import { Button, Card, Form, Input, Modal, Select, Switch, Table, Tag, Typography, message } from "antd";
import { PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { api, errMsg } from "../api";

interface Endpoint {
  mac: string;
  name: string;
  description?: string;
  groups?: string[] | null;
  enabled: boolean;
}

function formatMAC(v: string): string {
  const hex = v.toLowerCase().replace(/[^0-9a-f]/g, "");
  return (hex.match(/.{1,2}/g) ?? []).join(":");
}

export default function EndpointsPage() {
  const [rows, setRows] = useState<Endpoint[]>([]);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form] = Form.useForm();

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ endpoints: Endpoint[] }>("/endpoints");
      setRows(data.endpoints ?? []);
    } catch (e) { message.error(errMsg(e)); } finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);

  const openEdit = (ep?: Endpoint) => {
    if (ep) { setEditing(ep.mac); form.setFieldsValue(ep); }
    else { setEditing(null); form.resetFields(); form.setFieldsValue({ enabled: true }); }
    setOpen(true);
  };

  const submit = async () => {
    const v = await form.validateFields();
    const mac = formatMAC(v.mac);
    try {
      await api.post("/endpoints", { ...v, mac });
      message.success("已保存，哑终端即刻可认证");
      setOpen(false); await load();
    } catch (e) { message.error(errMsg(e)); }
  };

  const remove = (ep: Endpoint) => {
    Modal.confirm({
      title: `删除终端 ${ep.name || ep.mac}？`, okButtonProps: { danger: true },
      content: "该 MAC 将立即无法通过 MAB 认证。",
      onOk: async () => { await api.delete(`/endpoints/${encodeURIComponent(ep.mac)}`); message.success("已删除"); await load(); },
    });
  };

  return (
    <Card title="接入终端（MAB）" extra={<>
      <Button icon={<ReloadOutlined />} onClick={load} style={{ marginRight: 8 }} />
      <Button type="primary" icon={<PlusOutlined />} onClick={() => openEdit()}>注册终端</Button>
    </>}>
      <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
        哑终端（打印机、摄像头、IoT）通过 MAC 地址认证接入网络——无需用户名密码，交换机自动以 MAC 发起 MAB 请求。
      </Typography.Paragraph>
      <Table<Endpoint> rowKey="mac" loading={loading} dataSource={rows} pagination={false}
        locale={{ emptyText: "暂无注册终端——注册后哑终端即可通过 MAB 接入" }}
        columns={[
          { title: "MAC 地址", dataIndex: "mac", width: 180, render: (m: string) => <code>{m}</code> },
          { title: "名称", dataIndex: "name", width: 140 },
          { title: "说明", dataIndex: "description" },
          { title: "终端组", render: (_, ep) => (ep.groups?.length
            ? ep.groups.map((g) => <Tag key={g} color="cyan">{g}</Tag>) : <Tag>未分组</Tag>) },
          { title: "状态", dataIndex: "enabled", width: 80,
            render: (e: boolean) => e ? <Tag color="success">启用</Tag> : <Tag color="error">禁用</Tag> },
          { title: "操作", width: 130, render: (_, ep) => (<>
            <a onClick={() => openEdit(ep)} style={{ marginRight: 12 }}>编辑</a>
            <a onClick={() => remove(ep)} style={{ color: "#cf1322" }}>删除</a>
          </>) },
        ]} />
      <Modal title={editing ? `编辑终端 · ${editing}` : "注册哑终端"} open={open} onOk={submit}
        onCancel={() => setOpen(false)} destroyOnClose>
        <Form form={form} layout="vertical">
          <Form.Item name="mac" label="MAC 地址" rules={[{ required: true }]}
            tooltip="支持 aa:bb:cc:dd:ee:ff 或 aabbccddeeff 格式，自动标准化">
            <Input placeholder="AA:BB:CC:DD:EE:FF" disabled={!!editing} />
          </Form.Item>
          <Form.Item name="name" label="名称"><Input placeholder="lab-printer" /></Form.Item>
          <Form.Item name="description" label="说明"><Input placeholder="HP LaserJet P4014" /></Form.Item>
          <Form.Item name="groups" label="终端组"
            tooltip={"组名对应策略中的用户组条件，如 printers 组可命中 VLAN 100 策略"}>
            <Select mode="tags" open={false} placeholder="如 printers" />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
