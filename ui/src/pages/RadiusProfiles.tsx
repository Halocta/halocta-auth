import { useEffect, useState } from "react";
import { Button, Card, Form, Input, Modal, Table, Tag, Typography, message } from "antd";
import { PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { api, errMsg, RadiusProfile } from "../api";

export default function RadiusProfilesPage() {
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
      message.success("已保存");
      setOpen(false); await load();
    } catch (e) { message.error(errMsg(e)); }
  };

  const remove = (pr: RadiusProfile) => {
    Modal.confirm({
      title: `删除 RADIUS 档案 ${pr.name}？`, okButtonProps: { danger: true },
      onOk: async () => { await api.delete(`/radius-profiles/${encodeURIComponent(pr.name)}`); message.success("已删除"); await load(); },
    });
  };

  return (
    <Card title="RADIUS 授权档案（用户接入）" extra={<>
      <Button icon={<ReloadOutlined />} onClick={load} style={{ marginRight: 8 }} />
      <Button type="primary" icon={<PlusOutlined />} onClick={() => openEdit()}>新建档案</Button>
    </>}>
      <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
        网络接入的授权属性：VLAN、会话限制、过滤器。设备管理档案在 TACACS+ 侧。
      </Typography.Paragraph>
      <Table<RadiusProfile> rowKey="name" loading={loading} dataSource={rows} pagination={false}
        locale={{ emptyText: "暂无 RADIUS 档案" }}
        columns={[
          { title: "名称", dataIndex: "name", width: 180 },
          { title: "说明", dataIndex: "description" },
          { title: "VLAN", dataIndex: "vlan", width: 100,
            render: (v: string) => v ? <Tag color="green">{v}</Tag> : "-" },
          { title: "会话超时", dataIndex: "session_timeout", width: 110,
            render: (v: string) => v ? `${v}s` : "-" },
          { title: "过滤器", dataIndex: "filter_id", width: 130 },
          { title: "操作", width: 130, render: (_, pr) => (<>
            <a onClick={() => openEdit(pr)} style={{ marginRight: 12 }}>编辑</a>
            <a onClick={() => remove(pr)} style={{ color: "#cf1322" }}>删除</a>
          </>) },
        ]} />
      <Modal title={editing ? `编辑 RADIUS 档案 · ${editing}` : "新建 RADIUS 档案"} open={open} onOk={submit}
        onCancel={() => setOpen(false)} destroyOnClose>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="名称" rules={[{ required: true }]}>
            <Input disabled={!!editing} placeholder="wired-access" />
          </Form.Item>
          <Form.Item name="description" label="说明"><Input /></Form.Item>
          <Form.Item name="vlan" label="VLAN"><Input placeholder="如 100" /></Form.Item>
          <Form.Item name="session_timeout" label="会话超时（秒）"><Input placeholder="如 3600" /></Form.Item>
          <Form.Item name="filter_id" label="过滤器 ID"><Input placeholder="如 wired.in" /></Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
