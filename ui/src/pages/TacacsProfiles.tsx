import { useEffect, useState } from "react";
import { Button, Card, Form, Input, InputNumber, Modal, Select, Table, Tag, Typography, message } from "antd";
import { PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { api, errMsg, TacacsProfile, CommandSet } from "../api";

export default function TacacsProfilesPage() {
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
    if (pr) {
      setEditing(pr.name);
      form.setFieldsValue({ ...pr, args: (pr.args ?? []).join("\n") });
    } else { setEditing(null); form.resetFields(); }
    setOpen(true);
  };

  const submit = async () => {
    const v = await form.validateFields();
    try {
      await api.post("/tacacs-profiles", { ...v,
        priv_lvl: v.priv_lvl ?? null,
        args: (v.args ?? "").split("\n").map((x: string) => x.trim()).filter(Boolean),
      });
      message.success("已保存");
      setOpen(false); await load();
    } catch (e) { message.error(errMsg(e)); }
  };

  const remove = (pr: TacacsProfile) => {
    Modal.confirm({
      title: `删除 TACACS+ 档案 ${pr.name}？`, okButtonProps: { danger: true },
      onOk: async () => { await api.delete(`/tacacs-profiles/${encodeURIComponent(pr.name)}`); message.success("已删除"); await load(); },
    });
  };

  return (
    <Card title="TACACS+ 授权档案（设备管理）" extra={<>
      <Button icon={<ReloadOutlined />} onClick={load} style={{ marginRight: 8 }} />
      <Button type="primary" icon={<PlusOutlined />} onClick={() => openEdit()}>新建档案</Button>
    </>}>
      <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
        设备管理登录的授权内容：特权级、命令集、超时。RADIUS 接入档案不在此处。
      </Typography.Paragraph>
      <Table<TacacsProfile> rowKey="name" loading={loading} dataSource={rows} pagination={false}
        locale={{ emptyText: "暂无 TACACS+ 档案" }}
        columns={[
          { title: "名称", dataIndex: "name", width: 170 },
          { title: "说明", dataIndex: "description" },
          { title: "特权级", width: 90, render: (_, pr) => pr.priv_lvl ?? "-" },
          { title: "命令集", dataIndex: "command_set", width: 150,
            render: (c: string) => c ? <Tag color="blue">{c}</Tag> : <Tag>无</Tag> },
          { title: "空闲/会话超时", width: 140,
            render: (_, pr) => [pr.idle_timeout, pr.session_timeout].filter(Boolean).join(" / ") || "-" },
          { title: "操作", width: 130, render: (_, pr) => (<>
            <a onClick={() => openEdit(pr)} style={{ marginRight: 12 }}>编辑</a>
            <a onClick={() => remove(pr)} style={{ color: "#cf1322" }}>删除</a>
          </>) },
        ]} />
      <Modal title={editing ? `编辑 TACACS+ 档案 · ${editing}` : "新建 TACACS+ 档案"} open={open} onOk={submit}
        onCancel={() => setOpen(false)} width={640} destroyOnClose>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="名称" rules={[{ required: true }]}>
            <Input disabled={!!editing} placeholder="netadmin" />
          </Form.Item>
          <Form.Item name="description" label="说明"><Input /></Form.Item>
          <Form.Item name="priv_lvl" label="特权级 (0-15)">
            <InputNumber min={0} max={15} style={{ width: "100%" }} placeholder="默认 1" />
          </Form.Item>
          <Form.Item name="command_set" label="命令集">
            <Select allowClear placeholder="不限制命令"
              options={cmdSets.map((c) => ({ value: c.name, label: `${c.name}（${c.entries?.length ?? 0} 条）` }))} />
          </Form.Item>
          <Form.Item name="idle_timeout" label="空闲超时（秒）"><Input placeholder="如 600" /></Form.Item>
          <Form.Item name="session_timeout" label="会话超时（秒）"><Input placeholder="如 3600" /></Form.Item>
          <Form.Item name="enable_password" label="Enable 模式密码"
            tooltip="留空则用户登录密码兼作 enable 密码（Cisco 默认行为）">
            <Input.Password placeholder="留空 = 用户自己的密码" />
          </Form.Item>
          <Form.Item name="args" label="附加 av-pairs（每行一条）">
            <Input.TextArea rows={2} placeholder="idletime=30" style={{ fontFamily: "monospace" }} />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
