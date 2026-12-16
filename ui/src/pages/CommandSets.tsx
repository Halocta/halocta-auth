import { useEffect, useState } from "react";
import { Button, Card, Form, Input, Modal, Select, Space, Table, Tag, Typography, message } from "antd";
import { PlusOutlined, ReloadOutlined, DeleteOutlined } from "@ant-design/icons";
import { api, errMsg, CommandSet, CommandRule } from "../api";


// ─── 预设模板（一键创建）───
const PRESETS: CommandSet[] = [
  {
    name: "readonly",
    description: "只读查看（show 命令 + ping/traceroute）",
    default_action: "deny" as const,
    entries: [
      { action: "permit", pattern: "show .*", comment: "所有查看命令" },
      { action: "permit", pattern: "ping .*", comment: "连通性测试" },
      { action: "permit", pattern: "traceroute .*", comment: "路由追踪" },
      { action: "permit", pattern: "(exit|logout)", comment: "退出" },
    ],
  },
  {
    name: "operator",
    description: "日常运维（只读 + 保存配置 + 重启端口）",
    default_action: "deny" as const,
    entries: [
      { action: "permit", pattern: "show .*" },
      { action: "permit", pattern: "ping .*" },
      { action: "permit", pattern: "traceroute .*" },
      { action: "permit", pattern: "copy running-config startup-config" },
      { action: "permit", pattern: "(shutdown|no shutdown)" },
      { action: "permit", pattern: "clear counters" },
      { action: "deny", pattern: "show running-config (secret|password).*", comment: "敏感配置" },
      { action: "permit", pattern: "(exit|logout)" },
    ],
  },
  {
    name: "full-admin",
    description: "完全管理（允许一切，禁止极少）",
    default_action: "permit" as const,
    entries: [
      { action: "deny", pattern: "reload", comment: "禁止立即重启" },
      { action: "deny", pattern: "write erase", comment: "禁止擦除配置" },
    ],
  },
];

export default function CommandSetsPage() {
  const [rows, setRows] = useState<CommandSet[]>([]);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form] = Form.useForm();

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ command_sets: CommandSet[] }>("/command-sets");
      setRows(data.command_sets ?? []);
    } catch (e) { message.error(errMsg(e)); } finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);

  const openEdit = (cs?: CommandSet) => {
    if (cs && cs.name) {
      setEditing(cs.name);
      form.setFieldsValue({ ...cs, entries: (cs.entries ?? []).map((e) => ({ ...e })) });
    } else {
      setEditing(null);
      form.resetFields();
      form.setFieldsValue({ default_action: "deny", entries: [{ action: "permit", pattern: "show .*" }] });
    }
    setOpen(true);
  };

  const submit = async () => {
    const v = await form.validateFields();
    const entries = (v.entries ?? []).filter((e: CommandRule) => e.pattern?.trim());
    try {
      await api.post("/command-sets", { ...v, entries });
      message.success("已保存");
      setOpen(false);
      await load();
    } catch (e) { message.error(errMsg(e)); }
  };

  const remove = (cs: CommandSet) => {
    Modal.confirm({
      title: `删除命令集 ${cs.name}？`, okButtonProps: { danger: true },
      content: "引用它的授权档案将退回内联命令规则。",
      onOk: async () => { await api.delete(`/command-sets/${encodeURIComponent(cs.name)}`); message.success("已删除"); await load(); },
    });
  };

  return (
    <Card title="命令集" extra={<>
      <Button icon={<ReloadOutlined />} onClick={load} style={{ marginRight: 8 }} />
      {PRESETS.map((p) => (
        <Button key={p.name} size="small" style={{ marginRight: 4 }}
          onClick={() => openEdit(p as CommandSet)}>{(p.description || p.name).split("（")[0]}</Button>
      ))}
      <Button type="primary" icon={<PlusOutlined />} onClick={() => openEdit()}>新建</Button>
    </>}>
      <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
        可复用的命令白/黑名单。deny 条目永远优先；无命中时按默认动作处理。
      </Typography.Paragraph>
      <Table<CommandSet> rowKey="name" loading={loading} dataSource={rows} pagination={false}
        locale={{ emptyText: "暂无命令集" }}
        columns={[
          { title: "名称", dataIndex: "name", width: 160 },
          { title: "说明", dataIndex: "description" },
          { title: "默认动作", dataIndex: "default_action", width: 100,
            render: (a: string) => a === "permit" ? <Tag color="green">允许</Tag> : <Tag color="red">拒绝</Tag> },
          { title: "条目数", width: 90, render: (_, cs) => (cs.entries?.length ?? 0) },
          { title: "预览", ellipsis: true, render: (_, cs) => (
            <code style={{ fontSize: 12 }}>
              {(cs.entries ?? []).slice(0, 4).map((e) => `${e.action === "deny" ? "!" : ""}${e.pattern}`).join("  ")}
              {(cs.entries?.length ?? 0) > 4 ? " …" : ""}
            </code>
          ) },
          { title: "操作", width: 130, render: (_, cs) => (<>
            <a onClick={() => openEdit(cs)} style={{ marginRight: 12 }}>编辑</a>
            <a onClick={() => remove(cs)} style={{ color: "#cf1322" }}>删除</a>
          </>) },
        ]} />
      <Modal title={editing ? `编辑命令集 · ${editing}` : "新建命令集"} open={open} onOk={submit}
        onCancel={() => setOpen(false)} width={680} destroyOnClose>
        <Form form={form} layout="vertical">
          <Space size={16} style={{ display: "flex" }}>
            <Form.Item name="name" label="名称" rules={[{ required: true }]} style={{ width: 220 }}>
              <Input disabled={!!editing} placeholder="ops-commands" />
            </Form.Item>
            <Form.Item name="default_action" label="无命中时默认" style={{ width: 140 }}>
              <Select options={[{ value: "deny", label: "拒绝" }, { value: "permit", label: "允许" }]} />
            </Form.Item>
          </Space>
          <Form.Item name="description" label="说明"><Input /></Form.Item>
          <Form.Item label="命令条目（deny 永远优先）" required>
            <Form.List name="entries">
              {(fields, { add, remove }) => (<>
                {fields.map((f) => (
                  <Space key={f.key} style={{ display: "flex", marginBottom: 4 }} align="baseline">
                    <Form.Item name={[f.name, "action"]} noStyle initialValue="permit"
                      rules={[{ required: true }]}>
                      <Select style={{ width: 96 }} options={[
                        { value: "permit", label: <Tag color="green">允许</Tag> },
                        { value: "deny", label: <Tag color="red">拒绝</Tag> },
                      ]} />
                    </Form.Item>
                    <Form.Item name={[f.name, "pattern"]} noStyle rules={[{ required: true, message: "正则必填" }]}>
                      <Input style={{ width: 260, fontFamily: "monospace" }} placeholder="show .*" />
                    </Form.Item>
                    <Form.Item name={[f.name, "comment"]} noStyle>
                      <Input style={{ width: 180 }} placeholder="备注" />
                    </Form.Item>
                    <DeleteOutlined onClick={() => remove(f.name)} />
                  </Space>
                ))}
                <Button type="dashed" onClick={() => add({ action: "permit", pattern: "" })} block icon={<PlusOutlined />}>
                  添加条目
                </Button>
              </>)}
            </Form.List>
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
