import { useEffect, useState } from "react";
import { Button, Card, Form, Input, Modal, Select, Table, Tag, Typography, message } from "antd";
import { PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { api, errMsg, TimeRange } from "../api";

const WEEKDAYS = [
  ["mon", "周一"], ["tue", "周二"], ["wed", "周三"], ["thu", "周四"],
  ["fri", "周五"], ["sat", "周六"], ["sun", "周日"],
];

export default function TimeRangesPage() {
  const [rows, setRows] = useState<TimeRange[]>([]);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form] = Form.useForm();

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ time_ranges: TimeRange[] }>("/time-ranges");
      setRows(data.time_ranges ?? []);
    } catch (e) { message.error(errMsg(e)); } finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);

  const openEdit = (tr?: TimeRange) => {
    if (tr) {
      setEditing(tr.name);
      form.setFieldsValue(tr);
    } else {
      setEditing(null);
      form.resetFields();
      form.setFieldsValue({ tz: "Asia/Shanghai" });
    }
    setOpen(true);
  };

  const submit = async () => {
    const v = await form.validateFields();
    try {
      await api.post("/time-ranges", v);
      message.success("已保存");
      setOpen(false);
      await load();
    } catch (e) { message.error(errMsg(e)); }
  };

  const remove = (tr: TimeRange) => {
    Modal.confirm({
      title: `删除时间范围 ${tr.name}？`, okButtonProps: { danger: true },
      onOk: async () => { await api.delete(`/time-ranges/${encodeURIComponent(tr.name)}`); message.success("已删除"); await load(); },
    });
  };

  return (
    <Card title="时间范围" extra={<>
      <Button icon={<ReloadOutlined />} onClick={load} style={{ marginRight: 8 }} />
      <Button type="primary" icon={<PlusOutlined />} onClick={() => openEdit()}>新建时间范围</Button>
    </>}>
      <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
        命名的 recurring 时段（如"工作时间"），策略按名称引用；跨零点的结束时间表示过夜窗口。
      </Typography.Paragraph>
      <Table<TimeRange> rowKey="name" loading={loading} dataSource={rows} pagination={false}
        locale={{ emptyText: "暂无时间范围" }}
        columns={[
          { title: "名称", dataIndex: "name", width: 180 },
          { title: "时段", width: 160, render: (_, tr) => `${tr.start} - ${tr.end}` },
          { title: "星期", render: (_, tr) => (tr.weekdays?.length
            ? tr.weekdays.map((d) => <Tag key={d}>{WEEKDAYS.find((w) => w[0] === d)?.[1] ?? d}</Tag>)
            : <Tag>每天</Tag>) },
          { title: "时区", dataIndex: "tz", width: 140, render: (t: string) => t || "UTC" },
          { title: "操作", width: 130, render: (_, tr) => (<>
            <a onClick={() => openEdit(tr)} style={{ marginRight: 12 }}>编辑</a>
            <a onClick={() => remove(tr)} style={{ color: "#cf1322" }}>删除</a>
          </>) },
        ]} />
      <Modal title={editing ? `编辑时间范围 · ${editing}` : "新建时间范围"} open={open} onOk={submit}
        onCancel={() => setOpen(false)} destroyOnClose>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="名称" rules={[{ required: true }]}>
            <Input disabled={!!editing} placeholder="office-hours" />
          </Form.Item>
          <Form.Item name="start" label="开始 (HH:MM)" rules={[{ required: true }]}>
            <Input placeholder="09:00" />
          </Form.Item>
          <Form.Item name="end" label="结束 (HH:MM)" rules={[{ required: true }]}
            tooltip="早于开始时间表示过夜窗口（如 22:00 - 06:00）">
            <Input placeholder="18:00" />
          </Form.Item>
          <Form.Item name="weekdays" label="生效日">
            <Select mode="multiple" options={WEEKDAYS.map(([v, l]) => ({ value: v, label: l }))} placeholder="每天" />
          </Form.Item>
          <Form.Item name="tz" label="时区"><Input placeholder="Asia/Shanghai" /></Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
