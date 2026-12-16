import { useEffect, useState } from "react";
import { Button, Card, Form, Input, Modal, Switch, Table, Tag, Typography, message } from "antd";
import { PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { api, errMsg } from "../api";

interface Source {
  name: string;
  type: string;
  url: string;
  bind_dn: string;
  bind_password?: string;
  base_dn: string;
  user_filter: string;
  default_groups?: string[] | null;
  start_tls?: boolean;
}

export default function IdentitySourcesPage() {
  const [rows, setRows] = useState<Source[]>([]);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form] = Form.useForm();

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ identity_sources: Source[] }>("/identity-sources");
      setRows(data.identity_sources ?? []);
    } catch (e) {
      message.error(errMsg(e));
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => {
    void load();
  }, []);

  const openEdit = (s?: Source) => {
    if (s) {
      setEditing(s.name);
      form.setFieldsValue({ ...s, bind_password: "" });
    } else {
      setEditing(null);
      form.resetFields();
      form.setFieldsValue({ type: "ldap", user_filter: "(uid=%s)" });
    }
    setOpen(true);
  };

  const submit = async () => {
    const v = await form.validateFields();
    const body = { ...v, type: "ldap", default_groups: v.default_groups ?? [] };
    try {
      if (editing) await api.put(`/identity-sources/${encodeURIComponent(editing)}`, body);
      else await api.post("/identity-sources", body);
      message.success("已保存，目录用户即刻按新配置认证");
      setOpen(false);
      await load();
    } catch (e) {
      message.error(errMsg(e));
    }
  };

  const remove = (s: Source) => {
    Modal.confirm({
      title: `删除身份源 ${s.name}？`,
      content: "该目录下的用户将立即无法登录。",
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          await api.delete(`/identity-sources/${encodeURIComponent(s.name)}`);
          message.success("已删除");
          await load();
        } catch (e) {
          message.error(errMsg(e));
        }
      },
    });
  };

  return (
    <Card
      title="目录身份源"
      extra={
        <>
          <Button icon={<ReloadOutlined />} onClick={load} style={{ marginRight: 8 }} />
          <Button type="primary" icon={<PlusOutlined />} onClick={() => openEdit()}>
            接入目录
          </Button>
        </>
      }
    >
      <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
        接入 LDAP / AD 后，目录用户无需导入即可登录；组映射决定他们命中哪些策略。
      </Typography.Paragraph>
      <Table<Source>
        rowKey="name"
        loading={loading}
        dataSource={rows}
        pagination={false}
        locale={{ emptyText: "尚未接入目录" }}
        columns={[
          { title: "名称", dataIndex: "name", width: 140 },
          { title: "类型", dataIndex: "type", width: 90, render: () => <Tag color="geekblue">LDAP</Tag> },
          { title: "地址", dataIndex: "url" },
          { title: "Base DN", dataIndex: "base_dn" },
          { title: "检索条件", dataIndex: "user_filter", render: (f: string) => <code>{f}</code> },
          {
            title: "操作", width: 130,
            render: (_, s) => (
              <>
                <a onClick={() => openEdit(s)} style={{ marginRight: 12 }}>编辑</a>
                <a onClick={() => remove(s)} style={{ color: "#cf1322" }}>删除</a>
              </>
            ),
          },
        ]}
      />
      <Modal
        title={editing ? `编辑身份源 · ${editing}` : "接入 LDAP / AD 目录"}
        open={open}
        onOk={submit}
        onCancel={() => setOpen(false)}
        width={640}
        destroyOnClose
      >
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="名称" rules={[{ required: true }]}>
            <Input disabled={!!editing} placeholder="company-ad" />
          </Form.Item>
          <Form.Item name="url" label="地址" rules={[{ required: true }]} tooltip="ldap:// 或 ldaps://">
            <Input placeholder="ldap://dc01.company.local:389" />
          </Form.Item>
          <Form.Item name="bind_dn" label="服务账号 DN" tooltip="用于检索用户，建议只读账号">
            <Input placeholder="cn=halocta,ou=service,dc=company,dc=local" />
          </Form.Item>
          <Form.Item name="bind_password" label={editing ? "服务账号密码（留空保持不变）" : "服务账号密码"}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="base_dn" label="用户检索 Base DN" rules={[{ required: true }]}>
            <Input placeholder="ou=people,dc=company,dc=local" />
          </Form.Item>
          <Form.Item name="user_filter" label="用户检索条件" tooltip="%s 会被替换为登录用户名">
            <Input placeholder="AD 用 (sAMAccountName=%s)，OpenLDAP 用 (uid=%s)" />
          </Form.Item>
          <Form.Item name="default_groups" label="目录用户默认组">
            <Input placeholder="如 directory-users" />
          </Form.Item>
          <Form.Item name="start_tls" label="使用 StartTLS" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
