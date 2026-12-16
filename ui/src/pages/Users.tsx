import { useEffect, useState } from "react";
import { Button, Card, Form, Input, Modal, Select, Switch, Table, Tag, message } from "antd";
import { PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { api, errMsg, UserView } from "../api";

interface UserForm {
  username?: string;
  full_name?: string;
  groups?: string[];
  password?: string;
  nt_hash?: string;
  mfa_secret?: string;
  disabled?: boolean;
}

export interface UserRow {
  username: string;
  full_name: string;
  groups: string[] | null;
  disabled: boolean;
  mfa_enabled?: boolean;
  nt_hash_set?: boolean;
}

export default function UsersPage() {
  const [rows, setRows] = useState<UserView[]>([]);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form] = Form.useForm<UserForm>();

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ users: UserView[] }>("/users");
      setRows(data.users ?? []);
    } catch (e) {
      message.error(errMsg(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const openCreate = () => {
    setEditing(null);
    form.resetFields();
    setOpen(true);
  };

  const openEdit = (u: UserRow) => {
    setEditing(u.username);
    form.setFieldsValue({
      username: u.username,
      full_name: u.full_name,
      groups: u.groups ?? [],
      disabled: u.disabled,
    });
    setOpen(true);
  };

  const submit = async () => {
    const values = await form.validateFields();
    const body: Record<string, unknown> = {
      full_name: values.full_name ?? "",
      groups: values.groups ?? [],
      disabled: values.disabled ?? false,
    };
    if (values.password) body.password = values.password;
    if (values.nt_hash) body.nt_hash = values.nt_hash;
    if (values.mfa_secret) body.mfa_secret = values.mfa_secret;
    try {
      if (editing) {
        await api.put(`/users/${encodeURIComponent(editing)}`, body);
      } else {
        await api.post("/users", { ...body, username: values.username, password: values.password });
      }
      message.success(editing ? "已更新" : "已创建");
      setOpen(false);
      await load();
    } catch (e) {
      message.error(errMsg(e));
    }
  };

  const remove = (u: UserView) => {
    Modal.confirm({
      title: `删除用户 ${u.username}？`,
      content: "认证守护进程将在数秒内生效，正在进行的会话不受影响。",
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          await api.delete(`/users/${encodeURIComponent(u.username)}`);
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
      title="用户管理"
      extra={
        <>
          <Input.Search size="small" placeholder="搜索用户" style={{ width: 160, marginRight: 4 }}
          onSearch={(v) => setSearch(v)} allowClear />
        <Button icon={<ReloadOutlined />} onClick={load} size="small" />
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
            新建用户
          </Button>
        </>
      }
    >
      <Table<UserView>
        rowKey="username"
        loading={loading}
        dataSource={rows.filter((u) => !search || u.username.toLowerCase().includes(search.toLowerCase()) || (u.full_name || "").toLowerCase().includes(search))}
        pagination={{ pageSize: 10, showSizeChanger: false }}
        columns={[
          {
            title: "用户名",
            dataIndex: "username",
            render: (u: string, r: UserRow) => (
              <span>
                {u}{" "}
                {r.mfa_enabled ? <Tag color="purple" style={{ marginInlineStart: 4 }}>MFA</Tag> : null}
                {r.nt_hash_set ? <Tag color="cyan" style={{ marginInlineStart: 0 }}>MSCHAPv2</Tag> : null}
              </span>
            ),
          },
          { title: "姓名", dataIndex: "full_name" },
          {
            title: "用户组",
            dataIndex: "groups",
            render: (g: string[] | null) =>
              (g ?? []).map((x) => <Tag key={x}>{x}</Tag>),
          },
          {
            title: "状态",
            dataIndex: "disabled",
            render: (d: boolean) =>
              d ? <Tag color="red">禁用</Tag> : <Tag color="green">启用</Tag>,
          },
          {
            title: "操作",
            render: (_, u) => (
              <>
                <a onClick={() => openEdit(u)} style={{ marginRight: 12 }}>
                  编辑
                </a>
                <a onClick={() => remove(u)} style={{ color: "#cf1322" }}>
                  删除
                </a>
              </>
            ),
          },
        ]}
      />
      <Modal
        title={editing ? `编辑用户 ${editing}` : "新建用户"}
        open={open}
        onOk={submit}
        onCancel={() => setOpen(false)}
        destroyOnClose
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="username"
            label="用户名"
            rules={[{ required: !editing, message: "请输入用户名" }]}
          >
            <Input disabled={!!editing} />
          </Form.Item>
          <Form.Item name="full_name" label="姓名">
            <Input />
          </Form.Item>
          <Form.Item name="groups" label="用户组">
            <Select mode="tags" placeholder="输入后回车添加" open={false} />
          </Form.Item>
          <Form.Item
            name="password"
            label={editing ? "新密码（留空保持不变）" : "密码"}
            rules={[{ required: !editing }, { min: 8, message: "至少 8 个字符" }]}
          >
            <Input.Password />
          </Form.Item>
          <Form.Item
            name="nt_hash"
            label="NT Hash（可选，MS-CHAPv2 凭据镜像，32 位十六进制）"
            tooltip="生成：printf '密码' | go run ./examples/nthash"
          >
            <Input placeholder="留空则不启用 MS-CHAPv2" />
          </Form.Item>
          <Form.Item
            name="mfa_secret"
            label="TOTP 密钥（可选，启用两步验证）"
            tooltip='留空不启用；填 base32 密钥启用（交互式登录将要求动态码）；填 "none" 移除'
          >
            <Input placeholder="如 JBSWY3DPEHPK3PXP" />
          </Form.Item>
          <Form.Item name="disabled" label="禁用账号" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
