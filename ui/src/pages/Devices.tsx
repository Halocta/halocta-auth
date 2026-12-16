import { useEffect, useState } from "react";
import { Button, Card, Form, Input, Modal, Select, Table, Tag, message } from "antd";
import { PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { useNavigate } from "react-router-dom";
import { api, errMsg, Device } from "../api";

interface DeviceForm {
  name?: string;
  ip?: string;
  groups?: string[];
  radius_secret?: string;
  tacacs_key?: string;
}

export default function DevicesPage() {
  const navigate = useNavigate();
  const [rows, setRows] = useState<Device[]>([]);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form] = Form.useForm<DeviceForm>();

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ devices: Device[] }>("/devices");
      setRows(data.devices ?? []);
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

  const openEdit = (d: Device) => {
    setEditing(d.name);
    form.setFieldsValue({ name: d.name, ip: d.ip, groups: d.groups ?? [] });
    setOpen(true);
  };

  const submit = async () => {
    const values = await form.validateFields();
    const body = {
      name: values.name,
      ip: values.ip,
      groups: values.groups ?? [],
      radius_secret: values.radius_secret ?? "",
      tacacs_key: values.tacacs_key ?? "",
    };
    try {
      if (editing) {
        await api.put(`/devices/${encodeURIComponent(editing)}`, body);
      } else {
        await api.post("/devices", body);
      }
      message.success("已保存，重新渲染 radiusd 配置后 RADIUS 侧生效");
      setOpen(false);
      await load();
    } catch (e) {
      message.error(errMsg(e));
    }
  };

  const remove = (d: Device) => {
    Modal.confirm({
      title: `删除设备 ${d.name}？`,
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          await api.delete(`/devices/${encodeURIComponent(d.name)}`);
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
      title="设备管理"
      extra={
        <>
          <Input.Search size="small" placeholder="搜索设备" style={{ width: 160, marginRight: 4 }}
          onSearch={(v) => setSearch(v)} allowClear />
        <Button icon={<ReloadOutlined />} onClick={load} size="small" />
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
            新建设备
          </Button>
        </>
      }
    >
      <Table<Device>
        rowKey="name"
        loading={loading}
        dataSource={rows.filter((d) => !search || d.name.toLowerCase().includes(search.toLowerCase()) || d.ip.includes(search))}
        pagination={{ pageSize: 10, showSizeChanger: false }}
        onRow={(record) => ({
          onClick: () => navigate(`/devices/${encodeURIComponent(record.name)}`),
          style: { cursor: "pointer" },
        })}
        columns={[
          { title: "设备名", dataIndex: "name" },
          { title: "IP / 网段", dataIndex: "ip" },
          {
            title: "设备组",
            dataIndex: "groups",
            render: (g: string[] | null) => (g ?? []).map((x) => <Tag key={x}>{x}</Tag>),
          },
          { title: "厂商", dataIndex: "vendor", width: 90,
            render: (v: string) => v ? <Tag color="blue">{v.toUpperCase()}</Tag> : <Tag>默认</Tag> },
          {
            title: "接入协议",
            render: (_, d) => (
              <>
                {d.tacacs_key ? <Tag color="blue">TACACS+</Tag> : null}
                {d.radius_secret ? <Tag color="green">RADIUS</Tag> : null}
                {!d.tacacs_key && !d.radius_secret ? <Tag color="default">未配置</Tag> : null}
              </>
            ),
          },
          {
            title: "操作",
            render: (_, d) => (
              <>
                <a onClick={() => openEdit(d)} style={{ marginRight: 12 }}>
                  编辑
                </a>
                <a onClick={() => remove(d)} style={{ color: "#cf1322" }}>
                  删除
                </a>
              </>
            ),
          },
        ]}
      />
      <Modal
        title={editing ? `编辑设备 ${editing}` : "新建设备"}
        open={open}
        onOk={submit}
        onCancel={() => setOpen(false)}
        destroyOnClose
      >
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="设备名" rules={[{ required: true, message: "请输入设备名" }]}>
            <Input placeholder="core-sw1" disabled={!!editing} />
          </Form.Item>
          <Form.Item
            name="ip"
            label="IP / 网段"
            rules={[{ required: true, message: "精确 IP 或 CIDR，如 192.0.2.3 或 192.0.2.0/24" }]}
          >
            <Input placeholder="192.0.2.0/24" />
          </Form.Item>
          <Form.Item name="groups" label="设备组">
            <Select mode="tags" placeholder="输入后回车添加" open={false} />
          </Form.Item>
          <Form.Item
            name="tacacs_key"
            label={editing ? "TACACS+ 共享密钥（留空保持不变）" : "TACACS+ 共享密钥"}
            tooltip="该设备登录 tacacsd 时使用，覆盖守护进程全局密钥"
          >
            <Input.Password placeholder={editing ? "留空保持不变" : "留空则使用全局密钥"} />
          </Form.Item>
          <Form.Item name="vendor" label="设备厂商"
            tooltip="决定授权应答的属性格式：Cisco 用 priv-lvl，华为用 shell:roles，Juniper 用 local-user-class">
            <Select allowClear placeholder="自动（Cisco IOS 兼容）"
              showSearch
              optionFilterProp="label"
              options={[
                { label: "Cisco IOS / IOS-XE（默认）", value: "cisco" },
                { label: "Cisco ASA 防火墙", value: "cisco-asa" },
                { label: "Cisco NX-OS 数据中心", value: "cisco-nxos" },
                { label: "Cisco IOS-XR 运营商", value: "cisco-iosxr" },
                { label: "Cisco SD-WAN vManage", value: "cisco-sdwan" },
                { label: "Huawei 华为 VRP", value: "huawei" },
                { label: "H3C 新华三 Comware", value: "h3c" },
                { label: "ZTE 中兴", value: "zte" },
                { label: "Juniper JunOS", value: "juniper" },
                { label: "Fortinet FortiGate", value: "fortinet" },
                { label: "Palo Alto PAN-OS", value: "paloalto" },
                { label: "F5 BIG-IP", value: "f5" },
                { label: "Arista EOS", value: "arista" },
                { label: "Aruba / HPE ProVision", value: "aruba" },
                { label: "Aruba CX (AOS-CX)", value: "aruba-cx" },
                { label: "Ruckus / Brocade ICX", value: "ruckus" },
                { label: "Extreme EXOS / SLX", value: "extreme" },
                { label: "Nokia SR OS", value: "nokia" },
                { label: "MikroTik RouterOS", value: "mikrotik" },
                { label: "Citrix ADC", value: "citrix" },
              ]} />
          </Form.Item>
          <Form.Item
            name="radius_secret"
            label={editing ? "RADIUS 共享密钥（留空保持不变）" : "RADIUS 共享密钥"}
            tooltip="渲染进 FreeRADIUS clients.conf"
          >
            <Input.Password placeholder={editing ? "留空保持不变" : "留空则该设备不启用 RADIUS"} />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
