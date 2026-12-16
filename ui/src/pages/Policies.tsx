import { useEffect, useState } from "react";
import {
  Button, Card, Col, Dropdown, Form, Input, InputNumber, Modal, Row,
  Segmented, Select, Space, Switch, Table, Tag, Typography, message,
} from "antd";
import {
  PlusOutlined, ReloadOutlined, MoreOutlined, CopyOutlined, DeleteOutlined,
  EditOutlined, StopOutlined, PlayCircleOutlined,
} from "@ant-design/icons";
import { api, errMsg, Policy, TacacsProfile, RadiusProfile, TimeRange } from "../api";

// ─── 常用命令（点选或输入自定义正则）───
const SHOW_CMDS = [
  { label: "show version", value: "show version" },
  { label: "show running-config", value: "show running-config" },
  { label: "show ip interface", value: "show ip interface.*" },
  { label: "show ip route", value: "show ip route.*" },
  { label: "show interfaces", value: "show interface.*" },
  { label: "show vlan", value: "show vlan.*" },
  { label: "show logging", value: "show logging.*" },
  { label: "show mac address", value: "show mac address.*" },
  { label: "show spanning-tree", value: "show spanning-tree.*" },
  { label: "show cpu/memory", value: "show (processes|memory|cpu).*" },
  { label: "ping", value: "ping .*" },
  { label: "traceroute", value: "traceroute .*" },
  { label: "exit/logout", value: "(exit|logout)" },
];
const DANGER_CMDS = [
  { label: "reload (重启)", value: "reload.*" },
  { label: "configure (配置)", value: "conf.*" },
  { label: "write/erase (写/擦)", value: "(write|erase).*" },
  { label: "delete", value: "delete.*" },
  { label: "install (升级)", value: "install.*" },
  { label: "debug", value: "debug.*" },
];

type Domain = "all" | "tacacs" | "radius";

export default function PoliciesPage() {
  const [tacacsProfiles, setTacacsProfiles] = useState<TacacsProfile[]>([]);
  const [radiusProfiles, setRadiusProfiles] = useState<RadiusProfile[]>([]);
  const [timeRanges, setTimeRanges] = useState<TimeRange[]>([]);
  const [rows, setRows] = useState<Policy[]>([]);
  const [domain, setDomain] = useState<Domain>("all");
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form] = Form.useForm();

  const load = async () => {
    setLoading(true);
    try {
      const [p, tp, rp, tr] = await Promise.all([
        api.get<{ policies: Policy[] }>("/policies"),
        api.get<{ tacacs_profiles: TacacsProfile[] }>("/tacacs-profiles"),
        api.get<{ radius_profiles: RadiusProfile[] }>("/radius-profiles"),
        api.get<{ time_ranges: TimeRange[] }>("/time-ranges"),
      ]);
      setRows(p.data.policies ?? []);
      setTacacsProfiles(tp.data.tacacs_profiles ?? []);
      setRadiusProfiles(rp.data.radius_profiles ?? []);
      setTimeRanges(tr.data.time_ranges ?? []);
    } catch (e) { message.error(errMsg(e)); } finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);

  const pDomain = (p: Policy) => ((p.match as Record<string, unknown>)?.protocol as string) || "all";
  const filtered = domain === "all" ? rows : rows.filter((p) => { const d = pDomain(p); return d === domain || d === "all"; });

  const openCreate = () => {
    setEditing(null); form.resetFields();
    form.setFieldsValue({ priority: 100, allow: true, enabled: true, protocol: "" });
    setOpen(true);
  };
  const openEdit = (p: Policy) => {
    setEditing(p.name);
    const m = p.match as Record<string, unknown>;
    const out = p.outputs as Record<string, unknown>;
    form.setFieldsValue({
      name: p.name, priority: p.priority, allow: p.allow, enabled: p.enabled,
      user_groups: (m?.user_groups as string[]) ?? [],
      device_groups: (m?.device_groups as string[]) ?? [],
      protocol: (m?.protocol as string) ?? "",
      time_range_ref: (m?.time_range as string) ?? undefined,
      tacacs_profile_ref: (out?.tacacs_profile as string) ?? undefined,
      radius_profile_ref: (out?.radius_profile as string) ?? undefined,
      priv_lvl: typeof out?.priv_lvl === "number" ? out.priv_lvl : undefined,
      cmd_deny: (out?.cmd_deny as string[]) ?? [],
      cmd_allow: (out?.cmd_allow as string[]) ?? [],
    });
    setOpen(true);
  };

  const submit = async () => {
    const v = await form.validateFields();
    const match: Record<string, unknown> = {};
    if (v.user_groups?.length) match.user_groups = v.user_groups;
    if (v.device_groups?.length) match.device_groups = v.device_groups;
    if (v.protocol) match.protocol = v.protocol;
    if (v.time_range_ref) match.time_range = v.time_range_ref;
    const outputs: Record<string, unknown> = {};
    if (v.tacacs_profile_ref) outputs.tacacs_profile = v.tacacs_profile_ref;
    if (v.radius_profile_ref) outputs.radius_profile = v.radius_profile_ref;
    if (typeof v.priv_lvl === "number") outputs.priv_lvl = v.priv_lvl;
    if (v.cmd_deny?.length) outputs.cmd_deny = v.cmd_deny;
    if (v.cmd_allow?.length) outputs.cmd_allow = v.cmd_allow;
    const body: Policy = {
      name: v.name, priority: v.priority, enabled: v.enabled, allow: v.allow,
      match: match as Policy["match"], outputs: outputs as Policy["outputs"],
    };
    try {
      if (editing) await api.put(`/policies/${encodeURIComponent(editing)}`, body);
      else await api.post("/policies", body);
      message.success("已保存"); setOpen(false); await load();
    } catch (e) { message.error(errMsg(e)); }
  };

  const act = (key: string, p: Policy) => {
    if (key === "edit") openEdit(p);
    if (key === "duplicate") api.post("/policies", { ...p, name: `${p.name}-copy`, priority: p.priority + 1 }).then(() => { message.success("已复制"); load(); });
    if (key === "toggle") api.put(`/policies/${encodeURIComponent(p.name)}`, { ...p, enabled: !p.enabled }).then(() => { message.success(p.enabled ? "已禁用" : "已启用"); load(); });
    if (key === "delete") Modal.confirm({
      title: `删除 ${p.name}？`, okButtonProps: { danger: true },
      onOk: async () => { await api.delete(`/policies/${encodeURIComponent(p.name)}`); message.success("已删除"); load(); },
    });
  };

  // Render condition tags
  const cond = (p: Policy) => {
    const m = p.match as Record<string, unknown>;
    const tags: React.ReactNode[] = [];
    (m?.user_groups as string[] | undefined)?.forEach((g) => tags.push(<Tag key={`g${g}`} color="blue">{g}</Tag>));
    (m?.device_groups as string[] | undefined)?.forEach((g) => tags.push(<Tag key={`d${g}`} color="cyan">{g}</Tag>));
    if (m?.protocol) tags.push(<Tag key="p" color={m.protocol === "tacacs" ? "geekblue" : "green"}>{m.protocol === "tacacs" ? "TACACS+" : "RADIUS"}</Tag>);
    if (m?.time_range) tags.push(<Tag key="t" color="orange">{String(m.time_range)}</Tag>);
    return tags.length ? <>{tags}</> : <Tag>全部</Tag>;
  };

  // Render result tags
  const result = (p: Policy) => {
    if (!p.allow) return <Tag color="red">拒绝</Tag>;
    const out = p.outputs as Record<string, unknown>;
    const tags: React.ReactNode[] = [];
    if (out?.tacacs_profile) tags.push(<Tag key="tp" color="purple">{String(out.tacacs_profile)}</Tag>);
    if (out?.radius_profile) tags.push(<Tag key="rp" color="green">{String(out.radius_profile)}</Tag>);
    if (typeof out?.priv_lvl === "number") tags.push(<Tag key="pl">L{out.priv_lvl}</Tag>);
    if (Array.isArray(out?.cmd_deny) && out.cmd_deny.length) tags.push(<Tag key="cd" color="volcano">禁×{out.cmd_deny.length}</Tag>);
    if (Array.isArray(out?.cmd_allow) && out.cmd_allow.length) tags.push(<Tag key="ca">白×{out.cmd_allow.length}</Tag>);
    return tags.length ? <>{tags}</> : <Tag>允许</Tag>;
  };

  return (
    <Card title="策略集" extra={
      <Space>
        <Segmented value={domain} onChange={(v) => setDomain(v as Domain)} size="small" options={[
          { value: "all", label: `全部 (${rows.length})` },
          { value: "tacacs", label: "TACACS+" },
          { value: "radius", label: "RADIUS" },
        ]} />
        <Button icon={<ReloadOutlined />} onClick={load} size="small" />
        <Button type="primary" size="small" icon={<PlusOutlined />} onClick={openCreate}>新建</Button>
      </Space>
    }>
      <Table<Policy> rowKey="name" loading={loading} dataSource={filtered} size="small" pagination={false}
        onRow={(r) => ({ onClick: () => openEdit(r), style: { cursor: "pointer" } })}
        columns={[
          { title: "#", dataIndex: "priority", width: 40, align: "center",
            render: (v: number) => <Tag style={{ minWidth: 26, textAlign: "center" }}>{v}</Tag> },
          { title: "名称", dataIndex: "name", width: 150, render: (n: string, p: Policy) => (
            <Space size={4}><strong>{n}</strong>{!p.enabled && <Tag style={{ fontSize: 10 }}>停</Tag>}</Space>
          )},
          { title: "条件", render: (_, p) => cond(p) },
          { title: "结果", width: 200, render: (_, p) => result(p) },
          { title: "", width: 40, align: "center", render: (_, p) => (
            <Dropdown trigger={["click"]} menu={{
              items: [
                { key: "edit", icon: <EditOutlined />, label: "编辑" },
                { key: "duplicate", icon: <CopyOutlined />, label: "复制" },
                { type: "divider" },
                { key: "toggle", icon: p.enabled ? <StopOutlined /> : <PlayCircleOutlined />, label: p.enabled ? "禁用" : "启用" },
                { type: "divider" },
                { key: "delete", icon: <DeleteOutlined />, label: "删除", danger: true },
              ],
              onClick: ({ key }) => act(key, p),
            }}>
              <Button type="text" size="small" icon={<MoreOutlined />} onClick={(e) => e.stopPropagation()} />
            </Dropdown>
          )},
        ]} />
      {/* Default fallback */}
      <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "6px 12px", marginTop: 8, background: "#fafafa", border: "1px solid #f0f0f0", borderRadius: 4 }}>
        <Tag color="warning">默认</Tag>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>未命中 → 拒绝</Typography.Text>
      </div>

      <Modal title={editing ? `编辑 · ${editing}` : "新建策略"} open={open} onOk={submit} onCancel={() => setOpen(false)} width={600} destroyOnClose>
        <Form form={form} layout="vertical" size="small" style={{ maxHeight: "60vh", overflowY: "auto", paddingRight: 8 }}>
          <Row gutter={12}>
            <Col span={8}><Form.Item name="name" label="名称" rules={[{ required: true }]}><Input disabled={!!editing} /></Form.Item></Col>
            <Col span={8}><Form.Item name="priority" label="优先级" rules={[{ required: true }]}><InputNumber min={1} style={{ width: "100%" }} /></Form.Item></Col>
            <Col span={4}><Form.Item name="allow" label="动作"><Select size="small" options={[{ value: true, label: "允许" }, { value: false, label: "拒绝" }]} /></Form.Item></Col>
            <Col span={4}><Form.Item name="enabled" label="启用" valuePropName="checked"><Switch size="small" /></Form.Item></Col>
          </Row>

          <Typography.Text strong style={{ fontSize: 12 }}>谁可以访问</Typography.Text>
          <Row gutter={12} style={{ marginTop: 4 }}>
            <Col span={12}><Form.Item name="user_groups" label="用户组"><Select mode="multiple" allowClear placeholder="选择组" /></Form.Item></Col>
            <Col span={12}><Form.Item name="device_groups" label="设备组"><Select mode="multiple" allowClear placeholder="选择设备组" /></Form.Item></Col>
          </Row>

          <Row gutter={12}>
            <Col span={8}><Form.Item name="protocol" label="协议"><Select allowClear placeholder="不限" options={[
              { value: "tacacs", label: "TACACS+ (设备管理)" }, { value: "radius", label: "RADIUS (用户接入)" },
            ]} /></Form.Item></Col>
            <Col span={8}><Form.Item name="time_range_ref" label="时间限制"><Select allowClear placeholder="不限" options={timeRanges.map((t) => ({ value: t.name, label: t.name }))} /></Form.Item></Col>
          </Row>

          <Form.Item noStyle shouldUpdate={(a, b) => a.protocol !== b.protocol}>
            {({ getFieldValue }) => {
              const proto = getFieldValue("protocol");
              return (
                <>
                  <Typography.Text strong style={{ fontSize: 12 }}>授权结果</Typography.Text>
                  <Row gutter={12} style={{ marginTop: 4 }}>
                    {proto !== "radius" && (
                      <Col span={12}><Form.Item name="tacacs_profile_ref" label="TACACS+ 档案">
                        <Select allowClear placeholder="选择" options={tacacsProfiles.map((p) => ({ value: p.name, label: p.name }))} />
                      </Form.Item></Col>
                    )}
                    {proto !== "tacacs" && (
                      <Col span={12}><Form.Item name="radius_profile_ref" label="RADIUS 档案">
                        <Select allowClear placeholder="选择" options={radiusProfiles.map((p) => ({ value: p.name, label: p.name }))} />
                      </Form.Item></Col>
                    )}
                  </Row>
                  {proto !== "radius" && (
                    <>
                      <Row gutter={12}>
                        <Col span={8}><Form.Item name="priv_lvl" label="特权级"><InputNumber min={0} max={15} style={{ width: "100%" }} placeholder="1" /></Form.Item></Col>
                      </Row>
                      <Row gutter={12}>
                        <Col span={12}><Form.Item name="cmd_allow" label="允许命令（选择或输入）">
                          <Select mode="tags" placeholder="如: show version" style={{ width: "100%" }} options={SHOW_CMDS} />
                        </Form.Item></Col>
                        <Col span={12}><Form.Item name="cmd_deny" label="禁止命令（选择或输入）">
                          <Select mode="tags" placeholder="如: reload" style={{ width: "100%" }} options={DANGER_CMDS} />
                        </Form.Item></Col>
                      </Row>
                    </>
                  )}
                </>
              );
            }}
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
