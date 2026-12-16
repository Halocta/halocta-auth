import { useState } from "react";
import { Button, Card, Col, DatePicker, Form, Input, Select, Space, Table, Tag, Typography, message } from "antd";
import { PlayCircleOutlined } from "@ant-design/icons";
import dayjs, { Dayjs } from "dayjs";
import { api, errMsg, TestResult, TestStep } from "../api";

export default function PolicyTesterPage() {
  const [form] = Form.useForm();
  const protocol = Form.useWatch("protocol", form);
  const [result, setResult] = useState<TestResult | null>(null);
  const [testing, setTesting] = useState(false);

  const run = async () => {
    const v = await form.validateFields();
    setTesting(true);
    try {
      const { data } = await api.post<TestResult>("/policies/test", {
        username: v.username,
        user_groups: v.user_groups ?? [],
        device: v.device ?? "",
        device_groups: v.device_groups ?? [],
        protocol: v.protocol,
        ap_name: v.protocol === "radius" ? v.ap_name : undefined,
        bssid: v.protocol === "radius" ? v.bssid : undefined,
        ssid: v.protocol === "radius" ? v.ssid : undefined,
        time: v.time ? (v.time as Dayjs).toISOString() : "",
        cmd: v.cmd ?? "",
      });
      setResult(data);
    } catch (e) { message.error(errMsg(e)); } finally { setTesting(false); }
  };

  return (
    <Card title="策略测试器">
      <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
        模拟一次认证请求，查看会命中哪条策略、为什么跳过前面的规则——上线前先在这里验证。
      </Typography.Paragraph>
      <Form form={form} layout="vertical" initialValues={{ protocol: "tacacs", time: dayjs() }}>
        <Col span={16}>
          <Form.Item name="username" label="用户名" rules={[{ required: true }]}>
            <Input placeholder="alice（留空用户组将自动取该用户的配置）" style={{ width: "60%" }} />
          </Form.Item>
          <Form.Item name="user_groups" label="模拟用户组（可选，覆盖真实配置）">
            <Select mode="tags" open={false} placeholder="留空则用该用户实际所属组" style={{ width: "60%" }} />
          </Form.Item>
          <Form.Item name="device" label="设备（可选）">
            <Input placeholder="core-sw1" style={{ width: "60%" }} />
          </Form.Item>
          <Form.Item name="protocol" label="协议" style={{ width: "30%" }}>
            <Select options={[{ value: "tacacs", label: "TACACS+" }, { value: "radius", label: "RADIUS" }]} />
          </Form.Item>
          {protocol === "radius" && <Form.Item name="ssid" label="无线网络 SSID（可选）">
            <Input placeholder="Corp-WiFi" style={{ width: "60%" }} />
          </Form.Item>}
          {protocol === "radius" && <><Form.Item name="ap_name" label="控制器上报的 AP 名称"><Input /></Form.Item><Form.Item name="bssid" label="BSSID"><Input /></Form.Item></>}
          <Form.Item name="time" label="模拟时间" style={{ width: "30%" }}>
            <DatePicker showTime format="YYYY-MM-DD HH:mm" />
          </Form.Item>
          <Form.Item name="cmd" label="命令（可选，测试命令授权）" style={{ width: "60%" }}>
            <Input placeholder="show version" style={{ fontFamily: "monospace" }} />
          </Form.Item>
          <Button type="primary" icon={<PlayCircleOutlined />} onClick={run} loading={testing}>
            运行测试
          </Button>
        </Col>
      </Form>

      {result && (
        <div style={{ marginTop: 24 }}>
          <Card size="small" title="结论" style={{ marginBottom: 12 }}>
            <Space wrap>
              {result.allowed
                ? <Tag color="success" style={{ fontSize: 14, padding: "4px 12px" }}>允许</Tag>
                : <Tag color="error" style={{ fontSize: 14, padding: "4px 12px" }}>拒绝（默认）</Tag>}
              {result.policy && <Tag color="blue">命中策略：{result.policy}</Tag>}
              {typeof result.outputs?.priv_lvl === "number" && <Tag>特权级 {String(result.outputs.priv_lvl)}</Tag>}
              {typeof result.outputs?.profile === "string" && result.outputs.profile && <Tag color="purple">档案 {result.outputs.profile}</Tag>}
              {result.command_allowed !== undefined && result.command_allowed !== null && (
                result.command_allowed
                  ? <Tag color="green">命令允许</Tag>
                  : <Tag color="red">命令拒绝</Tag>
              )}
            </Space>
          </Card>
          <Table<TestStep> rowKey="policy" pagination={false} size="small"
            dataSource={result.chain ?? []}
            columns={[
              { title: "策略", dataIndex: "policy", width: 180 },
              { title: "结果", dataIndex: "matched", width: 100,
                render: (m: boolean) => m ? <Tag color="success">命中</Tag> : <Tag>跳过</Tag> },
              { title: "说明", dataIndex: "reason", render: (r: string) => r || "所有条件匹配" },
            ]} />
          {(result.skipped_rules?.length ?? 0) > 0 && (
            <Typography.Text type="warning" style={{ fontSize: 12 }}>
              注意：{result.skipped_rules!.length} 条策略因配置错误未参与求值：{result.skipped_rules!.join("；")}
            </Typography.Text>
          )}
        </div>
      )}
    </Card>
  );
}

