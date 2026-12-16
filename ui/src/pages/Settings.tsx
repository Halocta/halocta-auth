import { useEffect, useState } from "react";
import {
  Button, Card, Col, Descriptions, Form, Input, Modal, Row, message,
} from "antd";
import {
  DownloadOutlined, KeyOutlined, SafetyOutlined, SafetyCertificateOutlined,
} from "@ant-design/icons";
import { api, errMsg } from "../api";

interface Status {
  config_version: number;
}

export default function SettingsPage() {
  const [status, setStatus] = useState<Status | null>(null);
  const [open, setOpen] = useState(false);
  const [form] = Form.useForm();

  const load = async () => {
    try {
      const { data } = await api.get<Status>("/status");
      setStatus(data);
    } catch (e) { message.error(errMsg(e)); }
  };
  useEffect(() => { void load(); }, []);

  const changePassword = async () => {
    const v = await form.validateFields();
    try {
      await api.post("/password", { old_password: v.old, new_password: v.new });
      message.success("密码已修改，下次登录使用新密码");
      setOpen(false);
      form.resetFields();
    } catch (e) { message.error(errMsg(e)); }
  };

  const exportConfig = () => {
    api.get("/export").then(({ data }) => {
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `halocta-config-v${data.config_version}.json`;
      a.click();
      URL.revokeObjectURL(url);
      message.success("配置已导出");
    }).catch((e) => message.error(errMsg(e)));
  };

  return (
    <div>
      <Row gutter={[16, 16]}>
        <Col span={12}>
          <Card title="系统信息" size="small">
            <Descriptions column={1} size="small">
              <Descriptions.Item label="平台">Halocta Auth · 认证中心</Descriptions.Item>
              <Descriptions.Item label="配置版本">{status?.config_version ?? "-"}</Descriptions.Item>
              <Descriptions.Item label="协议">
                <SafetyCertificateOutlined style={{ color: "#1668dc", marginRight: 4 }} />
                TACACS+ (RFC 8907) · RADIUS (FreeRADIUS 3.2)
              </Descriptions.Item>
              <Descriptions.Item label="认证方式">
                PAP · ASCII · MS-CHAPv2 · TOTP · MAB · LDAP
              </Descriptions.Item>
              <Descriptions.Item label="部署模式">
                单机 · 集群（Patroni HA + Redis）
              </Descriptions.Item>
            </Descriptions>
          </Card>
        </Col>
        <Col span={12}>
          <Card title="操作" size="small">
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <Button icon={<KeyOutlined />} onClick={() => setOpen(true)} block>
                修改管理员密码
              </Button>
              <Button icon={<DownloadOutlined />} onClick={exportConfig} block>
                导出全部配置 (JSON)
              </Button>
              <Button
                icon={<SafetyOutlined />}
                onClick={() => {
                  const input = document.createElement("input");
                  input.type = "file";
                  input.accept = ".json";
                  input.onchange = async (e) => {
                    const file = (e.target as HTMLInputElement).files?.[0];
                    if (!file) return;
                    try {
                      const text = await file.text();
                      const parsed = JSON.parse(text);
                      const config = parsed.config || parsed;
                      const { data } = await api.post("/import", { config });
                      message.success(`导入成功：${data.users} 用户 / ${data.policies} 策略`);
                    } catch (err) {
                      message.error(errMsg(err));
                    }
                  };
                  input.click();
                }}
                block
              >
                导入配置（上传 JSON）
              </Button>
            </div>
          </Card>
        </Col>
      </Row>
<Modal title="修改管理员密码" open={open} onOk={changePassword} onCancel={() => setOpen(false)} destroyOnClose>
        <Form form={form} layout="vertical">
          <Form.Item name="old" label="当前密码" rules={[{ required: true }]}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="new" label="新密码（至少 8 个字符）" rules={[{ required: true }, { min: 8, message: "至少 8 个字符" }]}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="confirm" label="确认新密码" dependencies={["new"]}
            rules={[
              { required: true },
              ({ getFieldValue }) => ({
                validator(_, v) {
                  if (!v || v === getFieldValue("new")) return Promise.resolve();
                  return Promise.reject(new Error("两次输入不一致"));
                },
              }),
            ]}>
            <Input.Password />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}
