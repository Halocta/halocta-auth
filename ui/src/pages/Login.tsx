import { Button, Card, Form, Input, message } from "antd";
import { useNavigate } from "react-router-dom";
import { login } from "../api";

export default function LoginPage() {
  const navigate = useNavigate();
  const onFinish = async (values: { username: string; password: string }) => {
    try {
      await login(values.username, values.password);
      navigate("/");
    } catch {
      message.error("用户名或密码错误");
    }
  };
  return (
    <div
      style={{
        minHeight: "100vh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background: "linear-gradient(135deg, #0c1e35 0%, #123a63 55%, #1668dc 100%)",
      }}
    >
      <Card style={{ width: 380, borderRadius: 12, boxShadow: "0 12px 40px rgba(0,0,0,0.35)" }}>
        <div style={{ textAlign: "center", marginBottom: 24 }}>
          <img src="/halocta.svg" width="52" height="52" alt="" />
          <div style={{ fontSize: 22, fontWeight: 700, marginTop: 8 }}>Halocta Auth</div>
          <div style={{ color: "#888", fontSize: 12, marginTop: 2 }}>
            认证中心
          </div>
        </div>
        <Form layout="vertical" onFinish={onFinish} size="large">
          <Form.Item name="username" label="管理员账号" rules={[{ required: true, message: "请输入账号" }]}>
            <Input autoFocus />
          </Form.Item>
          <Form.Item name="password" label="密码" rules={[{ required: true, message: "请输入密码" }]}>
            <Input.Password />
          </Form.Item>
          <Button type="primary" htmlType="submit" block>
            登 录
          </Button>
        </Form>
      </Card>
    </div>
  );
}
