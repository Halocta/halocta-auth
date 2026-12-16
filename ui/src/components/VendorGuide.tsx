import { Card, Typography } from "antd";

// ─── 厂商配置指导：设备侧 CLI 模板 ───

function CiscoGuide({ server, key }: { server: string; key: string }) {
  return (
    <>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
        在 Cisco IOS/IOS-XE 设备上启用 TACACS+ 认证：
      </Typography.Paragraph>
      <pre style={{ background: "#1e1e2e", color: "#cdd6f4", padding: 12, borderRadius: 6, fontSize: 12, overflow: "auto" }}>{`! TACACS+ 服务器
tacacs server HALOCTA
 address ipv4 ${server}
 key ${key}
 timeout 5
!
! 启用 AAA
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization commands 15 default group tacacs+ if-authenticated
aaa accounting commands 15 default start-stop group tacacs+
!
! 测试连接
test aaa group tacacs+ admin password legacy`}</pre>
    </>
  );
}

function HuaweiGuide({ server, key }: { server: string; key: string }) {
  return (
    <>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
        在华为 VRP 设备上启用 TACACS+ 认证：
      </Typography.Paragraph>
      <pre style={{ background: "#1e1e2e", color: "#cdd6f4", padding: 12, borderRadius: 6, fontSize: 12, overflow: "auto" }}>{`# TACACS+ 服务器模板
hwtacacs-server template halocta
 hwtacacs-server authentication ip ${server}
 hwtacacs-server authorization ip ${server}
 hwtacacs-server accounting ip ${server}
 hwtacacs-server shared-key cipher ${key}
#
# AAA 方案
aaa
 authentication-scheme tacacs
  authentication-mode hwtacacs local
 authorization-scheme tacacs
  authorization-mode hwtacacs local
 accounting-scheme tacacs
  accounting-mode hwtacacs
 domain default
  authentication-scheme tacacs
  authorization-scheme tacacs
  accounting-scheme tacacs
  hwtacacs-server template halocta
#`}</pre>
    </>
  );
}

function H3CGuide({ server, key }: { server: string; key: string }) {
  return (
    <>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
        在 H3C/新华三 Comware 7 设备上启用 TACACS+：
      </Typography.Paragraph>
      <pre style={{ background: "#1e1e2e", color: "#cdd6f4", padding: 12, borderRadius: 6, fontSize: 12, overflow: "auto" }}>{`# TACACS+ scheme
tacacs scheme halocta
 primary authentication ip ${server}
 primary authorization ip ${server}
 primary accounting ip ${server}
 key authentication cipher ${key}
 key authorization cipher ${key}
 key accounting cipher ${key}
#
# ISP domain
domain halocta
 authentication login tacacs-scheme halocta local
 authorization login tacacs-scheme halocta local
 accounting login tacacs-scheme halocta
#
# 设置默认域
domain default enable halocta`}</pre>
    </>
  );
}

function JuniperGuide({ server, key }: { server: string; key: string }) {
  return (
    <>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
        在 Juniper JunOS 设备上启用 TACACS+：
      </Typography.Paragraph>
      <pre style={{ background: "#1e1e2e", color: "#cdd6f4", padding: 12, borderRadius: 6, fontSize: 12, overflow: "auto" }}>{`system {
    tacplus-server {
        ${server} {
            port 49;
            secret "${key}";
            timeout 5;
        }
    }
    authentication-order [ tacplus password ];
}`}</pre>
    </>
  );
}

function FortinetGuide({ server, key }: { server: string; key: string }) {
  return (
    <>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
        在远程管理员上启用 accprofile-override 并选择对应的远程组，使 FortiGate 应用 Halocta Auth 返回的管理档案。
      </Typography.Paragraph>
      <pre style={{ background: "#1e1e2e", color: "#cdd6f4", padding: 12, borderRadius: 6, fontSize: 12, overflow: "auto" }}>{`config user tacacs+
    edit "halocta"
        set server "${server}"
        set key "${key}"
        set port 49
        set authorization enable
        set authen-type pap
    next
end
config user group
    edit "TACACS-Admin"
        set member "halocta"
    next
end`}</pre>
    </>
  );
}

function F5Guide({ server, key }: { server: string; key: string; }) {
  return (
    <>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
        在 F5 BIG-IP 上启用 TACACS+：
      </Typography.Paragraph>
      <pre style={{ background: "#1e1e2e", color: "#cdd6f4", padding: 12, borderRadius: 6, fontSize: 12, overflow: "auto" }}>{`# tmsh 命令
create auth tacacs halocta servers add { ${server} } secret ${key} timeout 5
create auth remote-role role-info Halocta-Admin attribute "F5-LTM-User-Role=administrator" user "admin"
modify auth source type tacacs system-auth tacacs halocta`}</pre>
    </>
  );
}

function GenericGuide({ server, key }: { server: string; key: string }) {
  return (
    <>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
        通用 TACACS+ 配置参数：
      </Typography.Paragraph>
      <pre style={{ background: "#1e1e2e", color: "#cdd6f4", padding: 12, borderRadius: 6, fontSize: 12, overflow: "auto" }}>{`服务器地址: ${server}
端口: 49 (TCP)
共享密钥: ${key}
认证协议: TACACS+ (RFC 8907)
超时建议: 5 秒`}</pre>
    </>
  );
}

export default function VendorGuide({ vendor, server, key }: { vendor: string; server: string; key: string }) {
  const getGuide = () => {
    const props = { server, key };
    switch (vendor) {
      case "huawei": return <HuaweiGuide {...props} />;
      case "h3c": return <H3CGuide {...props} />;
      case "juniper": return <JuniperGuide {...props} />;
      case "fortinet": return <FortinetGuide {...props} />;
      case "f5": return <F5Guide {...props} />;
      case "": case "cisco": case "cisco-asa": case "cisco-nxos": case "cisco-iosxr": return <CiscoGuide {...props} />;
      default: return <GenericGuide {...props} />;
    }
  };

  return (
    <Card size="small" title={`厂商配置指导${vendor ? ` · ${vendor.toUpperCase()}` : " · Cisco"}`}>
      {getGuide()}
      <Typography.Paragraph type="secondary" style={{ fontSize: 11, marginTop: 8 }}>
        将 <code>{server}</code> 替换为实际服务器 IP，<code>{key}</code> 替换为设备密钥。
        配置完成后可从设备发起 <code>test</code> 命令验证连通性。
      </Typography.Paragraph>
    </Card>
  );
}
