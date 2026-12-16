# Halocta Auth 使用了哪些组件

[English](COMPONENTS.en.md) · [首页](README.md)

## 手机验证器怎么用

Halocta Auth 的两步绑定使用第三方手机应用 **[privacyIDEA Authenticator](https://netknights.it/en/products/privacyidea-authenticator-app/)**。请从 [Google Play](https://play.google.com/store/apps/details?id=it.netknights.piauthenticator) 或 [App Store](https://apps.apple.com/app/id1445401301) 获取。绑定和验证码校验由 Halocta Auth 完成，无需另装 privacyIDEA 服务端。

1. **第一次绑定**。收到管理员的绑定邀请后，核对 HTTPS 地址，用自己的工作账号确认身份。也可以由管理员现场协助。用 App 扫描绑定页上的二维码。
2. **确认绑定**。在「手机回填字符」中填入 App 显示的那串字符，再将当前的六位数字填入「当前 6 位验证码」。等页面提示验证器已可使用。
3. **日常登录**。当登录策略要求二次认证时，按提示使用当前的六位动态码。它每 30 秒刷新一次。连续失败时，先检查手机和服务器的时间是否准确。

[两步绑定的原理](https://privacyidea.readthedocs.io/en/stable/workflows_and_tools/2step/index.html)是由服务器和手机各提供一部分数据，共同生成动态码所需的密钥。因此，只支持普通 TOTP 扫码的 App 可能缺少回填步骤。生成动态码无需手机联网，访问登录页面仍需连通相应服务。

**换手机**。旧手机可用时，用工作账号和旧验证码确认身份，再绑定新手机。若手机丢失，尽快联系管理员核验身份、挂失并重新绑定。

**保护好绑定信息**。二维码、绑定链接、回填字符和动态码都不要发给他人。手动输入的动态码仍可能被钓鱼网站转发，详见 [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html)。本轮未完成真机扫码和换机验证，详见[测试记录](TESTED.md)。

## 部署组件

本页对应 v0.1.0 Linux x86-64 完整离线评估包。下表列出与部署和排障相关的主要组件，版本仅适用于这次核对的构建。

| 环节 | 组件和版本 | 在系统中的作用 |
|---|---|---|
| 管理入口 | NGINX 1.30.9 | 提供 HTTPS 入口，转发管理请求 |
| 配置与记录 | PostgreSQL 16.16 | 保存配置、账号和审计等数据 |
| 共享状态 | Redis 7.4.12 | 共享会话、限流和配置通知。许可情况见下文 |
| RADIUS 节点 | FreeRADIUS 3.2.11+git | 处理 RADIUS 与 EAP 请求，连接平台的认证和策略服务 |
| 域接入 | Samba 工具和 winbind 4.15.13 | 按需提供域成员与 MS-CHAPv2 验证能力 |
| 站点地址服务 | ISC Kea DHCPv4 3.0.5 | 站点启用主动分配 IPv4 地址时使用 |
| 管理界面 | React 18.3.1、Ant Design 5.29.3 | 渲染管理台和表单 |
| 后端库 | pgx 5.9.2、go-redis 9.7.3、go-ldap 3.4.15 | 访问数据库、共享状态服务和目录 |
| 应用登录 | go-oidc 3.15.0、crewjam/saml 0.6.3、go-jose 4.1.6 | 为相应的身份协议和签名处理提供支持 |

TACACS+ 服务由 Halocta Auth 的 Go 程序实现。FreeRADIUS 用于 RADIUS 链路。前端构建使用 TypeScript 和 Vite，使用完整离线包时无需自行编译前端。

**证据范围**　管理入口、数据库和 Redis 的版本来自隔离安装后的运行进程。其他版本来自包内组件清单、前端依赖清单及构建记录。包内包含某个组件不代表已启用相应服务，也不能据此推断特定厂商设备已完成兼容性验证。

**关于许可**　[Redis 官方许可表](https://redis.io/legal/licenses/)将 Redis 7.4 系列列为 RSALv2 或 SSPLv1，本文将其单列为源码可用组件。请查阅对应交付版本的正式条款和第三方声明。
