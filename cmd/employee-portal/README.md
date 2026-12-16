# Halocta Portal · 企业门户与统一认证中心

员工从固定 HTTPS 地址 `/employee/` 或页面上的二维码进入。用户登录后，可以为当前设备下载无线接入配置。二维码仅包含门户网址。门户与管理控制台使用独立的入口和会话。

Apple 描述文件签名后下发。设备安装时生成私钥，通过 HTTPS SCEP 提交 CSR。服务器将十分钟的随机领证凭据绑定到登录身份，重新校验账号状态，并在同一笔 BoltDB 写事务中签发和核销凭据。Android 配置使用 geteduroam 支持的 PKCS#12 格式，每次下载生成独立的客户端密钥和七天有效的证书。Android 文件包含可复制的私钥。

## 运行条件

构建命令为 `go build ./cmd/employee-portal`。运行时配置如下。

| 配置 | 用途 |
| --- | --- |
| `PORTAL_ORIGIN` | 员工设备能够解析和访问的 HTTPS 源，包含非默认端口 |
| `PORTAL_SSID`、`PORTAL_RADIUS_NAME` | 无线网络名、终端应校验的 RADIUS 证书服务器名称 |
| `PORTAL_STATE` | 持久化目录，保存领证记录和 PKI 材料。限制为服务账号访问 |
| `PORTAL_TLS_CERT`、`PORTAL_TLS_KEY` | 直接提供 HTTPS 时使用的服务证书和私钥 |
| `PORTAL_LISTEN` | 服务监听地址，默认 `:9443` |
| `PORTAL_BEHIND_TLS_PROXY=1` | 由专用反向代理终止 TLS 时启用；后端仅向代理开放。代理应覆盖 `X-Real-IP` |
| `HALOCTA_PG_DSN` | 可选，读取 Halocta Auth 用户目录。隔离测试默认读取状态目录中的 Halocta Auth 格式 `directory.json` |

状态目录需要设备签发 CA 的 `issuer.pem` 和 `issuer.key`、由该 CA 签出的描述文件签名证书 `signer.pem` 和 `signer.key`，以及用于校验无线服务器的 `radius-ca.pem`。两把私钥使用 PKCS#8 RSA PEM。真实无线接入还需要 RADIUS 信任客户端签发 CA、匹配的 EAP-TLS 策略，以及配置对应 SSID 的接入点。

预览模式可并用本地测试账号和实时 AD 目录。管理数据库安装 `deploy/employee-portal/ad-directory.sql`，给专用读取账号授予该视图的 SELECT 权限。将连接串保存到状态目录中的 `ad-directory.dsn`，限制为门户服务账号可读，重启门户。门户默认选中第一个域目录。域账号直接向所选 AD 验证，沿用域控连接设置、账号限制和二次认证状态。本地测试账号仍由 `directory.json` 提供。

本次预览使用独立测试 CA 和 SSID。员工门户可作为 OIDC 身份提供方接入企业应用。

## 员工工作台

登录后可为设备命名、查看到期时间、重新领证和吊销。Apple 在 SCEP 签发成功时登记设备，Android 在生成凭据时登记。旧版只持久化待领证凭据，无法重建此前已签发的设备清单。工作台显示本版开始收集的记录。

每个账号的数据按目录和主体标识分开存储。已绑定验证器的员工完成密码验证后，可在三分钟内提交六位码；第二步重新校验账号和验证器状态。设备重新领证时保留旧证书至其到期，吊销设备会将关联的所有未过期证书加入 `/employee/issuer.crl`。接入服务器须配置并刷新 CRL 才能拒绝相应证书，已建立会话遵循接入设备的重认证策略。

AD 预览模式可在管理库安装 `deploy/employee-portal/network-events.sql`，并授予门户只读角色该函数的 EXECUTE 权限。工作台只查询匹配当前目录和规范账号的网络事件，起始时间取本版首次记录该身份和最近 30 天两者中的较晚时间。未标明目录的记录保留在管理端，测试本地账号的活动仅来自门户。

## 企业应用单点登录

员工首页的「应用目录」按当前员工的账号目录和组权限展示已登记的应用。可用名称或域名搜索，桌面按 `/` 聚焦搜索框。工作台也提供设备证书和接入记录入口，独立 SSO 节点只显示本机支持的功能。员工从应用直接进入时，门户完成账号密码及已绑定的验证码校验，然后返回原来的应用页面。已有有效门户会话时复用该会话。应用需要在自己的服务端完成 OIDC 授权码交换，校验身份令牌和回调状态，并建立自己的登录会话。

### 注册应用

在管理后台打开「单点登录 → 应用管理」，点击「注册应用」。填写名称和入口，读取网站图标或上传图片。在协议配置中登记 Client ID 和精确的 HTTPS 回调地址，在访问范围中选择允许的身份源、映射用户组并启用应用。将首次保存时显示的客户端密钥交给应用管理员保存。此后可在应用列表中编辑、停用或轮换密钥。

如需域账号登录，在「身份与验证 → 身份源」配置 AD 连接并映射安全组。应用的身份源选择对应的 AD，用户组选择映射后的 Halocta Auth 组。员工直接使用域凭据完成认证。

「单点登录 → 接入参数」可修改签发者。公开 HTTPS 主机应已通过 DNS、TLS 和反向代理指向当前服务，路径为 `/employee/oidc`。修改前协调接入应用更新信任的签发者。管理后台与服务从同一 PostgreSQL 配置读取，保存后即时生效。

使用数据库的新安装自动创建本机签名密钥。部署时为门户数据库角色授予 `sso_applications` 与 `sso_provider_settings` 的 SELECT 权限，并将门户状态目录纳入受保护的备份。旧版独立部署仍可读取本地应用注册表。

### 应用端参数

| 参数 | 值 |
| --- | --- |
| Issuer | `<PORTAL_ORIGIN>/employee/oidc` |
| Discovery | `<Issuer>/.well-known/openid-configuration` |
| 流程 | Authorization Code，PKCE S256，客户端认证 `client_secret_basic` |
| Scope | `openid profile` |
| 身份信息 | `sub` 为目录和主体生成的稳定标识；`preferred_username` 为显示账号；`auth_time` 和 `amr` 说明本次门户认证方式 |
| 签名与有效期 | RS256，JWKS 从 discovery 获取。授权码 1 分钟且只可使用一次；令牌最长 5 分钟，并受原门户会话到期时间限制 |

测试应用代码位于 `cmd/sso-demo`。它使用 discovery、OAuth2 客户端和独立 ID Token 验证器，校验 state、nonce、签名、受众和有效期，并通过 UserInfo 核对主体。运行时配置 `DEMO_ORIGIN`、`DEMO_ISSUER`、`DEMO_CLIENT_ID`、`DEMO_SECRET_FILE` 和内网监听地址 `DEMO_LISTEN`。在可信 HTTPS 反向代理后提供服务；测试 CA 可通过 `SSL_CERT_FILE` 配置。代理访问日志使用 URL 路径，避免记录回调的查询参数。

默认单进程模式在重启时清空授权码、短期令牌和门户会话。启用下述认证节点模式后，这些状态存入共享 PostgreSQL。「退出当前应用」清理该应用自己的会话，门户退出清理跨节点共享的门户会话。

### 部署 SSO 认证节点

使用[管理端离线包](../../deploy/management/README.md)时，安装器自动为管理机分配 `management` 角色、配置专用账号并启动 SSO 服务。管理后台与员工登录使用独立进程和入口。

需要增加认证容量或跨主机接管时，在「系统与部署 → 节点管理」找到目标节点，展开详情后启用单点登录。独立部署的主机可从「添加节点」登记。首次分配会生成该节点专用的数据库账号名称。主机安装完成后会每 15 秒上报心跳。停用角色或撤销对应站点节点后，数据库拒绝该节点的认证请求。

1. 在共享 PostgreSQL 上应用 `deploy/postgres/schema.sql`，再以数据库管理员执行 `deploy/employee-portal/sso-node-grants.sql`。所有认证节点连接同一个可写主库。跨地区部署应使用受信 CA、数据库主机名校验和 TLS。
2. 从同一签发者的既有门户安全分发 `sso-signing.key` 和 `sso-saml.pem` 到各授权节点的专用目录。新部署可先初始化如下。两份文件都包含私钥，只有 SSO 服务账号应能读取。公用 HTTPS 证书由入口代理管理。
3. 从可信签名材料计算指纹，在数据库登记后再启动节点。管理后台分配角色不会将私钥发送给站点代理。
4. 为每个已分配的节点运行一次账号开通 SQL。示例使用已配置的 DBA 连接，输出写入新文件。将连接文件安全交付到对应节点，并设为服务账号可读。再次开通同一账号会失败，现有凭据继续有效。
5. 将相同的公开 HTTPS 地址设为 `PORTAL_ORIGIN`，并在「单点登录 → 接入参数」登记以 `/employee/oidc` 结尾的签发者地址。设置 `HALOCTA_SSO_NODE_DSN_FILE` 和 `PORTAL_STATE`。独立节点另设 `HALOCTA_SSO_ONLY=1`，仅挂载 SSO 签名材料。承载证书申领的组合节点继续使用原门户状态目录。
6. 代理使用 `GET /readyz` 探测，204 表示可以接流量。对外保持同一个 Host 和 HTTPS 地址。登录、OIDC、SAML 和联合登录回调可转发至任一健康节点。证书申领、设备管理和接入历史的请求交给组合节点。在隔离的代理后可设置 `PORTAL_BEHIND_TLS_PROXY=1`，并限制客户端直接访问服务端口。代理应覆盖 `X-Real-IP`。

初始化全新签发者时可运行以下命令。已有签发者请直接复用其原始材料。

```sh
(umask 077 && mkdir sso-keys && cd sso-keys &&
 openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out sso-signing.key &&
 openssl req -new -x509 -newkey rsa:3072 -nodes -days 1825 -subj '/CN=Halocta Auth SAML' -keyout saml.key -out saml.crt &&
 cat saml.key saml.crt > sso-saml.pem && unlink saml.key && unlink saml.crt)
```

在可信材料所在目录计算指纹，并从管理连接登记首次信任。已有指纹时请核对输出；变更签发密钥需要同时安排对端信任更新。

```sh
fp=$({ openssl pkey -in sso-signing.key -pubout -outform DER
       openssl x509 -in sso-saml.pem -outform DER; } | sha256sum | cut -d' ' -f1)
psql -X -v ON_ERROR_STOP=1 -v fp="$fp" <<'SQL'
INSERT INTO sso_cluster_trust(fingerprint) VALUES(:'fp') ON CONFLICT DO NOTHING;
SELECT fingerprint=:'fp' AS matches FROM sso_cluster_trust WHERE singleton;
SQL
```

开通节点数据库连接示例（从仓库根目录运行）。

```sh
(
  set -euC
  umask 077
  credentials=$(psql -XqAt -v ON_ERROR_STOP=1 -v target='sso/branch-01' -f deploy/employee-portal/provision-sso-node.sql)
  printf '%s host=db.example.org dbname=halocta sslmode=verify-full sslrootcert=/etc/halocta/db-ca.pem\n' "$credentials" > branch-01.dsn
)
```

认证节点共享门户会话、授权码、联合回调、验证码使用记录和登录失败计数。数据库不可达时，节点就绪检查返回 503。管理界面可独立维护，只要认证节点与共享数据库、所需身份源仍连通，登录就能继续。首次从单进程模式切换时，已有门户会话需重新登录。对曾经持有签名私钥且疑似失陷的主机，停用后还应轮换签名材料并更新信任。

### 将 AD FS 接为上游身份提供方

支持 Windows Server 2019 及以上 AD FS 的 OIDC 机密客户端授权码流程（PKCE S256）。业务应用继续信任 Halocta Auth；AD FS 负责员工身份认证，Halocta Auth 使用绑定的 AD 身份源核对账号 SID、状态及组映射。

1. 在管理后台「单点登录 → 上游身份提供方」复制 Halocta Auth 回调地址。在 AD FS Management 的 Application Groups 中创建服务器应用程序和 Web API，登记该 HTTPS 回调地址，保存服务器应用程序的客户端 ID 和密钥。
2. 给客户端授予对应 Web API 的 `openid` 和 `allatclaims` 权限。在 Web API 的颁发转换规则中，将用户的 sAMAccountName 和主 SID 分别发行为字符串声明 `halocta_sam` 和 `halocta_sid`。SID 使用 AD 的文本格式，例如 `S-1-5-21-…`。
3. 在 Halocta Auth 页面填写 AD FS 的 Issuer、Client ID、密钥、Web API 标识，选定已配置的 AD 身份源。使用私有 CA 时粘贴签发 AD FS HTTPS 证书的 CA PEM。后台保存后只显示是否已设置密钥。
4. 启用连接后，该身份源的门户登录将转至 AD FS。AD FS 使用内网 Windows 集成认证或已有浏览器会话时可以免输域密码。Halocta Auth 继续执行本地二次验证、账号状态和应用组授权。停用连接恢复目录密码登录，原联合会话失效。

已部署的数据库须应用 `sso_adfs` 表的模式更新，并为门户专用数据库角色授予该表 SELECT 权限。反向代理应转发公开 Host 和门户 Cookie，允许 AD FS 以表单 POST 访问回调地址。参考 [Microsoft 的 AD FS 授权码流程](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/overview/ad-fs-openid-connect-oauth-flows-scenarios) 和 [自定义 ID Token 声明](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/development/ad-fs-openid-connect-oauth-concepts)。

### 使用 SAML 2.0 接入 AD FS 或业务应用

会话超时后，应用可以通过 RelayState 带回原页面路径。新建和已有的 SAML 应用默认支持最长 2,048 字节的站内路径，包含查询参数。超过 80 字节的值必须以单个 `/` 开头，且不能指向其他主机。系统只把原值交还给已登记的 ACS，应用仍须验证最终返回地址。

如果应用要求严格遵守 [SAML 绑定规范](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf)，在「单点登录 → 应用管理 → 接入配置」关闭「允许较长的站内返回路径（RelayState）」。该应用的登录请求将限于 80 字节的 RelayState。登出请求一直使用 80 字节上限。

上游身份源和业务应用分别选择协议。登录由应用发起，可将 SAML 和 OIDC 组合使用。SAML 连接通过管理后台交换元数据 XML（单个实体，最大 512 KiB）。

- **注册 SAML 业务应用**。在「单点登录 → 应用管理」选 SAML 2.0，填写名称与标识后创建草稿。接入配置提供该应用的 IdP Entity ID、SSO URL、XML 元数据和 DER 格式公开签名证书。禁用或待配置的应用可下载参数，登录入口仅接受已启用应用。填入应用入口、SP Entity ID 和 HTTPS 的 HTTP-POST ACS，或导入 SP 元数据，选好访问范围后启用。如 SP 对请求签名，使用其签名公钥证书，或导入包含签名配置的原始 XML。
- **AD FS 登录员工门户**。在「单点登录 → 上游身份提供方」选择 SAML 2.0，下载 Halocta Auth SP 元数据，在 AD FS 中添加信赖方信任。将 AD FS 的 FederationMetadata.xml 导回 Halocta Auth，选择对应的 AD 目录。声明颁发策略需要传递 Windows account name 和 Primary SID，或将 sAMAccountName 和主 SID 分别发行为 `halocta_sam` 和 `halocta_sid`。每个属性只发一个值。选择 SHA-256 签名，使用 AES-CBC 加密时签署整个响应及断言。设置和签名选项见 [Microsoft 的信赖方配置说明](https://learn.microsoft.com/en-us/powershell/module/adfs/set-adfsrelyingpartytrust)。
- **业务应用用 Halocta Auth 登录**。在「单点登录 → 应用管理」注册应用，选择 SAML 2.0，导入应用的 SP 元数据，选择允许的身份源和用户组，启用后下载应用专属的 IdP 元数据。应用入口填写业务应用发起登录的 HTTPS 地址。支持 Redirect 或 POST 登录请求、POST 方式返回响应。Halocta Auth 在签发响应前复核当前账号和访问范围。
- 门户状态目录里的 `sso-saml.pem` 包含此实例的 SAML 私钥和证书，随门户状态目录一起安全备份。给对端分发管理界面提供的公开元数据。对端更换签名密钥或元数据到期时，重新导入由对端提供的元数据，再保存连接。
