# 在本机安装 Halocta Auth

本页以[源码构建](BUILD.md)生成的候选归档为例。请按构建记录核对实际文件名和摘要，旧包可能使用不同的目录结构。

[English](START.en.md) · [首页](README.md) · [下一步，验证 TACACS+ 规则](TACACS.md)

**全新安装检查**　使用独立主机和新建数据卷。旧卷、已有数据库或恢复的备份可能保留先前的数据。若发现不认识的用户或规则，停止接入，核实部署目录、数据服务和卷来源。不要直接删除数据卷。[查看预期初始状态](TESTED.md)。

适用于 v0.1.0-rc.2 管理端安装包的全新安装。先在独立 Linux x86-64 测试主机上验证管理台。以下方式仅监听本机，浏览器需在部署主机上运行。请使用空目录，不要覆盖已有部署。

准备 Docker Engine、Compose v2、Bash、Python 3.11 或更新版本、awk、OpenSSL、curl、GNU tar、sha256sum 和 flock。安装账号需要操作 Docker 的权限。先执行 `docker compose version`。

**安装前先[准备 Redis](#准备-redis)**。本包自带可选的 PostgreSQL。Redis 由部署方单独提供，安装时需要可访问的 TLS 入口。

1. 从可信交付渠道取得完整归档和同名校验文件，另行比对可信来源提供的 SHA-256。任何校验不一致都应停止。以下命令会在解包前检查归档根目录。若目录并非 `halocta-management`，命令会停止。请核对配套文档和校验值，不要仅凭文件名选择安装步骤。
2. 在空目录中执行以下命令。示例使用空闲的本机端口 8443 和 9443。若已占用，请改用其他空闲端口并同步修改访问地址。

```sh
sha256sum -c halocta-0.1.0-rc.2-linux-amd64.tar.sha256 &&
tar -tf halocta-0.1.0-rc.2-linux-amd64.tar | awk -F/ 'NR==1 {root=$1} $1!=root {bad=1} END {exit bad || root!="halocta-management"}' &&
tar --same-permissions -xf halocta-0.1.0-rc.2-linux-amd64.tar &&
cd halocta-management &&
HALOCTA_HOST_SERVICES=manual WEB_BIND=127.0.0.1 SSO_BIND=127.0.0.1 WEB_PORT=8443 SSO_PORT=9443 bash install.sh
```

3. 打开安装器提示的 HTTPS 地址，示例为 `https://localhost:8443/`。使用本次安装的 `tls/ca.crt` 核验信任链。仅在部署主机私下读取 `setup.token` 并粘贴到向导。不要放到链接、命令参数或截图里。
4. 核对站点和时间。在「数据服务」保留 PostgreSQL「由系统创建」，或填写已有数据库。填入 Redis 可写主节点的域名或 IP、TLS 端口、专用账号、密码和签发服务证书的 CA（PEM）。只粘贴公开证书。确认管理台、SSO 和访客入口地址，填写域名不会启动服务。
5. 创建首个超级管理员，点击「初始化系统」。等到「管理台已就绪」后登录。回到安装目录，核对服务和健康检查。

```sh
docker compose ps
curl --cacert tls/ca.crt https://localhost:8443/v1/healthz
```

预期得到 `{"status":"ok"}`。此时可进行[策略模拟](TACACS.md)。管理账号只用于管理台，新系统没有默认网络用户和放行规则。

**接入实机前**，本例的手动模式不会自动部署宿主机认证服务。请向交付方取得匹配版本的节点部署说明，准备受控测试节点，确认服务运行和网络可达，再更改设备。不要把管理端口当作 TACACS+ 服务端口。

**实测范围**　隔离环境中使用空闲回环端口完成了校验、安装、向导、管理员登录与健康检查。端口值可变。升级、独立物理设备和厂商固件未在本次实验中验证。

## 准备 Redis

请先按 [Redis 安装说明](https://redis.io/docs/latest/operate/oss_and_stack/install/)自行部署，或请管理员提供独立的可写实例。安装器不下载 Redis 服务端。以下配置在 Redis 7.4.12 单实例上验证。

1. 让初始化容器和管理 API 容器都能访问同一个入口，例如 `cache.example.org`。容器内的 `localhost` 指向容器自身。仅在某个 Compose 网络可见的服务名可能在向导里无法解析。
2. 在受限的内部网络上配置 [TLS](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/)。证书的 SAN 要包含连接时使用的域名或 IP。向导使用服务器证书校验与 ACL 账号密码，无法提供客户端证书。要求双向 TLS 的环境请先确认是否有符合组织要求的接入方式。
3. 建立专用账号。下例是一行 [Redis ACL](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/) 用户文件规则，适用于独立实例的数据库 0。保留 `#`，把 `<SHA256_HEX>` 换成随机强密码的 SHA-256 摘要（64 位小写十六进制）。向导填写原密码。仅添加这一行，不要覆盖已有管理员规则。

```text
user halocta_api reset on #<SHA256_HEX> resetchannels &cfg:notify +ping +client|setinfo +publish +multi +exec (+set +del ~halocta:setup:*) (+exists +set ~auth:lock:management-login:*) (+incr +expire ~auth:fail:management-login:*) (+del ~auth:lock:* ~auth:fail:*) (+smembers +srem ~sess:index) (+get +del ~item:sess:index:tacacs:* ~item:sess:index:radius:*)
```

提交时向导会连接 Redis，执行 `PING`，写入一个 60 秒后自动过期的临时键并立即删除。若回到「数据服务」，先检查容器的地址解析、TLS 端口、CA 和账号权限，再更正后提交。通过检查只说明这几项操作成功。启用新场景前请再核对会话、限流与通知权限。排障时请勿公开 `.env`、`deployment.json`、私钥或完整的容器配置。
