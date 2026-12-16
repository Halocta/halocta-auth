# 从一台 Linux 主机到首次登录

[English](INSTALL.en.md) · [下载 v0.1.0-rc.2](https://github.com/Halocta/halocta-auth/releases/tag/v0.1.0-rc.2) · [验证范围](../../TESTED.md)

这份指南适用于 **Linux x86-64 全新安装**。先让管理员能登录，再按需要启用设备认证、无线接入或应用登录。第一次实验用一台干净的 Ubuntu 24.04 测试机即可，不需要交换机或 AD。不要把安装器指向旧目录、旧卷或已有业务库。

| 需要准备什么 | 由谁安装 | 从这里开始 |
|---|---|---|
| Docker、Compose、命令行工具 | 部署管理员 | 第 1 步 |
| Redis 7.4 TLS | 部署管理员，已有独立实例可以复用 | [同机部署或外接 Redis](REDIS.md) |
| PostgreSQL 16 | 初次体验建议向导创建，外接为可选项 | [两种数据库接法](POSTGRESQL.md) |
| 管理 API、Web 控制台、NGINX | 安装包自动启动 | 第 3 至 5 步 |
| 站点节点、TACACS+、RADIUS、SSO、Portal、目录和手机验证器 | 登录后按场景配置 | [各服务的安装与验收](SERVICES.md) |

## 1. 准备主机

已有 Docker Engine 和 Compose 插件时，直接做下方检查。以下为全新 Ubuntu 24.04 主机的发行版软件包示例，需启用 Ubuntu 的 Universe 仓库。已采用 Docker 官方软件源的主机请沿用[对应的安装方式](https://docs.docker.com/engine/install/ubuntu/)，不要混装两套软件包。

```bash
sudo apt-get update &&
sudo apt-get install docker.io docker-compose-v2 python3 ca-certificates openssl curl gawk coreutils util-linux tar bash &&
sudo systemctl enable --now docker
```

使用获准操作 Docker 的部署账号完成后续步骤，全程保持同一个账号。[Docker 用户组具有很高的主机权限](https://docs.docker.com/engine/install/linux-postinstall/)，请勿开放 Docker 套接字给所有人。

```bash
uname -m
python3 -c 'import sys; assert sys.version_info >= (3, 11)'
docker info --format '{{.OSType}} {{.Architecture}}'
docker compose version
ss -ltn '( sport = :8443 or sport = :9443 )'
```

预期架构为 `x86_64`，Docker 正常响应，Python 至少 3.11，Compose 支持 `docker compose` 和 `up --wait`。端口检查结果应只有表头。本例中的 8443 和 9443 仅绑定回环地址。需要让其他电脑或网络设备直接接入时，请先看[服务指南](SERVICES.md)，在全新安装前确定域名、证书、监听地址和访问范围。

## 2. 下载、校验和解包

在有足够空间的目录中打开 Bash。以下命令会新建 `halocta-rc2`。成功时最后一行是 `v0.1.0-rc.2`。如果目录已存在或校验失败，请停止并查明原因，保留原目录。GitHub 自动生成的 Source code 压缩包用于源码构建。

```bash
umask 077
pkg=halocta-0.1.0-rc.2-linux-amd64.tar
base=https://github.com/Halocta/halocta-auth/releases/download/v0.1.0-rc.2
digest=4784e283a3710d7242632e03506c8a4433d06822820d2118a682f8af720e68dd
mkdir halocta-rc2 && cd halocta-rc2 &&
curl --fail --location --proto '=https' --retry 3 -o "$pkg" "$base/$pkg" &&
curl --fail --location --proto '=https' --retry 3 -o "$pkg.sha256" "$base/$pkg.sha256" &&
test "$(cat "$pkg.sha256")" = "$digest  $pkg" &&
sha256sum -c "$pkg.sha256" &&
tar --same-permissions -xf "$pkg" &&
cd halocta-management &&
sha256sum --quiet -c SHA256SUMS &&
cat VERSION
```

保留当前终端。后续操作都从 `halocta-management` 目录开始。离线环境可先在联网主机上下载这两个文件，核对摘要后转入内网。Redis 及其安装材料需单独准备。

## 3. 选择 Redis 接法并启动

**没有现成 Redis**　按[Redis 同机安装教程](REDIS.md)创建独立服务。该教程包含启动管理端和接通向导网络的命令。完成后直接进入第 4 步，跳过下面的启动命令。

**已有 Redis**　准备可写主节点的域名或 IP、TLS 端口、专用账号、密码和签发服务证书的 CA。初始化容器和日常管理 API 都必须能访问同一个入口。请先核对[权限示例](../../START.md#准备-redis)，然后执行一次以下命令。

```bash
HALOCTA_HOST_SERVICES=manual HALOCTA_PUBLIC_HOST=localhost \
WEB_BIND=127.0.0.1 SSO_BIND=127.0.0.1 WEB_PORT=8443 SSO_PORT=9443 \
bash install.sh
```

安装器从归档载入三个镜像，生成本次安装的证书和令牌，启动临时向导。此时数据库和管理 API 可能尚未运行。外接数据库的用户现在可以按[PostgreSQL 教程](POSTGRESQL.md)准备密钥及空库。

## 4. 完成初始化向导

```bash
openssl x509 -in tls/ca.crt -noout -fingerprint -sha256
curl --noproxy localhost --fail --cacert tls/ca.crt https://localhost:8443/v1/setup/status
```

在部署机打开 `https://localhost:8443/`。远程操作可在个人电脑用 `ssh -N -L 8443:127.0.0.1:8443 user@host` 建立临时隧道，将 `user@host` 换成自己的 SSH 登录目标，再在个人电脑访问同一地址。通过可信渠道取得并核对本次安装的 `tls/ca.crt` 指纹，在隔离的测试浏览器中信任该 CA。`tls/ca.key` 必须留在受保护的部署目录。不要忽略证书错误。

| 向导页面 | 填写或检查 |
|---|---|
| 为站点命名 | 使用容易识别的名称。仅在部署主机私下读取 `setup.token`，填到向导。不要把令牌放进网址、截图或 Issue |
| 连接数据服务 | 第一次选 PostgreSQL「由系统创建」。Redis 填主节点、端口、ACL 用户、原始密码、Redis CA 的 PEM 公开证书。管理台的 CA 与 Redis CA 用途不同 |
| 设置服务域名 | 本机实验保留 `https://localhost:8443`。员工 SSO 沿用默认，访客入口可稍后设置。使用单独的域名时，三者的 HTTPS 地址必须不同 |
| 创建管理员账号 | 创建首个管理员，设置至少 12 个字符的独立强密码。核对摘要后点击「初始化系统」，等待「管理台已就绪」 |

![初始化向导中的 PostgreSQL 选项与 Redis 配置表单](setup-storage.png)

## 5. 确认部署结果

```bash
docker compose ps
curl --noproxy localhost --fail --cacert tls/ca.crt https://localhost:8443/v1/healthz
grep -x 'HALOCTA_FIRST_RUN=ready' .env && test ! -e setup.token && echo OK
```

管理 API 和 Web 应运行，内置模式还应看到 PostgreSQL。健康接口返回 `{"status":"ok"}`。安装器完成最后的健康检查后，主机状态变成 `ready` 并移除令牌。如果页面刚刚就绪，稍等片刻再查最后一行。

用刚创建的管理员登录。进入「策略与授权 → 策略模拟」，选择 TACACS+，使用文档示例地址 `192.0.2.15` 和用户名 `lab-reader`。空白系统预期拒绝。模拟只检查规则。下一步可以[验证指定用户和设备的允许与拒绝](../../TACACS.md)，或[启用站点认证服务](SERVICES.md)。

## 遇到问题先查哪里

| 现象 | 建议操作 |
|---|---|
| 管理页面打不开 | 从部署机执行第 4 步的 curl。检查端口、SSH 隧道和浏览器信任的证书。初始化阶段查看 `docker ps`，临时向导独立运行 |
| 提交后回到数据服务 | 查看页面具体提示。Redis 常见原因是使用了容器的 localhost、证书名称不匹配、账号缺少临时键写删权限。修正后再次提交 |
| 显示重试初始化 | 已确认的配置会被重用。在主机上私下检查 `.first-run.log`、DNS 和服务状态，处理原因后重试。请勿删除卷或重新生成密钥 |
| 管理员可以登录，设备却无法认证 | 本例使用手动模式。按[服务指南](SERVICES.md)部署认证节点，再核对监听状态、设备登记和规则 |

保管好安装目录中的 `.env`、`deployment.json`、`secrets/`、`tls/` 和数据库备份。提交问题时只提供版本、执行步骤和脱敏后的错误摘要。
