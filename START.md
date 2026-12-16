# 在本机安装 Halocta Auth

本页以[源码构建](BUILD.md)生成的候选归档为例。请按构建记录核对实际文件名和摘要，旧包可能使用不同的目录结构。

[English](START.en.md) · [首页](README.md) · [下一步，验证 TACACS+ 规则](TACACS.md)

**全新安装检查**　使用独立主机和新建数据卷。旧卷、已有数据库或恢复的备份可能保留先前的数据。若发现不认识的用户或规则，停止接入，核实部署目录、数据服务和卷来源。不要直接删除数据卷。[查看预期初始状态](TESTED.md)。

适用于 v0.1.0-rc.1 完整离线包的全新安装。先在独立 Linux x86-64 测试主机上验证管理台。以下方式仅监听本机，浏览器需在部署主机上运行。请使用空目录，不要覆盖已有部署。

准备 Docker Engine、Compose v2、Bash、Python 3.11 或更新版本、awk、OpenSSL、curl、GNU tar、sha256sum 和 flock。安装账号需要操作 Docker 的权限。先执行 `docker compose version`。

1. 从可信交付渠道取得完整归档和同名校验文件，另行比对可信来源提供的 SHA-256。任何校验不一致都应停止。以下命令会在解包前检查归档根目录。若目录并非 `halocta-management`，命令会停止。请核对配套文档和校验值，不要仅凭文件名选择安装步骤。
2. 在空目录中执行以下命令。示例使用空闲的本机端口 8443 和 9443。若已占用，请改用其他空闲端口并同步修改访问地址。

```sh
sha256sum -c halocta-0.1.0-rc.1-linux-amd64.tar.sha256 &&
tar -tf halocta-0.1.0-rc.1-linux-amd64.tar | awk -F/ 'NR==1 {root=$1} $1!=root {bad=1} END {exit bad || root!="halocta-management"}' &&
tar --same-permissions -xf halocta-0.1.0-rc.1-linux-amd64.tar &&
cd halocta-management &&
HALOCTA_HOST_SERVICES=manual WEB_BIND=127.0.0.1 SSO_BIND=127.0.0.1 WEB_PORT=8443 SSO_PORT=9443 bash install.sh
```

3. 打开安装器提示的 HTTPS 地址，示例为 `https://localhost:8443/`。使用本次安装的 `tls/ca.crt` 核验信任链。仅在部署主机私下读取 `setup.token` 并粘贴到向导。不要放到链接、命令参数或截图里。
4. 核对站点和时间，为 PostgreSQL 和 Redis 选择「由系统创建」。确认管理台地址。SSO 和访客入口如需填写，使用各自的主机名。填写域名不会启动服务。
5. 创建首个超级管理员，点击「初始化系统」。等到「管理台已就绪」后登录。回到安装目录，核对服务和健康检查。

```sh
docker compose ps
curl --cacert tls/ca.crt https://localhost:8443/v1/healthz
```

预期得到 `{"status":"ok"}`。此时可进行[策略模拟](TACACS.md)。管理账号只用于管理台，新系统没有默认网络用户和放行规则。

**接入实机前**，本例的手动模式不会自动部署宿主机认证服务。请向交付方取得匹配版本的节点部署说明，准备受控测试节点，确认服务运行和网络可达，再更改设备。不要把管理端口当作 TACACS+ 服务端口。

**实测范围**　隔离环境中使用空闲回环端口完成了校验、安装、向导、管理员登录与健康检查。端口值可变。升级、独立物理设备和厂商固件未在本次实验中验证。
