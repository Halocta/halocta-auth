# 站点节点：一条命令部署一个站点

一个站点节点需要的全部东西都在这个目录里。管理节点上登记节点、拿到注册令牌之后，在站点机器上执行一条命令，节点就起来了：它向管理节点注册、拉取配置、开始为站点内的设备做 **TACACS+ 和 RADIUS** 认证，并把日志回传。两种协议服务各自独立，一个节点可以只跑其中一种，也可以两种都跑。

站点上**不需要**配置密钥、用户或策略——这些都由管理节点统一下发。设备的 TACACS+ 密钥和 RADIUS 共享密钥在管理节点的“网络资源”里配置（每台设备一条，或者一个网段一条）。站点机器只需要能**主动连出**到管理节点（HTTPS），对管理节点不开放任何入站端口。

部署边界和管理依赖见[系统架构](../../../COMPONENTS.md)。

## 在管理界面为节点生成安装器

1. 在「部署与节点」创建站点，在站点卡片点击「添加节点」，填写节点 ID 并选择 TACACS+、RADIUS 或两者。
2. 登记成功后，点击「复制安装命令」，在对应的 Linux x86_64 站点机上用 Bash 执行一次。站点机需使用 systemd，并能通过 HTTPS 访问管理端。安装器内含所选服务所需的运行环境和管理端的公开 CA。
3. 如需传文件，在同一节点窗口展开「通过文件安装」，点击「下载安装器」。把文件复制到目标机，运行 `sudo bash ./halocta-<节点ID>-linux-amd64.run`。首次注册仍需连通管理端。
4. 回到节点列表查看心跳和配置版本。每个节点有独立的一次性注册令牌，有效期 24 小时。待注册节点可以重新生成安装器，之前签发的安装器随即失效。

设备将 AAA 请求发往本站点节点。节点主动访问管理端 TCP 443，注册、获取配置、上报心跳并回传日志。跨站点无需放通节点间端口。管理端连接中断时，已上线的节点继续使用缓存配置，依赖外部目录的认证仍需连通相应目录。

### 在站点核验 EAP-TLS 客户端证书的吊销状态

先在试点站点准备签发机构的有效完整 PEM 吊销清单（CRL）。在节点运行环境的 `/var/lib/halocta/crls/client` 放普通客户端证书链所需的清单。启用了 AD 机器证书时，另在 `/var/lib/halocta/crls/machine` 放该信任链的清单。FreeRADIUS 需要读取目录和文件，目录仅供管理员写入。目录只放 CRL，放入 CA 证书会改变 OpenSSL 的信任范围。对每个目录执行 `openssl rehash <目录>` 生成索引。

- 原生安装的宿主机目录是 `/var/lib/halocta-site/crls`。用 `systemctl edit halocta-site.service` 在 `[Service]` 下添加 `Environment=HALOCTA_RADIUS_CRL_DIR=/var/lib/halocta/crls`，保存后重启这个站点服务。独立的 systemd 覆盖文件可跨节点升级保留。
- Compose 站点将清单写入持久站点卷的相同位置，在 `.env` 设置 `HALOCTA_RADIUS_CRL_DIR=/var/lib/halocta/crls` 后执行 `docker compose up -d`。独立运行 `radiusgen` 可使用同名环境变量或 `-radius-crl-dir` 参数。部署前确认节点和配置生成器版本包含此选项。

启用后，FreeRADIUS 会核验客户端证书链的吊销状态。已吊销、清单过期、签名不符或缺少所需清单时，新的完整 EAP-TLS 认证会被拒绝。发布新清单时原子替换同一签发方的文件，更新索引；FreeRADIUS 的清单缓存刷新间隔为 300 秒；紧急变更可在确认新清单就位后重启 FreeRADIUS，并实测一次新认证。TLS 握手阶段的拒绝原因可在站点 FreeRADIUS 日志中查看。已经在线的设备何时断开还取决于接入设备的重认证或断开会话操作。

管理端证书清单与站点使用各自的目录。请将同一版签名清单分发到所有提供认证的站点，并在到期前更新。未配置此选项的站点沿用原有认证行为。

### 已注册的原生节点启用 AD 加域

在「编辑站点 → RADIUS 多域认证」保存域配置后，原生 RADIUS 节点按加入点启动独立的 Samba 成员服务。成员上报后，「AD 加域」显示计算机名、目标域和绑定账号。管理员点击「加入域」并确认时，节点才使用绑定账号向域控申请加入。站点 DNS 应能解析目标 AD 域的服务记录。

旧版原生节点可在「AD 加域」下载该节点的升级包，在原站点机执行 `sudo bash ./halocta-<节点ID>-upgrade.run`。升级短暂重启节点服务，沿用原注册身份、配置和日志队列。成员的机器信任按域持久保存在站点机上。

## 使用现有 Docker 镜像手动部署

1. **管理节点**：先在“网络资源”里确认这个站点的设备有带密钥的条目——做 TACACS+ 的要有 TACACS+ 密钥，做 RADIUS 的要有 RADIUS 共享密钥；然后系统管理 → 部署与节点，“添加节点”。页面会显示只出现一次的注册令牌，以及下面这条命令。
2. **站点机器**（装有 Docker）：

   ```sh
   docker run -d --name halocta-site --restart unless-stopped --network host \
     --log-driver local --log-opt max-size=10m --log-opt max-file=3 --log-opt compress=true \
     -v halocta-site:/var/lib/halocta \
     -e HALOCTA_MANAGEMENT_URL=https://halocta.example.com \
     -e HALOCTA_ENROLL_TOKEN=<注册令牌> \
     -e HALOCTA_SERVICES=tacacs,radius \
     halocta/site-node:1.0.0
   ```

3. 回到管理节点：节点从“待注册”变为“在线”，站点机器上 `docker logs -f halocta-site` 能看到 `node enrolled` 和 `service started`。
4. 把站点内设备的 TACACS+ 服务器地址、RADIUS 服务器地址指向这台机器。

用 Docker Compose 的站点：把 `.env.example` 复制为 `.env`，填好管理节点地址和注册令牌，`docker compose up -d`。

`HALOCTA_SERVICES` 写这个节点跑哪些服务：`tacacs`、`radius`，或者 `tacacs,radius`。

## 站点机器需要给什么

| 项 | 说明 |
| --- | --- |
| `HALOCTA_MANAGEMENT_URL` | 管理节点的地址，按站点机器能访问到的写 |
| `HALOCTA_ENROLL_TOKEN` | 注册令牌，**只在第一次启动时需要**；注册后节点保存自己的凭据（数据卷里的 `node.json`） |
| `HALOCTA_CA` | 仅当管理节点的证书由私有 CA 签发：CA 证书的路径 |
| `HALOCTA_SERVICES` | 这个节点跑哪些协议服务：`tacacs`、`radius` 或 `tacacs,radius` |
| `HALOCTA_RADIUS_DIR` | 节点代理为 FreeRADIUS 生成的文件放在哪（客户端、FreeRADIUS 的站点配置、802.1X 的服务器证书）；默认 `/var/lib/halocta/radius` |
| `HALOCTA_RADIUS_CONFIG` | FreeRADIUS 自己的配置目录；镜像里已经指向节点代理生成的文件，不用改 |
| `HALOCTA_RADIUS_PAP_CACHE_TTL` | 本地 PAP 口令验证缓存，默认 `0s`。单一身份源为本地账号库时可设为最多 `5s` |

数据卷 `/var/lib/halocta` 里是节点的凭据、最近两份配置快照、为 FreeRADIUS 生成的文件，以及尚未回传的日志队列。升级时保留数据卷，并在管理数据库应用新版 `deploy/postgres/schema.sql`。

端口：TACACS+ 监听 TCP 49（可用 `HALOCTA_TACACS_LISTEN` 改），RADIUS 监听 UDP 1812（认证）和 1813（计费）。节点代理的本地端点只在本机回环地址上（`127.0.0.1:8482`），不对站点网络开放；auth-sidecar（替 FreeRADIUS 做判定的那一半）同样只在回环地址上。

## 镜像从哪来

`build.sh` 在管理节点（或任何能构建镜像的机器）上构建镜像：

```sh
env -u REGISTRY deploy/distributed/site-node/build.sh          # halocta/site-node:<版本>
REGISTRY=registry.example.com deploy/distributed/site-node/build.sh   # 推送到私有仓库
env -u REGISTRY SAVE=1 deploy/distributed/site-node/build.sh                   # 另存为 tar.gz，供没有镜像仓库的站点
```

版本号取自代码的标签（或提交号），`VERSION=` 可指定。站点通过私有仓库拉取，或者把 tar 包带过去 `docker load -i`。

构建时下载 Go 模块默认经 `proxy.golang.org`；它不通时脚本会改用 `goproxy.cn` 并提示，用 `GOPROXY=` 可以指定别的。

镜像里是三个静态可执行文件（节点代理、tacacsd、auth-sidecar）和 FreeRADIUS 3.2.11。FreeRADIUS 取自项目官方镜像 `freeradius/freeradius-server:3.2.11`，解压后的站点镜像约 433 MB。

每构建一次，Docker 会留下约 1 GB 的构建缓存（中间层）。磁盘紧张时在构建机上执行 `docker builder prune -f` 回收，不影响已有的镜像。

站点连不到 Docker Hub 也没有关系：构建时才需要联网（Go 工具链镜像、模块下载和 FreeRADIUS 镜像），构建好的镜像经私有仓库或 `docker save` 交到站点。

## 升级与卸载

- **升级**：拉取新版本镜像，用同样的参数重新执行 `docker run`（数据卷保留，不需要注册令牌）。
- **吊销**：在管理节点上吊销节点。它仍会用手里的配置继续认证，直到设备被指向别处——所以吊销后要把设备迁移走，并更换设备的密钥。
- **删除节点**：先停掉站点机器上的容器，再在管理节点上删除。否则它会一直试着联系管理节点、日志在本地越积越多。

## 这个节点做了什么

容器里只有一个进程作为入口：节点代理（`node-agent -supervise`）。它做四件事：

1. 用注册令牌向管理节点注册（一次）；
2. 拉取配置并落盘——断网时用磁盘上的快照，启动时先读盘再联系管理节点；
3. 启动并看护协议服务：服务退出就被重新拉起；
4. 把服务落在本地队列里的日志转发给管理节点，收到确认才删除；每 30 秒发一次心跳。

所以：管理节点不可达时站点照常认证；服务崩溃会在 2 秒内被拉起；节点代理自己崩溃时容器整体重启（`--restart`），认证中断约 2 秒。这一点可以接受就用镜像；不能接受，就用 systemd 方式把各服务作为独立单元运行（见下面最后一节）。

停止容器时给服务留出落盘的时间：`docker stop -t 30 halocta-site`（compose 里已设 `stop_grace_period`）。

### RADIUS 在节点上是怎么跑的

RADIUS 服务是两个进程：**FreeRADIUS** 负责和设备说话，**auth-sidecar** 负责判定（和 tacacsd 用同一套用户与策略）。节点代理启动并看护这两个，先起 sidecar、等它就绪再起 FreeRADIUS。

FreeRADIUS 读的文件由节点代理生成，放在 `HALOCTA_RADIUS_DIR`：

- `clients.conf`——设备条目里带 RADIUS 共享密钥的那些，来自快照；
- 到 auth-sidecar 的桥接（`rest`、`restmschap`）、802.1X 的 `eap` 模块及虚拟服务器；
- 服务器证书（`certs/`）。

**密钥变更怎么生效**：FreeRADIUS 只在启动时读客户端列表，SIGHUP 不会让它重读（在 3.2.11 上实测）。所以在管理节点上增删带 RADIUS 密钥的设备、或改了密钥之后，节点代理会重新生成 `clients.conf`，先让 FreeRADIUS 自己检查一遍新配置（`freeradius -C`），通过了才把 FreeRADIUS 重启一次。重启的间隔是几十毫秒（实测退出 8 ms、就绪不到 50 ms），设备的重传就能覆盖——演练里跨越这个间隔的 60 次登录一次都没有丢。检查不过的配置不会生效：原来的文件放回去，FreeRADIUS 继续按原来的服务，原因随心跳报给管理节点（节点状态里的 `radius_clients`）。

用户、策略、认证源的变更不碰 FreeRADIUS：sidecar 自己跟着快照走。

### 启用 802.1X

1. 在管理节点的 PKI 中生成签发 CA。在 RADIUS 设置中保存 `eap_ca`（CA 的记录名称）和 `eap_server_names`（终端应校验的 DNS 名数组，例如 `["radius.example.com"]`），保留同一节的其他设置。
2. 站点在心跳后提交 CSR 并应用证书。私钥保存在节点数据卷的 `certs/server.key`，活动证书对在 `certs/active/`。用管理节点的证书列表和系统告警确认签发状态。数据卷应随站点升级保留。
3. 在 supplicant 上安装 CA 并配置服务器 DNS 校验。PEAP 选内层 MSCHAPv2；EAP-TLS 选由该 CA 签发的 clientAuth 证书，CN 填获准登录的平台账号。两种方法都执行平台 RADIUS 策略。

证书临近到期、CA 或 DNS 名变更时站点会自动申请。断网时有效证书继续从磁盘使用。代管模式会自动重启 FreeRADIUS，独立 systemd 模式需按代理日志提示重启。

### 会话、MFA 和厂商属性

- 设备应向原站点发送 Start、Interim-Update 和 Stop。管理节点的 RADIUS 在线会话页显示来源站点及节点。断线由原站点向 NAS 的 UDP 3799 发出，页面会显示确认或失败。设备需允许从站点 RADIUS 地址接收 Disconnect。
- 本地账号启用 TOTP 后，使用支持 RADIUS Access-Challenge 的 PAP 客户端。收到挑战后将 State 和动态码发回同一站点。PEAP 和 EAP-TLS 可使用未开启 TOTP 的账号。
- 打开「策略中心 → RADIUS 授权档案」，在编辑器的「添加下发项」中按用途或 RADIUS 属性名搜索。选择属性后设置下发范围和值，再点击「加入档案」。列表中的条目可以直接编辑，多值按列表顺序下发。「高级属性（JSON）」可编辑其它字典属性，例如 `{"cisco":{"Cisco-AVPair":["audit=campus"]}}`。厂商名与设备条目的 `vendor` 对应，`*` 可用作默认项。
- 选择「网络访问控制（ACL）」和 ACL 方式，再填写设备已有的 ACL 名称或要下发的规则。RFC 4849 示例为 `permit in 6 from any to 192.0.2.20 443`，其中 `6` 表示 TCP。Cisco 入方向示例为 `permit tcp any host 192.0.2.20 eq 443`。每行一条规则，保留输入顺序。保存前点击「查看下发内容」核对档案配置。把档案绑定到匹配目标设备组的策略，设备型号需支持所选编码。
- 下发新属性前，先升级管理数据库和处理目标设备的站点节点。旧版站点节点会跳过授权档案的新字段。
- 授权档案还可以填写 Service-Type、空闲超时、计费更新间隔、静态 IPv4 地址或地址池。设备按自身支持情况应用这些属性。
- 在 RADIUS 设置的 `vendor_dictionary` 导入自定义 VSA 供模板引用。定义包括厂商名称、PEN 和属性的名称、编号、类型。支持 `string`、`integer`、`octets`、`ipaddr` 和 `ipv6addr`。例如 `[{"name":"Campus","id":32473,"attributes":[{"name":"Campus-Role","number":7,"type":"string"}]}]`。部署时使用设备厂商的实际 PEN 和定义。

## 手动配置 systemd 和协议服务

没有容器的机器（虚拟机、物理机）可以把三个程序放到 `/opt/halocta/`，用 `halocta-node.service`。节点代理同样会自己拉起并看护各服务。要让各服务互不影响，去掉 `halocta-node.service` 里的 `-supervise`，另加 `halocta-tacacs.service`（和 `halocta-sidecar.service`）。

跑 RADIUS 的机器要先装好发行版的 FreeRADIUS（需要 3.2，且带 `rlm_rest`），并把它的配置目录指向节点代理生成的文件——镜像里做的正是这几步：

```sh
cd /etc/freeradius/3.0          # Red Hat 系是 /etc/raddb
rm -f clients.conf mods-enabled/eap sites-enabled/default sites-enabled/inner-tunnel
ln -s /var/lib/halocta/radius/clients.conf clients.conf
ln -s /var/lib/halocta/radius/mods-enabled/rest mods-enabled/rest
ln -s /var/lib/halocta/radius/mods-enabled/restmschap mods-enabled/restmschap
ln -s /var/lib/halocta/radius/mods-enabled/eap mods-enabled/eap
ln -s /var/lib/halocta/radius/sites-enabled/default sites-enabled/halocta
ln -s /var/lib/halocta/radius/sites-enabled/inner-tunnel sites-enabled/halocta-inner-tunnel
```

节点代理启动 RADIUS 服务之前会检查这些链接：FreeRADIUS 的配置没有指向节点自己的文件，它就拒绝启动 RADIUS 并说明缺了什么——否则引擎会带着发行版自带的默认站点和默认客户端跑起来，看着像个 RADIUS 服务，其实不是。

需要从管理节点导入自定义 VSA 的独立部署，在 FreeRADIUS 配置目录的 `dictionary` 里加入 `$INCLUDE /var/lib/halocta/radius/dictionary.halocta`。单机 `radiusgen` 生成的字典位于 `-out` 下，将 include 路径指向该文件。

发行版不同，FreeRADIUS 的程序名、配置目录和降权后的用户也不同，按实际设置：

| 环境 | `HALOCTA_RADIUS_BINARY` | `HALOCTA_RADIUS_CONFIG` | `HALOCTA_RADIUS_USER` |
| --- | --- | --- | --- |
| 镜像、Debian / Ubuntu | `freeradius` | `/etc/freeradius`（Debian/Ubuntu 为 `/etc/freeradius/3.0`） | `freerad` |
| Red Hat / CentOS | `radiusd` | `/etc/raddb` | `radiusd` |

以不代管服务的方式运行（代理不带 `-supervise`）时，密钥变更后 FreeRADIUS 需要人工重启一次：节点代理不会去动不是它启动的进程，日志里会提示。

访客 Portal 的接入设备、HTTPS 配置、扫码和邮箱集成见[访客网络接入](../../../docs/guest-portal.md)。

### PEAP/MS-CHAPv2 验证 AD 域口令

在站点设置 `HALOCTA_WINBIND_SOURCE` 为已启用的 AD 身份源名称，`HALOCTA_WINBIND_DOMAIN` 为该域的 NetBIOS 名称。Linux 域成员须能与域控建立安全通道。在该成员上用 `net ads testjoin` 和 `wbinfo -t` 检查。普通 LDAP 服务绑定只提供目录查询；域成员通过 winbind 向域控核实无线挑战应答。两者必须对应同一个域。站点镜像包含 Samba 的 `ntlm_auth` 客户端。将同机域成员的公共 winbind 套接字目录与其报告的特权套接字目录只读挂载到站点容器内相同的路径，允许 auth-sidecar 的运行账号访问。只向此信任域中的认证进程提供特权套接字。域成员的机器账号和 Samba 私有数据库由域成员自己保存。

在「身份源」的组映射中输入完整 OU DN 和平台用户组，例如 `OU=Wireless,DC=example,DC=org = wifi-users`。在「策略集」同时限定设备、RADIUS 身份源、MS-CHAPv2 和该用户组。OU 匹配包括其子 OU。终端选 PEAP、内层 MS-CHAPv2，使用 AD 短登录名或对应的 NetBIOS 域前缀，并验证配置的服务器名和 CA。排查时从认证日志看目录、winbind 和凭据结果，再从授权日志检查已认证账号的策略匹配。

同机部署可使用随仓库提供的域成员服务。在 .env 中填写域的 DNS 名称、NetBIOS 名称及本站点唯一的计算机名，配置示例见 .env.example。以下命令在本目录执行，第二步由有加域权限的管理员执行一次，密码由 Samba 在终端提示输入。

```sh
docker compose -f docker-compose.yml -f compose.winbind.yml up -d
docker compose -f docker-compose.yml -f compose.winbind.yml exec winbind sh /opt/halocta/winbind-member.sh join 'CORP\join-account'
docker compose -f docker-compose.yml -f compose.winbind.yml exec winbind wbinfo -t
```

加入成功后站点自行维护机器信任。域成员服务与 RADIUS 的套接字由 Compose 连接，域成员不发布主机网络端口；其 DNS 应能解析域控的 LDAP 和 Kerberos 服务记录。

### 一个站点接入多个 AD 域

在 **部署与节点 → 编辑站点 → RADIUS 多域认证** 新增域。每行选择现有 AD 身份源，填写 UPN 后缀、NetBIOS 域名和加入点 ID。若站点有自定义认证源链，该链须包含选中的源。未指定默认域时，目录用户使用 `DOMAIN\user` 或完整 UPN；本地账号遵循站点设置。策略中心可以按 RADIUS 身份源分别下发 VLAN、ACL 或会话时长。

PAP 使用所选源的 LDAP 绑定。无线 PEAP/MS-CHAPv2 还需要为每个无信任的域配置独立成员。每个站点节点均需执行以下部署，同一台机器上的独立站点须设置不同的 `HALOCTA_JOIN_DIR`。在站点目录启用套接字挂载：

```sh
docker compose -f docker-compose.yml -f compose.ad-routing.yml up -d
```

给每个加入点单独准备部署环境文件，例如 `corp.env`：

```ini
AD_JOIN_ID=corp
AD_DOMAIN=CORP
AD_REALM=CORP.EXAMPLE
AD_MACHINE=HC-SITE1-CORP
AD_DNS=192.0.2.53
```

在站点目录启动加入点，并按交互提示输入已委派加域权限的账号口令。Compose 项目名、机器名和加入点 ID 按节点和域分配；项目卷保存机器信任。

```sh
docker compose --env-file corp.env -p site1-corp -f compose.ad-member.yml up -d
docker compose --env-file corp.env -p site1-corp -f compose.ad-member.yml exec member sh /opt/halocta/winbind-member.sh join 'CORP\enroll'
docker compose --env-file corp.env -p site1-corp -f compose.ad-member.yml exec member wbinfo -t
```

第二个无信任域使用另一个项目和环境文件。两域间已有可用信任时，可在站点的两行路由指定同一加入点；每个域仍各配自己的 AD 源，并在现场验证该信任方向允许成员验证目标用户。

已部署的成员可在 **身份管理 → 身份源 → 对应 AD 行 → AD 加域** 操作，也可在 **部署与节点 → RADIUS 节点 → AD 加域** 操作。选择节点后可见目标域、计算机名和绑定账号。点击“加入域”确认后，节点使用该身份源保存的凭据完成一次加域；请给此服务账号委派所需计算机对象权限。结果在同一窗口更新。升级时应用 schema.sql 中新增的 ad_members 表，并更新管理 API、节点代理和成员服务镜像。

### 从管理端升级已注册节点

原生节点安装更新服务后，在「部署与节点」对应节点行点击「升级节点」。管理端将本次发布的运行包分配给该节点。节点每约 30 秒通过已有的 HTTPS 管理连接检查任务，用自身凭据下载并校验 SHA-256 后切换版本。离线节点重新连通后领取任务。

升级会重启本节点的认证服务。管理端显示等待、执行和完成状态。节点检查本地配置版本、正在运行的版本和已启用协议的状态。新版本无法通过检查时，节点恢复原版本并上报结果。运行包与持久化的注册凭据、日志队列、域机器信任分别存放。

早期原生节点首次迁移时，在该节点行点击「下载节点升级包」，将文件放到原站点机，执行一次 `sudo bash ./halocta-<节点ID>-upgrade.run`。此后可在管理端安排后续升级。

## 站点 DHCPv4 与终端识别

节点升级后，在管理界面为站点添加网络并指定节点。没有启用网络时，UDP 67 和 HA 端口均关闭。

| 模式 | 站点侧配置 | 节点行为 |
| --- | --- | --- |
| DHCP 服务器 | 选择客户端 VLAN 的三层接口，或中继进入的接口及可信中继源 IP。配置子网、地址池及租期。 | Kea 分配地址并在本机保存租约，同时记录 DHCP 指纹。 |
| 接收中继副本 | 在现有网关的 helper 列表中添加节点 IPv4，保留原 DHCP 目的地址。填写真实转发源 IP 和客户端子网。 | 接收请求副本，原 DHCP 服务继续发址。 |
| 镜像监听 | 配置交换机 SPAN，将客户端 VLAN 的 DHCP 流量送到节点指定网卡。 | 节点仅采集 DHCPv4 并保留识别字段。 |

直连服务器接口须配置客户端子网内的 IPv4。填写 VLAN ID 时，选择对应的 Linux 802.1Q 子接口，例如 eth1.80。使用交换机 access 端口时，节点接收无标签流量，应选择物理接口并将 VLAN 填 0。使用远端中继发址时，填写可信转发源，Kea 根据 giaddr 归属的客户端子网发址。

主备节点应接入同一广播域，或由网关同时中继到两台。请保持两台时钟同步，并允许两端配置的 HA 地址互访 TCP 8474。节点对使用双向 TLS，通过 Kea 专用接口同步租约。正常时主节点发址；备机结合心跳和未获回应的客户端判断故障。默认心跳间隔 5 秒、通信超时 15 秒，超过 5 个不同客户端等待应答 5 秒以上才满足客户端判定条件。低流量站点的接管时间取决于实际请求量。原主重新上线后先同步租约，再恢复分工。

节点本地状态卷保存已生效的配置、租约和积压的观测。管理端暂时离线或节点重启后，已分配的服务可以继续运行。节点再次收到停用配置或凭证撤销后结束对应服务。本机 `/v1/local/status` 的 `service_status.dhcp` 包含生效修订、目标修订和错误；`ha` 返回 Kea 实际报告的角色、状态及对端通信情况。

标准站点容器和原生离线包随附锁定版本的 ISC Kea 3.0 LTS、HA 和 lease_cmds 扩展及采集程序。自行通过 systemd 安装程序时，将 dhcp-sensor 安装到 node-agent 同目录，并安装相同版本的 isc-kea-dhcp4 和 isc-kea-hooks；禁用发行版另外启动的 DHCP 服务单元，避免同一接口存在第二个服务。站点容器使用 host 网络和 Docker 默认的 NET_RAW、NET_BIND_SERVICE 能力。

从可信的旧版 Jammy amd64 站点包制作离线更新，可按 `native/kea-debs.lock` 获取四个 deb，运行 `python3 native/kea-packages.py overlay OLD.tar.gz NEW.tar.gz DEBS_DIR NODE_AGENT_BINARY DHCP_SENSOR_BINARY`。脚本校验各包摘要，将新组件的原版权和 dpkg 清单一并写入包内。
