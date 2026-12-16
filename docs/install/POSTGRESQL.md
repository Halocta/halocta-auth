# 为 Halocta Auth 准备 PostgreSQL

[English](POSTGRESQL.en.md) · [返回安装教程第 4 步](INSTALL.md)

适用于 v0.1.0-rc.2 管理端全新安装。PostgreSQL 保存站点、账号、策略和审计记录。第一次试用建议选 **由系统创建**。两种方式都需要另行准备 Redis。

| 向导中的选择 | 部署前准备 | 何时启动数据库 |
|---|---|---|
| 由系统创建 | 新安装目录和新数据卷 | 提交初始化配置后，安装器启动包内 PostgreSQL 16.16 |
| 连接已有服务 | 独立的 PostgreSQL 16.x 可写主库、TLS、安装账号和存储密钥挂载 | 提交前数据库必须已运行，切换主库由部署方负责 |

## 由系统创建

1. 按[安装教程](INSTALL.md)启动向导。此时还没有运行中的 PostgreSQL 容器，属于正常现象。
2. 在「数据服务」保留 PostgreSQL 的「由系统创建」，填写 Redis 和其余设置。无需先建库、指定数据库密码或手工执行 SQL。
3. 点击「初始化系统」。安装器使用自动生成的凭据，通过 Compose 的 `database` 卷保存数据，等待数据库健康检查通过，再初始化 `halocta` 库。服务间使用 `postgres:5432`，默认不向宿主机发布数据库端口。
4. 管理台就绪后，在安装目录执行以下只读检查。

```sh
docker compose ps postgres
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U postgres -d halocta \
  -c "SELECT current_database(), current_setting('server_version'), EXISTS (SELECT FROM pg_extension WHERE extname = 'pgcrypto') AS crypto_installed;"
```

应看到数据库状态为 `healthy`、库名 `halocta`、版本 16.x 和 `crypto_installed = t`。如果安装器发现已有卷，请先核对部署目录及匹配的配置和备份。不要删除卷来跳过保护。

## 连接已有服务

### 1. 请 DBA 准备独立空库

使用 PostgreSQL 16.x 的可写主节点入口。由 DBA 检查实例上没有同名数据库后，在维护库中使用选定的安装账号执行以下一次性操作。也可由 DBA 创建并指定该账号为库所有者。[PostgreSQL 建库说明](https://www.postgresql.org/docs/16/sql-createdatabase.html)

```sql
CREATE DATABASE halocta TEMPLATE template0 ENCODING 'UTF8';
```

- 保持 `public` 为空，不预建 `halocta_private`。角色属于整个 PostgreSQL 集群，不能已有 `halocta_management` 或 `halocta_sso_runtime`。角色冲突时另选实例，保留原角色。
- 确保服务器提供 [pgcrypto](https://www.postgresql.org/docs/16/pgcrypto.html)。安装器会在 `public` 创建扩展。安装账号必须能建角色、建模式、创建和授权数据库对象、安装扩展，并能按下文读取指定的服务器端文件。只具备建表权限的账号无法完成初始化。
- 配置 TLS。向导容器、管理 API 以及执行 `psql` 的环境都要能解析并访问同一入口。安装器优先使用部署机的 `psql`，否则用随包 PostgreSQL 镜像启动临时客户端。容器内的 `localhost` 只指向容器自身。

### 2. 启动向导后，挂载本次安装的密钥

先在管理主机按[安装教程](INSTALL.md)第 3 步启动向导。如果已经看到初始化页，直接继续，不要重复运行安装器。安装器会在向导出现前生成 `secrets/storage-key`。暂不提交向导，在安装目录检查文件，不显示内容。

```sh
test -r secrets/storage-key && test "$(wc -c < secrets/storage-key)" -eq 64 && echo OK
```

确认输出 `OK` 后，通过受控的密钥分发方式，将**同一文件**只读挂载到主库及所有可能接管的节点。以下是数据库以容器运行时的单文件挂载示例。左侧替换为数据库主机上的受保护文件路径，将这一项加入已有数据库服务的 `volumes`。

```yaml
volumes:
  - /secure/halocta/storage-key:/run/secrets/halocta-storage-key:ro
```

数据库进程需要持续读取该路径。保留文件的原始 64 字节，不要添加换行、重新生成或在安装后卸载。限制宿主机目录访问权限，勿挂载整个 `secrets`。数据库里的保护函数以其所有者身份调用 [pg_read_file](https://www.postgresql.org/docs/16/functions-admin.html#FUNCTIONS-ADMIN-GENFILE)。不要向应用账号授予通用文件读取权限。无法提供该路径或权限的托管服务不适用此流程。

### 3. 提交前做只读检查

在允许访问数据库且装有 `psql` 的主机上，用实际入口、端口、安装账号和公开 CA 文件路径替换示例。密码通过交互提示输入。[TLS 完整校验](https://www.postgresql.org/docs/16/libpq-ssl.html)要求连接地址匹配服务器证书。

```sh
psql -X -W "host=pg.example.org port=5432 dbname=halocta user=install_dba sslmode=verify-full sslrootcert=/secure/pg-ca.crt target_session_attrs=read-write"
```

连接后运行以下查询。它仅返回检查结果，密钥不会显示。

```sql
SELECT current_database() = 'halocta' AS right_db,
       current_setting('server_version_num')::int / 10000 = 16 AS version_ok,
       NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off' AS writable,
       NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace)
         AND to_regnamespace('halocta_private') IS NULL AS empty_db,
       NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ('halocta_management', 'halocta_sso_runtime')) AS roles_free,
       EXISTS (SELECT FROM pg_available_extensions WHERE name = 'pgcrypto') AS crypto_available,
       pg_read_file('/run/secrets/halocta-storage-key') ~ '^[0-9a-f]{64}$' AS key_format_ok;
```

各列都应为 `t`。若读取失败，请检查数据库节点的挂载路径、操作系统权限和安装账号的读取权限。此查询检查密钥格式，向导提交时还会比较密钥摘要。检查通过也不能保证安装账号拥有创建对象和授权所需的全部权限。

### 4. 在向导中连接并验证

回到[安装教程第 4 步](INSTALL.md)，在「数据服务」选择「连接已有服务」。主节点入口填写域名或 IP，如 `pg.example.org`，端口另填，默认 `5432`。输入安装账号、密码及签发服务器证书的 CA 公开证书（PEM）。不要粘贴连接串或私钥。

提交时若返回「数据服务」，请先检查 TLS、可写入口、库和角色、密钥，再修正并提交。配置已被接受后，重试会沿用确认过的设置，请先在部署侧修复问题。

管理台就绪后，使用安装教程的 HTTPS 健康检查并登录。外接模式下，本地 Compose 不启动 PostgreSQL 服务。管理 API 使用独立的受限角色 `halocta_management`。请保护 `.env` 和 `deployment.json` 中的连接凭据，并将配套密钥与数据库备份分开保管。

**验证范围**　rc.2 的包内 PostgreSQL 与外接 Redis 已完成隔离新装。外接 PostgreSQL 步骤依据首装代码和 SQL 核对，尚未完成外接整机安装及故障切换验证。
