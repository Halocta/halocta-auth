# 构建 Halocta Auth 并验证第一次登录

[English](BUILD.en.md) · [首页](README.md) · [离线安装](START.md)

下面的命令在仓库根目录执行。使用独立的 Linux x86-64 环境、Go 1.26.12、Node.js 22 和 npm。第一次构建需要取得依赖。不要载入现场环境变量、数据库连接串或站点密钥。

## 先试一次设备登录

```sh
go mod verify
go test -mod=readonly -count=1 -v ./internal/server -run '^(TestPAPLogin|TestASCIILoginFlow|TestPolicyAuthorization)$'
```

测试会在本机启动 TACACS+ 服务，使用临时账号和回环连接。查看密码正确与错误的用例，再看两个账号拿到的会话权限和命令授权结果。所有用例通过时最后显示 `PASS`。这些测试不连接真实交换机，也不需要数据库。

## 构建管理台和服务

```sh
go build -mod=readonly ./...
mkdir -p bin
go build -mod=readonly -o ./bin/ ./cmd/admin-api ./cmd/tacacsd ./cmd/node-agent ./cmd/auth-sidecar ./cmd/employee-portal
npm --prefix ui ci --ignore-scripts --no-audit --no-fund
npm --prefix ui run build
```

服务程序位于 `bin/`，前端静态文件位于 `ui/dist/`。完整管理端还依赖数据库、初始化和 HTTPS 配置。新装请用配套安装包和[安装指南](START.md)。

## 本地回归

```sh
go test -mod=readonly -count=1 -p 1 ./...
node --test ui/src/vendorConfig.test.mjs ui/src/components/apCommandOutput.test.mjs
```

数据库、外部目录和实机测试需要单独准备隔离资源。不要为普通回归设置 `HALOCTA_PG_TEST_DSN`。部分集成测试会删除并重建目标数据库中的对象。

### 可选的目录和会话测试

在隔离的 Linux 主机上以普通用户运行。需要 PostgreSQL 16 工具、OpenSSL、C 编译器、本地 Docker 权限，以及本机已有的 `osixia/openldap:1.5.0` 和 `redis:7-alpine` 测试镜像。先完成上述 Go 依赖下载。脚本各自创建临时数据库和测试凭据，退出时清理。测试镜像仅用于隔离实验。

```sh
bash deploy/acceptance/employee-directory.sh
bash deploy/acceptance/session-integration.sh
```

## 构建管理端安装包

安装包包含 Alpine、NGINX 和 PostgreSQL 镜像。运行管理台还需要[单独部署 Redis](START.md#准备-redis)。下方的打包命令不会获取 Redis 服务端。

在独立构建机上准备 Docker Engine、Bash、Python 3.11 或以上、PyYAML、GNU tar、curl 和 OpenSSL。先完成上面的构建。制包需要站点镜像、锁定的上游镜像和对应的第三方源码。请保留安装包校验文件与对应的源码提交记录。

```sh
mkdir -p dist
version=$(cat release/VERSION)
env -u REGISTRY VERSION="$version" IMAGE="halocta/site-node:$version" bash deploy/distributed/site-node/build.sh
export HALOCTA_SITE_RUNTIME_IMAGE=$(docker image inspect "halocta/site-node:$version" --format '{{.Id}}')
test -n "$HALOCTA_SITE_RUNTIME_IMAGE" &&
  bash deploy/management/build-package.sh "dist/halocta-${version#v}-linux-amd64.tar"
```

首次运行需要联网取得上游材料。候选归档已通过受信缓存路径构建验证。完全从上游重新生成所有容器层还未实测。不要把自行构建的归档当成项目已发布的安装包。
