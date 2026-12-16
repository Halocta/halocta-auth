# Halocta Auth 第三方组件

[依赖及许可补充说明 / Dependency and license notes](DEPENDENCY-NOTES.md)

离线包的 `third-party/` 记录编入发行二进制的 Go 模块、镜像软件包、站点运行时包及其来源。管理前端每个实际渲染的 npm 模块及许可材料位于 `packages/ui/third-party/`。组件版权归各自权利人。自研程序的 Apache License 2.0 不改变第三方条款。

站点运行时包含独立进程 FreeRADIUS、Samba 和 winbind。Halocta 自行交付运行时和容器镜像时也在分发其中的二进制。运行时保留了上游包的 `usr/share/doc/*/copyright` 和 `usr/share/common-licenses/`。仅保留版权文字不足以履行适用的对应源码义务。公开镜像或离线包之前，须为各适用组件提供匹配版本、发行补丁、构建与安装所需材料，或采用条款允许且实际能够兑现的其他方式。当前没有已批准的源码提供承诺。[GNU GPL v2 第 3 条](https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html)

客户自行从上游安装软件时，应区分客户取得的组件与 Halocta 交付的代码。Compose 指向上游镜像与将镜像装入离线包是两种交付方式。Halocta 的 RADIUS 配置及独立 REST 服务通过进程间接口通信；有无复制、修改或链接上游程序，应依据对应版本的构建材料判断。FreeRADIUS 发行包标记为 3.2.11+git，对应上游提交 6f62142bc4bada1fcfe189d8a54855594f4ad68f，随包提供源码与构建脚本。[FreeRADIUS 上游许可](https://github.com/FreeRADIUS/freeradius-server/blob/release_3_2_11/LICENSE)

管理 API 使用 go-redis。站点运行时保留 FreeRADIUS 的连接模块 freeradius-redis 和客户端库 libhiredis0.14。安装包不含 Redis 服务端。Redis 服务端由部署方另行取得和维护，请按所选版本核对许可。PostgreSQL、NGINX、操作系统组件以及前端图标均按各自许可处理。包含 Apache-2.0 代码时保留许可证、适用的 NOTICE 和修改说明。[Redis 版本许可](https://redis.io/legal/licenses/) · [Apache License 2.0 第 4 条](https://www.apache.org/licenses/LICENSE-2.0)

站点 DHCPv4 地址服务使用 ISC Kea 3.0.5，日志库为 liblog4cplus。离线包在 `third-party/source/` 中附带对应版本的上游源码，在站点运行时的 `usr/share/doc/` 中保留发行包版权材料。Kea 安装包的获取地址和 SHA-256 见 `third-party/source/halocta-build/deploy/distributed/site-node/native/kea-debs.lock`。
