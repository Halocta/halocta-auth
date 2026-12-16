# Halocta Auth 第三方补充声明 / Additional third-party notices

本页说明源码及构建产物的依赖。本文列出源码中的第三方材料、依赖版本和制包脚本生成的清单。每个组件适用自己的许可。本文不授予品牌或图片使用权，也不构成二进制分发授权或书面供源承诺。

This document identifies third-party materials, pinned dependencies and the inventories produced by the packaging scripts. Each component retains its own license. This document grants no rights to branding or artwork, does not authorize binary redistribution and makes no written offer of source code.

## Go 模块 / Go modules

`go.mod` 和 `go.sum` 记录模块版本和校验值。从源码根目录执行 `go mod download` 和 `go mod verify` 可获取并校验模块。以下子目录有独立声明，副本在 `third-party/extra-notices/`，保留各模块的相对路径和原文。

`go.mod` and `go.sum` record module versions and checksums. Run `go mod download` and `go mod verify` from the source root to fetch and check the modules. The following subdirectories have separate notices, reproduced verbatim under `third-party/extra-notices/` with the original paths within each module.

| 模块及版本 / Module and version | 子目录声明 / Subdirectory notices |
| --- | --- |
| `github.com/go-jose/go-jose/v4@v4.1.6` | `json/LICENSE` |
| `github.com/smallstep/pkcs7@v0.2.3` | `internal/cryptobyte/LICENSE`, `internal/cryptobyte/PATENTS` |

[layeh.com/radius](https://pkg.go.dev/layeh.com/radius@v0.0.0-20231213012653-1006025d24f8) 的源码适用 [Mozilla Public License 2.0](https://www.mozilla.org/en-US/MPL/2.0/)。下面的命令会给出所选版本的源码目录 `Dir`、源码归档 `Zip` 和校验值 `Sum`。许可原文在该模块的 `LICENSE` 中。

The source of [layeh.com/radius](https://pkg.go.dev/layeh.com/radius@v0.0.0-20231213012653-1006025d24f8) is covered by the [Mozilla Public License 2.0](https://www.mozilla.org/en-US/MPL/2.0/). The following command reports the source directory (`Dir`), source archive (`Zip`) and checksum (`Sum`) for the pinned version. The module includes the license in `LICENSE`.

```sh
go mod download -json layeh.com/radius@v0.0.0-20231213012653-1006025d24f8
```

## 字体与图标 / Fonts and icons

| 组件 / Component | 用途 / Use | 许可与来源 / License and source |
| --- | --- | --- |
| [DM Sans](https://github.com/googlefonts/dm-fonts) 4.004 | 拉丁字形子集 / Latin WOFF2 subset | OFL-1.1 · `ui/src/assets/fonts/DM-OFL.txt` |
| [Noto Sans SC](https://github.com/notofonts/noto-cjk) 2.004 | 控制台用字子集 / WOFF2 subset of console characters | OFL-1.1 · `ui/src/assets/fonts/Noto-OFL.txt` |
| `@ant-design/icons` 5.6.1 | React 图标 / React icons | MIT · npm 包中的 `LICENSE` / `LICENSE` in the npm package |
| `@ant-design/icons-svg` 4.6.0 | SVG 图形数据 / SVG icon data | MIT · `deploy/release/upstream/Ant-Design-icons-svg-4.6.0-LICENSE` |

`ui/package-lock.json` 记录前端构建依赖。`ui/third-party.mjs` 按构建结果收集前端模块声明，并记录 Vite、Tailwind CSS 和字体。Halocta 标志、`gateway.webp` 和验证器下载二维码不在上表的字体及图标许可范围内。Teams 扫码页通过 Microsoft CDN 加载 Teams JavaScript SDK 2.34.0。验证器下载链接指向外部应用商店。

`ui/package-lock.json` records frontend build dependencies. `ui/third-party.mjs` collects notices for modules used in the build output and records Vite, Tailwind CSS and the fonts. The licenses in the table do not cover the Halocta marks, `gateway.webp` or the authenticator download QR code. The Teams scanning page loads Teams JavaScript SDK 2.34.0 from Microsoft's CDN. Authenticator download links point to external app stores.

## 离线包构建材料 / Offline kit build inputs

- `deploy/release/images.lock` 和 `os-updates.lock` 记录基础镜像和系统包更新。PostgreSQL 16.16、NGINX 1.30.9 和 gosu 1.20 的上游声明见 `deploy/release/upstream/`。部署方自行取得 [Redis 服务端](https://redis.io/legal/licenses/)。Go 客户端 `github.com/redis/go-redis/v9` 单独授权。
- `deploy/release/sources.lock` 列出 FreeRADIUS、Samba、BusyBox、ISC Kea 和 log4cplus 的部分源码与构建输入及 SHA-256。站点节点的 Kea 二进制包另见 `deploy/distributed/site-node/native/kea-debs.lock`。
- 制包脚本生成 `third-party/inventory.json`、`third-party/layers.json` 和 `packages/ui/third-party/index.json`。核对对应源码还需检查站点运行时和每一层镜像，包括被后续更新覆盖的版本。部分组件需提供相应源码、补丁和构建脚本，具体见各组件条款，如 [GPLv2 第 3 条](https://opensource.org/license/gpl-2.0) 和 [GPLv3 第 6 条](https://opensource.org/license/gpl-3.0)。源码清单的完整性仍待核实。

- `deploy/release/images.lock` and `os-updates.lock` record base images and package updates. See `deploy/release/upstream/` for PostgreSQL 16.16, NGINX 1.30.9 and gosu 1.20 notices. Operators obtain [Redis server](https://redis.io/legal/licenses/) separately. The Go client `github.com/redis/go-redis/v9` has a separate license. The site runtime retains the `freeradius-redis` module and `libhiredis0.14` client library. No Redis server is bundled.
- `deploy/release/sources.lock` lists selected source and build inputs for FreeRADIUS, Samba, BusyBox, ISC Kea and log4cplus, with SHA-256 checksums. The site node's Kea binary packages are listed in `deploy/distributed/site-node/native/kea-debs.lock`.
- Packaging generates `third-party/inventory.json`, `third-party/layers.json` and `packages/ui/third-party/index.json`. Checking corresponding source also requires examining the site runtime and every image layer, including versions superseded by later updates. Some components require corresponding source, patches and build scripts under their respective terms, including [GPLv2 section 3](https://opensource.org/license/gpl-2.0) and [GPLv3 section 6](https://opensource.org/license/gpl-3.0). Source coverage remains unverified.
