# CheZhi License · 澈知授权管理系统

独立软件授权与卡密管理系统，提供 Go/PostgreSQL 授权服务、管理后台、设备绑定及离线授权能力。本仓库不包含校园网认证核心。

## 选择部署版本

| 版本 | 分支 | 使用说明 | 当前状态 |
| --- | --- | --- | --- |
| 公共核心 | [main](https://github.com/ljjnb666-nb/chezhi-license/tree/main) | [开发规范](AGENTS.md) | 共享集成基线 |
| 手机部署 | [deploy/mobile-termux](https://github.com/ljjnb666-nb/chezhi-license/tree/deploy/mobile-termux) | [Termux 部署说明](https://github.com/ljjnb666-nb/chezhi-license/blob/deploy/mobile-termux/migration/termux/DEPLOYMENT-TRACK.md) | 维护既有 V11 |
| 云服务器 | [deploy/cloud-docker](https://github.com/ljjnb666-nb/chezhi-license/tree/deploy/cloud-docker) | [Docker 部署说明](https://github.com/ljjnb666-nb/chezhi-license/blob/deploy/cloud-docker/migration/linux/DEPLOYMENT-TRACK.md) | V12 开发中，生产 HOLD |

手机使用 Android ARM64、Termux、runit、原生 PostgreSQL 18；云服务器使用 Linux AMD64、Docker Compose、PostgreSQL 18 容器及独立持久化存储。目标服务器初期为 Ubuntu 24.04、2 vCPU / 2 GiB / 40 GiB。两条部署线独立维护、独立构建、独立验收；公共核心、协议、数据库语义和 UI 共享。历史手机验收不代表云服务器通过。

## 仓库导航

| 目录 | 内容 |
| --- | --- |
| [cmd/](cmd/) | 授权服务（chezhi-server）、独立工具和网关入口 |
| [internal/](internal/) | 授权、设备证明等内部模块 |
| [web/](web/) | 管理后台及用户页面资源 |
| [database/](database/) | 嵌入式 SQL 迁移和目录契约 |
| [migration/](migration/) | 数据迁移、备份恢复和平台部署 |
| [tests/http/](tests/http/) | HTTP 与浏览器验收脚本 |
| [sdk/](sdk/) | Windows SDK |
| [updatefeed/](updatefeed/) | 客户端更新与发布 |
| [docs/](docs/) | 验收报告与历史版本资料 |

授权服务的完整 Go 包及单元测试位于 `cmd/chezhi-server/`；根目录仅保留项目配置及兼容启动脚本。网页和 SQL 由各自目录的嵌入包提供，业务接口不变。部署专项分支同步目录变更时须单独验收。

## 本地开发（非生产部署）

需要 Go 1.23 或更高版本，发布构建使用受维护的固定工具链。Windows PowerShell：

```powershell
New-Item -ItemType Directory -Force bin | Out-Null
go build -trimpath -o bin/chezhi-license-win-x64.exe ./cmd/chezhi-server
.\start-windows.bat
```

首次本地启动使用终端提示的管理员凭据；本地数据和密钥不得提交仓库。停止旧实例后再按对应迁移文档备份恢复。旧 Compose 示例仅供历史/开发用途，不是正式 V12 云服务器安装器。

## 文档与验收

- [数据库及恢复](migration/POSTGRES.md) · [独立 HTTPS 服务](migration/SERVER.md) · [V2 授权协议](migration/LICENSE-API-V2.md)
- [手机 V11 门禁](migration/termux/M13-V11-DEPLOYMENT.md) · [V12 配对备份](migration/card-reveal/M14-PAIRED-BACKUP.md)
- [M12 验收矩阵](docs/acceptance/M12-ACCEPTANCE.md) · [UI 验收](docs/acceptance/UI-ACCEPTANCE.md) · [早期审计](docs/acceptance/AUDIT-P2.1.7.md)
- [客户端发布门禁](updatefeed/M10B-ACCEPTANCE.md) · [历史版本及完整旧 README](docs/history/README-before-cleanup.md)
- [GitHub Actions](https://github.com/ljjnb666-nb/chezhi-license/actions) · [CI 工作流](.github/workflows/ci.yml)

首批发布仍采用人工分发、自主签名和手动升级，公网自动更新及商业签名证书延期。十万卡密为工程参考容量，不预先开展百万卡密扩容。不得由 CI 推断实机或商业发布通过；生产迁移、域名切换及发布须单独批准，不允许分叉可写生产数据库。
