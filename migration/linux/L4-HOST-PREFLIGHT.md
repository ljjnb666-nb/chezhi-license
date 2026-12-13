# L4 阿里云私有部署：第一阶段只读预检

适用目标：Ubuntu 24.04 amd64、2 vCPU / 2 GiB / 40 GiB。手机 V11 继续运行，当前备案/公网条件不阻塞独立私有部署准备。实际主机尚未接入，不默认批准安装或修改防火墙。

## 运行方式

通过已有、经授权的 SSH 会话，在已核对源码提交的仓库目录运行：

```bash
python3 migration/linux/l4_host_inventory.py
```

只需要 Python 3 与系统已有查询工具，不运行 sudo，不安装依赖，不拉取镜像，不改服务、防火墙、DNS 或数据库。不要将服务器登录密码、SSH 私钥、生产授权密钥或真实数据库提供给 GitHub/聊天。输出 JSON 仅含固定字段、资源数值及候选监听端口绑定类别。

## 状态解释

| 状态 | 意义 |
| --- | --- |
| host_preparation_candidate | 基础主机条件满足，标准本地 Docker CLI/socket 均未发现；可准备后续独立批准的安装，不代表机器全盘无 Docker |
| local_docker_candidate | 基础主机条件与现有 Compose 预检通过；还需核实已有容器、网络、数据卷与 Docker 防火墙规则 |
| hold | 基础资源、系统/时钟、候选端口、Docker 或本机证据有缺口，先诊断，不自动修复 |

初始阈值：可用 CPU 2、可见 RAM 1536 MiB、可用 RAM 768 MiB、根盘可用 10 GiB；已有 Docker 还检查 Docker 数据盘可用 10 GiB。不是实际容量保证。80/443、9090 及项目内部候选 TCP 端口出现监听即 HOLD（包括 loopback），避免覆盖已有服务。SSH 22 不属于候选端口检查范围。IPv4/IPv6 非回环监听不等于互联网可访问；没有监听也不等于 Docker NAT、UDP、云安全组或防火墙安全。系统时钟必须报告 NTP 已同步；未知不放行。

## 现场后续门禁

1. 由授权操作者核对实际实例、SSH host key、地域、操作系统、网络与安全组；检查现有应用、Docker NAT 与 IPv6、磁盘挂载、磁盘配额及费用设置。
2. 独立批准隔离安装，使用经过审核的发布物与签名、仅合成数据；不使用旧手机数据库或真实签名身份。L2 正式 mutating CLI 仍 HOLD，不能以本脚本代替。
3. 私有管理优先验证经批准的 SSH 转发或私网连接与真实管理员登录；不因备案未完成开放公网 Web，不绕过 Access/TLS/应用认证。第三方面板暂不安装。
4. 验收真实资源峰值、数据库恢复、重启、故障恢复、管理后台中文 UI；云端和手机端分别维护。
5. 生产切换、真实备份及授权身份交接须另行批准；旧主机冻结后不得并行写入。

此文档及预检程序不授予部署权限，任何结果均保持 deployment_authorized=false、production_ready=false、public_exposure_verified_absent=false。CI runner 实际运行只证明工具行为，不证明已检查阿里云。

## L4.1 冻结工具证据（非实际阿里云）

`99a830793a4e69482acb29a3b42264656d9b1b50` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48754749301) 15/15 PASS；[原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48754749301/job/149879206150) 七组 L4 预检测试实际成功，Python 226 项 PASS。L4.1 工具验收完成，主机仍未现场运行。L4.2 固定私有 TLS 传输候选见 PRIVATE-MANAGEMENT.md。

## 独立预检制品（候选）

核心 CI 的 compose-loopback-contract 将在云端开发/维护分支生成 cloud-host-preflight-unsigned-<完整提交 SHA>。只包含 l4_host_inventory.py、preflight.py、compose_preflight.py、README.md、NOTICE、source-commit.txt、SHA256SUMS，不包含安装器、镜像、真实主机输出或任何秘密。CI 会从独立目录实际执行制品，确认其无源码树依赖、退出码和只读 JSON 契约一致；HOLD 是有效报告，不是部署失败。制品仅在该精确提交完整 CI 及对应 artifact 检查后采用。

在可信工作站核对 GitHub Actions 运行的提交身份、制品摘要以及 source-commit.txt；SHA256SUMS 仅作完整性检查，不能代替独立签名或可信下载来源。将已核验的文件放在实际服务器普通 SSH 用户自有目录，确认无未知文件。进入该目录执行：

```bash
sha256sum -c SHA256SUMS
python3 -B l4_host_inventory.py
```

不要使用 sudo、不要执行未知来源的脚本；若已有 Docker 而普通账号无 socket 查询权限，保留 HOLD，另行授权核对，不添加 docker group。仅回传工具固定 JSON 输出；不回传 SSH 密钥、密码、完整环境、数据库或真实备份。CI runner 的烟测报告不会作为阿里云主机报告上传。实际主机的身份、权限、云安全组和公网合规仍需独立核实。
