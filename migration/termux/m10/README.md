# M10 部署引擎

冻结开发基线为 M9 `0e27ece36bad0ce56af81cf96ecc973fa341d85a`。引擎面向经授权的 ARM64 Termux 本机运维。当前荣耀手机维持 M9。CI 产物依然不签名，隔离签名测试的即席密钥没有被用于发布。

## 入口与信任

从已核验的完整源码目录运行 `python3 migration/termux/m10/deploy.py OPERATION`。先安装 Python 3、OpenSSL 3 和基本 Termux 环境。M10 只支持 Android API 29 及以上、原生 ARM64 Termux 私有目录和 PostgreSQL 18。首次使用由操作者在 `~/.chezhi-m10` 私有目录中安装独立核验的 `release-ed25519.pub`。不得从候选包取验签公钥。目录权限 0700，文件权限 0600。

| 入口 | 行为 |
| --- | --- |
| `detect` / `status` | 设备、依赖、空间、固定端口、库版本、连接器就绪和持久化事务。 |
| `fetch --sequence N` | 从固定 GitHub 仓库的 `stable-N` 下载三个固定对象。只允许 HTTPS 和受限资产重定向，完整验签后才发布到本机 inbox。私有仓库可走线下传输。 |
| `install --confirm` | 明确确认后的干净设备流程。隐藏交互输入管理员密码，使用原 staging 初始化和本地签名密钥生成。安装源站、V2 回环 TLS、runit、M9 本地采集和日备份。Cloudflare 和管理入口需单独审核。 |
| `adopt --confirm` | 核验 M9 源站、管理网关基准、V2 本地可信摘要以及真实 TLS 健康后登记。无数据、证书、账户或进程变更。 |
| `upgrade --confirm` | 需先成功接管或安装。验签、检查主版本和空间、双连接器持续就绪、备份并隔离恢复后才进入窗口。升级源站和已安装的管理网关。首版维持 V2 网关的已审计二进制。 |
| `resume --confirm` | 未变更前的中断可重试。完成初始化后可继续配置，初始化证据缺失的半成品保留待处理。任意已开始的程序切换优先恢复旧配对和旧开机脚本。 |
| `rollback --confirm` | 只回退程序和可信摘要。备份现有数据库后执行。保留升级后新增的业务记录。 |
| `restore-test --confirm` | 在私有 Unix 套接字上创建隔离 PostgreSQL，恢复并逐表核对数据，停止隔离实例。生产数据库不会被替换。可提供 `backup-recipient` 生成独立 age 密文，转移到受保护设备仍由操作者完成。 |

离线材料固定为 `~/.chezhi-m10/inbox/{manifest.json,manifest.sig,bundle.zip}`。`manifest.sig` 为 Ed25519 分离原始签名，签的是原始 UTF-8 清单字节。每个稳定发布需要独立递增的 `sequence`，已安装记录中的 `ceiling` 防止降级或相同序号换包。以下为结构描述。

```text
schema=chezhi.release.v1, channel=stable, target=android-arm64
sequence=10..2147483647, postgres=18, commit=<40位 Git SHA>
archive_sha256=<64位 SHA256>
files=<精确四项成员名到 SHA256 的映射>
members: chezhi-server, admin-gateway, chezhi-gateway-android-arm64, source-commit.txt
```

CI 仅用隔离 Ed25519 夹具核验签名协议。现行构建流水线未签发上述稳定对象。正式发布须由维护者独立建立签名与密钥轮换流程。

## 中断与回滚

锁和事务在 `~/.chezhi-m10`。持久状态采用文件同步和目录同步，先记录 `install_intent` 或 `swap_intent` 再开始改变服务。三个旧 M4 协作锁与管理网关运维锁在更换时同时验证。先核对原版本和备份，暂停已知开机入口，停指定源站和管理网关，保持 PostgreSQL、V2、两个 Tunnel。切换中断后，只接受已验证旧/新文件和摘要的已知组合。第三种内容、未知服务或锁不能取得时进入人工处理。现场保存版本及数据库记录，禁止重新初始化或修改摘要掩盖不一致。不要并行运行原控制器进行启停。

切换失败后保留原运维锁直到自动回退完成。切换意图写入失败时先保留旧服务，按持久事务记录恢复。进程中断后运行 `resume` 时重新取得相同运维锁。

`restore-test` 以准备阶段备份为输入，隔离数据库只允许同 UID 通过私有套接字访问。如果隔离实例停止失败，目录保留以便本机排查。真实灾难恢复需另开窗口，并使用既有部署身份重绑定和受控恢复手册。新设备冷启动适用 [M12 针对性故障验收](../../../M12-ACCEPTANCE.md)。

## Cloudflare 与自动统计导入

Cloudflare 操作优先识别既有资源。运行 `cloud-plan` 前由操作者在私有目录配置 `cloud-profile.json`，字段固定为 `account`、`zone`、`license_tunnel`、`admin_tunnel`、`access_app`、`access_email`、`access_team`，另放置最小权限 `cloud-token`。终端 JSON 只返回资源状态。只核对当前两个固定域名、各自 Tunnel、Ingress、Access 应用和 Worker 调度。`cloud-dns --confirm` 需本机确认词，只在预配置的健康受管 Tunnel、限定策略和监控均读回通过时补缺失 CNAME。冲突和本地管理的 Tunnel 均需私有审核。不会覆盖 DNS，不会自动创建 Tunnel、身份策略或 Worker。初次账户授权、发布管理入口和监控部署独立审批。

外部统计通过已有 USB 或经批准的私有运维通道传送。独立 Windows/Linux 受信节点以专用最小权限令牌查询 Cloudflare Workers Observability 中固定 Worker 的结构化日志；验证脚本名和时间后，只提取最新 `chezhi.external.v2` 日志的 JSON。每五分钟将单个 JSON 对象送入受限 SSH 固定命令 `python3 <受信安装目录>/deploy.py import-monitor`。可在已有私有 SSH 链路中为导入配置独立 `restrict,command="…"` 公钥。保留已有 USB 回退，禁止对公网开放 SSH。手机无需持有云端令牌。接收端只写 M9 的私有固定文件，拒绝超限、未来、倒退或过期样本，按样本同时呈现覆盖率，并保持认证后的管理后台状态为未知。导出任务的部署、令牌申请和实际自动导入须另验收。

## 本地 App 契约

`chezhi.deploy.v1` 为按行输出的 JSON。每条进度包含固定 `operation`、事务 `id`、UTC `at`、`state`，可带固定 `code`。末条用 `result` 返回类型化结果。状态为 detecting、waiting_authorization、downloading、verifying、backup、installing、configuring、starting、accepting、complete、failed、rolling_back、rollback_verified、rolled_back、manual。rollback_verified 表示旧程序已通过核验且开机入口已恢复，继续恢复时只校验当前程序并补写安装记录和终态。退出码 0 表示操作完成、2 表示执行失败或待条件、3 表示已回退。签名、并发和授权门禁不得以 UI 隐藏按钮替代。

本轮没有新增监听器。未来 Kotlin 客户端应走限定 Android 签名和 UID 的本地绑定服务，由调用方校验服务签名、服务端校验调用方签名，并将一次性用户批准绑定到操作枚举与版本号。只读状态与变更使用不同能力。避免为 App 提供 Shell 字符串、路径、URL、凭据或环境变量。初始化密码仍由本机交互入口处理，避免通过 UI 桥接传输记录。

## 验收范围

独立 CI 测试真实的 OpenSSL Ed25519、状态机、SIGKILL、并发与失败门禁，使用隔离真实 Go 服务、runit 和 PostgreSQL 18.7 执行安装、接管、重复升级、回退与恢复。同时运行原 Go 授权和管理回归、Race、Vet 及 Android ARM64 编译。Android 设备与实际 Cloudflare 验收单独采证。实机稳定性按 M12 的针对性故障和运营期监控验收。

## M12.3 / V10 数据库兼容边界

现有 M10 程序切换引擎仅支持同一数据库结构版本的升级与回滚。
经验签的候选程序须在旧服务仍运行时通过只读 `db-check --migrator`，
备份完成后、停机前再次检查；结构不匹配时拒绝程序切换。
禁止将 V9→V10 当成普通 M10 程序升级；须独立批准数据库迁移维护窗口，
保留可恢复的迁移前备份、旧制品及配置，停止所有写入后执行受审迁移。
V10 产生新写入后不能直接用 V9 程序或旧快照覆盖，应采用向前恢复或
经批准的数据对账恢复。本引擎不自动执行数据库结构迁移。
隔离备份恢复逐表比较纳入 `chezhi_offline_activation.issuance`；
未知 COPY 数据表格式拒绝，不得静默忽略。正式手机部署仍需现场验收。

## M13 / V11 deployment boundary

V11 is now integrated into main; the same-schema M10 program-only switch is still NOT a database migration engine. Both V9→V11 and V10→V11 require a separate controlled maintenance procedure and verified recovery point. Do not bypass candidate_schema_incompatible_requires_maintenance or apply an unreviewed SQL snippet. See [M13 V11 deployment readiness](../M13-V11-DEPLOYMENT.md). Production remains HOLD until actual device evidence, signed package authorization and migration/restore gates are satisfied.
