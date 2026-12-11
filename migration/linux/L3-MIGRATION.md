# L3 隔离迁移 — 首轮工程验收

基线：L2 冻结提交 5de96faa97163cf7b26faf509c2a18fe01de0c52，CI #626 等 5 个工作流 PASS，PR #36 仍 Draft。L3 使用独立开发分支 codex/linux-v12-l3-migration，暂不合并任何维护分支。

## 已确认的关键阻塞（源码证据）
现有 deployment.go 的 offlineSecurity(ctx,name,"") 对新恢复数据库调用 refreshSigningScope；后者在 signing_policy.go 生成全新 deployment scope，并写入 action=recovery 的 signing history。即使公钥/私钥不变，也不能认为原客户端信任仍匹配。不得为了迁移而删除灾难恢复时的安全重置、手工修改 scope 或复用生产密钥到 CI。

## 第一项真实数据库验收候选
TestPostgresCloudL3V11RestoreScopeBoundary 复用已审查的真实 PostgreSQL fixture 与原生 pg_dump/pg_restore：只使用两个独立随机命名的测试数据库、临时签名密钥及合成卡密。在 V11 建立历史未绑定/绑定/吊销及安全绑定记录，源端参考客户端实际激活；备份后恢复到新的 DB，比较完整卡密记录、订单、绑定、套餐、owner 行，核验现有安全恢复、签名历史及 V12 真实迁移注册。不得伪造历史卡密的明文恢复记录。随后在隔离 TLS 服务中使用同一签名公钥、目标 TLS 证书，分别测试旧 scope 和恢复后的 scope；旧 scope 拒绝是当前安全行为，不是无缝迁移通过。核验原始源库业务行和签名 scope 未变。

已核验冻结测试提交 `304488faa548120770ed562a048c7798a13f0b7d` 的 [push core CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48729114246)，15/15 job 成功。[真实 PostgreSQL job 原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48729114246/job/149793828306) 显示 2026-12-11 06:34:15 UTC 实际运行 `TestPostgresCloudL3V11RestoreScopeBoundary`，1.49s PASS；`L3_V11_NATIVE_RESTORE_AND_V12_REGISTERED PASS`，`L3_RECOVERY_SCOPE_ROTATION_OLD_CLIENT_DENIED PASS; seamless relocation HOLD`。这是隔离测试与参考客户端的证据，不是 Windows 发布版本或真实生产迁移证据。测试数据库在同一个隔离 CI PG18 服务内，并非真实手机备份、独立物理主机或异地恢复；使用当前候选构建出的 V11 schema，并非已核实的 V11 手机二进制。原生 PG18 CI 工作流运行该测试的 TestPostgres 前缀；独立 L3 分支加入 core CI push 触发，不改手机或 main。

## 后续门禁
- 设计经独立授权的单写入源迁移协议，明确区分灾难恢复的 scope 轮换与计划迁移的兼容性；首先评估旧客户端是否能通过现有可信更新机制承接新 scope，不擅自放宽既有验证。
- 验证迁移前已有离线授权、续租、签名拒绝、过期与吊销、发卡历史、订单和审计、实际 Windows 版本；新版本接管及配对备份恢复单独验收。
- 获批后才在离线环境处理真实加密 V11 备份和原签名材料；无明文卡密/私钥/真实库上传 GitHub，无生产变更。实际服务器部署 L4 和切换 L5 仍 HOLD。

## L3 下一项：计划迁移与客户端信任兼容（HOLD）

本轮源码复核确认 `offlineSecurity(ctx, name, "")` 在新恢复库上调用 `refreshSigningScope`，生成新的 deployment scope 并记录 recovery 历史；保留该安全边界。不以同一公钥、相同域名或旧卡密有效推断旧客户端可继续使用。客户端仓库默认分支搜索未返回相关源码，故尚未核实已发布 Windows 二进制的配置、更新信任锚与离线租约行为。

按以下顺序评估，尚不授权实现或运行任何生产迁移命令：

1. 固定真实 Windows 已发布版本、源码 SHA、SDK 版本与可信配置来源；在合成环境重现原 scope、恢复后 scope 和错误签名/错误产品/错误部署身份的拒绝。查明已有独立可信的人工签名升级能否安全更新 scope、保留设备身份与既有用户状态；不默认依赖尚未启用的公网自动更新。
2. 若已有可信更新路径可满足实际客户端兼容，以该路径为首选候选。若无法满足，则单独审查计划迁移是否需要不同于灾难恢复的受授权身份交接协议，禁止直接编辑签名策略表、关闭 scope 校验或让双写源同时签发。任何方案均须证明唯一写入与签发源、旧源隔离、授权意图与目标身份绑定、重放拒绝、断点恢复和失败后的安全停机。
3. 独立测试迁移前发放的离线授权、有效卡自动复核、续租、过期/吊销的权威拒绝、重复迁移与恶意 scope 替换、迁移中断、旧源未隔离及目标已产生新写入时的回退拒绝。比较完整业务数据、签名历史和审计事件，保留正常灾难恢复轮换回归。
4. L3 真实加密备份演练、正式 Windows 版本验证、L4 实机安装、L5 切换仍 HOLD。只读工程验证不能代替真实备份或实际发布制品验收；PR #36 保持 Draft，手机和 main 分支不修改。

本次仅补记已实际核对的 CI 与设计门禁，没有改变应用、测试、部署命令或生产状态。文档提交后的 HEAD CI 应独立检查，不将上述冻结提交的 CI 自动归属新提交。

## L3.1 追加实证与 L3.2 独立身份交接证据契约

- 精确测试提交 `6d813fb3ae1c17d15b75f3ef23cf38ca70c8b0e3`：[核心 CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48736794068) 15/15；[PG 原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48736794068/job/149819256665) 记录 L3 测试 1.63s PASS、旧 scope 租约拒绝、新 scope 续租、历史签发账本和原数据保持。不是原 scope 保留迁移通过。
- 客户端源码 `ff7c9e99c7498993a8182a3b335e5e0c1f4a7742`：Build-LicensedCandidate.ps1 固定公钥、scope、origin；LicenseCardStore.cs 和 OfflineLicenseStore.cs 的 DPAPI entropy 含 scope。更换 scope 的签名安装包本身不能承诺自动保留卡密、租约、拒绝下限。实际本机安装包仍待核实。故优先评估保持原签名身份的计划迁移，不放宽灾难恢复。
- 新增独立实验验证器 migration_handoff_evidence.py：两个不同于授权签名密钥的独立 Ed25519 签名角色；源侧证据回执和目标侧审批共同绑定事务 ID、源/目标主机与数据库身份、最终备份、源侧隔离证据摘要、业务清单、目标发行物、原 scope/公钥、递增 generation，审批还绑定回执原始字节摘要。两者必须位于最多 900 秒的有效窗口，审批不能超出回执有效期；预期上下文和公钥钉扎必须来自独立可信来源。
- 新增 OpenSSL 真实签名回归、上下文篡改、错误 pin、同签名角色、授权签名密钥复用、回执替换、时间窗、重复 JSON 字段、源目标别名及 generation 回滚拒绝。此提交的 CI 待验证。
- **HOLD**：此验证器仅校验声明真实性，不证明声明内容或源侧实际持续隔离，不消费一次性审批、不写任何数据库、不授予目标启动许可，故明确返回 false。未加入生产 CLI 或 release_trust.FILES；不可将签名文件当作实时栅栏，不可通过重放相同证据启用任何运行时。
- 下一阶段必须独立实现与实证：持续源侧写入/签发隔离及重启后的不可自动恢复、最终备份与栅栏的原子关系、可信外部唯一写入者与持久事务消费、目标预启动/提交重试、故障后停机与向前恢复。跨主机隔离不能由数据库本地 advisory lock 或一个签名回执独立证明。真实源端、目标、旧安装包、真实加密备份和正式切换仍 HOLD。

## L3.2 冻结实证、L3.3 单权威消费候选

- `ddcc2157e7c1e29e5df1b4e28f23efd91fe0edfc` [核心 CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48737919641) 15/15 PASS；[Compose 原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48737919641/job/149822786612) 显示 6 组双签名专项均实际通过，Python 总计 212 项通过。
- 新增 migration_consumption.py：一个独立预置的权威目录与固定锁、一代源身份只允许一次审批消费；锁内校验签名及独立预期身份，复核时间窗，原子持久化事务与证据摘要。不同事务争用同一源代次亦拒绝；重复请求只能读取观察结果，不重放操作。缺失锁或账本、无效状态、权限或身份不匹配一律拒绝；没有自动初始化、清理、重置、旧库启动或生产命令入口。
- 新增 7 组测试：真实签名消费、不同事务重放、无效签名及时间漂移、缺失/损坏账本、权限及权威绑定、两个真实进程竞争、提交后进程退出及存储失败。以实际 CI 为准，未将新代码记为 PASS。
- **边界**：这是单一受信本地权威的持久意图，不是跨主机运行时写入锁。目录复制/快照回滚、独立权威分叉、恶意特权操作者或旧服务绕开控制器并未解决。所有报告保持 source_fenced/target_writer_granted/activation_authorized/production_ready=false。不得接入生产 CLI 或修改 release inventory。
- L3.4 需评估实际源服务持久停用、数据库与签名密钥托管隔离、独立权威防分叉及防回滚、最终备份的完整一致性、目标接管和未知提交结果恢复。必须有真实隔离实证才允许讨论授予写入权；不能凭消费成功启动目标。真实手机、云主机及生产迁移仍 HOLD。

## L3.3 冻结实证与 L3.4 数据库角色隔离候选

- `b5d2c85929423a492a5cab124e42139c01d2911a` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48740481741) 15/15，[原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48740481741/job/149831232327) 7 组持久消费专项实际成功、Python 219 项通过。
- 源码复核：deployment.go 的共享 advisory lock 与 postgres.go 的写事务检查仅约束参与该协议的应用实例；本地审批账本不能阻止持有有效数据库凭据的独立写入进程。计划迁移必须额外隔离所有源写入者及签名密钥。
- 新增 TestPostgresCloudL3RuntimeRoleFence：两个随机命名的真实测试库、两个非特权独立 runtime LOGIN 角色，使用真实 grants；先证明源角色可写，再创建未提交的写事务。对未提交 NOLOGIN 回滚后验证仍可登录；提交 NOLOGIN 后确认原会话仍存在，逐个终止，核对事务不能提交、旧连接池和新登录均拒绝、源数据不变。最后在隔离期间 pg_dump/pg_restore，拒绝未恢复数据库的应用 attach，沿既有灾难恢复路径恢复目标，独立目标角色写入后复查源仍冻结。新增测试的 CI 待核验。
- **HOLD 边界**：同一 CI PostgreSQL cluster 中的隔离角色/数据库，不是两台独立机器；仅测试指定源 runtime 角色，不能证明其他角色、超级用户、连接器、runit 自动启动、物理主机重启、备份回滚或旧签名私钥隔离。没有生产角色停用命令、没有 scope 保留路径、没有目标启动放行。实际源角色清单与权限、持久主机隔离、唯一密钥托管、最终加密备份及跨主机实证仍是门禁。真实手机和云端保持不变。

### L3.4 CI 缺陷修复及密钥托管边界

- `76f5929e21bedff967fdd2c34960a4d2daf79256` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48742435113) 13/15 成功；[PostgreSQL job](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48742435113/job/149837700348) 与 [PG18 job](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48742435113/job/149837700532) 均在新测试第 94 行失败：允许 NULL 的未配置套餐价格直接 Scan 到 int。未到达角色隔离验证，不能记为通过。只修复隔离夹具：为真实存在的 30 天套餐写入合成初始值并检查恰好一行更新；保留原隔离断言与所有生产 schema/逻辑。
- 签名源码 configureSigner/loadSigningKey 将私钥读入 serverSigner.private；文件移除不是活进程密钥撤销。增加同一隔离测试中的真实签名加载、临时合成 seed 移动、源端重新加载拒绝、旧内存对象仍可对无业务含义的测试消息签名、目标恢复后加载同一公钥但新 scope 的验证。此证据仅针对测试对象与路径，不是安全擦除、进程终止或真实密钥迁移证明。
- 只读检查手机维护分支 supervisor.sh、m122-boot/tunnelctl.patch、m87-r2/tunnel-watch.py、M13-V11-DEPLOYMENT.md 与 DEPLOYMENT-TRACK.md：存在 start 清除 stop-requested、Termux:Boot、runit 自动恢复及 connector watchdog 重启路径。仅 stop 或删除一个 boot 文件不够；必须在已获批准的现场窗口独立核验安装版本与全部启动入口，禁止重启链、停止并验证实际签发进程退出、隔离数据库角色和密钥、最终备份后才讨论目标接管。手机已安装制品未现场核验，分支源码不是设备证据。未修改手机分支。
- 最新提交重新进入 CI；L3.4 仍 HOLD。保持既有灾难恢复 scope 轮换，不启用计划迁移或实际生产操作。

## L3.4 冻结工程实证及 L3.5 兼容性假设测试

- `854df5b177573e5bce306566c7b13a810e404c2b` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48746384241) 15/15 PASS。[PG 原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48746384241/job/149850937619) 与 [PG18 日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48746384241/job/149850937895) 实际执行角色隔离专项分别 0.91s、0.60s PASS，确认 NOLOGIN、连接终止、回滚、拒绝重连、目标独立写入与旧内存密钥边界。跨主机、实际进程退出、重启和密钥唯一托管仍 HOLD。
- 新增 TestPostgresCloudL3SameOriginCompatibilityHypothesis：仅在随机命名的隔离测试库构造保留原 scope 的反事实条件；同一 TLS listener、同一 reference client 对象、同一 SDK 信任配置、设备私钥和授权公钥。先签发真实离线租约，模拟入口停机，检查离线租约，原生备份恢复；测试夹具内仅对未绑定 test 目标设置部署身份并清除临时状态，不修改签名策略或历史、不改变现有灾难恢复。执行 V12 注册，切换到目标后核验旧客户端不变的验证与续租、恢复后原 nonce 重放拒绝、过期/吊销/设备不匹配的签名拒绝、历史账本与源业务状态。新 CI 尚待核验。
- **严格边界**：测试专用的 deployment binding 修改不是生产授权协议，未调用 L3.2/L3.3 作为启动许可，无独立跨主机权威或物理隔离证据，固定 TLS listener 不代表真实域名迁移，也不等同于 Windows 安装包 DPAPI/真实离线状态验证。禁止把测试 fixture 改为生产 SQL/命令或据此放行目标。保留原授权 scope 的生产路径尚未实现；需要实际源端不可重启、唯一签名权、完整备份与受控交接实证，或选择单独批准的重新激活方案。

## L3.5 冻结工程实证及 L3.6 加密接收链路

- `3041f97a4c1023abd3c89cc7c3b8df539d344548` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48748881528) 15/15 PASS。[PG](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48748881528/job/149859347075) 与 [PG18](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48748881528/job/149859347631) 同入口兼容性假设测试实际分别 1.06s、1.21s PASS；保留 scope 与 client/device 的假设、旧 nonce 拒绝、签名负决策、源数据不变通过；仍无生产接管授权。
- L3.6 复用 encrypted-receive.sh 及既有 PG18 CI 的真实 age 安装、原生 pg_restore 离线适配模式。在已有 V11→V12 reference client 测试内增加受明确 CI 环境变量控制的真实 age 加密传输，独立临时接收者身份、原始密文 SHA256 pin、错误身份/错误 pin/密文篡改/更新 pin 后 AEAD 拒绝、输出覆盖拒绝、失败不发布、恢复字节逐一相等。将接收后的真实 V11 dump 输入原有 native restore 和 V12 兼容性假设，而不是另造玩具表。PG18 任务显式运行，并要求三个实际日志标记；普通 Go 回归不依赖 age。
- 手机 export 的设备限制不修改；既有 test-encrypted-backup.sh 继续独立验证 export/receive。新增工程测试使用真实 age 接收但未实际运行手机 export；同 runner 不代表异地托管。无真实备份、真实签名私钥、Windows 安装包或服务器接入。生产身份交接及部署 CLI 仍 HOLD，最新 CI 待核验。
- 后续实际验收以独立授权的只读手机/云端基线、真实加密备份及 Windows 客户端维护窗口为门禁；未获得真实设备证据前不增加更多仅模拟生产授权的实验模块。备案期间可独立准备 L4 私有部署，不开启公网 Web。
- 首次提交 `17380965ee6416a22af551ce80f9ecfd0c64b3fc` 的 [workflow](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48750321109) 未创建 job（YAML 写入时正则结尾触发字符串替换，造成步骤残缺）。从上轮通过的原始工作流重新插入完整步骤，逐字核对其余内容保持一致。该次失败不是测试执行失败；修复后仍须核验 CI。

## L3 工程收尾（CONDITIONAL_PASS）

冻结 `e47ab0cdf155ef520d7386ab35f19b92074a234b`：[核心 CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48750406194) 15/15，[PG18 原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48750406194/job/149864446225) 实际执行 L3_REAL_AGE_V11_RECEIVE_EXACT_BYTES_AND_NEGATIVE_CASES、L3_SAME_ORIGIN_SCOPE_DEVICE_CLIENT_LEASE_HYPOTHESIS、L3_RESTORED_NONCE_REPLAY_AND_SIGNED_DENIAL_HYPOTHESIS，均 PASS；现有 PAIRED_TRANSFER_TO_RESTORE、PAIRED_REHEARSAL、PAIRED_LIFECYCLE 同时 PASS。L3.1–L3.6 隔离工程证据已具备收尾条件；不宣称完整生产迁移通过。真实手机加密备份、Windows 安装包与 DPAPI、跨主机持续隔离、正式身份接管与签名发布仍 HOLD。L4 私有 fresh install 可以独立准备，不使用生产数据；保留所有 L2/L3 原门禁，未批准不合并或执行生产变更。
