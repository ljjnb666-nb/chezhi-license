# 云服务器部署与统一管理路线（2026-12-10）
本路线补充 README.md、L2-COMPOSE.md、PRIVATE-MANAGEMENT.md；不降低原有安全门禁，不重启已完成阶段。PR #36 继续面向 deploy/cloud-docker，手机 deploy/mobile-termux 独立。现有手机 V11 保持生产主服务，直到独立批准切换。以下均为计划，非验收结果。

## 主线（优先）
- L1 已合并成果复用，不重新开发原生安装器。
- L2 完成 Docker 一键部署引擎：审计现有候选与最新 CI，补齐可信产物、数据库身份与最小权限、真实管理网关、安装/升级事务、备份恢复、资源与故障验收。仅在完整证据通过后合并；不因新增 UI 扩展重开 L2。私有管理入口是 L4 前置，先完成最小闭环，不要求第三方面板。
- L3 完成隔离 V11 到 V12 数据迁移、配对恢复、原有签名及 Windows 客户端兼容验证。
- L4 阿里云 Ubuntu 24.04 2核2GiB/40GiB 实机预检及独立私有部署；仅用隔离数据，禁止公网 Web 暴露，禁止并行生产写入。私有管理通过授权 SSH 或经过验证的私网；实际安装和网络变更单独授权。域名未备案不阻塞内部验收，公网服务仍须合规确认。
- L5 备案及公网服务合规确认后，独立批准正式切换；冻结原写入，最终配对备份、恢复、身份/签名验证、单次切换，保留回退材料，不覆盖更新数据。

## 前端与分支隔离（维护者明确要求）
手机服务器管理后台和云服务器管理后台是两套独立前端，不是通用前端。即使业务功能或视觉元素类似，也不得推定页面源码、资源、布局、路由或发布产物可共享。
- 云服务器后台：当前 L3/L4 开发分支 codex/linux-v12-l3-migration；L2 原 PR #36 仍独立面向 deploy/cloud-docker，后续 U1–U5 仅面向云端后台。V5 指云端待核实的界面基线；以实际云分支源码和已批准设计为准，禁止用手机页面覆盖。
- 手机服务器后台：deploy/mobile-termux 独立维护，保留现有页面和发布行为。本轮不修改、不同步云端 UI、不增加云服务器管理入口。
- main 仅维护经审查确认的公共核心；共同业务协议不代表共同 UI。必要的公共后端变更须独立审查、分别验证，不自动传播任何前端变更。
- 修改前先核查目标分支、实际前端入口/资源路径、构建与打包链路；修改后核查差异和目标产物，分别验收，禁止跨部署分支整支合并或覆盖页面。若源码实际组织与此要求不符，先明确隔离方案再变更，不擅自重构手机端。

## 运维扩展线（仅云服务器后台，不阻塞核心 L2/L3）
- U1 云端 V5 文案统一简体中文、云厂商与主机配置解耦，保持布局/分页/业务接口；技术标识及必要审计原文保留。审查实际源码和 UI，禁止用假数据冒充真实状态。仅修改云服务器后台，独立提交评审；不得同步至手机后台或 main。
- U2 复用已有 redacted ops_status 与只读监控能力，建立版本化、最小字段、节点身份、采集时间、新鲜度、未知/不可用状态契约。禁止业务进程拥有 Docker socket、root、SSH 私钥或面板管理员凭据。采集器与业务隔离，不开放任意命令或任意 URL；指标不可用不影响授权。初期单节点，预留可迁移配置，不做集群。
- U3 云端 V5 增加服务器管理页：服务器标识、资源、核心服务、备份/部署状态、最后采集时间、独立高级运维入口。入口由可信配置提供，严格验证 HTTPS 目标，不接受用户输入任意跳转或后端代理，不使用 iframe/共享会话。真实环境不展示示例指标。
- U4 可选 1Panel 社区版优先评估，Cockpit 中文版为备选，不同时安装。第三方工具保持独立认证及私有访问；1Panel 高权限，不宣称只读，不接管 Docker 配置、业务容器生命周期、数据库或备份。先在隔离环境确认安装副作用，测空闲/峰值内存、CPU、授权延迟、备份恢复、重启、卸载及无公网暴露；未通过则使用受限 Cockpit 或不安装。零新增付费预算。现有 Cockpit 私有绑定方案保留为备选。
- U5 验证更换主机/面板只修改可信配置和重新绑定，真实迁移遵循 L3/L5 保护；不硬编码云厂商/IP/域名，不开发远程控制集群。

## 顺序与门禁
先完成 L2 原专项，再 L3、L4 私有部署；U1 可在独立变更中并行但不得拖延核心验收，U2/U3 在稳定状态接口后推进，U4 在实际主机资源门禁后可选执行，U5 随迁移演练验证。L5 不依赖第三方运维面板或 U3 完成。正式公开前确认备案、域名与服务合规。每阶段冻结 SHA、核对完整 CI、独立证据和明确 HOLD；不重复合并，不用历史 CI 代替当前证据。未授权不安装、不改 DNS、不切生产、不购买资源。

## 当前 L4.3 工程证据与冻结条件

- L4.3 工程候选冻结 `b6399e7`：CI 48824793757 全部 15/15 PASS，真实五角色安装/启停/异常恢复/SSH/签名升级及 PG18 配对恢复、激活/历史接续均通过。结论 CONDITIONAL_PASS；详见 PRIVATE-MANAGEMENT.md，生产门禁仍 HOLD。
- 不将预置数据库卷安装等同于空白主机一键安装。实际主机数据库初始化/导入、正式签名发行物及独立密钥和证明保管、真实 fence/SSH daemon/防火墙、生产操作入口均保持 HOLD。
- U1–U3 仍为云端独立中文前端专项。冻结工程候选后先开展 U1；真实主机操作及生产切换继续单独授权。不为第三方运维面板或真实主机门禁重复开启已通过的隔离 CI 专项。

## U1 云端前端隔离候选

- 实际基线原 `web/index.html`、`web/server-ops.html`、`web/admin-ui.js`、登录及用户预览；原 ops handler 默认读取手机 `.chezhi-m9/snapshot.json`。云端独立资产目录 `web/cloud/`，由 `cloud_admin_ui` 构建标签固定选择，Linux Dockerfile.services 编译选用；默认 build 继续嵌入原资产。独立中文标题/标识，保留已批准布局、业务表单、路由、角色与 CSP。手机页面源码不改，手机分支不改，不通过查询参数切换。
- 云端服务器管理页在 U2 可信采集器接入前明确“未接入/未核验”，不读取旧手机快照，不展示虚构指标，不配置面板地址，不新增控制 API。原 owner-only 路由与 GET 边界保留。
- CI 保留原浏览器矩阵，新增 cloud tag 编译、云端独立模板及隔离测试、真实 Chromium 矩阵与单独截图 artifact。新 CI 待验；尚未完成 U1 全量动态业务文案审查或 U2/U3 实时采集和真实主机验收。

### U1 隔离基础验收冻结 / U2 宿主资源采集候选

- `0675275f7f0143f6dc3446c30fe3c3ddfad2e36d` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48827688285) 15/15 PASS；[Chromium](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48827688285/job/150133297516) 两套页面矩阵合计 334 条 PASS UI / PASS secondary tab，云端独立截图 artifact 16546660863。真实五容器安装/升级/激活回归 PASS。U1 隔离基础工程通过，动态业务文案仍待审查。
- 新增 `cloud_host_resources.py`，在 Linux 宿主非 root 运行，不执行子进程、不访问 Docker/DB/网络，不读取 machine-id/hostname、密钥、环境或业务日志。只输出固定 `chezhi.cloud.host-resources.v1` JSON：独立预置非零 32hex 节点标识、UTC Unix 采样时间、CPU busy basis points（250ms 两次 /proc/stat，guest 不重复计数）、MemAvailable/total、根文件系统可用/总字节、uptime、非回环接口合计收发字节每秒（接口变化、单接口计数回退或窗口异常返回 null）。非回环合计包括虚拟接口，不等同公网流量或账单；根盘不代表独立数据卷；节点 ID 不证明宿主真实性。异常/缺失以 null 区别真实 0。
- 仅 stdout，尚无定时任务、原子发布/只读 mount、Go 严格消费及新鲜度核验、Docker 服务状态或真实备份状态接续。当前 UI 继续显示未接入，未将 runner 采样当作生产指标。新 CI 真实非 root Linux 采样与异常输入回归待验；未配置生产主机。

### U2 宿主采集冻结与原子发布/后台读取候选

- `5a49d368504c7d97285123b00c97adaf0ecbba87` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48829391275) 15/15 PASS；[宿主采样](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48829391275/job/150139355069) 261 项 Python 回归、专项 5/5、实际非 root U2_REAL_UNPRIVILEGED_HOST_RESOURCE_SAMPLE PASS。
- 预置 root-owned /etc/chezhi/cloud-ops-node（0444，32hex+LF），专用 UID65530/GID65532 采集者，/run/chezhi-cloud-metrics 0750，原子替换 host-resources.json（0640，fsync file+directory）。不自动创建目录/账号，不碰 Docker/DB。systemd 候选每60秒，无网络 socket/无 capabilities；不隔离网络 namespace，以读取宿主 /proc/net/dev。宿主重启后 /run 目录必须由后续 reviewed provisioning 创建。签名 V2 清单纳入 publisher 与 units。
- Go Linux 固定路径+独立环境配置 CHEZHI_CLOUD_OPS_NODE_ID，只接受专用 UID/GID/mode/普通单链接文件，openat nofollow/nonblock、有界读取、检查 inode/mtime/ctime，严格 schema/字段/重复键/数字/节点/时间；超过180秒隐藏指标，缺失/无效视为未接入；真实0保留。云端模板显示资源而不使用手机数据，服务/备份仍未知。UTC 采样时间明确标注；不引入公开 API、写操作。
- CI 实际两个 UID 采样/发布两次验证不同 inode、只读 Go reader/HTML、错误节点/过期/不安全文件拒绝；units 静态核验，不在 runner 启动 timer。新 CI 待验。暂不修改已冻结 Compose mount/adoption 契约；生产目录只读 bind mount、独立 node pin 配置及启动/重启部署、实际服务/备份采集仍 HOLD。未执行真实主机安装。

### U2 跨 UID 测试环境修复与控制器记录候选

- `096f5d25897b651db5f68bb9875227f5d8e10156` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48933151619) 14/15；[唯一失败](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48933151619/job/150500061907) 原浏览器矩阵、Go 数据契约、实际两次资源发布已执行，切换 UID 后 TestMain 试图访问 runner home 外层 go.mod 而失败。CI 改为临时目录内的最小 go.mod + 两级 cwd 结构，不修改 TestMain、生产权限或 runner home ACL。
- 新增独立 root:65532 0750 发布目录 /run/chezhi-cloud-controller-status、0640 原子快照；root-owned 0400 binding JSON 精确 deployment_id/manifest_sha256，复用 ops_status.report 独占事务的共享只读锁与配对备份记录核验；只发布固定枚举与 node/deployment/manifest/time，不输出 journal、receipt、日志、密钥或任意命令。独立每60秒 systemd 候选，禁止 Docker socket/网络，无 capabilities；不修改原 controller journal。Go 严格验证预置 node/deployment/manifest 三 pin、schema/枚举/时间/权限，过期隐藏；手机端不变。
- CI 用合成隔离 install journal 与 daily backup receipt 测试状态投影、busy、binding HOLD、跨 UID 只读发布/读取/实际 HTML、旧快照及错误绑定拒绝；这是事务记录证据，不是 live service 或真实备份恢复证明。真实 systemd timer、启动预置、只读 Compose mount、签名配置绑定、五角色实时观测及实际主机仍待验收，不开放生产管理命令。

### U2 原子发布冻结与五角色运行状态候选

- `e0f1dc156fef36c575912545995fe12813d6f41b` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48934517577) 15/15 PASS；[跨 UID 日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48934517577/job/150504488353) U2_REAL_PUBLISH_CROSS_UID_READ_RENDER_AND_STALE_DENIAL、U2_REAL_CONTROLLER_RECORDED_STATUS_CROSS_UID_RENDER 实际 PASS。
- 新增宿主专用 root Docker observer：固定 local daemon、project label、五角色完整容器 ID/image ID 与 root-owned pin、双观察一致及状态枚举、异常退出/未配置 health 区分；仅 ps/inspect 固定投影，不输出 Config/env/log/命令/ID/image；任一身份、缺失、竞态或输入异常整组 unknown。Docker daemon 权限本质高权限，不宣称 API 由只读 ACL 强制；业务 origin 绝不接触 socket。每60秒候选 timer；root-owned 独立目录原子发布与 Go 三 pin/180s 核验；中文核心服务区不将容器 running 或 Docker health 等同业务可用。
- 实际五角色 Compose fixture 检查 running/PG health/中继无 health、错误镜像 pin 拒绝、正常停止和真实 broker SIGKILL 异常退出。新增 Go/Python 契约回归。CI 待验；尚未实测此新 publisher 的 systemd 运行/跨 UID 文件链路，实际生产 pin 签发、升级后原子更新、只读挂载及宿主初始化仍 HOLD。无生产操作。

### U2 Docker 观测回归修复及 U3 只读挂载候选

- `231d3014b799bd41e5430ccc1541631a8189c65d` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48935480262) 14/15；[失败](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48935480262/job/150507653342) 固定 Docker inspect format 返回 exit 1，stderr 未保留，缺失 State.Health 的模板访问是待证实假设。改用可缺省 map index；subprocess 异常整组 unknown，fixture 输出固定 rc。只读短时观察等待健康稳定，不重试写操作。正常 stop 后按实际退出码显示 exited/failed，不以 stop 请求伪造正常退出。
- Hosted-only 增加真实异常中继状态的 root 发布证据，检查三 pin、固定 schema、0640 owner；未连接生产 Docker。新增独立第三层 Compose monitoring overlay：仅 origin 三固定目录 RO/rprivate/create_host_path:false 和三个精确监控身份环境变量；真实 Compose 渲染差异及恶意挂载/权限/身份负例。签名 V2 文件库存包含候选，但原 V2 runtime adoption 仍严格拒绝额外 mount/env，不能直接用于原控制器安装/升级。后续需独立版本化监控配置、重新审核部署 lineage，不能绕过冻结 gate。
- 新增 systemd tmpfiles 候选，使用隔离 root 验证三个 /run 目录 UID/GID/mode 与重复创建，不修改宿主真实 /run；实际重启、真实容器 bind mount 内读取和完整监控 UI 仍待验。新 CI 待验。

### U2 实时状态实测与 U3 三类挂载读取候选

- `b9857e246c501cc2b7940c96b59b233499f209f1` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48936458187) 14/15；[真实五角色](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48936458187/job/150510859878) U2_REAL_FIVE_PINNED_CONTAINER_STATES_AND_WRONG_IMAGE_DENIAL、U2_REAL_FIVE_STOPPED_CONTAINER_STATES、U2_REAL_CRASHED_BROKER_DISTINCT_FROM_RUNNING、U2_REAL_RUNTIME_ATOMIC_PUBLICATION 全部实际 PASS，原签名升级激活链路通过。[Compose](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48936458187/job/150510859954) U2_REAL_COMPOSE_MONITORING_OVERLAY_EXACT_READONLY_DIFF PASS；tmpfiles 指定绝对配置文件未找到，唯一失败。修复为 root-owned 隔离 root 内自动发现配置，验证目录权限、重复创建及不删除既有文件。
- 新增真实 Docker scratch 测试容器，使用与 origin 相同 UID/GID、固定三个生产目标路径、实际 RO/rprivate bind、只读根文件系统、network none/no capabilities/no Docker socket。使用同一 Go 生产路径读取函数与实际云模板，检查三类数据展示、ST_RDONLY、文件/目录写拒绝、错误 node/manifest 拒绝、过期隐藏；宿主资源实采，控制器和 runtime 样本为隔离合成记录，不把它们当作实际生产指标。完整五角色实际运行状态及 publisher 由上一轮独立 Compose job 验证。
- 新 CI 待验。未修改冻结 V2 manifest/adoption 或实际 origin；scratch fixture 不是业务 origin 镜像/端到端 HTTP 验收。正式部署需独立审查监控配置签名与身份接续、真实 origin bind、宿主重启与 timer 实测。没有实际主机变更。

### U3 真实挂载验收与独立签名监控清单候选

- `f633e3020cb42381bcdba776e1707c4b4b09d42b` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48937733947) 15/15 PASS；[Compose](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48937733947/job/150515023241) U2_REAL_COMPOSE_MONITORING_OVERLAY_EXACT_READONLY_DIFF、U2_ISOLATED_TMPFILES_DIRECTORY_PROVISIONING；[真实 Docker 读取](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48937733947/job/150515023566) U3_REAL_DOCKER_READONLY_THREE_MOUNTS_RENDER_AND_STALE_DENIAL PASS。宿主真实资源，controller/runtime 为合成记录的 scratch reader，非正式业务 origin。
- 新增独立 `chezhi.compose.monitored-manifest.v1` envelope，fresh_install_only；嵌套原 V2 manifest、node/host/release，签名原始 bytes + 独立预置 digest，另验证发行物 publisher 签名、文件库存及镜像引用，四种不同 pin（review/publisher/operator/custody）。以 envelope digest 作为监控环境和安装 permit 的 manifest_sha256，避免旧 V2 digest 授权扩展挂载和自引用摘要。不更改旧 V2 或升级契约。仅新配置审查及 install context 核验，不签发 permit、不执行安装。
- 新增 read-only fixed /run 目录检查、已审核 overlay render wrapper、完整五角色监控 inventory wrapper：精确三实际 RO/rprivate bind、四 requested bind 与三个 env pin，拒绝 Docker socket、额外组、隐藏 bind/auto-create；仅验证后投影到未修改 V2 inventory gate。原 V2 gate 仍拒绝新增挂载。真实 Ed25519 双签名与恶意字段/镜像/权限矩阵使用合成 bundle 与 Docker inspect fixture；新 CI 待验。
- 该 envelope 尚未接入实际 mutating controller、真实 monitored origin 首次安装、signed operation lineage、实际主机发布 pin、升级后 manifest pin 轮换与身份迁移。明确不允许旧部署直接套用 overlay 或跨版本升级；原正式生产门禁继续 HOLD。

### U3 独立清单冻结与实际 monitored install 候选

- `1701eaae8184d0b87149fa6ff7dfb518a2a90e10` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48938974378) 15/15 PASS；[270 项回归](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48938974378/job/150519069919) U3_SIGNED_MONITORED_MANIFEST_DISTINCT_BINDING、U3_MONITORED_INVENTORY_EXACT_EXTRA_MOUNTS_LEGACY_REJECTS PASS。
- 新增 monitored_install reviewed bridge：重新核对配置/发行物签名、独立 pin、live custody/host/image/fence callback、目录及实际 Compose 渲染，使用监控 envelope digest 绑定原 install journal，检查空/PG/PG+origin/full-five 精确前缀；复用 pending/no-replay 与签名 permit。原 V2 verifier 不放宽。纳入 V2 signed file inventory；没有通用生产 CLI 或默认信任。
- 保留旧五角色全生命周期，新增独立冷 clone monitored fixture，使用实际 CI 镜像和三类固定 RO 目录，独立合成签名与本地 tag→ID 绑定，创建 origin 后中断/显式 resume/重复提交无重放，真实 collectors 发布后 owner password+mTLS 请求 /?view=server 校验三类实际数据展示，并验证匿名拒绝。合成发行物 fixture helper、无正式 registry provenance、custody/fence 仍由 hosted callback 模拟。新 CI 待验。
- 正式 monitored start/stop、upgrade pin 轮换和 lineage、真实 systemd/重启/宿主签名与生产入口仍 HOLD；不得直接将旧部署改成 monitored 或使用旧签名操作。无实际服务器变更。

### U3 真实签名安装通过 / owner HTTP 回归修复

- `8a118403bd4e41c7a352910860ddef2fa5550264` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48941233739) 14/15；[原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48941233739/job/150526445628) U3_REAL_MONITORED_SIGNED_INSTALL_RESUME_NO_REPLAY PASS，旧 V2 全生命周期 PASS。唯一失败在 mTLS owner HTTP 最终聚合断言；当时没有逐项状态，不能声称全部失败根因已证实。
- 源码确认 monitored fixture 的 journal 为 runner UID 0700/0600，而 root publisher 的 ops_status.report 复用 txn.open_directory/private_regular 强制有效 UID 所有者一致，必然 HOLD。仅在 hosted disposable fixture 中持原排他锁检查已提交安装记录、固定两文件、原始摘要与 inode 类型/权限后，将现有 journal custody 交给 root:root；不复制/合成/重写事务记录，不改变生产 txn 权限检查。释放锁后验证 raw bytes 摘要与 owner。
- 三类真实 publisher 输出逐项核验，owner HTTP 按资源/事务/health/running/cloud UI 分别断言，仅固定错误码进入日志，不打印页面、cookie、密钥或完整数据。新 CI 待验。交接后的 fixture 不再以 runner UID 操作 journal；后续 monitored signed lifecycle 应采用从首次安装到启停统一 root custody 的独立 reviewed fixture，不使用来回 chown 作为生产方案。
- 仍 HOLD：正式监控签名启停/升级 pin 接续、真实宿主 systemd、生产授权入口；U1 中文文案及高级运维入口待收尾。无实际主机变更。

### U3 实际监控 HTTP 冻结 / 同清单签名启停候选

- `6aff980e6ca855764c1a8d4a1cfb30772d50331f` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48942199378) 15/15 PASS；[真实 Compose](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48942199378/job/150529583251) U3_REAL_MONITORED_SIGNED_INSTALL_RESUME_NO_REPLAY、U3_REAL_INSTALL_JOURNAL_ROOT_CUSTODY_UNCHANGED、U3_REAL_MONITORED_THREE_HOST_PUBLICATIONS_VERIFIED、U3_REAL_MONITORED_ORIGIN_OWNER_MTLS_HTTP_METRICS 全部 PASS。
- 新增 monitored_operation：仅同一已审核 profile start/stop；原始签名 install permit 历史核验（签发时间仅作为证据，不是当前授权），当前短时 permit、四独立 pin、每边界签名/文件/目录/live trust、精确五角色 inventory；严格追溯真实 install anchor，拒绝无安装历史的 synthetic stop 或 activation，沿用原 durable journal/pending/no replay。不能升级或替代实际主机外部 fence。
- Hosted fixture 在实际 HTTP 验收后，以 root 在已交接的原 journal 中执行签名 stop/start，沿用原 operator key、安装 permit、review/release、数据库和容器 ID；旧清单签名/错签/安装证据错签拒绝，5个精确操作和提交重放不执行，再用实际 publisher 检查启停状态。不是从安装开始统一 root 的生产流程，后续仍需正式宿主入口与独立凭证保管。新 CI 待验，未修改实际主机。

### U3 签名启停发行物保管修复与中断接续验收加强

- `fe336e1362a19b183586ddb87d0b8418cec58ff8` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48943159337) 14/15；[真实 Compose 日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48943159337/job/150532702928) 原 V2 全生命周期、实际监控安装、root journal custody、三类真实发布和 mTLS owner HTTP 再次 PASS。新增 root 启停 fixture 在首次 m.verify 被 release_file_permissions_or_size 拒绝，尚未执行启停；源码确认 release_trust.read_regular 要求 root 或当前 EUID 所有者，而原 bundle 归 runner。
- 仅修改 hosted fixture：先验 publisher 签名及完整发行物文件索引，逐文件严格校验来源、owner、regular/single-link、大小、前后 stat 和 SHA256，写入隔离 root-owned 0700 临时树 / 0400 文件，然后用未修改的完整 m.verify 再次验签。不会 chown 或修改已签名原 bundle，也不转移私钥；临时树自动清理。真实发布密钥、宿主 custody 和安装时统一 root 控制器仍 HOLD。
- 新增 stop_origin / start_database 已执行但丢失回执场景：检查实际 pending step，非 resume 拒绝且零新增副作用，显式 resume 只观察并接续，最终各 5 次精确 ID 操作且无重复，提交重放无副作用，真实 publisher 状态对应。新 CI 待验；未修改业务、原 V2 安全门禁、手机或实际云主机。

### U3 签名启停冻结与独立监控升级候选

- `60f0ce60c2c399da7491587bb984d1eabc8b4ab4` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48953311717) 15/15 PASS；[真实 Compose](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48953311717/job/150565399815) U3_ROOT_RELEASE_SIGNED_BYTES_CUSTODY、U3_REAL_MONITORED_SIGNED_STOP_SAME_IDS_NO_REPLAY_AND_PUBLICATION、U3_REAL_MONITORED_SIGNED_STOP_LOST_EFFECT_EXPLICIT_RESUME、U3_REAL_MONITORED_SIGNED_START_SAME_IDS_NO_REPLAY_AND_PUBLICATION、U3_REAL_MONITORED_SIGNED_START_LOST_EFFECT_EXPLICIT_RESUME 均实际 PASS。
- 新增独立 scope upgrade_target_only + previous_manifest_sha256，拒绝作为首次安装清单或旧清单的 resume。限定首次监控升级来自已签名 fresh install anchor，同 host/node/deployment/四类 pin，发行物递增且所有已签名宿主侧文件保持不变，沿用 V2 fixed roles/精确镜像替换/配对备份规则。强制 origin 镜像更新以同步不可变监控环境 pin，不支持仅网关升级。新配置的 created 状态只允许显式 upgrade observation，原 V2 gate 保持不变。
- 新增 reviewed upgrade bridge 接入既有 signed durable driver，重新验双清单/双发行物/历史 install permit、固定角色、实际 Compose render、live trust/fence callback、备份恢复证据；尚无真实 monitored upgrade fixture，生产执行继续 HOLD。只读 pin proposal 在 committed upgrade + running target inventory 后生成待审 controller/runtime pin，明确 activation_required=true/publication_authorized=false；不核准、不写 pin、不代替签名 activation proof，尚未接入升级后生命周期。新旧监控身份不互认，生产旧 pin 必须保持直至独立 activation 审查。
- 新增真实 Ed25519 合成 release/manifest 矩阵、目标 created/旧 pin 拒绝、pin proposal 负例，CI 待验。未修改实际主机或手机分支。

### U3 升级状态 fixture / CI 软件源 / 快照发布边界修复

- `197187d85cc5ac6580905882af210394236b71af` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48954800958) 核查时 12 success / 2 failure / 1 running。[升级测试](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48954800958/job/150570181689) adoption_container_state：合成 created 状态缺少 Docker sentinel StartedAt=0001-01-01T00:00:00Z。补齐真实结构并增加 previously-started 负例，不放宽 runtime_adoption。
- [M5/M6](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48954800958/job/150570181773) Ubuntu runner Microsoft apt 源 403 导致 exit 100；两处 runit fixture 使用既有 age fixture 同样的 Ubuntu 官方签名源限定参数，不改全局源、不忽略签名、不跳过回归，手机代码不变。
- 两种快照发布器修复 O_EXCL 冲突清理归属：仅在实际创建成功后记录 temp，拒绝覆盖且不删除既有临时文件；新增真实临时文件碰撞测试（模拟执行身份，不伪称跨 UID）。运行快照第二次 Docker inventory 检查同样验证字符串长度/数量，拒绝重复 ID。新 CI 待验。
- 签名激活、监控身份切换和真实 monitored upgrade 尚未完成，待本轮门禁通过，不允许生产执行。无实际主机修改。

### U3 独立监控升级激活候选

- `3f40322c14f9fdefdf25de9c0ca754c81aac455b` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48955411531) 复验 15/15 PASS，历史基准发卡失败重跑恢复；此前当前版本两轮容量门禁均 PASS。未降低性能门禁。
- 新增 monitored_activation：同一 reviewed profile pair、原始 install permit + 历史 upgrade permit、完整已提交 upgrade receipt、独立签名 completion proof、预置审查报告摘要、数据库及容器 ID、历史 install anchor 严格验证；拒绝合成 stop 起点。复用原 journal observation-only activation，保留 release floor 与 archived predecessor。历史 permit 只在已签签发时间核验，绝非当前执行授权。实际 host/DB/backup/fence 仍需独立 live callback；不执行 Docker 或写 pin。
- 新增 publisher pin read gate：同一 node、controller/runtime 精确新 manifest 与 ID/image 双读，混代/旧 ID 拒绝。尚未实现持久化安全 pin 切换，不把激活等同于监控切换完成。新测试为真实 Ed25519 + 实际 journal 文件、合成 receipts/inspect 和 mock pin readers，不是实际 monitored upgrade 或 production activation。CI 待验。
- 下一步：真实 monitored upgrade+paired restore fixture、root pin 安全交接/故障恢复、post-activation signed start/stop。原 V2 和手机代码保持；未修改实际主机。

### U3 监控身份持久化底层候选

- `69d06a9` [CI #678](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48959423162) 15/15 PASS。
- 在原 monitored_activation 模块内增加内部 root pin 原子替换底层：固定两个文件名、root:root 0400、可信目录描述符、拒绝缺失/意外 pin、独占临时文件、文件及目录 fsync、原子 rename、目标状态重读及不确定目录 fsync 后重放。不开放生产调用入口；不写 node，不自动恢复发布。
- 测试真实临时目录及文件替换、目录 fsync 注入失败、目标重放、权限异常、缺失及符号链接拒绝；非 root runner 仅模拟属主检查，不宣称跨 UID 或真实生产验证。新 CI 待验。
- 仍需签名激活及当前操作授权接线、外部 fence、发布器隔离/旧快照失效、真实升级与配对恢复、升级后签名启停。禁止生产执行，手机代码不变。

### U3 签名监控身份交接候选

- `58d6102` [CI #682](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48960767743) 15/15 PASS。
- 新增独立短时效 handoff permit，绑定主机、数据库、节点、激活事务及证据摘要和新旧 pin 集合摘要；历史安装/升级许可不作为当前写入权限。持有原 journal 锁，重验已提交激活、历史签名链、实时 inventory 和外部隔离/快照检查，按 runtime-first 持久化并允许目标重放；返回值不授予发布权限。
- 测试真实 Ed25519、实际 journal，模拟 pin 写入中断、过期/签名错误、隔离/快照门禁和反向状态拒绝。前轮已有单文件真实 fsync 故障注入测试；本轮不是实际 systemd 隔离或真实容器升级验证。
- 仍须实现可跨重启的真实发布隔离、旧快照清理与 root host adapter，复核外部 fence；真实升级及配对恢复、升级后签名启停尚未完成。无生产入口，禁止生产执行，手机代码不变。新 CI 待验。

### U3 持久化发布隔离与旧快照清理候选

- `c581ff9` [CI #685](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48962440761) 15/15 PASS。
- 新增固定四个 systemd 发布 service/timer 的持久化 mask 与 drain 只读验证：检查 /etc/systemd/system 持久 root mask、loaded/installed mask、inactive/dead、无 pending job、无 daemon reload，双读；不执行 mask/unmask 或启停命令。仍须独立 host fence 防止直接调用发布器。
- 新增旧 controller/runtime 快照内部清理底层：固定文件、目录/文件属主权限、旧节点/部署/manifest/schema 精确匹配、先校验两份再删除、每次效果前重新授权/隔离、目录 fsync 及缺失重放，host metrics 保持不变。未接入真实 host adapter，不能作为独立生产执行入口。
- 新增模拟 systemd 状态拒绝及真实临时文件删除、fsync 中断重放、符号链接拒绝测试（属主检查模拟）。真实 systemd mask/drain 及跨重启仍需实机 fixture。新 CI 待验。
- 下一步：完整授权 host adapter 建立/持有持久化隔离、签名清理/交接接线、受控恢复发布、真实升级/配对恢复、升级后签名启停；禁止生产执行，手机代码不变。

### U3 签名清理与身份交接接线候选

- `ed919b4` [CI #688](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48963949283) 15/15 PASS；compose-loopback-contract 日志 282 项回归通过，包含 7 项 monitored_activation 测试。
- 独立 cleanup-handoff 签名 schema 授权旧快照清理+pin 交接，旧 pin-only permit 不可扩权。持同一 journal 锁，清理前及每次效果重新验签、当前时效、实时 inventory、历史链、外部 fence/隔离；只有 old/old pin 状态允许清理，混代/已切换状态有快照时 HOLD。清理完成重新检查后再按 runtime-first 切换；不授权恢复发布。
- 固定 root host adapter 仅接受已经持久 mask/drain 的主机，固定 /etc/chezhi pin 目录、node、controller state 与真实快照路径，检查外部 fence 并持有目录描述符。未提供自动建立/撤销 mask、生产 CLI 或真实 host fence 实现。
- 新增真实签名和 journal + 模拟清理/写入的跨步骤中断重放、旧 schema 拒绝、过期、混代残留快照拒绝、固定路径/外部 fence 测试。真实文件和 fsync 底层已有前轮测试。新 CI 待验。
- 仍需真实隔离建立/受控恢复发布、独立 host fence、真实 monitored upgrade + paired restore、post-activation 签名启停。无实际主机变更，手机代码不变，禁止生产执行。

### U3 发布器共享互斥候选

- `726f4cd` [CI #691](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48967099007) 15/15 PASS。
- 两个实际 publisher 持同一预置 root:root 0400 空文件的共享 flock，覆盖采样及原子发布；handoff_host 持独占 flock 并保持原外部 Compose fence 与持久 mask/drain 门禁。锁文件固定 /etc/chezhi/cloud-publication.lock，缺失、权限错误、竞争或 inode 替换即 HOLD，不自动创建或清理。root 预置与安装验收仍需接线，不得在已运行主机直接替换签名 host 文件。
- Linux 真实内核 flock 回归：共享并行、排斥独占、独占拒绝共享、关闭后失效、inode 更换拒绝。非 root 测试模拟属主；CI 中原真实容器和跨 UID 发布 fixture 显式预置独立测试锁。新 CI 待验。
- 这是合作式发布锁，不阻止任意 root 或未接入锁的 Docker/Compose 调用；外部 host fence 仍必须独立验证。实际 mask 建立/恢复、锁预置生产契约、真实升级+配对恢复及升级后签名启停尚未完成；无生产执行，手机代码不变。

### U3 共享互斥回归修复

- `2be8cf0` [CI #698](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48970526468) 13/15，compose-loopback-contract 在测试结束后脱离模拟 root 身份，触发正确的 identity HOLD 而非测试期待的缺失文件错误；compose-service-images 的 monitored_install_fixture 遗漏新预置锁参数，真实签名安装后 owner page 发布失败。
- 修复测试：分别验证非 root 拒绝和 root 视角缺失文件拒绝；修复真实 monitored 安装 fixture 显式预置 root:root 0400 空锁并传给两种发布器。新增实际 root 持独占锁时两个真实 publisher 入口均须因竞争拒绝的测试，之后继续原真实容器和 mTLS 页面验收。生产权限检查、签名、性能门禁不变；不创建生产锁路径。
- 本轮优先修复 CI，不进入新的生产运维能力。新 CI 待验；生产锁预置及实际隔离/恢复仍待开发。手机及实际主机不变。

### U3 真实监控启停发布回归修复

- `aff75a9` [CI #701](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48971766218) 14/15，compose-loopback-contract 执行 285 项测试并通过（含 kernel flock 回归）；compose-service-images 已通过 U3_REAL_MONITORED_BOTH_PUBLISHERS_EXCLUSIVE_FENCE_DENIAL、三类真实快照及 owner mTLS 页面，但后续 monitored_operation_fixture 启停阶段两处调用遗漏 fixture 锁参数，尝试读取未预置的生产路径而正确拒绝。
- 签名启停 fixture 复用 monitored_install_fixture 已预置的同一 root:root 0400 锁文件，先确认独占可取得，再将同一锁路径传入两个发布器。不重新创建或更换 inode，不修改生产权限/签名契约；保留完整真实签名启停及丢失效果恢复门禁。
- 本轮仅修复测试接线。生产锁预置、实际隔离建立与恢复、真实 monitored upgrade+paired restore 仍待开发；新 CI 待验，手机与实际主机不变。

### U3-A 持久化隔离执行与锁预置候选

- `94c9b6b` [CI #703](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48973301448) 15/15 PASS；真实 monitored 安装、两发布器独占锁拒绝、三快照、mTLS 页面及签名 stop/start 丢失效果恢复均通过。
- 新增独立 isolate-cleanup-handoff 签名 schema；旧 cleanup/pin-only 许可不得扩大到 systemd 写入。保持 journal、publication exclusive flock 与外部 host fence，先持久化四个固定 unit 的 mask（timer 优先、拒绝覆盖已存在非 mask unit），目录 fsync，再固定 daemon-reload 和 stop，确认 drain 后才进入旧快照清理及 pin handoff。中断仅向前续接；不授权 unmask/恢复发布。
- 新增 root 预置空 0400 锁的内部 installer primitive：O_EXCL 或严格验证已有 inode，文件/目录 fsync，禁止覆盖/删除；尚未接入独立签名安装适配器，不可在运行主机自动修复。新增真实临时文件及 mask symlink 前缀回归（非 root 模拟属主）、签名 scope 和效果顺序测试（systemd 调用仍模拟/待真实验证）。
- 不自动覆盖直接安装在 /etc/systemd/system 的 unit；真实主机若采用该布局须另行评审安装迁移。恢复发布、独立 Docker/Compose 外部 fence、真实 monitored upgrade/paired restore/post-upgrade 启停未完成。新 CI 待验；无生产执行，手机代码不变。

### U3-A 初始锁签名预置与主机操作锁候选

- `777e6cb` [CI #706](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48976710041) 15/15 PASS。
- 初始锁预置专用短时签名（独立于 install permit），同时验证当前签名安装许可、签名 profile、固定根目录、空 journal、空容器/网络、预置数据库与外部 fence。只允许初始化 cloud-operation.lock 与 cloud-publication.lock，已有合法 inode 不更换，已有部署记录不自动修复。返回值不授权安装或发布。
- 新增固定 host install bridge 与 handoff_host 的合作式 operation flock，锁顺序 operation -> publication -> journal；预置锁缺失/外部 fence 失效即拒绝。无生产 CLI；旧低层接口仍为受审调用者，尚需把 operation/upgrade/activation 等真实 host 路径统一接入。不能替代独立 Docker/volume 写入隔离。
- 新增真实签名、真实空/已初始化 journal 和模拟预置效果、锁顺序/失效测试；本轮尚未实机验证生产预置、systemd 跨重启或 Docker 外部 fence。恢复发布与完整 monitored upgrade/paired restore 待完成。新 CI 待验；手机和实际主机不变。

### U3-A 固定主机操作入口统一互斥候选

- `99838f8` [CI #710](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48978271481) 15/15 PASS；Linux 289 项测试运行成功，含签名初始锁预置、主机安装锁顺序、隔离签名范围和真实文件前缀测试。
- 新增固定 operation_host / upgrade_host / activate_host，复用原签名/历史/事务门禁，统一 operation -> publication -> journal 顺序；安装入口同样使用统一 guard，在外部 inventory、render、action、switch、pair、健康等回调前后重验持锁和外部 fence。无新 CLI、无生产操作或自动恢复发布。
- 新增固定路径、锁顺序、外部 fence 丢失后拒绝后续回调的测试（适配器模拟）；实际 root 安装/启停/升级/激活路径仍需真实 fixture 集中验证。合作式锁不替代任意 Docker/volume 客户端的外部隔离，不跨进程退出持锁；持久 systemd mask/恢复发布和完整 monitored upgrade+paired restore 未完成。
- 新 CI 待验；手机、客户端、main、真实主机不变。

### U3-B 持久化发布禁止标记候选

- `a628165` [CI #713](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48982519060) 原 V2 offline_pg_output HOLD，原提交重跑 15/15 PASS；未降低 DB 门禁，初次探测失败原因未完全确定。
- 两个真实 publisher 在共享 publication flock 下检查固定 /etc/chezhi/cloud-publication.lock.blocked（fixture 随显式测试锁路径）；任何存在的 inode 含畸形文件/悬空 symlink 均拒绝发布，采样前及原子发布前后复查。
- 新增 root 持久空 0400 标记，签名 isolate-cleanup handoff scope 内先 fsync 标记，再建立 systemd mask/drain；固定 host handoff 必须同时确认规范标记及持久 mask。中断保留标记、授权重放只 fsync 不替换，无自动解除/恢复接口。
- 新增真实临时文件 fsync 中断、inode 重放、悬空 symlink 拒绝测试；原真实 monitored 安装 fixture 增加释放独占锁后两真实 publisher 仍拒绝的回归（仅 disposable marker cleanup）。
- 标记从已签名 handoff 建立开始保护，不涵盖此前 upgrade/activation 间隙；仍需升级前独立隔离授权、绑定恢复签名/已安装 unit 摘要、恢复前缀及实机跨重启。任意 root 或直接调用底层写入函数不在合作式边界。新 CI 待验，手机和实际主机不变。

### U3-B 升级前持久隔离候选

- `409099f` [CI #719](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48985221863) 15/15 PASS；291 项 Linux 回归运行成功，真实两 publisher 在释放独占锁后仍拒绝持久禁止标记 PASS。
- 固定 upgrade_host 新增独立短时 preupgrade-isolation 签名，绑定完整 upgrade context；普通 upgrade permit 不可代用。driver 可选成对隔离 hook：旧事务、历史、release floor、备份门禁、真实运行边界验证后，begin_upgrade 前在 journal 与双 host 锁下持久标记及 systemd mask/drain。每次效果重验初始 gate；续接只验证已有隔离，不静默补建。原 V2 不传 hook 时维持原流程。
- 升级期间授权检查须同时验证已有隔离；固定 activation_host 必须保持标记和 mask，普通同版本 stop/start 入口拒绝处于禁止状态。新增签名 scope/错误上下文/过期和 activation denial 回归；完整 driver hook 真实容器验收及故障注入仍需补足。
- 无恢复发布、无自动 unmask、无生产 CLI；标记本身为空的全局 deny，未提供跨事务可审计持久恢复收据。真实 systemd 安装布局、跨重启及独立外部 Docker/volume fence 尚未实证。新 CI 待验，手机和生产主机不变。

### U3-B 独立签名恢复发布候选

- `54fa6fc` [CI #724](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48987314671) 15/15 PASS。
- 新增 restore-publication 独立签名，绑定已激活 journal、签名证据、数据库/node、old/new pin digest 及四个 unit 的签名 release 摘要。固定 root host adapter 持 operation/publication/journal 锁；反复核验真实新 inventory、签名历史、备份清洁、精确两 pin、旧快照不存在。
- 固定 /usr/local/lib/systemd/system 作为候选 unit 安装布局，严格 root:root 0644 签名文件；只解除四个固定 /etc/systemd/system 的 /dev/null mask，不覆盖任何配置；marker 保持直到 reload 后 loaded fragment、无 drop-in、无 pending job、inactive/dead 等全部符合。最后独立授权 unlink marker + directory fsync，返回 publication_authorized=true、timers_started=false。
- 新增真实签名 scope、模拟 systemd 属性拒绝、真实临时文件 unmask 前缀及最后 marker 删除测试。无自动 enable/start timer；真正 systemd 安装布局与跨重启仍待验证。若 marker 删除可见但 fsync/返回失败，不自动重建或声称恢复成功，需人工核查；持久化恢复收据、定时器受控启动、完整真实 monitored upgrade/paired restore/post-activation lifecycle 仍未完成。
- 新 CI 待验；无生产 CLI 或实际服务器修改，手机与客户端不变。

### U3-B 持久化恢复收据候选

- `a432150` [CI #727](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48993213086) 15/15 PASS。
- 每个 activation_id 单独 root 私有 publication-restore 收据，绑定完整已验证恢复上下文及原始 Ed25519 许可/签名，先持久 prepared 再 unlink inhibitor，确认目录 fsync、已加载 unit、当前 live gate 后 committed。历史签名仅作证据，所有 replay 仍须有效独立恢复授权。
- inhibitor 可见缺失仅允许已有精确收据的 observation-only 续接，不重复 unmask/unlink；重新 fsync pin directory，验证新身份快照（或缺失），拒绝 committed + 新出现 marker。缺收据、错上下文、异常文件均 HOLD。新增真实临时收据文件及模拟 lost unlink 测试。
- 本轮未启动定时器，恢复路径仍要求 unit inactive/dead；若重启后 timer 已经 active，需单独受控观察/恢复路径。收据不是任意 Docker 权限隔离或实际服务运行证明，未完成真实 systemd/重启及完整 monitored upgrade 端到端。新 CI 待验，实际主机不变。

### 集中专项推进约定 / U3-B 定时器及升级后启停候选

- 每次“继续推进”以整项专项为交付目标，优先复核最新 HEAD/CI；集中完成可执行的开发、审计、测试和文档，依赖 CI/实机/授权的部分明确列为门禁。不重复已通过的阶段，不从 Phase 0 重来，不降低验收标准，不混合手机和云分支。
- `eaf1b47` CI #730 14/15：恢复收据测试中 wraps=os 将常量包装为 mock，预期 lost-unlink 未到达。修复测试为保留真实 os 常量，仅模拟 fstat group，并要求精确故障文本；原门禁不变。新 CI 待验。
- 新增独立 resume-timers 签名，绑定 committed restore receipt digest，激活/历史/运行 inventory/签名 unit 校验后，仅允许固定两 timer 的 enable/start；观察已完成前缀、不重复效果。主机 operation + journal 锁保留，避免独占 publication lock 阻塞立即触发的发布器。返回不宣称真实发布成功。
- 新增 activated_operation_host，要求签名原始安装/升级/激活链、committed restore receipt、精确新 pin、无禁止标记；复用现有五容器 signed stop/start driver。低层原 same-profile 路径仍拒绝新 profile 除非提供独立 activation gate。新增真实签名/模拟 timer lost-effect 与 post-activation gate denial 测试。
- 真实 systemd enable/start、实际 unit state 字段、真实 monitored 容器升级/配对恢复及升级后实际启停仍是端到端门禁；本轮未在生产主机执行，手机与客户端不变。

### U3-B/U3-C 真实 monitored 端到端 CI 候选

- 复用原 V2 实际 PG18 maintenance pair + 网络隔离 rehearsal 回调，保留原路径/标记；新增独立 monitored-upgrade 路径，不使用旧 V2 synthetic journal 代替真实 monitored 安装记录。
- hosted root continuation 使用已提交的 monitored install/start 历史、同一真实数据库 clone、实际 origin 新 image ID（metadata-only CI image）、独立 Ed25519 upgrade/isolation 签名、真实 quiesced pair capture/rehearsal、丢失 switch 后显式 resume、实际新 inventory/DB/mTLS 验证。
- 真实 root fixture pin 目录及固定文件名、实际持久 marker、旧快照清理、签名 activation/handoff/restore receipt、两 publisher 的新身份快照、真实新版本签名 stop/start 候选。只在 disposable path 操作；此 fixture 不安装/启停真实 systemd unit，restore_units 为明确 fixture stub，不能用作真实 systemd 验收或生产 readiness。
- 新 CI 待验；手机、客户端、main、实际云主机不变。仍需审计 actual CI log、真实 systemd/重启、外部写入隔离及独立真实发布产物/恢复证据。

### U3-C 真实 systemd 集中验收候选（单批次提交）

- `350b314` [CI #740](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48998590706) 15/15 PASS；实际日志确认 monitored PG18 配对备份与隔离恢复、丢失 switch 后不重放、签名激活/pin/receipt、真实新版启停与发布四项证据。此前 systemd 为明确 stub。
- 新增 hosted-only 真实 systemd 夹具：root 固定路径必须不存在，原 fixture 真实 journal/pin 目录 bind mount 至固定目录（同 inode），安装签名 bundle 中精确四 unit 及实际 publisher 代码；禁止覆盖已有路径、配置与 unit。仅 GitHub-hosted 一次性 VM，cleanup 不触及预存在文件。
- 在真实升级前持久 marker 后建立四 unit mask/drain；升级期间复查真实 manager state；签名激活/交接后改用固定 restore_publication_host 及 resume_publication_timers_host，取消原 restore_units stub。等待真正 timer 驱动两 publisher 出现新 activation/五容器状态，确认 ExecMainStatus/Result；再验证签名 timer 观察式 replay。后续真实启停仍保留。
- 真实服务可能在 journal lock 下先发布 busy；允许等待下一个定时周期，但不得把 busy 当成功。为增加的真实 systemd 与 timer 验证预算提高仅 compose-service-images 的 job timeout 15→25min、root fixture timeout 540→780s，不降低任何业务、安全或恢复验收条件。
- 本批次尚待 CI 真实执行；无真实服务器 reboot、外部 Docker writer fence、生产密钥或实际云部署声明。固定 unit 安装布局仍需本轮 CI 验证。手机部署、客户端、main 不变。
- 批量提交约定：基于已核验 HEAD 的 Git tree 生成完整变更 commit，仅一次非强制更新开发分支；保留 concurrency cancel-in-progress，减少重复 CI。

### CI #741 真实 systemd 初始化修复

- `74674be` CI #741 14/15；唯一失败 compose-service-images，实际 traceback 为 `hosted_systemd_unit_parent`。Ubuntu runner 缺 /usr/local/lib/systemd，尚未进入真实 systemd 升级流程；之前真实 monitored 安装、发布器及 mTLS 通过。
- 只在原 GitHub-hosted 隔离夹具内，经 root:root、非组/其他用户可写、无符号链接路径核验，逐级补建固定 /usr/local/lib/systemd 和 system。已存在目录只验证不修改，新增目录记录并逆序清理。不改变生产固定路径或签名、安全校验。
- 失败时保留受限 PASS 标记和有界 traceback，便于定位后续真实门禁；不跳过测试或降低 CI 标准。新批次 CI 待验。

### CI #742 定时器真实启动观测修正

- `3a4c9b4` CI #742 14/15；真实固定目录、signed unit install/load、mask/drain、PG18 pair/rehearsal、lost switch/no replay、signed restore/committed receipt 已出现 PASS。失败发生于启动 timer 后的 `monitored_timer_service_state`，原日志未保存具体 unit 属性，不能断定是瞬时状态还是实际 service failure。
- 对已签名 static oneshot，允许观察有限启动/正常退出过渡态（含尚在排队的 inactive），最多 35 秒等待 inactive/dead 且无 job；反复验证授权和签名配置，未完成不得继续下一个 timer 操作。failed、异常持久 active、kill 状态继续 HOLD，不把过渡态当作成功，不重放 enable/start。新增状态前缀、超时及明确失败回归。
- hosted fixture 在 cleanup 前打印四个固定 unit 的脱敏 manager 属性、Result/ExecMainStatus 与受限 Python 错误代码；不打印 journal 原文、环境、命令行或密钥。实际服务执行失败若仍出现，继续据诊断定位，不放宽配置、身份或发布验收。
- 新批次待 CI。真实 timer-driven publication 尚未通过，不能宣布第 14 项完成；生产服务器、手机、客户端及 main 未修改。

### CI #743 systemd GROUP 根因与提前实机门禁

- `54f898a` CI #743 14/15。已确认真实 controller publisher `Result=exit-code, ExecMainStatus=216, ActiveState=failed`；这不是正常 oneshot 过渡。systemd v255 `get_fixed_group` 调用 `get_group_creds(..., flags=0)`，数字 GID 仍须 NSS 组记录。现有 fixture 只 chown/setegid 数字 65532，未注册该组。216 确认凭据阶段失败；具体 NSS 缺失仍需本次实机验证。
- hosted-only fixture 预检名称及 GID 未占用后注册专用 65532 组，不更改既有组、UID、unit 或 capability；验证空成员及 GID，清理仅删除本次创建的组。生产 timer host 在每次授权 gate 校验 GID 可解析，缺失即 HOLD，不自动建组、不降低权限。
- 在实际升级前启动两个原样签名的 oneshot unit，验证退出成功、真实原子替换旧快照、旧 manifest/部署/node/五角色与 PG 健康；及时发现真实服务执行环境问题。升级后的独立 timer-driven 新快照门禁保留。
- 修正诊断 regex 转义及异常掩盖问题；独立保留脱敏 manager markers、凭据故障类及 traceback；新增组查询拒绝和脱敏正则回归。新 CI 待验；真实跨重启及生产外部写入隔离未验收。

### CI #744 一次性服务退出历史与真实触发证据修正

- `6ceef3e` CI #744 14/15：GID 65532 NSS 注册、固定目录、签名 unit 安装加载已 PASS。controller unit 已非 216/GROUP，诊断 Result=success、ExecMainCode=0、ExecMainStatus=0、inactive/dead；失败为新 preflight 的 hosted_systemd_real_service_result。systemd v255 service_may_gc/unit_may_gc 明确允许 inactive/dead oneshot 回收，ExecMain 历史并非持久证据；当前日志没有实际退出 timestamp，GC 是符合证据的解释而非单独确认。
- 前置服务验收继续要求实际阻塞 start job 成功、签名 unit 状态、两个旧快照的实际原子替换及 node/deployment/manifest/五角色/PG 健康验证。仅将 manager 已回收或未保留的历史退出记录与真实失败区分，不用默认 success 属性单独证明执行。
- 后置 timer 验收新增签名 restore 后两快照不存在门禁，记录启动前 monotonic microseconds；读取 systemd typed D-Bus LastTriggerUSecMonotonic（t uint64），要求两 timer 实际触发不早于本轮 resume，且新身份快照完整、真实容器健康、服务已结束并无保留的失败、固定快照权限校验。保留 85s 发布等待、35s 状态等待、真实 replay 检查。无需修改签名 unit 或生产门禁。
- 回归覆盖 GC 默认值、保留成功/失败退出码、无效属性、typed timer 数字及溢出拒绝。新 CI 待验，无生产重启或上线声明。

### U3 工程闭环验收与 U4 云端后台中文化候选

- `82d5fb1` [CI #745](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/49070543159) 15/15 PASS，真实日志已核对：NSS GID、固定目录、签名 unit 安装、升级前两 publisher、mask/drain、PG18 配对恢复、签名升级及 lost-switch、restore receipt、fresh timer trigger、两真实定时器新快照、timer replay、升级后签名 stop/start 全通过。第14项工程闭环 PASS；实际云服务器重启、非合作写入隔离、生产密钥/发布和部署仍为独立实机门禁。
- 第15项：检查独立云端模板、浏览器错误、授权拒绝提示、版本时间展示。云端浏览器固定错误文案中文化，未知授权原因使用通用安全提示；保留 HTTP 状态/Allow/鉴权/CSRF、原 API JSON 和手机端展示。清单展示使用已有本地时间格式，结果统计日期明确协调世界时；保留 QQ、Windows、哈希、账号、原始签名材料等必要技术或业务值。
- 新增 cloud build 真实 handler 测试与 Chromium 页面文案门禁；保持非生产测试环境标识、原始用户数据和全部既有安全门禁。当前批次待 CI；全局中文化仍需核查实际渲染及其它错误分支，不宣布第15项 PASS。

### 第15项冻结 / 第16项独立高级运维入口候选

- `4157863` [CI #746](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/49072961759) 15/15 PASS；Chromium 168 项页面矩阵检查及真实只读 Docker/过期数据拒绝通过。第15项工程验收 PASS，累计15/16；正式云服务器渲染留在实机部署。
- 固定 root:65532 0640 ops-entry.json 走既有只读 controller-status mount，绑定节点/部署/当前清单、30天有效期、cockpit/1panel 枚举、整数端口。只构造 HTTPS 127.0.0.1 链接，拒绝任意 URL、额外/重复字段及错误身份；默认关闭、仅云端 production admin/owner、非 Linux 无入口。
- 独立标签、无 opener/referrer、无 iframe/代理/共享会话，保持现有 GET/owner/CSRF/签名控制器权限边界。新增 Go、真实只读容器及 Chromium 四宽度测试；新 CI 待验。
- 实际面板不安装，SSH 转发、TLS、权限与安全组、容量及重启均为后续实机门禁；无额外预算或云主机变更。详见 ADVANCED-OPS-ZH.md。

### 第16项 CI #747 修复与 L4 交接准备

- `5f3cd1c` [CI #747](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/49076733606) 14/15；唯一失败 Chromium 最终矩阵计数 (172,168)。实际四宽度 U5 链接测试 1440/768/390/320 全部 PASS，真实容器集成通过；后续只读 Docker 入口读取未执行。修复云端专属四项预期数量并核验精确 case key 集合，手机端数量及原全部断言不变。
- 在现有 compose-loopback-contract 任务生成最小只读 L4 预检制品（3个脚本、文档、提交、提示和 SHA256SUMS），从独立目录实际 smoke，校验退出码及始终未授权状态。仅云端分支生成，非生产签名包、不安装或上传主机数据；保留15项CI结构。
- 补充 [CLOUD-HOST-HANDOFF-ZH.md](CLOUD-HOST-HANDOFF-ZH.md) 交接清单，区分15/16已验收工程项与真实签名发行物、实际 mutating CLI、V11迁移、主机/网络及生产门禁。PR #36 保持独立，当前开发分支不直接合入 main/手机。
- 本批次待完整 CI；尚未独立本机复跑或连接阿里云。无额外付费、安装或生产变更。
