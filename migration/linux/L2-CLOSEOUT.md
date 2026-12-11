# L2 工程阶段收官审查 — 2026-12-11

## 冻结对象及结论

- 仓库：ljjnb666-nb/chezhi-license；PR #36（Draft），codex/linux-v12-l2-deployment → deploy/cloud-docker。
- 被审查源提交：`6cce4b74b141be06600be7dca6f3f159a0e13fd7`，tree `3ed16d708a612157d0257110ed0896146cf4f6f3`。
- 结论：**CONDITIONAL_PASS（仅工程候选）**；生产部署及正式一键变更 CLI **HOLD**。现有 L2 门禁没有被自动豁免。建议维护者明确批准工程候选冻结及 L3/L4 实机事项移交，再决定是否合并。未获批准不自动合并、不改变生产入口。
- 方法：核对精确提交的工作流结论、核心任务列表、真实 Compose 原始日志、原生候选日志、PR 变更文件清单及三个非工作流的公共源码/测试补丁；抽查命令行、发布信任、升级和证据门禁源码。不是独立本地全量复跑、完整源码形式化审计或实际主机渗透测试。

## 精确提交 CI 证据

| 工作流 | 运行 | 结果 |
|---|---|---|
| 核心 CI | [#625](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48723121401) | 15/15 |
| Linux V12 native | [#115](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48723121496) | PASS |
| M10 deployment | [#150](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48723121534) | PASS |
| M10-B catalog | [#258](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48723121448) | PASS |
| M9 operations | [#222](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48723121375) | PASS |

[真实 Compose 任务日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48723121401/job/149774103449)：
- fresh cluster/database 冷进程恢复、签名身份绑定、错误签名种子拒绝：实际 PASS。
- signed cloud install real container、cold reconciliation：实际 PASS。
- fixed host TLS negative routes、admin TLS default deny：实际 PASS；不证明授权用户可访问管理后台。
- signed cloud adapter stop/start/offline reconciliation、single controller archive、same PG18 identity：实际 PASS。
- M14 daily dispatch/pending reconcile、local pair integrity、fresh quiesced pair、networkless native restore/inventory、source preserved：实际 PASS；独立恢复环境仍是同一 CI runner 上的隔离容器，不能视为异地保管。
- offline application switch、observe without replay、same postgres and gateway health、full journal cold resume、canonical controller rotation、signed driver real lifecycle：实际 PASS。候选镜像仅元数据变更；使用 hosted scope adapter，不代表真实业务版本发布已完成。
- empty-volume rejection：实际 PASS。

[原生候选任务日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48723121496/job/149774102662)：206 项测试，候选归档摘要校验日志及 unsigned artifact（16491875157）存在。原生归档不是生产 Docker 签名发布包。核心安全扫描任务成功；Go 1.26.12 是当前 CI 锁定版本，不代表今后永远无漏洞。

## 分支隔离审查

冻结 PR 变更列表共 99 个文件，其中 87 个位于 migration/linux/；其余 12 个为 8 个 workflow、根 Dockerfile、规模测试和两个 admin-gateway 公共代码/测试文件。规模测试改动将 30s timeout 限定于种子事务并断言应用测量仍为 8s。admin_gateway.go 增加独立管理 host、Access 配置文件及证书验证；旧 phone 默认 host 与旧参数入口保留，新增 cloud_config_test.go。没有修改手机部署分支、客户端或生产手机。共享源码的云端修改不等于两个前端可共用，也不授权将 PR 整支合入 deploy/mobile-termux/main。合并仅能面向 deploy/cloud-docker，确认准确 base/HEAD 后复验。

## 仍未完成的工程及生产门禁（不可宣传为 PASS）

| 门禁 | 当前证据及缺口 | 建议承接 |
|---|---|---|
| 实际签名 Docker 发布 | release_trust 校验实现；没有真实独立生产发布私钥、镜像来源与完整签名包证据。原生 artifact 未签名。 | L3 隔离发布候选；L4 真实目标 |
| 真实变更 CLI | chezhi_cloud.py status/preflight/plan 可用候选，install/start/stop/upgrade/activate/resume 均主动 HOLD；固定 dispatch API 不是完整一键部署程序。plan upgrade/activate 只是步骤说明，不能作为跨版本 eligibility；实际 activate 需独立接管门禁。 | L3/L4 受审主机集成；不可用常量 True 解除 |
| 新版接管与后续运维 | 真签名及历史回归测试通过；实际 production-shaped activation、后续启停和每日备份尚未在真实签名发布的运行栈完成。 | L3 隔离链路复验 |
| 初始化及迁移 | 真实 fresh fixture PG18，V11 真实备份、签名/lease 兼容和 V12 迁移未证明。 | L3 |
| 独立备份保管与外部写入隔离 | 本地摘要、同 runner network-none restore 和签名审核机制；无实际异地密文/密钥保管、源端持续隔离与真实恢复签字。 | L3/L4/L5 |
| 管理正向通路 | HTTPS 拒绝测试已通过；真实 Access/JWKS 或另经批准的私有身份、授权管理登录与完整操作未验收。 | L4 私有访问前置 |
| 资源、重启、依赖与主机约束 | 容器资源上限和 CI 生命周期有证据；实际 2 vCPU/2 GiB/40 GiB、启动/备份/升级峰值、重启恢复、实际防火墙仍未验收。 | L4 |
| 可升级发布契约 | 当前 release_trust.FILES 为固定精确清单；真实跨版本发布如改变控制器清单，需专门兼容审查，不能把旧签名清单按新格式伪造或放宽。 | L3 发布演练 |
| 公网生产切换 | 未备案/公网入口及真实切换均未批准；未接触生产数据。 | L5 |

## 建议下一步（待维护者确认工程候选冻结）

1. 保持 PR Draft，保留原 L2 验收门禁。文档提交后重新核查精确 HEAD CI；若需阶段合并，仅在维护者明确接受 CONDITIONAL_PASS 和上述移交后合并至云端维护分支。
2. L3 先使用合成 V11 数据构建可丢弃的隔离恢复链：原身份与签名公钥/历史、回收命名空间、授权/续租、已过期/吊销卡、订单及审计；配对备份和独立恢复；迁移后比对 schema、身份及数据完整性；真实客户端兼容。不能把合成演练当真实生产备份验证。
3. 经独立授权取得真实 V11 加密备份后，单独重复 L3；不可获取真实备份或密钥时明确 HOLD，不生成伪证据、不上传真实卡密、数据库或私钥至 GitHub。隔离栈不得接收生产流量/写入。
4. L4 在实际阿里云 Ubuntu 做只读环境核对，然后另行批准隔离部署、私网管理、资源和故障测试。真实主机接入及命令行变更放行必须有实证，不新增付费资源或擅自配置公网。
5. L5 独立审批生产切换，冻结原写入、最终配对备份、验证恢复、保持原签名信任和唯一写入源。禁止旧备份覆盖已产生的新版本数据。

本记录冻结的是源码与 CI 证据，不是生产上线授权；后续任何代码变更需重新核验其 CI。
