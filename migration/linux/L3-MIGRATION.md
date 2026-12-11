# L3 隔离迁移 — 首轮工程验收

基线：L2 冻结提交 5de96faa97163cf7b26faf509c2a18fe01de0c52，CI #626 等 5 个工作流 PASS，PR #36 仍 Draft。L3 使用独立开发分支 codex/linux-v12-l3-migration，暂不合并任何维护分支。

## 已确认的关键阻塞（源码证据）
现有 deployment.go 的 offlineSecurity(ctx,name,"") 对新恢复数据库调用 refreshSigningScope；后者在 signing_policy.go 生成全新 deployment scope，并写入 action=recovery 的 signing history。即使公钥/私钥不变，也不能认为原客户端信任仍匹配。不得为了迁移而删除灾难恢复时的安全重置、手工修改 scope 或复用生产密钥到 CI。

## 第一项真实数据库验收候选
TestPostgresCloudL3V11RestoreScopeBoundary 复用已审查的真实 PostgreSQL fixture 与原生 pg_dump/pg_restore：只使用两个独立随机命名的测试数据库、临时签名密钥及合成卡密。在 V11 建立历史未绑定/绑定/吊销及安全绑定记录，源端参考客户端实际激活；备份后恢复到新的 DB，比较完整卡密记录、订单、绑定、套餐、owner 行，核验现有安全恢复、签名历史及 V12 真实迁移注册。不得伪造历史卡密的明文恢复记录。随后在隔离 TLS 服务中使用同一签名公钥、目标 TLS 证书，分别测试旧 scope 和恢复后的 scope；旧 scope 拒绝是当前安全行为，不是无缝迁移通过。核验原始源库业务行和签名 scope 未变。

目前是新测试代码，尚无运行证据。测试数据库在同一个隔离 CI PG18 服务内，并非真实手机备份、独立物理主机或异地恢复；使用当前候选构建出的 V11 schema，并非已核实的 V11 手机二进制。原生 PG18 CI 工作流运行该测试的 TestPostgres 前缀；独立 L3 分支加入 core CI push 触发，不改手机或 main。

## 后续门禁
- 设计经独立授权的单写入源迁移协议，明确区分灾难恢复的 scope 轮换与计划迁移的兼容性；首先评估旧客户端是否能通过现有可信更新机制承接新 scope，不擅自放宽既有验证。
- 验证迁移前已有离线授权、续租、签名拒绝、过期与吊销、发卡历史、订单和审计、实际 Windows 版本；新版本接管及配对备份恢复单独验收。
- 获批后才在离线环境处理真实加密 V11 备份和原签名材料；无明文卡密/私钥/真实库上传 GitHub，无生产变更。实际服务器部署 L4 和切换 L5 仍 HOLD。

