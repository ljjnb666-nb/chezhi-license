# Windows 更新草稿与签名清单审核

在隔离环境中，以服务账号创建权限为 `0700` 的 `$HOME/.chezhi-client-updates`。Owner 登录后进入「客户端版本管理」，在相应渠道保存版本号、提交、更新日志和更新策略。提交需要当前管理员密码。

先在受信 Windows 环境验证 Setup 的 Authenticode 和发布者证书指纹。离线调用 `windows-feed-sign catalog.json dedicated-pkcs8.pem new-output-directory verified-Setup.exe`，工具会核对该文件的字节数和 SHA256。撤回清单的发布项为 null，调用时省略 Setup 参数。将公钥写入私有目录中的 `catalog-public-key.hex`，将签名工具输出的 `catalog-envelope.json` 带入服务账号的私有目录，命名为 `internal.envelope.json` 或 `stable.envelope.json`，文件权限为 `0600`。准备临时同目录文件并校验之后再重命名，可以一次替换清单和签名。

页面展示当前清单摘要。审核会重新读取签名材料，校验签名、渠道、有效期和页面显示的摘要，再比较草稿中的版本、构建提交、日志与策略。每次保存或审核增加一条不可覆写的修订记录，包含操作者、时间、审核过的清单摘要和签名审核记录。另一会话先保存时，页面提示刷新。草稿修改后的新修订需要重新审核。

灰度比例对应签名发布的 `rollout_percent`。留空即省略该字段，按全量处理。最低支持版本对应 `minimum_version`，仅全量发布可设置，且不能高于将发布的版本。先在内部渠道验证识别上述字段的版本，再扩大覆盖。旧客户端仍可识别省略这两个字段的清单。

## 配置审核密钥

为隔离环境生成新的 Ed25519 审核密钥。先设置 `umask 077`，再用 `openssl genpkey -algorithm ED25519 -out approval-key.pem` 将 PKCS#8 PEM 写入服务账号的私有目录。通过可信渠道将对应公钥 PEM 交给分发操作员。目录中的 `publication-audience.txt` 使用 `<Cloudflare 账户 ID>/<已批准的私有 R2 bucket>` 格式。这把审核密钥独立于发布签名、卡密签名及部署签名。

## 发布和撤回

将页面上的签名审核记录导出为本地 JSON。发布安装包时，从独立 Windows 工作站调用 `windows-feed-publish`，发布器会核对 Authenticode 和清单固定的发布者指纹。凭据仅在该进程使用的环境变量 `AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY` 和可选 `AWS_SESSION_TOKEN` 中提供。仅配置已批准的私有 bucket。发布器使用固定 Cloudflare R2 HTTPS 端点。Windows 发布工具在 `cmd/windows-feed-publish` 独立构建，使用 Go 1.24 或更高版本，并继续单独执行安全扫描。

```text
windows-feed-publish -account ACCOUNT -bucket BUCKET -channel internal -floor 20 -keys catalog-public-keys.hex -review-key approval-public.pem -approval review.json -envelope catalog-envelope.json -setup Verified-Setup.exe -previous PREVIOUS_CATALOG_SHA256
```

初次发布使用 `-initialize`，省略 `-previous`。已有发布时，使用上一笔成功发布记录的清单 SHA256。发现冲突时，先核对当前 R2 清单的签名、摘要和序号，再重新决定发布。发布器会先检查审核签名、审核目的地、两种签名材料的有效期、批准版本和此前清单；随后用 SHA256 校验并按摘要创建不可变安装包。只有包验证成功后才以当前 ETag 为条件提交清单。若清单写入冲突，新包可能留在对象存储中供后续复核。

撤回前用发布密钥离线签署序号更高且发布项为 null 的清单。在管理页审核该撤回清单并取得新的审核记录。发布命令使用 `-withdraw`，省略 `-setup` 并保留 `-previous`。撤回替换不可缓存的渠道清单，客户端再检查时会拒绝此前的待安装包。按内容寻址的安装包继续遵循不可变缓存策略。

## 分发运行时隔离验证

在 Node.js 24 下安装锁定的测试依赖并运行 `npm test --prefix updatefeed`。测试在本机 workerd 实例中使用一次性 Miniflare R2 桶，读取实际对象、按 Range 拼接并复核 SHA256、验证签名清单即时替换和撤回、渠道隔离以及只读入口。此测试无需任何 Cloudflare 凭据或手机连接。实际 R2 部署、更新域名路由、边缘缓存和中国大陆实网仍需各自验收。

### 实网只读包验证

使用经独立核对的内部频道清单摘要、公钥和序号下限，从待验收的网络运行一次。该命令在签名与摘要核验后读取包的开头，再发 Range 请求复原完整包并复核 SHA256。输出包摘要、字节数、续传偏移和耗时。不保存包、不运行安装器。记录实际采样网络和时间，隔离 HTTPS 结果单独记载。

```text
windows-feed-lifecycle watch -channel internal -keys catalog-public-keys.hex -floor 20 -digest APPROVED_CATALOG_SHA256 -probe-package
```

## 清单到期检查与离线续签

在独立监控主机上定时执行只读检查。公钥文件取自独立核验的发布信任配置。每次正式发布后更新监控下限，或同时固定预期清单 SHA256 以发现已签名但未经本次发布批准的清单。

```text
windows-feed-lifecycle watch -channel internal -keys catalog-public-keys.hex -floor 20 -warn-before 48h
```

默认通过固定 HTTPS 更新域名读取唯一渠道清单，拒绝重定向。隔离演练可用 `-envelope` 指向本地样本。检查输出包含序号、摘要、到期时间与撤回状态。退出码 0 表示有效且未达到告警窗口，2 表示即将到期，3 表示已过期，1 表示无法可信判断，例如网络失败、签名错误或序号低于下限。定时任务按退出码触发对应告警。告警恢复以重新验签通过并退出 0 为依据。公网定时任务需在获批的发布环境启用。

```text
windows-feed-lifecycle plan-renewal -channel internal -keys catalog-public-keys.hex -envelope deployed-envelope.json -digest DEPLOYED_CATALOG_SHA256 -lifetime 168h > renewal.json
```

续签计划可以读取已过期但能验签的已发布副本。它核对独立记录的清单摘要，只递增序号并延长有效期，保留原版本、安装包摘要、发布策略及撤回状态。先用独立发布私钥离线签名，再取得新审核记录，按原发布流程带原摘要条件提交。已撤回渠道仍保持撤回。计划命令不读取私钥、不发布。实际续签还需安装包和审核链按原门禁验收。

## 独立安装包镜像

隔离验收可以运行第二个只读 Worker，并使用独立的 R2 桶绑定 `RELEASES`。主 Worker 保持原配置。镜像 Worker 设置 `PACKAGE_MIRROR_HOST` 为与 Windows 更新器构建固定值一致的 HTTPS 主机名，只响应本主机的 `/packages/<sha256>.exe`。清单路径在镜像上返回 404，即使桶中存在对应对象。镜像绑定错误时保持入口关闭。

镜像桶需要预置与签名清单字符摘要相符的完整 Setup，并设置同名 `sha256` 对象元数据。使用独立的写入权限和条件创建保持对象不可变。跨设备上线前复核完整下载 SHA256 及 Range；清单、撤回和审核始终走原发布路径。真实镜像资源、域名和写入渠道另行获批后配置。

## 更新签名密钥轮换

先用旧钥签发携带新旧公钥的过渡客户端，保持客户端安装目录之外的序号状态。用独立途径核验新公钥后，管理后台的 `catalog-public-key.hex` 可放入两把十六进制公钥，每行一把。下一期清单使用新钥离线签名、递增序号、更换审批。发布器将 `-keys` 指到仅含新公钥的文件，首次切换时加 `-previous-keys` 指向旧公钥，并用 `-previous` 固定独立确认的旧清单摘要。旧钥只验证被固定摘要的历史对象。新清单与写入后的复核均使用当前公钥。

切换后更新监控的公钥与序号，后台可收窄到只信任新钥。下一版 Windows 更新器仅固定新钥。标准轮换演练核对双钥期间读取旧、新清单，单新钥更新器拒绝旧钥更高序号的清单，且继续拒绝已保存序号之前的清单。已安装且仍固定旧钥的客户端需要单独迁移。若旧钥已经泄露，暂停旧钥发布，对仍信任旧钥的客户端使用独立可信安装介质恢复信任；不要仅依赖旧钥签发的在线迁移。正式泄露恢复流程与密钥托管仍需单独演练。

## 密钥泄露后的隔离恢复

恢复权限由独立保管的 Ed25519 恢复钥承担。授权文件指定 `schema` 为 `chezhi.windows-update-recovery.v1`、目标 `channel`、递增的 `epoch`（首次恢复为 2 或更高）、新清单最低 `floor` 和有序 `catalog_keys`。恢复钥不得与清单或授权业务密钥共用。

```text
windows-feed-sign recovery grant.json dedicated-recovery-pkcs8.pem new-output-directory
```

在独立审核的 Windows 恢复构建中，将恢复公钥、输出的 `recovery.json` 原始字节和 `recovery.sig` 分别按十六进制固定到 `main.recoveryAuthority`、`main.recoveryGrant`、`main.recoverySignature`。渠道、最低序号和新清单公钥必须与授权文件完全一致。恢复安装介质需经独立可信渠道分发和核验，不能依赖已泄露钥认证的旧更新入口。

更新器验签后请求主站新清单。只有新钥签名、序号高于或等于新下限的清单被接纳，才原子存入新的恢复代次和检查点。旧检查点保留供审计。已恢复客户端拒绝较旧代次及同代次不同授权。后续构建继续携带当前授权，直到另一笔独立签发的恢复发生。此流程不能改变早于恢复机制发布的旧可执行文件，需要替换旧版本后才能生效。

隔离用例验证旧钥把本机序号推进到 uint64 上限后可恢复到新代次，且恢复后旧钥和新代次重放仍被拒绝。实际密钥托管、正式恢复安装介质、跨设备发送和泄露演练需要独立验收。

### 分发端切换恢复代次

记录并独立核对 R2 当前清单 SHA256，保存旧清单的审计副本。用新清单钥离线签发撤回清单，其序号至少达到恢复授权的 `floor`。使用后台完成全新的撤回审批。发布器在原参数基础上接收以下三个公开参数，并以 `-previous-keys` 验证已固定摘要的旧清单。

```text
-recovery-key recovery-public.hex -recovery-grant recovery.json -recovery-signature recovery.sig
```

第一次切换和每次提高代次仅允许发布撤回。新旧发布密钥集合须分离。发布器按原 ETag 条件替换并在同一对象写入恢复代次、恢复根指纹及授权摘要。之后在该代次发布新版本时继续携带相同公开授权，按新代次当前序号递增。丢回复重试同时核验对象签名和恢复元数据。旧版发布器退出发布工作流后方可执行恢复，且仍须独立更新客户端的可信安装介质及监控配置。

### 导入客户端更新结果

Windows 更新器的 `stats` 只从当前渠道的本机聚合文件读取数据。由测试参与者主动导出，再由维护人员收集。同一机器的同一 UTC 日期只收一份最终累计快照。

```text
CheZhi.Update.exe stats
windows-feed-lifecycle summarize-outcomes tester-a.json tester-b.json
```

按渠道和 UTC 日期分别合并。将合并结果以 0600 权限原子写入服务账号私有更新目录的 `internal.outcomes.json` 或 `stable.outcomes.json`。后台的更新结果只读表展示日期、操作、结果和次数。数据来自已导入样本，无法推算全量更新成功率或设备数。原始错误、账号、设备标识和精确时间不会进入快照。终止时尚未返回的操作、采集失败及未分享的设备都不会补记。未知、无效或未来日期的样本保持无数据。

### 查询发布审核历史

在私有更新目录写入已独立核验的 `approval-public.pem`，权限 0600。后台展示每个渠道最近 20 个修订，原始修订文件继续完整保留。过期审核签名可供历史核验，不能作为当前发布授权。

若发布器成功返回回执，由维护人员将原 JSON 以 0600 权限登记到 `<channel>-receipt-<20 位补零修订号>.json`。例如内部渠道修订 2 使用 `internal-receipt-00000000000000000002.json`。后台仅在签名审核的渠道、序号、摘要、修订及撤回标记均匹配时显示「已登记」。这是运营记录，实时分发状态由独立验签探测确认。审核材料和回执文件只通过私有运维流程导入。
## M12 首发候选的 Ed25519 自主签名流程

自主签名清单的模式为 `chezhi.windows-update.self-signed.v1`。现有商业 Authenticode 流程继续使用原清单格式和原目录。以下流程仅供隔离验收，实际发布须单独批准。

- 离线签名使用 `windows-feed-sign self-signed catalog.json catalog-key.pem output verified-Setup.exe setup-key.pem`。工具先核验 Setup 长度和 SHA-256，然后用独立 Setup 密钥签发包声明，再用清单密钥签发完整清单。撤回只传清单、清单密钥和输出目录。
- 审批端部署参数为 `CHEZHI_WINDOWS_UPDATE_SCOPE=chezhi.windows-update.self-signed.v1`。后台读取私有 `~/.chezhi-client-updates-self-signed` 中的清单、审批配置及独立的 `catalog-public-key.hex` 和 `setup-public-key.hex`。审批记录绑定完整清单摘要。Owner、重新身份验证、CSRF 与撤回流程沿用原有校验。
- 发布工具的自主模式由本机明确选择 `-self-signed -setup-keys <可信公开密钥文件>`。自主清单对象使用 `self-signed/catalogs/`，发布与撤回使用独立序号和有条件写入。更新文件仍按 SHA-256 寻址。
- 恢复使用独立恢复密钥和 `windows-feed-sign recovery-self-signed`。恢复声明同时固定新的清单和 Setup 密钥组。普通重签和撤回保持原有序号约束。

本阶段保留零费用限制，实际 R2、公网路由、正式发布、售后交付和 Windows 目标设备策略验收另行记录。


## M14 首次配置与版本登记（2026-12-04）

首次配置只开放版本资料登记，不自动启用公网更新，也不要求先取得正式签名。候选版本先核实源提交、安装包摘要及构建清单，再由 owner 手动登记至内部测试渠道。

1. 先确认实际授权服务及管理网关账户、HOME、CHEZHI_WINDOWS_UPDATE_SCOPE 和私有目录。默认目录为 `$HOME/.chezhi-client-updates`；自主签名隔离模式使用 `$HOME/.chezhi-client-updates-self-signed`。未知模式、符号链接、不安全权限或损坏记录均 HOLD。
2. 经授权后以实际服务账号创建尚不存在的对应目录，权限 0700；已有目录先只读检查，不递归 chmod/chown 或删除。目录不能被静态文件服务公开；不要生成或导入测试私钥到生产目录。创建空目录不需要修改授权数据库。
3. Owner 重新进入客户端版本管理。内部测试渠道应显示首个草稿表单。填写实际版本、40 位构建 SHA、更新日志、策略和当前管理员密码。保存不发布更新。未签名候选不进入正式用户渠道。
4. 正式签名材料、审批目标、独立分发域名及授权到位后，才按本手册导入清单与审批。发布前核验 DNS、TLS、完整下载、Range、撤回、回滚及实际客户端更新。
5. 草稿、签名清单、审批、回执及实网探测分别记录。无统计数据不等于零用户或更新失败。没有实际证据不得标记发布 PASS。

实际生产目录、签名材料、域名及分发权限尚需现场核验；本节不授权操作生产环境。
