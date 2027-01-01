# 云端版本状态候选

适用于签名审核的 monitored profile。缺省省略 `release_storage`，保留现有部署和旧 HOME 私有目录行为。云镜像仍为只读根文件系统。仅在单独授权的候选中选择 `"release_storage":"readonly"` 或 `"release_storage":"drafts"`。签名 profile、发布清单及操作 permit 仍分别验证，profile 绑定既有 deployment、host、release。

## 固定路径

| 用途 | 服务主机目录 | Origin 内路径 | 模式 |
| --- | --- | --- | --- |
| 自主签名输入及发布结果导入 | /var/lib/chezhi-cloud/releases/inputs | /release-inputs | 两种模式均只读 |
| 草稿与审核修订 | /var/lib/chezhi-cloud/releases/drafts | /release-drafts | drafts 模式读写 |

父目录由 root:root 保管，禁止组和其他用户写入；末级目录预配为 65532:65532、0700，文件须为私有常规文件。控制器不创建目录。Origin 根文件系统和原有输入挂载不变。新挂载为 rprivate，Compose 不允许自动创建宿主机路径。不得将目录互换或复用成数据库卷、其他实例的版本目录或容器引擎路径。

输入放既有 self-signed 模式的两个独立公钥、stable/internal 的 envelope（或旧分离文件）、可选 publication-audience.txt、审批钥及对应公钥、已核验导入的分发回执与结果文件。公钥及输入供给按既有独立信任程序保管。审批只有草稿写能力、有效清单及独立匹配的审批配置齐全后才提供。只读模式适用于查看签名清单，草稿/审核不可提交。未配置、来源不可用、空目录、已有文件但验签失败分别保留相应状态；缺失或损坏的 envelope 按既有优先顺序处理。公网来源继续待接入。

现有 Windows 发布工作站依旧独立执行签名、审批校验、安装包供给、上传、回执和发布检查。把经验证的回执从工作站导入只读输入，草稿/审核修订保存在可写目录。两目录不共享写权。切勿把发布、目录或数据库凭据随日志、清单导出或打进镜像。

## 控制器接线

创建或升级评审时将 profile 的 `release_storage` 设为目标能力，从 `ReviewedProfile.overlays()` 取得须从已验签 bundle 加载的有序 Compose overlays，用 `ReviewedProfile.environment()` 的值绑定 profile。现有调用者仍须沿 `monitored_install.execute` 或 `monitored_upgrade.execute`（及其现有独立授权包装）提供固定的 Compose runner、外部写入栅栏、签名与实际宿主校验。有该字段而 bundle 缺对应已签名 overlay、缺预配目录、渲染与实际容器挂载有偏差时 HOLD。旧 profile 和旧清单仍可验证，旧控制器原样使用原 profile；它们不会获得新的挂载。正式实例未启用此候选。

## 停机备份、恢复和回退

1. 经批准暂停 Owner 草稿/审核写入及输入供给，使用既有控制器停机和外部栅栏，确认 Origin 已停止。冻结当前 profile、受信输入身份及每渠道最高独立确认的发布序号、摘要、审批和分发回执。同步记录草稿最新修订与历史完整清单。
2. 独立归档 drafts 下全部已提交修订和输入的清单、公钥、已导入回执/结果。审批私钥按原有独立凭据规则备份，版本数据归档不得包含它。用私有归档、独立摘要、受保护独立保管，并将输入与草稿快照的关联写入恢复记录。PostgreSQL 成对备份不能恢复这两个目录。
3. 在隔离实例把归档恢复到新私有目录，保留 UID/GID 与文件模式，校验摘要、历史修订和对应回执。确认缺损或有同名不同内容时 HOLD，由授权人厘清完整历史；不得把缺失最新修订当作空目录重新发新修订。审批证书过期或信任材料改变时，按既有流程重新核验。
4. 用原 profile 或独立授权的新 profile 重建容器，并复核实际挂载、版本分组、草稿修订、审批历史、分发状态和角色门禁。回退镜像或关闭能力时保持档案，保留最新独立核验的发布 checkpoint、序号和草稿历史。恢复旧展示快照不降低发布序号或客户端 checkpoint，后续发布仍使用既有发布器和单调门禁。不得回滚覆盖较新的独立回执和修订。若退到旧镜像，先切换到不包含新挂载的已批准 profile，保留状态目录供恢复。
