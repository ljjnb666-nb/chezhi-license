# Windows 更新草稿与签名清单审核

在隔离环境中，以服务账号创建权限为 `0700` 的 `$HOME/.chezhi-client-updates`。Owner 登录后进入「客户端版本管理」，在相应渠道保存版本号、提交、更新日志和更新策略。提交需要当前管理员密码。

先在受信 Windows 环境验证 Setup 的 Authenticode 和发布者证书指纹。离线调用 `windows-feed-sign catalog.json dedicated-pkcs8.pem new-output-directory verified-Setup.exe`，工具会核对该文件的字节数和 SHA256。撤回清单的发布项为 null，调用时省略 Setup 参数。将公钥写入私有目录中的 `catalog-public-key.hex`，将签名工具输出的 `catalog-envelope.json` 带入服务账号的私有目录，命名为 `internal.envelope.json` 或 `stable.envelope.json`，文件权限为 `0600`。准备临时同目录文件并校验之后再重命名，可以一次替换清单和签名。

页面展示当前清单摘要。审核会重新读取签名材料，校验签名、渠道、有效期和页面显示的摘要，再比较草稿中的版本、构建提交、日志与策略。每次保存或审核增加一条不可覆写的修订记录，包含操作者、时间和已审核摘要。另一会话先保存时，页面提示刷新。草稿修改后的新修订需要重新审核。

审核签名清单只记录已核对的材料。后续分发还需要实际产物验证、发布审批和分发端写入。查看记录时通过修订文件及清单摘要核对证据。
