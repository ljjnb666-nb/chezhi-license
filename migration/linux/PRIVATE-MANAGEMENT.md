# Cloud Docker private management — approved direction, implementation HOLD

Scope: cloud-only L2 extension; retain the original phone Access gateway and all existing Windows protocol/signing contracts. No DNS changes, live installation, package purchases, public ingress, production data migration or phone changes authorized by this document.

## Architecture
- Default private-only installation: no public HTTP(S) listener or Docker published application/database ports. Existing shared loopback namespace remains internal; do not bind origin, database or diagnostics to a Tailnet interface.
- Preferred management transport: Tailscale private tailnet with explicit owner/device grants; SSH local forwarding as a fallback. No Funnel, public reverse proxy or public relay endpoint for the application. Existing SSH administration remains separately controlled. Verify provider availability, terms and local regulatory requirements before using the transport.
- Design a cloud-only management ingress adapter, narrowly reaching only the dedicated admin gateway through a reviewed private connector. Do not expose the origin or share the authorization gateway's route surface. An internal-only Compose bridge is not automatically reachable from the host; prove connector routing without publishing the origin or broadening the database listener.
- Existing admin gateway requires an independently verified Cloudflare Access JWT. Tailscale transport does not supply that JWT. Keep existing verification unchanged until a separately reviewed cloud-only identity mode exists. Proposed mode: independently provisioned client certificates (mTLS), explicit administrator certificate identity allowlist, expiry/revocation/rotation, exact hostname and TLS validation, existing route allowlist, application login/session/CSRF protections, rate limits and header sanitization. Verify actual origin authentication and cookie contracts before implementation. No permissive fallback, synthetic Access header or trust based on source IP alone. Assess desktop/mobile certificate usability before choosing final identity mechanism.
- Private DNS/name and certificate trust are explicit inputs, not public DNS prerequisites. Never disable verification or require browser certificate-warning bypass. No real credentials in repository, Compose environment or logs.
- Public license API, package display and update delivery remain separate, disabled by default pending provider/compliance review and explicit approval. Private access is not a claim of legal exemption; confirm applicable requirements with Aliyun.

## Implementation and evidence gates
1. Document chosen private connector and identity mode; threat model untrusted peer, compromised device, header spoofing and direct-origin bypass. Preserve existing Termux path and defaults.
2. Extend cloud manifest, preflight and installation transaction contracts with explicit private-only mode and independently trusted inputs. Missing/ambiguous configuration fails closed. No implicit Tailscale installation, enrollment or service activation. Preserve digest pinning, controller lock and recovery gates.
3. Disposable tests: authorized peer plus valid identity and application login; wrong peer, missing/expired/revoked identity, wrong host, malformed headers, forbidden routes, direct origin/PG/diagnostics access and attempted public exposure all denied. Test application sessions, CSRF, logout, card issuance/revocation using synthetic data, log redaction, rotation and rollback. Verify no public listener on IPv4/IPv6 and no Docker publication; inspect actual host firewall/security-group state separately.
4. Reboot, connector failure, dependency loss and interrupted installation must fail closed, preserve data and recover through the existing controller. Verify resource use on 2 vCPU / 2 GiB target, with private connector included.
5. L3 remains disposable V11-to-V12 recovery/migration rehearsal. L4 may perform separately authorized isolated private deployment on Aliyun before public domain readiness; use synthetic/isolated data, never a divergent writable copy of production. L5 public cutover remains independently approved and compliance-gated. Keep phone V11 primary until cutover.

Status: design only. No private ingress implementation or acceptance evidence yet. Do not merge or deploy on the strength of this document.

## Optional Cockpit host console (approved direction)

Cockpit is a separate host-level operations module, not an application container or replacement for the deployment controller. On Ubuntu 24.04 use reviewed distribution packages and systemd socket activation (https://cockpit-project.org/guide/latest/listen.html). Default disabled; explicitly opt in during isolated L4 host deployment. Do not install packages, enable sockets or change firewall rules implicitly. No additional paid services.

Initial access contract: configure /etc/systemd/system/cockpit.socket.d/listen.conf with [Socket], an empty ListenStream= to clear inherited listeners, then ListenStream=127.0.0.1:9090. Stage the override and prevent package auto-start/public binding before installation; verify effective configuration, actual IPv4/IPv6 listeners, host firewall and cloud security group before access. Do not open inbound 9090. Use SSH local forwarding, preferably over the approved private tailnet where available, with independently verified SSH host keys and trusted HTTPS certificate/name. Direct Tailnet-only browser access is a separate optional adapter requiring explicit peer grants, authentication, TLS and negative exposure tests; no Funnel or public reverse proxy. Do not disable TLS verification.

Use a dedicated non-root observation account without sudo, wheel, docker group, privileged polkit authorization or access to signing keys/database secrets. Verify actual effective permissions; restricted logs may be unavailable and should be exposed only through the existing redacted status interface if necessary. Cockpit is not intrinsically read-only: terminal, services and other modules inherit account permissions. Do not grant privileged elevation from the console. Host maintenance remains a separate explicitly authorized SSH operator action. Business install/start/stop/upgrade/backup/restore must use the canonical deployment controller, not arbitrary Cockpit actions or Docker socket access. Avoid extra Cockpit modules and additional container dashboards until measured resource evidence supports them.

Acceptance: verify login and resource/allowed log views, denial of privileged terminal/service/container actions and secret reads, no public socket on either IP family, valid TLS, unauthorized peer/login denial, reboot and socket activation, clean opt-out without business disruption, and peak memory/CPU on the 2 GiB target alongside actual business workloads. No claim of measured capacity or production readiness until evidence exists. Cockpit failure must not block the core deployment or authorization service.

Status: approved design only; not installed or tested on the server.

## L4.2 云端固定 stdio TLS 传输候选

首个无公网传输候选选择经批准的主机 SSH 运维会话及固定容器内 stdio 中继，不增加宿主机 HTTP(S) 监听、不发布 Docker 端口、不安装额外面板，不更改手机侧网关。云端 admin 镜像新增 /app/chezhi-admin-relay（非 root 执行、无参数、只连接 127.0.0.1:18447、单连接最长 60s、字节透传）；不接收任意目的地址，不解析 HTTP，不读取证书私钥、不生成或注入 Access JWT，不终止 TLS。当前仅供 hosted fixture 演练，未开放远程命令或浏览器入口。Docker exec 本身属于高权限主机操作，禁止把 Docker socket、docker group 或任意 exec 权限授予后台账号；实际 SSH 限制命令及客户端浏览器适配需独立审核，不可直接照搬 fixture。

真实 Docker 验证扩展 host_probe_fixture：通过非特权 UID 65535 的固定中继实际进行证书验证和 TLS 请求；核对参数拒绝、不可读 admin 密钥/Access 配置、匿名/伪造 JWT 拒绝、错误 Host/禁止路由拒绝、错误 TLS 名拒绝及容器状态不变。当前新增 CI 待核验。现有 Access 验证原样保留，内部网络没有已批准的 JWKS 出口；因此仅证明传输和负向认证边界，不证明合法管理员登录。下一阶段选择并独立评审云端私有身份方案及正向登录、真实浏览器、CSRF 与应用会话。正式签名发行物、真实主机接入和变更 CLI 仍 HOLD。

## L4.2 固定中继冻结证据与云端 mTLS 候选

- `688e3596d92636ff7577d2576892067d72b0e764` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48758707785) 15/15，[真实 Docker 原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48758707785/job/149892737800) 明确 L4_FIXED_STDIO_TLS_RELAY_AUTH_AND_ROUTE_DENIAL PASS。
- 增加仅由云端 Docker build tag cloud_private_admin 编译的双向 TLS 身份候选。手机默认构建不注册两个私有模式参数，原 Access 机制保持；云端默认仍为 Access，显式 private-client-ca 和 private-client-pin 才选择独立模式，且拒绝混用 Access 参数、原手机域名、缺失/错误私有配置。CA 为独立单一 CA，pin 为唯一客户端叶证书 DER SHA256；TLS 1.3、RequireAndVerifyClientCert、显式 clientAuth EKU、数字签名用途、链与当前有效期、禁止会话票据、每请求复核证书并拒绝混入 Access JWT。证书持有者仍须经过原业务后台账号/密码和 CSRF；不能依靠源 IP 或伪造 header。
- 新增真实 TLS 握手及 gateway handler 测试：正确证书可达登录路由、无证书/错误 CA/同 CA 未获授权证书/过期/无显式 EKU 拒绝，跨站 POST、混入 JWT、诊断/授权 API 拒绝，文件权限、混合模式及多 CA 拒绝。测试 handler 是合成上游，尚未验收真实后台会话。云端 Docker build 执行默认和 tagged 两套测试，实际 CI 待验。
- 当前未变更 compose manifest、adoption、release file inventory、现有 Access 容器参数、真实 SSH 命令或手机维护分支。不能通过直接 docker exec/任意命令代替受审控制器。mTLS 实际配置、证书签发/私钥保管、撤销及轮换须经审批停旧网关并确认连接终止，重新加载独立批准的 pin；没有动态吊销机制。浏览器证书安装与真实后台正向登录、生产签名发行物、主机隔离仍 HOLD。

## L4.2 mTLS 冻结证据及真实业务闭环候选

- `37972923b42a895352ca10fed0ad340d8ed2088c` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48759706206) 15/15，[Docker 原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48759706206/job/149896150372) 确认真实 TLS 握手与唯一叶证书 pin、认证模式隔离、原固定中继专项 PASS。手机默认构建回归通过。
- 新增 hosted-only private_admin_fixture.py：在已验证合成 V12 PostgreSQL 项目内暂时停止原 Access 网关，以独立临时 CA/客户端证书/pin 启动同镜像私有网关；真实 TLS 通过固定 stdio 中继到真实 origin，客户端私钥只在 runner，容器只获得公开 CA/pin。测试双层登录、错误密码/CSRF/Origin、匿名与同 CA 未批准证书、受限路由、Secure/HttpOnly/SameSite=Strict host-only cookie、真实合成卡密签发及吊销、退出/旧会话拒绝。证书与网关均为 disposable fixture，不允许正式部署或真实卡密。结束恢复原 Access 容器的准确 ID，并核验运行栈结构与负向认证。
- 新增 CI 待核验。未修改部署清单、生产网关启动参数、手机部署分支、真实阿里云或客户端。尚未支持浏览器接入、正式签名及证书轮换/撤销、正式部署控制器集成。任何测试夹具不得转为生产命令。

### L4.2 真实后台专项失败修复

- `38b55a227d4c0609ec8e0563cca7f6aa488fe533` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48763009913) 14/15；[失败日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48763009913/job/149907493081) 已实际通过固定 TLS 中继与私有证书到真实 /login 页面，随后在 private_admin_fixture.py:107 的 private_admin_password_gate 断言停止。未执行后续登录及卡密操作，不能记为 PASS。
- 根因核对 cmd/chezhi-server/session.go:350–354：只有 GET / 且 Accept 含 text/html 才向 /login 返回 303，否则为 401。上一轮固定中继请求未带 Accept。修复 hosted fixture 的浏览器请求明确发送 Accept: text/html，并新增 application/json 非浏览器必须 401 的独立断言；两者均不得发放登录 cookie。不改变 gateway/origin 认证及生产逻辑。
- 收紧错误身份断言，必须实际收到 TLS 证书/握手拒绝 alert，不能把通用 ValueError（含测试断言）、连接失败、超时误记为证书拒绝；负向检查后合法证书仍应到达登录页。最新 CI 待核验。本轮先闭合失败专项，不提前叠加证书轮换变更。

## L4.2 真实业务闭环冻结及计划证书轮换候选

- `e80ae5b96b02446f73f873b0f99e5700f2a52aaa` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48764106438) 15/15 PASS；[真实 Docker 日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48764106438/job/149911302993) 实际通过 L4_PRIVATE_BROWSER_AND_API_PASSWORD_GATE、L4_REAL_PRIVATE_MTLS_OWNER_SESSION_CSRF_ISSUE_REVOKE_LOGOUT、L4_ORIGINAL_ACCESS_GATEWAY_RESTORED；后续原 M14 恢复和升级测试也通过。
- 计划轮换采用停旧网关而非热加载。CI 预置独立初始/替代/无效策略目录（同一临时 CA 的不同叶证书、唯一 pin；无效 pin 全零），旧身份先建立两个真实应用会话并执行 logout-all，验证旧 cookie 失效；停并移除准确的旧私有容器，确认原 Access 仍停用；无效 pin 启动必须失败，禁止自动 fallback；替代网关使用新 pin，旧证书即使携带旧 cookie 也必须 TLS 拒绝，新证书配旧 cookie 必须重新登录。新身份通过原账号密码登录、观察原业务卡密状态、退出，再恢复原隔离 CI Access 网关。新增专项待 CI 验证。
- 边界：仅计划内轮换演练，不是生产密钥管理 CLI，不证明事故发生后所有在途请求已排空、不证明 CA 私钥泄露处置或跨主机防回滚。实际紧急撤销优先关闭私有入口并停止旧网关，独立审批确认会话全部撤销、重新签发证书和可信 pin 后才恢复。若无法使用旧证书完成 logout-all，须另经批准验证管理员会话撤销手段；不得假设仅更换 pin 即销毁 PostgreSQL 会话，禁止回退泄露的旧 pin。实际 SSH/Windows 浏览器接入、签名发布、控制器集成及主机验收仍 HOLD。

## L4.2 Windows 浏览器私有传输候选（待审核）

避免把原后台 HTTPS 域名改成 localhost:非标准端口，从而破坏现有 Host、Origin、证书名称及 cookie 契约。新增独立 Go 管理员侧候选 migration/linux/private-browser-proxy：只监听 127.0.0.1（默认 18449），只允许 CONNECT 独立配置的云端管理域名:443，拒绝手机域名、任意目的地、非 CONNECT、非 loopback 请求及代理身份 header。不终止 TLS，不读取证书或账号密码，不修改 hosts、系统代理、证书信任或浏览器配置。默认 4 个并发传输，每条有明确时限。

SSH 使用独立审核的绝对 OpenSSH 路径、固定 IP/用户/端口、独立 known_hosts 和 SSH identity；禁用用户配置、agent/转发/交互密码/跳板，严格验证 host key，只执行固定命令 chezhi-admin-connect-v1。该远端命令及受限制的 SSH 账号尚未实现或部署，不能直接给普通管理员 Docker 权限或以任意 shell 代替。OpenSSH 实际 Windows 参数、文件 ACL、host key 轮换、真实远端强制命令与浏览器独立配置文件仍需实测；客户端证书仍由浏览器持有。回环本身不是用户隔离：其他本地进程可能连接代理，必须依赖 SSH 与独立 mTLS/业务登录门禁，不能把本代理当身份验证。候选程序不在现有 Campus 客户端中安装或启用。

新增 Go 测试覆盖实际 CONNECT 字节（包含随首部到达的 TLS 字节）透传、目标限制、非回环/伪造请求拒绝、严格 SSH 参数与无效输入拒绝。此处只验证客户端传输组件，未声称真实 Windows 浏览器、SSH server 或正式部署已通过。当前证书轮换 CI 48769174465 正在运行；此后继候选不提前更新分支，不取消轮换验收。

### L4.2 计划内轮换冻结与客户端候选审查

- `4e4d667e82f5d6ef966e61d32eab279f57363412` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48769174465) 15/15 PASS；[原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48769174465/job/149928571106) L4_PRIVATE_ROTATION_STOP_AND_INVALID_PIN_FAIL_CLOSED、L4_PRIVATE_ROTATION_OLD_CERT_AND_SESSIONS_DENIED_NEW_OWNER、L4_ORIGINAL_ACCESS_GATEWAY_RESTORED 均实际 PASS。仅计划内轮换通过，紧急撤销和独立受审控制器仍 HOLD。
- 审查前置候选 2f13f2d，补充 SSH 进程一次性回收、上下文取消后关闭本地连接与两条管道、原始 TLS 字节端到端可信/不可信测试，实际 OpenSSH -G 配置解析（无连接）。CI 三个 Go 矩阵显式运行专项，并在 Windows 编译独立候选 EXE，不发布、不安装。真实 Windows Edge、Windows 密钥 ACL、OpenSSH 强制命令服务端及真实跨主机访问未验收，不能当作生产代理。新 CI 待核验。

### L4.2 客户端候选实测与 SSH 服务端低权限方向

- `81532ed871e0dc2eca5d9320d4ce0cdf6ff5af7c` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48773167078) 14/15；Windows x64 编译、实际 Windows/Linux OpenSSH -G 及端到端 TLS 测试均 PASS。唯一失败为固定历史基准 b89a21b 的十万卡混合负载（发卡 40 次 503），当前优化版两轮 PERFORMANCE_500MS_TARGET/CAPACITY_GATE 均 PASS。已请求独立重跑失败 job 149942235706；保留全部既有门禁。未证明实际 Edge/远端 SSH 连通。
- 后继候选 migration/linux/private-unix-transport 为 Linux 独立二进制，固定 /run/chezhi-private-admin/relay.sock 与 127.0.0.1:18447，无 Docker/sudo/任意命令或 TCP 监听。拟由容器内独立非特权 broker（UID65535、单独 GID）创建 socket，宿主独立 SSH 账号（唯一批准 UID、专属 primary GID）经受控 forced command 调用 connect；双端 SO_PEERCRED、受保护目录0750及 socket0660、拒绝已有节点/符号链接、4 并发、超时和半关闭。宿主目录必须由部署控制器预置、受信任祖先目录、不能由 SSH 用户写入，组和 UID 映射必须实机核对；broker 仅在正确的容器网络命名空间中运行。客户端仅接受确切 SSH_ORIGINAL_COMMAND，单次进程硬超时，仍不终止 TLS。
- 新增真实 Unix socket 测试及实际 TCP 字节透传、错误 UID 不到达上游、权限/已有节点/链接拒绝。候选暂不安装、不修改 Compose 或签名发布清单；需要独立审核 sshd Match/ForceCommand、禁用转发/PTY/用户环境、独立用户与锁定文件权限、真实宿主/容器 UID 映射与目录挂载、浏览器完整实测。没有授权添加真实 SSH 账号或修改现有 sshd。当前 CI 重跑未完成，后继候选先保留提交对象，不更新开发分支。

### L4.2 Unix 传输真实隔离验证候选

- 冻结 `81532ed871e0dc2eca5d9320d4ce0cdf6ff5af7c` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48773167078) 最终 15/15 PASS；[性能重跑日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48773167078/job/149949378841) 两轮当前候选十万卡概览 P95 154.0/162.8ms，订单 103.9/92.9ms，混合读取均 320/320，CAPACITY_GATE/PERFORMANCE_500MS_TARGET PASS。历史基准仍慢但正常结束，不更改门禁。
- 追加独立 scratch private-unix 镜像（无 shell、证书或业务密钥），仅 hosted fixture 使用固定 /run 目录、非特权 UID65535 与独立 GID；宿主 setpriv 实际以批准 UID26090 及同组未批准 UID26092 运行固定 connect 命令，去掉 supplementary groups/capabilities，实际 TLS ClientHello 否定测试和正确证书到真实后台 /login、匿名登录门禁及禁止路由验证。原 Access 容器保持停止，结束移除精确临时容器/目录并验证原栈状态。拒绝预存 socket/目录，不自动替换或清理外部状态。不是实际 SSH 登录、不是生产安装脚本；真实 sshd 强制命令及浏览器端完整闭环、正式签名和 controller 集成仍 HOLD。新 CI 待核验。

### L4.2 Unix 集成 CI 首轮失败与诊断修复

- `0c89ac7a5cad201f5ce0e6e13f93da82626e5456` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48776429799) 14/15；[失败原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48776429799/job/149953376157) 在 private_unix_wrong_command 断言停止，之前真实 mTLS 登录/发卡/轮换全部 PASS。日志没有退出码，不能确认实际根因。怀疑 /run 的 noexec 属性或宿主测试执行环境，不断言已证实。
- 仅调整 hosted fixture：socket 继续位于 /run，临时执行文件移至独立 root-owned /opt 路径，保留无预存节点约束和精确清理；sudo -n；分别核对实际 euid/egid/组列表和 helper 所有权权限；非法命令必须返回1且包含 helper 本身的固定拒绝标记，无 stdout；记录受控退出码与标记布尔值，不输出 stderr。先验证正确身份能到达真实 mTLS /login，才判断同组错误 UID 不得获得任何 TLS 响应，且之后合法身份仍然可访问。新 CI 待验。未放宽 broker/网关策略，未改现有 SSH 服务或生产配置。

### L4.2 真实 Unix 通信冻结与隔离 sshd 验收候选

- `da327e572fc9f7d7788c2ead5fa729713ad206c7` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48780532886) 15/15 PASS；[Docker 原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48780532886/job/149967472571) 实际 L4_PRIVATE_UNIX_ACTUAL_HELPER_COMMAND_DENIAL、L4_PRIVATE_REAL_HOST_UID_UNIX_TO_MTLS_ORIGIN、L4_ORIGINAL_ACCESS_GATEWAY_RESTORED PASS。
- 新增 hosted-only private_ssh_fixture，在已验证的 Unix/mTLS 临时环境中运行独立回环 sshd（临时端口、独立 host key、严格 known_hosts、独立合成客户端 key）。一次性非特权账号与 primary GID，root-owned home/key/helper，禁止密码登录、转发/TTY/用户环境，固定 ForceCommand；拒绝已有账号/组。校验真实 sshd -t/-T 有效策略，正向 TLS 到真实登录页面及密码门禁，负向任意/空/额外命令、错误 SSH key、direct-tcpip 转发，拒绝后合法访问恢复。清理仅限本 fixture 的进程、账号、组、文件。新 CI 待核验；不改变系统 sshd 配置或服务，不授权真正生产 SSH 账号，不向公网监听。
- 仍需实际浏览器端到端、宿主防火墙和 SSH 账户生命周期、签名清单和部署 controller 及真实阿里云主机验证。当前临时账号测试不是部署安装脚本。

### L4.2 真实 SSH 功能通过、清理修复及完整 HTTPS 传输候选

- `2ada8da0204e44250735139593d45956844e5bac` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48783679839) 14/15；[日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48783679839/job/149978366322) 已实际输出 L4_REAL_SSH_FORCED_COMMAND_KEY_FORWARDING_AND_MTLS PASS，随后 groupdel 退出6（group absent），导致剩余 authorized_keys 未删除、外层目录清理失败。userdel 可自动删除同名组；仅当精确组仍存在且 GID 一致才删除，并核验名称/数字 UID/GID 与文件均消失。原安全断言不变。
- 增加 hosted CI 同源码构建的真实 private-browser-proxy，实际 HTTPS CONNECT 客户端经独立 SSH 服务、Unix Socket 与 mTLS 网关到真实 origin；校验原 HTTPS 域名与信任、登录页/匿名重定向、禁止路由、不可信 CA、无客户端证书、非法 CONNECT 目标 403，负向后合法请求仍成功。仅合成环境，不使用真实私钥或生产地址，不安装浏览器或系统代理。此项是完整传输链路候选，不是实际 Edge 图形界面验收。新 CI 待核验，仍需部署清单/控制器及实际主机验收。

## L4.2 冻结与 L4.3 私有管理 V2 部署契约

- `625ea69155ec28d37a8c4aa6ad1f23861f22d5dc` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48786223424) 15/15 PASS；[原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48786223424/job/149987181619) 实际 L4_REAL_CONNECT_SSH_UNIX_MTLS_HTTPS_CHAIN、L4_PRIVATE_SSH_EXACT_RESOURCE_CLEANUP、L4_ORIGINAL_ACCESS_GATEWAY_RESTORED PASS。L4.2 工程链路 CONDITIONAL_PASS，真实 Edge、紧急撤销和实际主机验收保留 HOLD。
- 独立 V2 compose.private-admin-candidate.yml 替代（不是叠加）原 Access overlay；五容器，独立 private-unix 镜像、固定 Socket、非特权专用 UID/GID、无公网端口、资源32MiB/32pids；admin 仅 mTLS 参数，不允许 Access fallback。V2 manifest 独立严格 schema、不可变镜像、独立证书 CA/pin 文件哈希、专用身份与目录不重叠；V2 release 独立签名验证、七镜像（含备份和演练）、新配置/验证模块及宿主 helper 二进制摘要；本地镜像必须与签名匹配。V1 解析器与旧控制器保持原样并拒绝 V2，不能用投影后的 V1 数据运行控制器。
- 新增实际 docker compose config 解析检查和真实 Ed25519 验签、缺角色/别名/篡改/错误路径及 phone host 拒绝。仅只读契约候选；尚未绑定实际安装 helper 与镜像同源、SSH 公钥/主机身份保管、五角色 adoption、事务及冷恢复。未执行安装、迁移、修改 sshd 或签发真实发布物。新 CI 待验。

### L4.3 V2 Compose 首轮修复与五角色只读核验

- `01cc5832e9047bcaa560ade0458391ddc4e537b8` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48791587235) 14/15；[失败日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48791587235/job/150005782234) 唯一错误为真实 Compose JSON 渲染省略 bind.create_host_path=false，测试直接索引触发 KeyError。保留源码明确 false，并追加实际 Compose true 正对照确认字段存在；不修改挂载配置。
- 新增 private_runtime_adoption 独立 V2 五角色只读结构核验，复用四角色固定结构检查内核但明确选择 mTLS 命令，原 V1 公开入口仍只接受 Access；核验所有镜像/容器 ID 唯一、固定网络、broker UID/GID/命令/挂载/权限/资源/状态、原 PG 卷无外部引用、真实 CA/pin 与运行态 socket 权限。collect 两次读取并复核本地签名绑定镜像；调用方必须先验证发行物签名，不授予执行权限。新增负向单测及只读收集回归；尚无真实五角色 Compose 启停及 adoption 集成证据，事务、宿主 helper 安装/身份 custody 仍 HOLD。新增模块纳入 V2 签名文件清单。新 CI 待核验。

### L4.3 五角色契约冻结与真实 Compose 生命周期候选

- `deed9f7c3e824bb28febbe2d800113a675835b73` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48794336063) 15/15 PASS；[契约日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48794336063/job/150015395247) 251 tests OK，L4_PRIVATE_V2_REAL_COMPOSE_CONFIG PASS。
- broker 收到 SIGTERM/INT 时关闭自身 Unix listener 并退出，正常停止清理自身 Socket；强制 SIGKILL 遗留节点仍 HOLD，不添加自动删除逻辑。新增 hosted-only V2 真实五角色 Compose fixture：旧合成项目 down 后，以只读源卷冷复制到独立、正确标签的新临时 PG18 卷，源不重新挂接服务；只使用现有合成输入/证书，独立启动实际 V2 Compose，核验真实五角色结构、挂载、运行态输入、mTLS /login；按逆序停止，检查 broker exit0 和空 Socket 目录，再用原 IDs 顺序启动，检查原结构和 mTLS 恢复。最后精确移除临时项目/卷，不清理遗留 Socket 来掩盖失败。
- 本次 CI fixture 的本地构建镜像使用实际 image ID 建立结构测试专用合成 manifest，不声称 registry digest 或正式发行物签名已验收。冷复制仅合成数据生命周期演练，不是跨主机迁移、真实部署、生产回滚或备份恢复授权。控制器事务、真实宿主 helper 与 SSH custody 仍 HOLD。新 CI 待核验。

### L4.3 五角色正常生命周期冻结与宿主程序/异常停止候选

- `dadd532fa630906c165c212cdb4ffd5f1983ab4f` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48797516452) 15/15 PASS；[原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48797516452/job/150026513355) L4_V2_REAL_FIVE_ROLE_COMPOSE_RUNNING、L4_V2_REAL_ORDERED_STOP_SOCKET_CLEANUP、L4_V2_REAL_SAME_ID_RESTART_AND_MTLS 实际 PASS。
- 新增只读 private_host_binding：固定 root-owned /opt/chezhi-private-admin/chezhi-private-unix，所有祖先目录 root-owned 无组/其他写权限，0555 普通单链接 ELF amd64 文件，稳定读取和签名发行物 helper 摘要比对。模块纳入 V2 签名文件清单。实际 hosted fixture 从准确的只读中继容器提取二进制，临时安装、正确/错误摘要核验、非特权宿主 helper 到真实 mTLS 验证。合成摘要不是正式发行者签名证据，SSH 账号/公钥/host key custody 仍 HOLD。
- 增加真实 broker SIGKILL，检查退出137、原 Socket inode 保留、部分栈拒绝、同一容器启动因残留节点失败退出1，未自动替换节点。仅 hosted fixture 在核验精确停止容器/镜像/节点权限及 ECONNREFUSED 后执行显式测试修复，再以同一 ID 启动并验证真实宿主 helper/mTLS。没有加入生产残留节点删除命令；不证明主机掉电或 PG 崩溃恢复。新 CI 待核验；生产事务、持久化恢复授权及 SSH custody 尚未实现。

### L4.3 宿主 helper 首轮失败与受保护路径修正

- `9f0b2573b9a561d46b74f448d004516529d16935` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48798903890) 14/15；[失败日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48798903890/job/150031310258) 正常五角色启动、停止及原 ID 重启 mTLS 均 PASS，随后正向 helper_gate 退出1；原日志未输出受控阻断码，无法确认具体根因，SIGKILL 测试未执行到。
- 宿主候选安装位置改为 /usr/lib/chezhi-private-admin/chezhi-private-unix（专用 root-owned 目录，非 PATH 搜索），避免依赖 hosted runner /opt 的预置软件目录权限；不调整已有祖先目录或放宽校验。明确区分 symlink、具体祖先层级、文件权限/ELF/摘要与 IO 错误；仅输出受控代码，不输出任意 stderr。新增真实 helper/目录组可写负向检查及恢复后正向验证，要求异常部分栈必须因 private_adoption_lifecycle 被拒绝。新 CI 待验，不能将此路径修正视为已证实根因或生产安装授权。

### L4.3 宿主 helper 实测通过与故障注入权限修复

- `aab71a3b18a1e0cb39d78974b20b72d2e5d42429` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48800095485) 13/15；[Compose 日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48800095485/job/150035500978) 已输出 L4_V2_REAL_HOST_HELPER_DIGEST_AND_MTLS PASS（包含正确摘要、错误摘要、文件及目录组可写拒绝、真实 mTLS）。随后非特权 runner 对 /run 私有 Socket lstat 返回 PermissionError；尚未执行 SIGKILL。
- 仅 hosted fixture 用原有 root_command 读取固定 Socket 的 stat 设备、inode、UID/GID、完整 mode，精确比较，仍拒绝异常权限和节点替换，不改变目录权限。故障修复前仍要求同一已停止容器、精确镜像及 ECONNREFUSED。
- [PG18 日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48800095485/job/150035501024) Ubuntu 软件源正常，预装 Microsoft 源 HTTP403 导致 apt update exit100；age 与加密归档测试未执行。两个 CI age 安装入口仅选择 runner Ubuntu 官方 ubuntu.sources，仍正常启用签名校验、失败即阻断；不修改系统源文件，不跳过加密测试，不改变手机部署程序。新 CI 待验。

### L4.3 异常恢复冻结与五角色持久化事务候选

- `3507a788ad082c11ab22a95b82ac6146e61528d2` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48801949867) 15/15 PASS；[Compose 日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48801949867/job/150042041265) L4_V2_REAL_HOST_HELPER_DIGEST_AND_MTLS、L4_V2_REAL_BROKER_CRASH_STALE_DENIAL_EXPLICIT_FIXTURE_REPAIR 实际 PASS；[PG18 日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48801949867/job/150042041340) real age/PG18 restore、paired lifecycle、L3 encrypted migration 均 PASS。
- 新增 private_lifecycle_adapter，复用 L2 固定 start/stop 计划、独占锁与原子日志；五角色精确 ID、顺序、独立状态/健康观察、绑定 manifest/DB/镜像/事务的 receipt；部分态只对事务核验显式启用，默认 adoption 不变；未知部分结果 HOLD，不自动重放。模块纳入 V2 发行物文件清单。hosted fixture 在已通过的五角色合成栈上，以独立 V2 测试 journal 执行停止与启动，故意在 stop_gateways/start_database 完成后、receipt 前中断并重开锁；验证未批准 resume 拒绝、只读 reconciliation 无效果重放、精确五次动作、原 ID、在线独立 DB baseline/离线 clean PG system ID、helper、socket、mTLS。不是主机断电测试或真实生产 journal 授权。
- 旧 V1 public entry 和旧部署控制器不变；本次不集成生产操作授权、真实 SSH custody、首次安装、升级和回滚。CI 待验。

### L4.3 持久化事务冻结与 V2 SSH 本地策略绑定候选

- `0748dd1e5dcea417349b3cd3accb2af75c8e5267` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48803796744) 15/15 PASS；[原始日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48803796744/job/150048555980) L4_V2_REAL_DURABLE_STOP_RECONCILE_NO_REPLAY、L4_V2_REAL_DURABLE_START_RECONCILE_NO_REPLAY 实际 PASS。
- 新增独立 operator-pinned SSH policy（绑定 V2 manifest 摘要、deployment ID、UID/GID、单一私有 IPv4/端口、Ed25519 client/host key blob 摘要）；固定 root-owned helper/config/authorized_keys/host.key，独立 sshd exact 配置，不使用系统 sshd 的 Include/Match 或 Access fallback。只读核验本地账号、专用组、文件权限、实际 host 私钥导出 public blob、sshd -t/-T 生效配置；模块纳入 V2 release 文件清单。策略 pin 必须来自独立可信来源，不能由观察结果自动接受。
- hosted-only V2 真实 fixture 建立独立临时 root-owned 配置/账号，正确及错误 client key、host key、可写权限、TTY 配置篡改检查，实际回环 sshd 通过固定 host key/公钥与 V2 broker 访问 mTLS 登录页并拒绝 foreign key。清理精确资源；新 CI 待验。私有 IP 实际绑定、防火墙、运行 daemon 关联、sudo 策略、真实 key custody、生产操作授权、升级/回滚仍 HOLD；未修改系统 SSH 配置或任何真实主机。

### L4.3 SSH 接口修复与签名启停候选

- `fb7c800b99b9ce0ce791114cc3ea9178e28d6966` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48806510997) 14/15；[日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48806510997/job/150058228659) 五角色持久化启停全部 PASS，SSH 本地策略正负向检查已执行，随后 relay_exchange 在使用 fixture_command 前提前读取 Probe.ids，触发 AttributeError。修正分支顺序，不改变真实 SSH 命令或安全约束。
- 新增 private_operation 只支持 V2 start/stop：复用真实 Ed25519 短期 permit、独占锁、前序事务、完整 V2 receipt lineage、独立 operator/publisher/custody 公钥 pin 隔离、每个实际容器动作前重新核验时间和 live trust callback。模块纳入 V2 签名文件清单。hosted fixture 延续已提交 V2 journal，用合成独立签名密钥、实际宿主观察、冻结镜像和 DB baseline，真实签名启停、错误签名/过期/错误主机/拒绝 live trust/重复 authority pin 拒绝且无效果、已提交 permit 重试不重复操作。
- 这是签名操作桥及真实 CI 候选，不是生产入口；合成 publisher/custody pin 并未代表真实发行物或真实 custody 签名核验，live trust 必须由正式适配器独立实现。未授权首次安装、真实 SSH daemon/fence、升级回滚或实际主机操作。新 CI 待验。

### L4.3 SSH/签名启停冻结与 V2 离线应用替换候选

- `d23881f47a16e21f3da15cca90be3843e0658535` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48807808890) 15/15 PASS；[日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48807808890/job/150062830353) L4_V2_REAL_SIGNED_STOP_NEGATIVE_AND_NO_REPLAY、L4_V2_REAL_SIGNED_START_NEGATIVE_AND_NO_REPLAY、L4_V2_REAL_SSH_PINNED_ACCOUNT_CONFIG_KEY_AND_MTLS 实际 PASS。
- 新增 private_upgrade V2 同 schema app-only 契约：仅 origin/license/admin 镜像可变，PG18/backup/rehearsal/private-unix/helper/Compose/策略/存储保持不变；严格前向序列、镜像 ID 与 reference 一致变化、精确 stopped-only replacement；显式启用 created 检查且默认 adoption 不变。复用旧 rollback_policy，pending start_database 即 forward recovery only。模块加入 V2 signed file inventory。
- hosted-only 合成冷克隆真实 Compose 演练：metadata-only origin 候选，停止五角色、离线 PG identity、仅替换 origin 且未启动、显式切回旧镜像、再前向替换并启动、检查原 PG ID/完整 DB baseline/mTLS；没有更换数据库或真实数据覆盖。该 fixture 不声称生产签名/新业务版本/新鲜备份 custody/持久化升级事务已验收，未实现生产自动回滚或首次安装。新 CI 待验。

### L4.3 离线替换冻结与真实备份/签名持久化升级候选

- `4f537208367f9b4588e9550975015cdb37ea2bb8` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48809964421) 15/15 PASS；[日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48809964421/job/150070401300) L4_V2_REAL_OFFLINE_SWITCH_AND_PRESTART_SWITCHBACK、L4_V2_REAL_FORWARD_SWITCH_SAME_DB_AND_MTLS、L4_V2_PENDING_START_FORWARD_ONLY_POLICY 实际 PASS。
- 新增 V2 五角色签名升级 driver，复用 L2 journal upgrade plan/独占锁/历史归档/rollback policy；固定五角色身份、短期 permit、独立 authority pins、配对备份 receipt、离线切换后只读观察、禁止不确定动作重放；trust/健康/备份/实际 switch callbacks 仍须由 reviewed host integration 实现。模块纳入 V2 release inventory。
- Hosted-only 实际 prestart switchback 后重新启动旧镜像，因 origin ID 已变，另建合成测试 journal 并通过实际 stop/start 建立新 anchor，不偷偷重绑原 journal。冻结全部业务 writer 后创建新鲜真实配对备份，在 network-none PG18 容器做原生恢复及 vault 验证，读取独立 report 和现有 pair gate；签名升级在实际 Compose 替换成功、receipt 前注入中断，重开锁后拒绝无 resume 的操作并只读核验替换，随后原 DB/固定组件启动。新 CI 待验。
- 仅 CI metadata-only 候选，合成 publisher/custody/compatibility pins 及本机恢复报告不是生产独立签名或异地密钥/备份保管；未实现生产首次安装、真实部署入口、升级激活后的新 lineage 或生产自动回滚。原先 V1 入口和手机部署不变。

### L4.3 签名升级冻结与 V2 激活/历史接续候选

- `8928cd19adba46c72c4439398a69d3a2ee7b4997` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48812030813) 15/15 PASS；[日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48812030813/job/150077657682) L4_V2_REAL_FRESH_QUIESCED_PAIR_AND_PG18_REHEARSAL、L4_V2_REAL_SIGNED_DURABLE_UPGRADE_NO_SWITCH_REPLAY 实际 PASS。
- 新增 V2 独立审查签名激活（四类不同公钥 pin、五角色 ID/image、完整升级记录、配对备份及切换 receipt、DB/host/release），复用原 journal.activate_upgrade 和 release_floor；观察式激活不执行容器命令。private_operation 历史核验支持带独立签名 proof 的跨 manifest 连接；无 proof/旧 permit 不允许接续。模块纳入 V2 签名文件清单。
- hosted-only 真实升级后建立合成独立 review key，验证篡改签名/记录及 live check 拒绝、激活重试、旧历史保留/新 release floor、真实新版本签名 stop/start、缺 proof 和旧版本 permit 无效果拒绝。CI 待验；proof 的独立持久化保管、正式 publisher/custody/live integration、首次安装锚点及生产部署入口仍 HOLD。未开放生产自动回滚。

### L4.3 激活冻结与 V2 预置卷签名安装候选

- `8018d9696d1686b281d37cb56d96e373b5792e2e` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48815117078) 15/15 PASS；[日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48815117078/job/150088623820) L4_V2_REAL_SIGNED_ACTIVATION_HISTORY_AND_RELEASE_FLOOR、L4_V2_REAL_POST_ACTIVATION_SIGNED_STOP_START_AND_OLD_PERMIT_DENIAL 实际 PASS。
- 新增 private_install V2 预置卷签名安装 adapter：复用 L2 install_preprovisioned plan，empty/PG/origin/full-five inventory、独立授权和健康观察、固定 Compose --no-deps/--no-recreate/--pull never，receipt 绑定全部 image IDs/DB/release 与已创建 IDs。pending 要求 postcondition，不重放创建；private_activation 和 private_operation 支持安装 anchor。纳入 V2 signed file inventory。
- hosted-only 首次创建真实五角色替代直接 up：合成冷复制、预置卷只读 pg_controldata、独立 DB baseline、真实签名、创建 origin 后丢失 receipt、拒绝无 resume 重放、接续并提交，重复提交无效果；后续事务 fixture 继承安装记录并签名启停。CI 待验。
- 不是空白主机一键安装：实际 DB 初始化/导入、SSH helper/key custody、正式 publisher/manifest/host integration、外部 fence、正式 CLI 仍 HOLD。测试未开通公网。

### L4.3 首次安装实测与 PG18 回归阻塞

- `061f30253b7e27a2ae37b8426e54771fc46cbcce` [CI](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48822763634) 14/15；[真实 Compose 日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48822763634/job/150115804025) L4_V2_REAL_SIGNED_PREPROVISIONED_INSTALL_RESUME_NO_REPLAY、L4_V2_REAL_SIGNED_STOP_NEGATIVE_AND_NO_REPLAY、L4_V2_REAL_SIGNED_START_NEGATIVE_AND_NO_REPLAY、L4_V2_REAL_SIGNED_DURABLE_UPGRADE_NO_SWITCH_REPLAY、L4_V2_REAL_POST_ACTIVATION_SIGNED_STOP_START_AND_OLD_PERMIT_DENIAL 全部实际 PASS。
- [PG18 失败日志](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48822763634/job/150115804239) TestPostgresSigningPolicyV2 第174行在 lease() 后执行离线轮换时返回 stop all services and confirm connected database name。已确认失败位置；推测为关闭客户端连接与 PostgreSQL 后端释放 session advisory lock 的时序差，未取得当时的 pg_locks 快照，故不能声称根因已证实。
- 仅修改测试：先确认实际 shared deployment/exclusive local locks，要求在线轮换精确拒绝；释放后用固定 SQL、5s deadline 只读观察当前 DB 两个 advisory locks 清空，错误数据库名仍精确拒绝，再单次执行合法轮换，已退役密钥必须因 signing history 精确拒绝。不重试轮换、不强制解锁、不更改生产签名策略、连接关闭或授权逻辑。新 CI 待验；L4.3 暂不冻结。空白主机预置、正式 release/custody/CLI 和真实主机集成仍 HOLD。

### L4.3 工程冻结（CONDITIONAL_PASS）

冻结提交 `b6399e7a38bd75f72d727238221028032f6b1a54`，树 `dc42f40c6bcaa53b99cd0f8b71eecc3e4b12e53a`。[CI 48824793757](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48824793757) 15/15；[PG18](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48824793757/job/150122963132) TestPostgresSigningPolicyV2 PASS；[真实五容器](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/48824793757/job/150122963391) 首次安装、正常/异常启停、签名事务、SSH/mTLS、配对恢复、升级/启动前回退、激活和后续生命周期全部 PASS。冻结的是工程候选，不是正式发行物或生产安装许可。此前失败时没有 pg_locks 快照，时序假设未被独立证明。真实宿主初始化/导入、独立 publisher/custody 与 proof 保管、真实主机 fence/SSH、防火墙、完整生产入口和备案切换仍 HOLD。

U1 转入云端独立界面。后续不因 UI 变更重新开启已冻结隔离专项；仍执行全量 CI 回归。
