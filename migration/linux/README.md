# Native Linux V12 target adaptation (L1)

Baseline: M14 main 1fa64e20a719f6073d9fe8840ffeadd9f342df32, main CI 13/13. User-approved target: Guangzhou Ubuntu 24.04, nominal 2 vCPU / 2 GiB / 40 GiB. Existing phone V11 remains primary until a separately approved maintenance window. No public ingress, DNS changes, service installation, database migration or paid resources authorized by this candidate.

## L1 — read-only preflight and native candidate
Run `python3 migration/linux/preflight.py` as a normal authorized SSH user. It returns only bounded typed hardware/dependency/port readiness information, no IPs, passwords, full command lines or raw logs. Nonzero/HOLD is expected on a fresh VM without native PostgreSQL 18 and other tools. It does not install anything. Conservative initial thresholds: 2 CPUs, 1.5 GiB visible RAM, 768 MiB MemAvailable, 10 GiB root free. These are preliminary gates, not measured capacity guarantees. Native PG18 tools expected under /usr/lib/postgresql/18/bin; no PG17-to-18 in-place upgrade. Actual Ubuntu release, disk layout, quotas, package provenance, connection and TLS/Access capability must be separately checked. Root free is not a guarantee about a separate data mount. Port check only covers current TCP listeners, not firewall or bind races.

Linux CI creates a matched amd64 origin, V2 gateway, management gateway and native POSIX getaddrinfo helper resolve-jwks (mode 0700 after install). Existing admin verifier requires this adjacent helper even on Linux. It retains the exact host/TLS/issuer/audience/email and application role checks; do not remove Access verification to accommodate deployment. The candidate includes portable M14 scripts and reviewed SQL grants, not the Termux-only controller scripts. No secret files or test receipts. Verify entire artifact digest and SHA256SUMS independently before use. It is unsigned, not a production installer.

## Remaining gates
L2 (maintainer-approved revised route): Docker Compose as the sole primary Linux delivery path. Native L1 binaries and verifier remain reusable; native systemd installer is deferred. See L2-COMPOSE.md. Verify container network, lifecycle, permissions, paired backup and resource bounds on disposable Ubuntu.
L3: disposable V11 database restore with exact existing signing/lease scope, V12 migration and independent M14 recovery; prove existing client compatibility.
L4: preflight actual Aliyun machine and domain/ICP/traffic billing/ingress requirements; authorize deployment of isolated candidate only. No existing DNS change.
L5: approve cutover, quiesce all old writers, verify final source backup, restore/migrate target, validate identity and preserve client signing trust (no improvised key replacement), verify complete independent recovery, switch existing approved ingress exactly once. Never run old and new writable origins against divergent copies. Fail forward after committed V12; retain V11 frozen rollback material without overwriting newer writes.

Keep the Windows client protocol and approved cloud V5 layout unchanged. The cloud and mobile management frontends are separately maintained and released; do not share or overwrite their page resources. Do not start unrelated work or duplicate phone V12 migration. No automatic failover, purge or signing. See migration/card-reveal/PRODUCTION-HANDOFF.md and M14-PAIRED-BACKUP.md for invariant requirements.

## L2 云端统一命令行（候选，只读开放）

在审核过的 Linux 发布包内执行：

```bash
python3 migration/linux/chezhi_cloud.py --config /etc/chezhi-cloud/controller.json --config-sha256 <独立保管的配置SHA256> status
python3 migration/linux/chezhi_cloud.py --config /etc/chezhi-cloud/controller.json --config-sha256 <独立保管的配置SHA256> preflight
python3 migration/linux/chezhi_cloud.py --config /etc/chezhi-cloud/controller.json --config-sha256 <独立保管的配置SHA256> plan upgrade
```

以上为命令格式，不是实际部署指令；尖括号内容须替换为独立审核后保存的真实摘要。配置必须为 0400/0600 的常规文件，严格 JSON 字段：schema（chezhi.cloud.config.v1）、state_dir、bundle_root、manifest、manifest_sha256、database_sha256、release、signature、public_key、public_key_sha256、source_commit、minimum_sequence。路径使用绝对规范路径；配置中不保存私钥、口令或批准布尔值。配置摘要不能在未核验的配置旁临时自算并直接当作信任依据。

status 只读事务历史，不证明当前服务健康；preflight 核验签名发布包及本机状态；plan 只展示流程。install/start/stop/upgrade/activate/resume 当前均拒绝直接从 CLI 执行（HOLD）。真实主机独立备份保管、恢复审核、外部写入隔离与网关验证接入尚未完成。受审查的主机集成代码可以调用固定 dispatch_reviewed API，仍须满足原有签名授权与实际证据要求。禁止把任意 JSON、环境变量或常量 True 作为可信回调。手机 Termux 部署不使用本入口。


## 2026-12-11 L2 收官审查
[冻结证据与剩余门禁](L2-CLOSEOUT.md)：工程候选 CONDITIONAL_PASS，生产 HOLD。真实变更 CLI、实际签名发布、独立保管/隔离、私有正向管理及目标机资源仍需验收。此记录不自动豁免原门禁或授权合并。

## L4 阿里云只读主机预检

见 [L4-HOST-PREFLIGHT.md](L4-HOST-PREFLIGHT.md)。新购 Ubuntu 24.04 可以在安装 Docker 前运行预检，不需要数据库、域名、管理员口令或生产密钥；已有 Docker 则复用现有 Compose 预检。仅作本机条件观察，不代表安全组、部署授权或公网合规已经核验。

## 云端独立高级运维入口

见 [ADVANCED-OPS-ZH.md](ADVANCED-OPS-ZH.md)。默认关闭，由可信宿主机配置提供独立 HTTPS 回环入口，授权后台不代理或执行命令；实际面板安装及权限验证单独批准。
