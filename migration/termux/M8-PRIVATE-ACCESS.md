# M8.4 Private API-only access candidate — not Internet deployment

## Scope and choice

M8.3 evidence ef5c63f reports Windows directly reaching origin :18443 via USB; it does not demonstrate Windows → V2 gateway. Keep the M4/M7 phone processes and frozen source 63c3ab685703166e85212c7eda5eb24393389da6 unchanged during offline tests. Prefer a restricted OpenSSH forwarding-only connection over an independently authorized private LAN between the owner's devices. This is an initial same-network candidate, not a roaming/Internet service. No campus access changes, no public router forwarding, no cloud tunnel, no administrative access offered through this transport. If the two devices cannot reach one another on an approved private network, HOLD; do not bypass client isolation or network policy.

## Compatibility constraints

- Frozen gateway listens only on 127.0.0.1:18445, forwards only four canonical POST V2 routes to 127.0.0.1:18443, requires exact Host license.example.invalid, rejects Host with port and literal IP. Do not relax these checks.
- The SDK sends the authority derived from its HTTPS URL. For the frozen code the proposed Windows origin is exactly https://license.example.invalid (implicit port 443). A reviewed local-only name mapping to Windows 127.0.0.1 and a dedicated local listener at 127.0.0.1:443 are required; verify port availability, no wildcard listener, no other resolution, and reversible local configuration. No global DNS registration of .invalid. This is a proposal, not a currently configured Windows endpoint.
- The existing gateway certificate must be checked for both IP SAN 127.0.0.1 (gateway startup requirement) and DNS SAN license.example.invalid (SDK TLS requirement). If absent, stage a separately issued gateway leaf with both SANs, using an independently verified private CA with CA=true and keyCertSign. Preserve and protect rollback cert/key, verify certificate/key match and full chain. Use only gateway CA DER for new client trust; no private key in the candidate, no system trust change, no verification bypass. Review the actual staging tls-cert CA/leaf chain semantics for the upstream TLS and readiness; do not replace source certificate again without necessity/approval.
- Windows loopback 443 → authenticated SSH local forward → phone 127.0.0.1:18445. Direct origin, diagnostic, DB and administrative interface must be inaccessible through this identity. No fallback to :18443 if gateway unavailable. A loopback port mapping is not a public hostname or a proof of reachability across arbitrary networks.

## Restricted transport policy for disposable CI and later field review

Dedicated host key, dedicated device key, independent host-key fingerprint provisioning and strict host-key verification. No TOFU from the unverified connection, no global trust changes. Separate foreground sshd configuration, explicit approved private interface/address and port only, no default wildcard listen, do not overwrite existing Termux SSH settings. Existing maintenance SSH credentials remain separate; no passwords or shared broad authorized_keys.

Allow only public key authentication, local TCP forwarding exclusively to 127.0.0.1:18445, no remote forwarding, stream-local forwarding, tunnels, agent/X11 forwarding, terminal, shell, subsystem or user rc. MaxSessions 0 allows only channels for forwarding. A restricted authorized key adds permitopen for exactly that same endpoint; reject any other key. Verify effective configuration, including Match/Include and native Termux compatibility; do not assume a Linux fixture proves Android behavior. Strict host key checking and independent known_hosts on the client. No dynamic proxy use; verify even attempted arbitrary destination is denied. Keep credentials in private storage, no logs of keys or cards. Dedicated SSH transport is not a boundary against malicious code running under the same Termux UID.

Transport lifecycle: on lost network close/deny protected requests; bounded reconnect only with the fixed reviewed identity and endpoint. SSH local listener establishment alone is not end-to-end readiness. Stop and revoke access explicitly; don't install unattended boot or persistence in this first field test. Inspect actual sockets and owning processes, do not kill arbitrary PIDs. If no authorized private network or compatible SSH/TLS configuration, retain existing working USB setup and report HOLD.

## Offline test

test-m8-private-transport.py plus m8-private-transport.yml use exact frozen Go gateway, real OpenSSH on hosted Linux loopback, independent TLS CAs, synthetic origin with structured V2 denial, and sentinel DB/diagnostic listeners. It verifies Host/TLS/path boundary, wrong host/port, wrong CA/hostname, wrong SSH key and host key, shell and remote forwarding refusal, direct origin/DB/diagnostic forwarding refusal, and tunnel disconnect/reconnect. The Python client overrides only fixture socket destination (not certificate/Host validation); no actual Windows DNS configuration, native SDK authorization, phone network, real card or persistent deployment is tested. Do not claim complete field integration from CI.

## Field acceptance checklist (next Codex task, authorized devices only)

1. Verify current phone boot ID, service/DB PID and start ticks, existing trust anchors, gateway cert SAN/CA, and Windows package manifest; preserve original USB route and existing software. Confirm an authorized private network and connectivity without USB; no network policy bypass.
2. Independently verify exact gateway trust configuration. If necessary, stage gateway-only cert change in approved maintenance window, then recheck origin, gateway, and explicit rollback. New gateway process restarts must be logged; do not reset unrelated origin endurance silently.
3. Validate dedicated restricted transport using installed Termux OpenSSH version and Windows OpenSSH, explicit private bind, local name mapping and loopback 443. If any required parameter, port, host key or certificate cannot be verified, HOLD. Do not weaken checks or expose direct origin.
4. Before activation verify exact gateway-only route and rejected direct origin/DB/diagnostic/shell/SFTP/remote forwarding. Verify wrong CA/name/Host/key/host key denied. Capture sanitized evidence.
5. Build new non-release Windows candidate from fixed source 1e1de17 and actual reviewed core + independently audited SDK artifact 15262098125; bind the reviewed gateway origin, gateway CA DER, unchanged actual deployment ID and signing public key. Preserve current old/USB candidates. Install separately; do not execute third-party network operations.
6. With USB data connection removed, test real synthetic card signing/activation/validation/renewal, device rejection, invalid card, revocation, interruption and reconnect. Record which actual gateway counter/request IDs support the route. Test negative routes and no direct fallback. Reopen application; leave a working approved local candidate, revoke synthetic test cards. Do not claim natural active-session timer or real campus session verification from a probe.
7. Stop/revoke temporary access, or leave a specific approved foreground test connection only with explicit operator authorization. Report exact remaining listeners, rollback points, new build hash and resource samples. Preserve uncompleted 24/72h evidence. No production release/public exposure/PR merges.

## M8.4 direction update — Internet HTTPS via Cloudflare Tunnel (2026-11-29)

Operator decision: keep the verified M8.3 USB route for debugging and rollback. The LAN SSH design above is an internal fallback and was not deployed. The target is a stable public license hostname for the native Windows SDK. **Offline preparation PASS; Internet deployment HOLD.** Account linkage, domain acquisition and public activation each require explicit operator authorization.

### Reviewed boundary

- Windows SDK → public HTTPS hostname and system public trust → Cloudflare TLS edge → cloudflared on the phone → HTTPS gateway 127.0.0.1:18445 → HTTPS authorization origin 127.0.0.1:18443. The edge terminates TLS and can process authorization request bodies. Never include card values in URLs, edge logs or operational evidence. Deployment ID, Ed25519 trust, device proof and both application rate limits remain in place.
- Keep the public DNS name separate from the connector's fixed origin request Host and TLS server name, both `license.example.invalid`. Use the staged gateway-only CA, strict local name verification and `noTLSVerify: false`. The real Windows build embeds the approved public hostname and keeps system public trust; no private origin CA in that build. The existing phone authorization certificate, keys, database and USB trust are preserved.
- Publish one API ingress only, with an anchored four-path allowlist and catch-all 404. Gateway independently rejects other methods, noncanonical targets and prohibited headers. Before Internet activation also validate edge rules for POST on the four exact paths, no caching or response transforms, and narrowly scoped rate control compatible with a non-browser SDK. Gateway limits are shared across callers, not per-client capacity. Do not route admin, diagnostics, PostgreSQL or SSH. Egress 7844 on the authorized phone network must be verified; no inbound port or router mapping.
- If activation is later authorized, stage/swap only the gateway certificate with its saved pair as rollback, verify origin continuity, then separately approve and enable the public route. On failure disable the public route/connector first, restore the verified prior gateway pair if needed, and verify the original USB candidate and origin. No boot/persistence grant is implied.

Inactive parser fixture — no real public hostname or tunnel credentials:

```yaml
# Offline review only. No credentials, no real public hostname.
tunnel: 00000000-0000-0000-0000-000000000000
credentials-file: /nonexistent/chezhi-m84-disabled.json
ingress:
  - hostname: authorization-edge.example.invalid
    path: ^/api/v2/licenses/(challenge|activate|validate|renew)$
    service: https://127.0.0.1:18445
    originRequest:
      httpHostHeader: license.example.invalid
      originServerName: license.example.invalid
      caPool: /nonexistent/chezhi-m84-gateway-ca.pem
      noTLSVerify: false
      connectTimeout: 3s
      tlsTimeout: 3s
  - service: http_status:404
```

### Actual evidence

- [Private OpenSSH fixture 46153132393](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/46153132393) passed and remains evidence for the fallback only. The phone and Windows paths observed at the start were on different subnets. No inter-network SSH attempt or LAN listener was enabled. Dedicated staged LAN authorization was removed and temporary USB maintenance key revocation verified.
- Frozen baseline AQM-AL10, Termux OpenSSH 10.6p2 and cloudflared 2026.11.2. Service 31778, gateway 31858 and PostgreSQL 9374 kept their process start ticks. At 11:56:53 UTC+08:00 RSS was 16.0/10.2/12.4 MiB respectively, sampled CPU 0.0% each and free storage approximately 99 GiB. Origin readiness and Windows USB trusted HTTPS passed. No new gateway certificate was activated, no database writes, and no Cloudflare process/account action.
- Phone cloudflared syntax and 14 offline route checks passed: four positive paths and ten fallback cases. The actual running gateway passed 12 Host/method decisions plus five non-API route refusals and wrong CA rejection. The staged gateway leaf was independently checked on both Windows and Termux for DNS and IP SAN, chain, serverAuth and correspondence with the current gateway key. The independent CA has CA=true and keyCertSign. Exact-tree Windows Go tests: 12 top-level PASS, one POSIX-mode case skipped on Windows.
- Frozen Windows build, approved core and audited SDK: offline AMD64 placeholder build using system trust and unchanged deployment/signing configuration succeeded. EXE SHA256 `f396eb51918edf00868e9cae0c0f92085dd4f21ca74aecb3ac84d775ae2b16c6`. It was neither installed nor run. The already accepted USB candidate remains unchanged.
- Pending: approved domain and Cloudflare account, actual connector/edge traffic, public certificate and SDK interoperability from separate authorized networks, gateway request-ID/metric correlation, synthetic end-to-end license lifecycle over the Internet, and negative endpoint/credential checks on the real edge. No claim of Internet availability or 24/72-hour completion.

References: [Cloudflare routing](https://developers.cloudflare.com/tunnel/concepts/routing/), [origin settings](https://developers.cloudflare.com/tunnel/reference/origin-parameters/), [connector egress](https://developers.cloudflare.com/tunnel/configuration/), [edge custom rules](https://developers.cloudflare.com/waf/custom-rules/).
