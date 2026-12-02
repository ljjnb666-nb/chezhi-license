# M8.6 administration acceptance

Recorded on 2026-11-30 China Standard Time. The management path is deployed and browser sign-in works. Acceptance remains conditional while the remaining checks are open.

| Check | Evidence |
| --- | --- |
| Phone origin | Existing frozen server 63c3ab685703166e85212c7eda5eb24393389da6 returned 200 on strict-TLS loopback readiness. PostgreSQL accepted local connections. |
| Isolation | Management gateway and connector metrics bind to 127.0.0.1:18447 and 127.0.0.1:18448. Management Tunnel uses an exact hostname, pinned private CA, TLS hostname verification, required Access validation, and a 404 fallback. |
| Edge and gateway | Public unauthenticated and forged identity requests redirected to Access. Loopback requests with missing or forged tokens returned 403. Wrong host, diagnostics, backup and license routes returned 404. Wrong CA and hostname failed TLS validation. Gateway returned no-store. |
| Existing license path | The original license domain passed public TLS and denied management, backup, export and diagnostic paths with 404. PIDs of the original source, PostgreSQL, license V2 gateway and connector remained unchanged across the management deployment. |
| Browser and roles | Windows Edge opened the actual admin login after Cloudflare Access. The owner signed in and the overview and issue pages were observed. |
| Synthetic issue and activation | The admin issued one zero-value internal test card. The Windows Internet candidate displayed successful license validation. A read-only phone SQL query confirmed one matching card with activation and device binding. The same card was revoked through Edge and a second read-only SQL query confirmed the revocation. |
| Private backup | The 2026-11-29 scheduled database archive passed its stored checksum and complete pg_restore decode. The archive contains 68 TOC entries. This check did not run a restore into a database. Backup download and export are blocked on the management gateway. |
| Persistence | Gateway and connector run under an independent runit supervisor with bounded log rotation. The dedicated Termux:Boot entry ran manually and left both services ready. Cold boot was outside this window. |
| Local software gates | Go tests and vet passed. The Android/arm64 executable and native Android resolver were deployed with verified hashes. No GitHub check suite was reported for the gateway commit at observation time. |

## Troubleshooting evidence

An authenticated browser initially reached a gateway 403. A diagnostic recorded only the JWKS DNS failure category. The Android Go build uses an adjacent resolver compiled with Termux clang to use system getaddrinfo. The gateway still verifies the JWKS HTTPS host and certificate and verifies the JWT independently. Edge subsequently displayed the management login and the owner overview.

At 02:03:41 CST, the management gateway PID 9695 used 16,296 KiB RSS and 0.0% cumulative process CPU. The connector PID 9048 used 46,576 KiB RSS and 1.4% cumulative process CPU. The connector health endpoint and authorization origin readiness both returned 200.

Android management binary SHA-256: f69e0a890704c3ea3a5203053c2d564607bac61f0c475d48bfbbb4515e5facd5
Android resolver SHA-256: 9e435ad58567341b98afd4f6629b52ae705f01e066a67edabfdd3d493fc820d3

## Pending checks

Client revalidation after full process exit, administrator logout, phone browser layout, member-role enforcement with a test identity, unbind and remaining business write flows, cold boot, and 24/72-hour stability. Use the rollback procedure in DEPLOYMENT.md to disable only the management ingress.
The Windows close action minimized the candidate to the notification area and retained the original PID, so the displayed pre-revocation state does not establish revalidation. A clean relaunch is required to close that check.
