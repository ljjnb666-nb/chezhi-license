# M9 server operations deployment candidate

## Boundaries

The existing owner session and management gateway protect GET /?view=server and GET /server.webmanifest. The public licensing gateway is unchanged. The server allows only fixed filter values. The panel reads private, typed JSON at ~/.chezhi-m9/snapshot.json. It cannot select a file or connect to an arbitrary host. No HTTP operation starts a process. All responses use no-store and the PWA manifest has no service worker or offline data cache. The system has no public diagnostics, backup-download or export route added by M9.

The collector projects the R2 health contract over a fixed source set. Its output distinguishes connector readiness, process visibility, TLS and gateway behavior, source readiness, PostgreSQL connection acceptance, and independent public observations. Measurements are unknown when unavailable or too old. A PostgreSQL acceptance check is distinct from a database integrity test. An Access edge redirect never establishes authenticated administration health.

The public licensing contract sends an invalid JSON field to existing V2 input validation, with no card or credentials. An independent cloud sample can be exported from the Worker observability log and imported as an atomically replaced, mode-0600 ~/.chezhi-m9/external.json. In the candidate this handoff remains manual, and the display expires it after 15 minutes. The panel reports unknown and missed observations separately from availability. No cloud log token belongs on the phone. A future independently authenticated admin probe requires separate scope approval.

Log summaries contain timestamp, service and fixed error enums. The disconnect count is a count of retained connection events, not outage incidents. Rotation limits historical coverage. The backup collector verifies the latest complete archive, reports full decode separately, and allows the panel to show an authentic local restore exercise marker only when an authorized operator records it. A checksum or decoder result can never infer restore success. Archive availability above the collector's safety bound stays unknown.

## Installation after approval

1. Verify the CI build commit and Android ARM64 artifact hashes on Windows and on the phone. Preserve the exact existing source binary, management-gateway binary, digest files, TLS assets, runit entries, and current controller configuration. Verify the latest independent database backup and the existing USB rollback path. Use the existing controlled M8 maintenance procedure for binary replacement, including the separate binary/digest gate.
2. Install collect.py and optionally opsctl.py into a new private ~/.chezhi-m9 directory with directory 0700 and file 0700. Write the exact active source commit to deployment-version as a mode-0600 file, after verifying the binary. Do not extract or copy credentials into this directory. Run the collector once and inspect only the sanitized snapshot.
3. Supervise the collector as its own Termux runit service with collect.py watch and an independent bounded log. Preserve the existing R2 process. Check that the snapshot file is owned by the Termux user and private. Set the runit readiness gate based on a fresh actual sample. Absent Termux:API, unavailable /proc readings and restricted Android properties are displayed as unknown.
4. Under an approved maintenance window, upgrade the authorization source and management gateway. Keep the V2 gateway and both Tunnel configurations as they are. Verify unauthenticated and wrong-role refusal, existing four-route behavior, owner HTTPS login, the event filter, certificate validation, USB fallback and connector independence on the real phone. Verify device browser access. The M12 [acceptance matrix](../../../M12-ACCEPTANCE.md) records PWA installation and use as removed from the release scope.
5. If any gate fails, stop only the new collector, restore the previous management-gateway binary and source binary with their original trusted digest, then use the original controllers. The old versions ignore the new private snapshot directory. Do not reinitialize the database.

## Local operator candidate

opsctl.py is a separate Termux-only program. Its fixed operation names are backup-now, restart-license-tunnel and restart-health-monitor. The program accepts no additional arguments, requires an interactive confirmation, serializes local invocations and appends a safe audit record before invoking the existing controller. The normal controller locks and state machines still apply. Timeout is ambiguous, so reconcile service state and the audit record before retrying. Do not expose this CLI through HTTP, CGI, a shell panel, a WebSocket or remote forwarding.

Management Tunnel stop and database restore stay in private, existing runbooks. Adding future browser controls requires a separate authenticated capability design, CSRF, fresh identity proof and operation-specific confirmation. No role is authorized for HTTP mutation by this candidate.

## Independent Worker

Use the existing R2 worker and the example Wrangler configuration. WorkersDev and preview URLs remain disabled, there is no fetch handler or custom route, and only Cron and the private Durable Object are used. Use a dedicated onboarded mail sender subdomain and a verified recipient. Audit DNS before creating provider-only verification records. Avoid disturbing existing MX/SPF/DMARC configurations. Keep live configuration and destination addresses untracked. Verify cloud scheduler output, one controlled alert/recovery sequence, and actual delivered email independently.

## Isolation checks

The dedicated CI workflow tests PostgreSQL on an isolated fixture, Go race/vet, Android ARM64 server and gateways, collector privacy, alert transitions and desktop/mobile browser login/filter/stale rendering. CI fixture values are synthetic. They are never loaded into the real server data directory.
## Operational UI refinement

The owner-only read-only panel now distinguishes missing/stale/future snapshots, shows resource percentages only for valid current samples, and summarizes local services, public observations, certificates and backup/restore independently. A partial or missing probe cannot produce an all-normal summary. The certificate warning window is 14 days and the daily backup age advisory is 48 hours; neither modifies deployment policy. A historical restore marker is independent of current archive checks. No new routes, collector writes, service restart buttons or monitoring credentials are introduced. Actual phone telemetry and the manually imported independent public sample remain operational acceptance gates.
