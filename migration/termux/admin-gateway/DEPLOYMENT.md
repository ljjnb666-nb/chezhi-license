# M8.6 Administrative access on Termux

The administration hostname uses a dedicated Cloudflare Tunnel. The public license hostname and its connector use their existing configuration. The management connector targets HTTPS on 127.0.0.1:18447. Its metrics listener uses 127.0.0.1:18448. The gateway uses the existing authorization origin on 127.0.0.1:18443. PostgreSQL, SSH, diagnostics, and the license APIs have no management ingress rules.

The application in Cloudflare Access covers the exact admin hostname. Configure a single explicitly authorized identity with a 30-minute application session. The connector validates the Access token and the gateway separately checks the signed assertion, issuer, exact single audience, time bounds, subject, and email. The original admin password, CSRF, and role checks still apply. Responses carry no-store. Backup archives and exports remain available through the trusted USB workflow.

## Build and configuration

1. Run go test ./... and go vet ./... from this directory.
2. Build with GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o admin-gateway . and verify the SHA-256 of the transferred binary.
3. Build the adjacent resolver on Termux with clang -O2 -Wall -Wextra -Werror android-resolver/resolve-jwks.c -o resolve-jwks. Install both executables next to each other with mode 0700. The helper uses Android getaddrinfo only to resolve the configured Cloudflare Access team host. The Go transport still performs HTTPS hostname and certificate checks.
4. In the private service directory, provision access.conf with the team name, app audience, and approved email on separate lines. Install the existing origin trust CA, an independent admin gateway server certificate with SAN matching the admin hostname, and its private CA certificate. Keep credentials and private keys at mode 0600. The hostname is fixed in admin_gateway.go and adminctl for this deployment. Changing it requires a reviewed build and corresponding TLS, Access, and tunnel settings.
5. Adapt tunnel.example.yml, install the two services with their down markers and svlogd log directories, and validate the ingress rules before adding DNS. The final ingress rule must return 404. For a fresh device, run the local gateway with the audited configuration and confirm real loopback TLS, rejected bad host and trust anchors, and default deny before bringing up the connector.
6. Verify that the dedicated connector is ready, publish its DNS route, confirm Access redirects, and have the administrator verify both login prompts in the browser. Install the independent boot entry only after these checks.

## Operate and roll back

Run ~/.chezhi-admin-gateway/adminctl status to check both services and connector readiness. Run ~/.chezhi-admin-gateway/adminctl stop to stop the management connector first, then the gateway, and persist a disabled marker. To resume after fixing the cause, remove only that marker and run adminctl start after reviewing the gate configuration.

For full rollback, stop the two services, remove or disable only the management hostname DNS record, and archive the 95-chezhi-admin boot entry. Keep Access in place while withdrawing DNS. The dedicated connector and immutable preflight binary can be retained for review. The public license tunnel, authorization server, PostgreSQL database, and USB path are independent of this procedure. Do not commit the actual connector JSON, Access configuration, private keys, tokens, or card values.