# Offline administrator password recovery

Recovery is an operator action on the server controlling the existing PostgreSQL deployment. It is available as `db-owner-reset`. Password entry requires a real terminal. The command accepts only the database name and the existing signing deployment ID as arguments.

## Before maintenance

1. Use a reviewed recovery executable built from this version and a protected backup of the active database. Verify the archive, the current service readiness and the current signing deployment ID before stopping the service.
2. Use the existing migration-account PostgreSQL URL file, readable only by the operator. On Unix/Termux use mode 0600. On Windows, restrict the file ACL to the current operator, Local System and built-in Administrators. The command rejects symlinks, nonregular files, and files that grant access outside these boundaries. Point `CHEZHI_DATABASE_URL_FILE` at that file. Use a literal loopback PostgreSQL TCP address.
3. Confirm the database name and the signing deployment ID against independent deployment records. The ID is the existing public value displayed by `db-signing-info`, not the signing key. Keep PostgreSQL running. Stop the application instances and suppress automatic application restarts until the reset completes. The exclusive deployment lease is required and is held from before the password prompt through commit.

## Run and verify

```text
chezhi-license db-owner-reset <database-name> <existing-deployment-id>
```

Enter the new password and its confirmation in the hidden terminal prompts. Use at least 14 Unicode characters and at most 128 UTF-8 bytes. Save the password in the operator's password manager. Run from the device console or authorized local maintenance terminal, without terminal recording. The password is never accepted as a command argument, environment setting or file. A runtime role, different database name, mismatched cluster/database binding, wrong signing deployment ID, active deployment, or another recovery attempt is rejected.

One transaction advances the owner and account revisions, replaces the salted password verifier, revokes the administrator's sessions and appends the audit record. The existing `password_changed` action is recorded with the fixed actor `local_operator` so earlier compatible release readers can consume the audit. This does not attribute the action to a named human. Other members' sessions, cards, orders, plans, bindings, signing policy and deployment identity are preserved. The running application binary need not be replaced for the reset.

Start the existing managed application and restore its previous automatic-start settings. Verify readiness through USB and from the public V2 endpoint. Sign in using a new private browser session; verify the new password succeeds, an old administrator session is rejected, and a dedicated pre-existing test entitlement can still authorize. Do not paste the password or session token into evidence. The public authorization API is briefly unavailable while the application is stopped.

## Error and rollback

Before commit, failure rolls back the entire account operation. If the database reports an unknown commit outcome, stop and check which password works after restoring service; do not retry automatically. Keep the existing binary and database in place. If a committed password is unusable, repeat the authorized recovery with a new operator-chosen password. Do not restore the entire business database merely to undo a password reset. An isolated verified backup remains the disaster recovery point.

## Future local manager

A manager may open this fixed command in a visible local maintenance terminal, report its sanitized outcome, and restrict launch to the operator role. The interface accepts only the pinned database and deployment identifiers. It does not relay the password through IPC, accept arbitrary arguments or expose the command through an HTTP handler.
