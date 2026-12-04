package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"chezhi.local/licenseprototype/internal/proof"
)

type signedAuthorizationWithLease struct {
	Online signedCredential
	Offline []byte
}

// Candidate internal transaction. No public call site until migration,
// explicit issuance policy, and the versioned SDK contract are reviewed.
// In V10 the actor constraint rejects the insert and the entire exchange
// rolls back. It must never silently fall back to the administrator actor.
func (p *postgresStore) authorizeProofAndAutomaticLease(ctx context.Context, nonce proof.Digest,
	scope proof.Scope, op proof.Operation, cardHash proof.Digest, public, signature, request []byte,
	signer *serverSigner) (signedAuthorizationWithLease, error) {
	if signer == nil || len(signer.private) != ed25519.PrivateKeySize ||
		scope != signer.policy.scope || len(request) == 0 || len(request) > 512 {
		return signedAuthorizationWithLease{}, proof.ErrInvalid
	}
	// Own the input bytes across the transaction.
	raw := append([]byte(nil), request...)
	var provisional []byte
	online, err := p.authorizeProofTransaction(ctx, nonce, scope, op, cardHash, public, signature,
		signer.private, onlineCredentialTTL, func(ctx context.Context, tx *sql.Tx, online signedCredential) error {
			policy, err := readSigningPolicy(ctx, tx)
			if err != nil { return err }
			if policy == nil || policy.scope != scope || !policy.public.Equal(signer.policy.public) ||
				!policy.public.Equal(signer.private.Public()) {
				return proof.ErrInvalid
			}
			now, err := databaseProofTime(ctx, tx)
			if err != nil { return err }
			wire, err := buildAutomaticOfflineLease(online, raw, scope, signer.private, now)
			if err != nil { return err }
			grant, _, err := proof.ParseOfflineGrant(wire, scope)
			if err != nil { return err }
			reqDigest, grantDigest := sha256.Sum256(raw), sha256.Sum256(wire)
			nonceText := hex.EncodeToString(grant.Nonce[:])
			var inserted string
			err = tx.QueryRowContext(ctx, `INSERT INTO chezhi_offline_activation.issuance
				(deployment,nonce,request_sha256,card_id,device,revision,issued_at,expires_at,grant_sha256,actor)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'automatic')
				ON CONFLICT (deployment,nonce) DO NOTHING RETURNING nonce`,
				hex.EncodeToString(scope.Deployment[:]), nonceText, hex.EncodeToString(reqDigest[:]),
				hex.EncodeToString(grant.License[:]), hex.EncodeToString(grant.Device[:]), grant.Revision,
				grant.IssuedAt, grant.ExpiresAt, hex.EncodeToString(grantDigest[:])).Scan(&inserted)
			if errors.Is(err, sql.ErrNoRows) { return errOfflineReplay }
			if err != nil || inserted != nonceText { return errDatabase }
			provisional = wire
			return nil
		})
	if err != nil { return signedAuthorizationWithLease{}, err }
	return signedAuthorizationWithLease{Online: online, Offline: provisional}, nil
}
