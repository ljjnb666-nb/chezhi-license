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

// A separate durable issuance budget, not the normal validation budget.
const automaticLeaseHourlyLimit = 4
const automaticLeaseWindowSeconds = 3600

var errAutomaticLeaseBudget = errors.New("automatic lease issuance budget exhausted")

type signedAuthorizationWithLease struct {
	Online signedCredential
	Offline []byte
	Denial signedDenial
}

// Atomic transaction used only by the explicit automatic lease route.
// The server transport separately enforces its opt-in and rate budget.
// In V10 the actor constraint rejects the insert and the entire exchange
// rolls back. It must never silently fall back to the administrator actor.
func (p *postgresStore) authorizeProofAndAutomaticLease(ctx context.Context, nonce proof.Digest,
	scope proof.Scope, op proof.Operation, cardHash proof.Digest, public, signature, request []byte,
	signer *serverSigner, signedDecision ...bool) (signedAuthorizationWithLease, error) {
	if signer == nil || len(signer.private) != ed25519.PrivateKeySize ||
		scope != signer.policy.scope || len(request) == 0 || len(request) > 512 {
		return signedAuthorizationWithLease{}, proof.ErrInvalid
	}
	// Own the input bytes across the transaction.
	raw := append([]byte(nil), request...)
	var provisional []byte
	var negative signedDenial
	var denial *signedDenial
	if len(signedDecision)>0 && signedDecision[0] {
		// A malformed or foreign offline request cannot elicit a precise denial.
		q, sig, e := proof.ParseOfflineRequest(raw, scope)
		if e != nil || proof.VerifyOfflineRequest(q, scope, sig, time.Now().UTC()) != nil ||
			sha256.Sum256(q.PublicKey[:]) != sha256.Sum256(public) || q.Nonce == nonce {
			return signedAuthorizationWithLease{}, proof.ErrInvalid
		}
		denial=&negative
	}
	online, err := p.authorizeProofWithDecision(ctx, nonce, scope, op, cardHash, public, signature,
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
			deployment := hex.EncodeToString(scope.Deployment[:])
			cardID := hex.EncodeToString(grant.License[:])
			device := hex.EncodeToString(grant.Device[:])
			// All contenders for this card hold the same authoritative card
			// row lock through commit. Count committed issuance, not requests;
			// a failed or ambiguous response can recover with a fresh nonce.
			var replay, exhausted bool
			err = tx.QueryRowContext(ctx, `SELECT EXISTS(
				SELECT 1 FROM chezhi_offline_activation.issuance WHERE deployment=$1 AND nonce=$2),
				EXISTS(SELECT 1 FROM chezhi_offline_activation.issuance
				WHERE deployment=$1 AND card_id=$3 AND device=$4 AND revision=$5
				AND actor='automatic' AND issued_at>$6 OFFSET $7 LIMIT 1)`,
				deployment,nonceText,cardID,device,grant.Revision,
				now.Unix()-automaticLeaseWindowSeconds,automaticLeaseHourlyLimit-1).Scan(&replay,&exhausted)
			if err!=nil { return errDatabase }
			if replay { return errOfflineReplay }
			if exhausted { return errAutomaticLeaseBudget }
			var inserted string
			err = tx.QueryRowContext(ctx, `INSERT INTO chezhi_offline_activation.issuance
				(deployment,nonce,request_sha256,card_id,device,revision,issued_at,expires_at,grant_sha256,actor)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'automatic')
				ON CONFLICT (deployment,nonce) DO NOTHING RETURNING nonce`,
				deployment, nonceText, hex.EncodeToString(reqDigest[:]),
				cardID, device, grant.Revision,
				grant.IssuedAt, grant.ExpiresAt, hex.EncodeToString(grantDigest[:])).Scan(&inserted)
			if errors.Is(err, sql.ErrNoRows) { return errOfflineReplay }
			if err != nil || inserted != nonceText { return errDatabase }
			provisional = wire
			return nil
		},denial)
	if err != nil { return signedAuthorizationWithLease{}, err }
	return signedAuthorizationWithLease{Online: online, Offline: provisional, Denial: negative}, nil
}
