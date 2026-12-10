package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"

	"chezhi.local/licenseprototype/internal/proof"
)

var errOfflineReplay = errors.New("offline activation request already consumed")

// offlineOwner verifies the authenticated owner session, current account
// revision and password under the same account fence as the business write.
// The transport must separately enforce HTTPS, Origin, CSRF and the shared
// account rate budget before calling issueOfflineGrant.
func offlineOwner(ctx context.Context, tx *sql.Tx, password string) error {
	session, ok := ctx.Value(sharedSessionKey{}).(string)
	if !ok || len(session) != 64 || len(password) == 0 || len(password) > 128 {
		return errSessionInvalid
	}
	if _, ok := ctx.Value(accountRevisionKey{}).(int64); !ok {
		return errSessionInvalid
	}
	if _, err := lockAccountRevision(ctx, tx, false); err != nil {
		return err
	}
	var credential ownerCredential
	err := tx.QueryRowContext(ctx, `SELECT o.version,o.salt,o.digest
		FROM chezhi_owner o JOIN chezhi_sessions s ON s.principal='admin'
		AND s.role='owner' AND s.revision=o.revision
		WHERE o.singleton AND s.token_digest=$1 AND s.expires>clock_timestamp()`, session).
		Scan(&credential.Version, &credential.Salt, &credential.Digest)
	if errors.Is(err, sql.ErrNoRows) {
		return errSessionInvalid
	}
	if err != nil {
		return errDatabase
	}
	salt, e1 := hex.DecodeString(credential.Salt)
	digest, e2 := hex.DecodeString(credential.Digest)
	if e1 != nil || e2 != nil || credential.Version != 1 || len(salt) != 32 || len(digest) != 32 {
		return errDatabase
	}
	if subtle.ConstantTimeCompare(deriveOwner(password, salt, ownerRounds), digest) != 1 {
		return errSessionInvalid
	}
	return nil
}

// issueOfflineGrant is a development-only transaction, not a registered
// HTTP route. The owner selects a card and approves the observed auth epoch.
// The raw signed device request contains no card secret. The current policy
// is loaded independently from PostgreSQL, not from the request.
func (p *postgresStore) issueOfflineGrant(ctx context.Context, cardID proof.LicenseID, expectedEpoch uint64,
	raw []byte, password string, signer *serverSigner) ([]byte, error) {
	if cardID == (proof.LicenseID{}) || expectedEpoch == 0 || expectedEpoch > 1<<63-1 ||
		len(raw) == 0 || len(raw) > 512 || signer == nil || len(signer.private) != ed25519.PrivateKeySize {
		return nil, proof.ErrInvalid
	}
	var provisional []byte
	err := p.transaction(ctx, nil, func(ctx context.Context, tx *sql.Tx) error {
		if err := offlineOwner(ctx, tx, password); err != nil {
			return err
		}
		policy, err := readSigningPolicy(ctx, tx)
		if err != nil {
			return err
		}
		if policy == nil || policy.scope != signer.policy.scope || !policy.public.Equal(signer.policy.public) ||
			!policy.public.Equal(signer.private.Public()) {
			return proof.ErrInvalid
		}
		q, sig, err := proof.ParseOfflineRequest(raw, policy.scope)
		if err != nil {
			return err
		}
		now, err := databaseProofTime(ctx, tx)
		if err != nil {
			return err
		}
		if err := proof.VerifyOfflineRequest(q, policy.scope, sig, now); err != nil {
			return err
		}
		id := hex.EncodeToString(cardID[:])
		var hashText string
		var epoch int64
		err = tx.QueryRowContext(ctx, "SELECT hash,auth_epoch FROM chezhi_cards WHERE id=$1 FOR UPDATE", id).
			Scan(&hashText, &epoch)
		if errors.Is(err, sql.ErrNoRows) {
			return errSecureBinding
		}
		if err != nil || epoch <= 0 {
			return errDatabase
		}
		if uint64(epoch) != expectedEpoch {
			return errChallengeInvalid
		}
		hash, err := hex.DecodeString(hashText)
		if err != nil || len(hash) != 32 {
			return errDatabase
		}
		var cardHash proof.Digest
		copy(cardHash[:], hash)
		// Verify again after any card lock wait. Binding and signed output
		// remain provisional until the issuance ledger insert and commit.
		now, err = databaseProofTime(ctx, tx)
		if err != nil {
			return err
		}
		if err := proof.VerifyOfflineRequest(q, policy.scope, sig, now); err != nil {
			return err
		}
		deployment := hex.EncodeToString(policy.scope.Deployment[:])
		nonce := hex.EncodeToString(q.Nonce[:])
		var consumed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM chezhi_offline_activation.issuance
			WHERE deployment=$1 AND nonce=$2)`, deployment, nonce).Scan(&consumed); err != nil {
			return errDatabase
		}
		if consumed {
			return errOfflineReplay
		}
		card, _, err := lockSecureCard(ctx, tx, cardHash, q.PublicKey[:], true)
		if err != nil {
			return err
		}
		revision, err := lockCardEpoch(ctx, tx, cardHash)
		if err != nil {
			return err
		}
		now, err = databaseProofTime(ctx, tx)
		if err != nil {
			return err
		}
		if err := proof.VerifyOfflineRequest(q, policy.scope, sig, now); err != nil {
			return err
		}
		if _, err := lockAccountRevision(ctx, tx, false); err != nil {
			return err
		}
		device := sha256.Sum256(q.PublicKey[:])
		grant := proof.OfflineGrant{Scope: policy.scope, License: cardID, Device: device,
			KeyID: sha256.Sum256(policy.public), Nonce: q.Nonce, Revision: revision,
			IssuedAt: now.Unix(), ExpiresAt: now.Add(proof.OfflineGrantTTL).Unix()}
		if card.Expires != nil {
			grant.LicenseExpiresAt = card.Expires.Unix()
			if grant.ExpiresAt > grant.LicenseExpiresAt {
				grant.ExpiresAt = grant.LicenseExpiresAt
			}
		}
		if grant.ExpiresAt <= grant.IssuedAt {
			return errSecureBinding
		}
		signature, err := proof.SignOfflineGrant(grant, signer.private)
		if err != nil {
			return err
		}
		wire, err := proof.EncodeOfflineGrant(grant, signature)
		if err != nil {
			return err
		}
		reqDigest, grantDigest := sha256.Sum256(raw), sha256.Sum256(wire)
		var inserted string
		err = tx.QueryRowContext(ctx, `INSERT INTO chezhi_offline_activation.issuance
			(deployment,nonce,request_sha256,card_id,device,revision,issued_at,expires_at,grant_sha256,actor)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'admin')
			ON CONFLICT (deployment,nonce) DO NOTHING RETURNING nonce`,
			deployment, nonce, hex.EncodeToString(reqDigest[:]), id, hex.EncodeToString(device[:]),
			revision, grant.IssuedAt, grant.ExpiresAt, hex.EncodeToString(grantDigest[:])).Scan(&inserted)
		if errors.Is(err, sql.ErrNoRows) {
			return errOfflineReplay
		}
		if err != nil || inserted != nonce {
			return errDatabase
		}
		provisional = wire
		return nil
	})
	if err != nil {
		return nil, err
	}
	return provisional, nil
}

// Request expiry is checked against DB time, never against the operator PC.
// Retention is intentionally immutable in this slice: production lifecycle
// and backup verification must preserve consumed nonces across recovery.
