package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"time"

	"chezhi.local/licenseprototype/internal/proof"
)

// Automatic issuance must be narrower than manual first activation.
// This helper constructs a signed grant only from an authenticated online
// decision AND a fresh device-signed request. It does not authorize a card,
// persist an issuance, or expose an HTTP route. A future caller MUST invoke
// it inside the authoritative card/epoch transaction, enforce a distinct
// automatic issuance policy and insert an immutable ledger row before
// returning any bytes. A previously issued credential is NOT sufficient
// to authorize a new lease outside that transaction.
const automaticOfflineLeaseTTL = proof.OfflineGrantTTL

func buildAutomaticOfflineLease(online signedCredential, raw []byte, scope proof.Scope,
	private ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if len(private) != ed25519.PrivateKeySize || len(raw) == 0 || len(raw) > 512 {
		return nil, proof.ErrInvalid
	}
	public := private.Public().(ed25519.PublicKey)
	c := online.Claims
	if err := proof.VerifyCredential(c, scope, c.License, c.Device, public, online.Signature, now); err != nil {
		return nil, err
	}
	q, sig, err := proof.ParseOfflineRequest(raw, scope)
	if err != nil {
		return nil, err
	}
	if err := proof.VerifyOfflineRequest(q, scope, sig, now); err != nil {
		return nil, err
	}
	if sha256.Sum256(q.PublicKey[:]) != c.Device || q.Nonce == c.Nonce {
		return nil, proof.ErrInvalid
	}
	// Anchor the lease to the authenticated decision, never to a later
	// delivery/retry or client clock. No extension beyond the paid term.
	grant := proof.OfflineGrant{
		Scope: scope, License: c.License, Device: c.Device, KeyID: c.KeyID,
		Nonce: q.Nonce, Revision: c.Revision, IssuedAt: c.IssuedAt,
		ExpiresAt: c.IssuedAt + int64(automaticOfflineLeaseTTL/time.Second),
		LicenseExpiresAt: c.LicenseExpiresAt,
	}
	if grant.LicenseExpiresAt != 0 && grant.ExpiresAt > grant.LicenseExpiresAt {
		grant.ExpiresAt = grant.LicenseExpiresAt
	}
	if now.Unix() >= grant.ExpiresAt {
		return nil, proof.ErrInvalid
	}
	signature, err := proof.SignOfflineGrant(grant, private)
	if err != nil {
		return nil, err
	}
	return proof.EncodeOfflineGrant(grant, signature)
}
