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

type signedCredential struct {
	Claims proof.Credential
	Signature []byte
}

// authorizeProof is the internal server-side authorization entry point.
// Only a trusted server caller may select scope, TTL and signing key. It
// is exposed only through the configured V2 HTTPS endpoint. Never return the provisional result if commit fails or is
// uncertain. Signing failure rolls back both binding and nonce consumption.
func (p *postgresStore) authorizeProof(ctx context.Context, nonce proof.Digest, scope proof.Scope,
	op proof.Operation, cardHash proof.Digest, public, signature []byte,
	private ed25519.PrivateKey, ttl time.Duration) (signedCredential, error) {
	return p.authorizeProofTransaction(ctx, nonce, scope, op, cardHash, public, signature, private, ttl, nil)
}

// The optional extension runs before commit with the same authenticated
// card lock and consumed challenge. It may not perform external side effects.
func (p *postgresStore) authorizeProofTransaction(ctx context.Context, nonce proof.Digest, scope proof.Scope,
	op proof.Operation, cardHash proof.Digest, public, signature []byte,
	private ed25519.PrivateKey, ttl time.Duration,
	extend func(context.Context, *sql.Tx, signedCredential) error) (signedCredential, error) {
	return p.authorizeProofWithDecision(ctx,nonce,scope,op,cardHash,public,signature,private,ttl,extend,nil)
}

type signedDenial struct {
	Claims proof.Denial
	Signature []byte
}

// Internal candidate: opt-in only. No HTTP route is attached yet.
// A business rejection is committed as a consumed challenge, without a
// binding write. Bad proof, stale epoch, storage and signing failures
// still roll back and return neither kind of evidence.
func (p *postgresStore) authorizeProofDecision(ctx context.Context,nonce proof.Digest,scope proof.Scope,
	op proof.Operation,cardHash proof.Digest,public,signature []byte,private ed25519.PrivateKey,
	ttl time.Duration)(signedCredential,signedDenial,error){
	var denial signedDenial
	receipt,err:=p.authorizeProofWithDecision(ctx,nonce,scope,op,cardHash,public,signature,private,ttl,nil,&denial)
	if err!=nil{return signedCredential{},signedDenial{},err}
	return receipt,denial,nil
}

func (p *postgresStore) authorizeProofWithDecision(ctx context.Context,nonce proof.Digest,scope proof.Scope,
	op proof.Operation,cardHash proof.Digest,public,signature []byte,private ed25519.PrivateKey,ttl time.Duration,
	extend func(context.Context,*sql.Tx,signedCredential)error,denial *signedDenial)(signedCredential,error){
	if len(private) != ed25519.PrivateKeySize || ttl < time.Second ||
		ttl > proof.CredentialTTL || ttl%time.Second != 0 {
		return signedCredential{}, proof.ErrInvalid
	}
	var provisional signedCredential
	err := p.consumeProofChallenge(ctx, nonce, scope, op, cardHash, public, signature,
		func(ctx context.Context, tx *sql.Tx, c proof.Challenge) error {
			card, _, err := lockSecureCard(ctx, tx, cardHash, public, op == proof.Activate)
			if err != nil {
				if denial==nil{return err}
				var reason proof.DenialReason
				switch {
				case errors.Is(err,errCardRevoked):reason=proof.CardRevoked
				case errors.Is(err,errCardExpired):reason=proof.CardExpired
				case errors.Is(err,errDeviceMismatch):reason=proof.DeviceMismatch
				case errors.Is(err,errLegacyBinding),errors.Is(err,errBindingRecovery):reason=proof.DeviceRecoveryRequired
				default:return err
				}
				now,e:=databaseProofTime(ctx,tx)
				if e!=nil{return e}
				claims,e:=proof.NewDenial(c,reason,now)
				if e!=nil{return e}
				sig,e:=proof.SignDenial(claims,private)
				if e!=nil{return e}
				*denial=signedDenial{Claims:claims,Signature:sig}
				return nil
			}
			// The post-mutation epoch is the authoritative credential
			// revision, including earlier legacy transitions.
			epoch, err := lockCardEpoch(ctx, tx, cardHash)
			if err != nil {
				return err
			}
			now, err := databaseProofTime(ctx, tx)
			if err != nil {
				return err
			}
			id, err := hex.DecodeString(card.ID)
			if err != nil || len(id) != len(proof.LicenseID{}) {
				return errDatabase
			}
			var licenseID proof.LicenseID
			copy(licenseID[:], id)
			claims := proof.Credential{
				Scope: scope, License: licenseID, Device: c.Device,
				KeyID: sha256.Sum256(private[ed25519.SeedSize:]), Nonce: c.Nonce,
				Revision: epoch, IssuedAt: now.Unix(), ExpiresAt: now.Add(ttl).Unix(),
			}
			if card.Expires != nil {
				claims.LicenseExpiresAt = card.Expires.Unix()
				if claims.ExpiresAt > claims.LicenseExpiresAt {
					claims.ExpiresAt = claims.LicenseExpiresAt
				}
			}
			if claims.ExpiresAt <= claims.IssuedAt {
				return errSecureBinding
			}
			sig, err := proof.SignCredential(claims, private)
			if err != nil {
				return err
			}
			provisional = signedCredential{Claims: claims, Signature: sig}
			if extend != nil {
				return extend(ctx, tx, provisional)
			}
			return nil
		})
	if err != nil {
		return signedCredential{}, err
	}
	return provisional, nil
}
