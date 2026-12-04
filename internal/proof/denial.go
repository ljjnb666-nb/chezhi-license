package proof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"time"
)

type DenialReason byte

const (
	CardExpired DenialReason = 1
	CardRevoked DenialReason = 2
	DeviceMismatch DenialReason = 3
	DeviceRecoveryRequired DenialReason = 4
)

const DenialTTL = 30*time.Second

// Denial is a negative, short-lived receipt, never authorization. The
// challenge digest binds scope, full card hash, device, nonce, operation,
// epoch and validity interval. It is not reusable as a success receipt.
type Denial struct {
	ChallengeHash Digest
	Reason DenialReason
	IssuedAt int64
	ExpiresAt int64
}

func NewDenial(c Challenge,reason DenialReason,now time.Time)(Denial,error){
	raw,err:=c.Transcript()
	if err!=nil{return Denial{},err}
	exp:=now.Add(DenialTTL).Unix()
	if exp>c.ExpiresAt{exp=c.ExpiresAt}
	d:=Denial{ChallengeHash:sha256.Sum256(raw),Reason:reason,IssuedAt:now.Unix(),ExpiresAt:exp}
	if d.IssuedAt<c.IssuedAt{return Denial{},ErrInvalid}
	if _,err:=d.Transcript();err!=nil{return Denial{},err}
	return d,nil
}

func (d Denial) Transcript()([]byte,error){
	if d.ChallengeHash==(Digest{})||d.Reason<CardExpired||d.Reason>DeviceRecoveryRequired||
		!validTime(d.IssuedAt)||!validTime(d.ExpiresAt)||d.ExpiresAt<=d.IssuedAt||
		d.ExpiresAt-d.IssuedAt>int64(DenialTTL/time.Second){return nil,ErrInvalid}
	b:=append([]byte("CHEZHI/DENIAL/V2\x00"),d.ChallengeHash[:]...)
	b=append(b,byte(d.Reason))
	b=appendInt(b,d.IssuedAt)
	return appendInt(b,d.ExpiresAt),nil
}

func SignDenial(d Denial,private ed25519.PrivateKey)([]byte,error){
	if len(private)!=ed25519.PrivateKeySize{return nil,ErrInvalid}
	canonical:=ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
	if !canonical.Equal(private){return nil,ErrInvalid}
	raw,err:=d.Transcript()
	if err!=nil{return nil,err}
	return ed25519.Sign(canonical,raw),nil
}

// The expected challenge MUST be the current locally signed challenge;
// trusted is independently provisioned, never taken from response data.
func VerifyDenial(d Denial,c Challenge,trusted ed25519.PublicKey,sig []byte,now time.Time)error{
	ch,err:=c.Transcript()
	if err!=nil||d.ChallengeHash!=sha256.Sum256(ch)||d.IssuedAt<c.IssuedAt||
		d.ExpiresAt>c.ExpiresAt||now.Unix()<d.IssuedAt||now.Unix()>=d.ExpiresAt||
		len(trusted)!=ed25519.PublicKeySize||len(sig)!=ed25519.SignatureSize{return ErrInvalid}
	raw,err:=d.Transcript()
	if err!=nil||!ed25519.Verify(trusted,raw,sig){return ErrInvalid}
	return nil
}
