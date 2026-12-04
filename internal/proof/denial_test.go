package proof

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"
)

func TestDenialChallengeBinding(t *testing.T){
	now:=time.Unix(1800000000,0)
	pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
	device,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
	scope:=Scope{Deployment:sha256.Sum256([]byte("deployment")),Product:"chezhi"}
	c,err:=NewChallenge(scope,Renew,sha256.Sum256([]byte("card")),elliptic.Marshal(device.Curve,device.X,device.Y),7,now)
	if err!=nil{t.Fatal(err)}
	for _,reason:=range []DenialReason{CardExpired,CardRevoked,DeviceMismatch,DeviceRecoveryRequired}{
		d,err:=NewDenial(c,reason,now);if err!=nil{t.Fatal(err)}
		sig,err:=SignDenial(d,priv);if err!=nil{t.Fatal(err)}
		if VerifyDenial(d,c,pub,sig,now)!=nil{t.Fatal("valid denial")}
		for _,mutate:=range []func(*Challenge){
			func(c *Challenge){c.Nonce[0]^=1},func(c *Challenge){c.CardHash[0]^=1},
			func(c *Challenge){c.Device[0]^=1},func(c *Challenge){c.Scope.Deployment[0]^=1},
			func(c *Challenge){c.Operation=Activate},func(c *Challenge){c.Epoch++},
		}{other:=c;mutate(&other);if VerifyDenial(d,other,pub,sig,now)==nil{t.Fatal("challenge substitution")}}
		altered:=d;altered.Reason=CardExpired;if altered.Reason==reason{altered.Reason=CardRevoked}
		if VerifyDenial(altered,c,pub,sig,now)==nil{t.Fatal("reason tampering")}
		if VerifyDenial(d,c,pub,sig,now.Add(DenialTTL))==nil{t.Fatal("expired denial")}
		bad:=append([]byte(nil),sig...);bad[0]^=1
		if VerifyDenial(d,c,pub,bad,now)==nil{t.Fatal("bad signature")}
		if VerifyDenial(d,c,make(ed25519.PublicKey,32),sig,now)==nil{t.Fatal("wrong signer")}
	}
	if _,err:=NewDenial(c,0,now);err==nil{t.Fatal("unknown reason")}
	if _,err:=NewDenial(c,CardExpired,now.Add(ChallengeTTL));err==nil{t.Fatal("expired challenge")}
}
