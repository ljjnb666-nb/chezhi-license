package licenseclient

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
	"chezhi.local/licenseprototype/internal/proof"
)

func TestStrictDecisionDenial(t *testing.T){
	now:=time.Unix(1800000000,0)
	pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
	key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
	ch,err:=proof.NewChallenge(proof.Scope{Deployment:sha256.Sum256([]byte("scope")),Product:"chezhi"},proof.Renew,sha256.Sum256([]byte("card")),elliptic.Marshal(key.Curve,key.X,key.Y),7,now)
	if err!=nil{t.Fatal(err)}
	d,err:=proof.NewDenial(ch,proof.CardRevoked,now);if err!=nil{t.Fatal(err)}
	sig,err:=proof.SignDenial(d,priv);if err!=nil{t.Fatal(err)}
	m:=map[string]any{"valid":false,"reason":d.Reason,"challenge_hash":hex.EncodeToString(d.ChallengeHash[:]),"issued_at":d.IssuedAt,"expires_at":d.ExpiresAt,"signature":hex.EncodeToString(sig)}
	raw,_:=json.Marshal(m)
	got,err:=verifyDecisionDenial(raw,ch,pub,now)
	if err!=nil||got.Reason!=proof.CardRevoked||got.Revision!=7{t.Fatal("verified decision",err)}
	for _,field:=range []string{"valid","reason","challenge_hash","issued_at","expires_at","signature"}{
		original:=m[field];delete(m,field);missing,_:=json.Marshal(m)
		if _,err:=verifyDecisionDenial(missing,ch,pub,now);err==nil{t.Fatal("missing field",field)}
		m[field]=nil;null,_:=json.Marshal(m);if _,err:=verifyDecisionDenial(null,ch,pub,now);err==nil{t.Fatal("null",field)}
		m[field]=original
	}
	for _,bad:=range []string{string(raw[:len(raw)-1])+`,"valid":false}`,string(raw[:len(raw)-1])+`,"extra":1}`,string(raw)+" {}"}{
		if _,err:=verifyDecisionDenial([]byte(bad),ch,pub,now);err==nil{t.Fatal("ambiguous decision")}
	}
	m["reason"]=proof.CardExpired;altered,_:=json.Marshal(m)
	if _,err:=verifyDecisionDenial(altered,ch,pub,now);err==nil{t.Fatal("changed reason")}
	ch.Nonce[0]^=1
	if _,err:=verifyDecisionDenial(raw,ch,pub,now);err==nil{t.Fatal("wrong challenge")}
}
