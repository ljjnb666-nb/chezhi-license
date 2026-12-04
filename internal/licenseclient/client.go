// Package licenseclient is the online-only P3 reference client, not a
// production Windows SDK. Device key persistence belongs to the caller.
package licenseclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
)

const maxCredentialTTL = 5 * time.Minute

var ErrResponse = errors.New("invalid license server response")
var ErrTransport = errors.New("license server unavailable")
var ErrInput = errors.New("invalid license client configuration or input")

// HTTPError deliberately excludes response text, card keys and URLs.
type HTTPError struct { Status int }
func (e *HTTPError) Error() string { return http.StatusText(e.Status) }

type Client struct {
	origin string
	scope proof.Scope
	trusted ed25519.PublicKey
	http *http.Client
}

// New requires independently provisioned scope and verification key. roots
// may contain a private CA for an isolated deployment; nil uses system roots.
// No insecure TLS option, automatic redirects, cookies, or ambient proxy.
func New(origin string, scope proof.Scope, trusted ed25519.PublicKey, roots *x509.CertPool) (*Client,error) {
	u,err:=url.Parse(origin)
	if err!=nil || u.Scheme!="https" || u.Hostname()=="" || u.User!=nil ||
		(u.Path!="" && u.Path!="/") || u.RawPath!="" || u.RawQuery!="" || u.ForceQuery ||
		u.Fragment!="" || strings.ContainsAny(origin,"#%\r\n") ||
		scope.Deployment==(proof.Digest{}) || scope.Product!="chezhi" || len(trusted)!=ed25519.PublicKeySize {
		return nil,ErrInput
	}
	var zero [32]byte
	if bytes.Equal(trusted,zero[:]) { return nil,ErrInput }
	if roots!=nil { roots=roots.Clone() }
	tr:=&http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12,RootCAs:roots},
		TLSHandshakeTimeout:5*time.Second,ResponseHeaderTimeout:10*time.Second,
		MaxResponseHeaderBytes:8192,MaxIdleConns:4,MaxIdleConnsPerHost:2,IdleConnTimeout:30*time.Second}
	return &Client{origin:"https://"+u.Host,scope:scope,trusted:append(ed25519.PublicKey(nil),trusted...),
		http:&http.Client{Transport:tr,Timeout:15*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}},nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

func exactObject(raw []byte,names ...string) (map[string]json.RawMessage,error) {
	d:=json.NewDecoder(bytes.NewReader(raw))
	t,e:=d.Token()
	if e!=nil || t!=json.Delim('{') { return nil,ErrResponse }
	m:=make(map[string]json.RawMessage,len(names))
	for d.More() {
		k,e:=d.Token();name,ok:=k.(string)
		if e!=nil || !ok { return nil,ErrResponse }
		if _,exists:=m[name];exists { return nil,ErrResponse }
		var v json.RawMessage
		if d.Decode(&v)!=nil || bytes.Equal(bytes.TrimSpace(v),[]byte("null")) { return nil,ErrResponse }
		m[name]=v
		if len(m)>len(names) { return nil,ErrResponse }
	}
	t,e=d.Token()
	if e!=nil || t!=json.Delim('}') { return nil,ErrResponse }
	if _,e=d.Token();e!=io.EOF { return nil,ErrResponse }
	if len(m)!=len(names) { return nil,ErrResponse }
	for _,n:=range names { if _,ok:=m[n];!ok { return nil,ErrResponse } }
	return m,nil
}

func (c *Client) post(ctx context.Context,path string,body map[string]string) (json.RawMessage,error) {
	b,e:=json.Marshal(body)
	if e!=nil { return nil,ErrInput }
	r,e:=http.NewRequestWithContext(ctx,http.MethodPost,c.origin+"/api/v2/licenses/"+path,bytes.NewReader(b))
	if e!=nil { return nil,ErrInput }
	r.Header.Set("Content-Type","application/json")
	resp,e:=c.http.Do(r)
	if e!=nil {
		var certificate *tls.CertificateVerificationError
		var record tls.RecordHeaderError
		if errors.As(e,&certificate) || errors.As(e,&record) { return nil,ErrResponse }
		return nil,ErrTransport
	}
	defer resp.Body.Close()
	if resp.StatusCode!=http.StatusOK { return nil,&HTTPError{Status:resp.StatusCode} }
	media,_,e:=mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if e!=nil || media!="application/json" { return nil,ErrResponse }
	raw,e:=io.ReadAll(io.LimitReader(resp.Body,8193))
	if e!=nil || len(raw)>8192 { return nil,ErrResponse }
	m,e:=exactObject(raw,"version","request_id","data")
	if e!=nil { return nil,e }
	var version,id string
	if json.Unmarshal(m["version"],&version)!=nil || version!="v2" ||
		json.Unmarshal(m["request_id"],&id)!=nil || len(id)==0 || len(id)>128 ||
		id!=resp.Header.Get("X-Request-ID") { return nil,ErrResponse }
	return m["data"],nil
}

func canonicalHex(s string,n int) ([]byte,bool) {
	if len(s)!=2*n { return nil,false }
	b,e:=hex.DecodeString(s)
	return b,e==nil && hex.EncodeToString(b)==s
}
func opName(op proof.Operation) string {
	switch op {
	case proof.Activate:return "activate"
	case proof.Validate:return "validate"
	case proof.Renew:return "renew"
	}
	return ""
}

type challengeReply struct {
	Nonce string `json:"nonce"`
	Epoch uint64 `json:"epoch"`
	Issued int64 `json:"issued_at"`
	Expires int64 `json:"expires_at"`
	Deployment string `json:"deployment"`
	Product string `json:"product"`
	Transcript string `json:"transcript"`
}

type credentialReply struct {
	Valid bool `json:"valid"`
	License string `json:"license_id"`
	Device string `json:"device"`
	KeyID string `json:"key_id"`
	Nonce string `json:"nonce"`
	Deployment string `json:"deployment"`
	Product string `json:"product"`
	Revision uint64 `json:"revision"`
	Issued int64 `json:"issued_at"`
	Expires int64 `json:"expires_at"`
	LicenseExpires int64 `json:"license_expires_at"`
	Transcript string `json:"transcript"`
	Signature string `json:"signature"`
}

func signDevice(key crypto.Signer, transcript []byte) ([]byte,error) {
	h:=sha256.Sum256(transcript)
	raw,e:=key.Sign(rand.Reader,h[:],crypto.SHA256)
	if e!=nil { return nil,ErrInput }
	var rs struct { R,S *big.Int }
	rest,e:=asn1.Unmarshal(raw,&rs)
	n:=elliptic.P256().Params().N
	if e!=nil || len(rest)!=0 || rs.R==nil || rs.S==nil ||
		rs.R.Sign()<=0 || rs.S.Sign()<=0 || rs.R.Cmp(n)>=0 || rs.S.Cmp(n)>=0 { return nil,ErrInput }
	half:=new(big.Int).Rsh(new(big.Int).Set(n),1)
	if rs.S.Cmp(half)>0 { rs.S.Sub(n,rs.S) }
	out:=make([]byte,64)
	rs.R.FillBytes(out[:32]);rs.S.FillBytes(out[32:])
	return out,nil
}

// Authorize always obtains a new online challenge and verifies the response.
// A successful call returns claims, not a persistent authorization decision.
// The caller must deny protected operations after a failed refresh. No
// offline cache or clock rollback resistance is provided here.
func (c *Client) Authorize(ctx context.Context,op proof.Operation,card string,key crypto.Signer) (proof.Credential,error) {
	return c.authorize(ctx,op,card,key,nil,nil,false)
}

// AuthorizeWithLease accepts a device-signed request whose pending nonce
// must already be durably checkpointed by the caller before dispatch.
// Both outputs are returned only after independent verification. It does
// not cache authorization or automatically retry or downgrade.
func (c *Client) AuthorizeWithLease(ctx context.Context,op proof.Operation,card string,key crypto.Signer,request []byte) (proof.Credential,[]byte,error) {
	if len(request)!=234 { return proof.Credential{},nil,ErrInput }
	var grant []byte
	claims,err:=c.authorize(ctx,op,card,key,append([]byte(nil),request...),&grant,false)
	if err!=nil { return proof.Credential{},nil,err }
	return claims,grant,nil
}

// VerifiedDenial is returned only by the dedicated decision exchange after
// signature, current challenge and time verification. It is not a credential.
type VerifiedDenial struct {Reason proof.DenialReason; Revision uint64}
func (e *VerifiedDenial) Error() string {return "verified negative license decision"}

// AuthorizeDecision has no automatic fallback to legacy or lease endpoints.
func (c *Client) AuthorizeDecision(ctx context.Context,op proof.Operation,card string,key crypto.Signer)(proof.Credential,error){
	return c.authorize(ctx,op,card,key,nil,nil,true)
}

// AuthorizeWithLeaseDecision explicitly requests either dual verified positive
// evidence or a verified negative decision. No fallback is performed.
func (c *Client) AuthorizeWithLeaseDecision(ctx context.Context,op proof.Operation,card string,key crypto.Signer,request []byte)(proof.Credential,[]byte,error){
	if len(request)!=234{return proof.Credential{},nil,ErrInput}
	var grant []byte
	claims,err:=c.authorize(ctx,op,card,key,append([]byte(nil),request...),&grant,true)
	if err!=nil{return proof.Credential{},nil,err}
	return claims,grant,nil
}

func verifyDecisionDenial(raw []byte,ch proof.Challenge,trusted ed25519.PublicKey,now time.Time)(*VerifiedDenial,error){
	fields,e:=exactObject(raw,"valid","reason","challenge_hash","issued_at","expires_at","signature")
	if e!=nil||!bytes.Equal(bytes.TrimSpace(fields["valid"]),[]byte("false")){return nil,ErrResponse}
	var d proof.Denial
	var hash,signature string
	if json.Unmarshal(fields["reason"],&d.Reason)!=nil||
		json.Unmarshal(fields["challenge_hash"],&hash)!=nil||
		json.Unmarshal(fields["issued_at"],&d.IssuedAt)!=nil||
		json.Unmarshal(fields["expires_at"],&d.ExpiresAt)!=nil||
		json.Unmarshal(fields["signature"],&signature)!=nil{return nil,ErrResponse}
	h,ok:=canonicalHex(hash,32);sig,ok2:=canonicalHex(signature,64)
	if !ok||!ok2{return nil,ErrResponse}
	copy(d.ChallengeHash[:],h)
	if proof.VerifyDenial(d,ch,trusted,sig,now)!=nil{return nil,ErrResponse}
	return &VerifiedDenial{Reason:d.Reason,Revision:ch.Epoch},nil
}

func (c *Client) authorize(ctx context.Context,op proof.Operation,card string,key crypto.Signer,request []byte,grantOut *[]byte,decision bool) (proof.Credential,error) {
	empty:=proof.Credential{}
	name:=opName(op)
	if name=="" || len(card)==0 || len(card)>100 || key==nil { return empty,ErrInput }
	pub,ok:=key.Public().(*ecdsa.PublicKey)
	if !ok || pub==nil || pub.Curve!=elliptic.P256() || pub.X==nil || pub.Y==nil ||
		!elliptic.P256().IsOnCurve(pub.X,pub.Y) { return empty,ErrInput }
	point:=elliptic.Marshal(pub.Curve,pub.X,pub.Y)
	_,fp,e:=proof.DevicePublicKey(point)
	if e!=nil { return empty,ErrInput }
	hashBytes,e:=hex.DecodeString(license.HashKey(card))
	if e!=nil || len(hashBytes)!=32 { return empty,ErrInput }
	var hash proof.Digest
	copy(hash[:],hashBytes)
	var id proof.LicenseID
	copy(id[:],hashBytes[:12])
	var pending proof.Digest
	if grantOut!=nil {
		q,qs,e:=proof.ParseOfflineRequest(request,c.scope)
		if e!=nil || proof.VerifyOfflineRequest(q,c.scope,qs,time.Now())!=nil ||
			sha256.Sum256(q.PublicKey[:])!=fp { return empty,ErrInput }
		pending=q.Nonce
	}
	public:=hex.EncodeToString(point)
	raw,e:=c.post(ctx,"challenge",map[string]string{"key":card,"public_key":public,"operation":name})
	if e!=nil { return empty,e }
	if _,e=exactObject(raw,"nonce","epoch","issued_at","expires_at","deployment","product","transcript");e!=nil { return empty,e }
	var cr challengeReply
	if json.Unmarshal(raw,&cr)!=nil || cr.Deployment!=hex.EncodeToString(c.scope.Deployment[:]) || cr.Product!=c.scope.Product { return empty,ErrResponse }
	nonce,ok:=canonicalHex(cr.Nonce,32)
	if !ok { return empty,ErrResponse }
	ch:=proof.Challenge{Scope:c.scope,Operation:op,CardHash:hash,Device:fp,Epoch:cr.Epoch,IssuedAt:cr.Issued,ExpiresAt:cr.Expires}
	copy(ch.Nonce[:],nonce)
	transcript,e:=ch.Transcript()
	now:=time.Now()
	if e!=nil || hex.EncodeToString(transcript)!=cr.Transcript || now.Unix()<ch.IssuedAt || now.Unix()>=ch.ExpiresAt {
		return empty,ErrResponse
	}
	sig,e:=signDevice(key,transcript)
	if e!=nil { return empty,e }
	// Ensure the local signer actually holds the requested key.
	if proof.VerifyChallenge(ch,c.scope,op,hash,point,sig,now)!=nil { return empty,ErrInput }
	body:=map[string]string{"key":card,"public_key":public,"nonce":cr.Nonce,"signature":hex.EncodeToString(sig)}
	fields:=[]string{"valid","license_id","device","key_id","nonce","deployment","product","revision","issued_at","expires_at","license_expires_at","transcript","signature"}
	if grantOut!=nil {
		if pending==ch.Nonce { return empty,ErrResponse }
		name="lease/"+name
		body["offline_request"]=hex.EncodeToString(request)
		fields=append(fields,"offline_grant")
	}
	if decision{name="decision/"+name}
	raw,e=c.post(ctx,name,body)
	if e!=nil { return empty,e }
	if decision {
		// Only the exact negative field set can select the negative parser.
		// Unknown/malformed negative payloads never become generic success.
		var kind struct{Valid *bool `json:"valid"`}
		if json.Unmarshal(raw,&kind)!=nil||kind.Valid==nil{return empty,ErrResponse}
		if !*kind.Valid {
			denial,e:=verifyDecisionDenial(raw,ch,c.trusted,time.Now())
			if e!=nil{return empty,e}
			return empty,denial
		}
	}
	response,e:=exactObject(raw,fields...)
	if e!=nil { return empty,e }
	var rr credentialReply
	keyID:=sha256.Sum256(c.trusted)
	if json.Unmarshal(raw,&rr)!=nil || !rr.Valid || rr.License!=hex.EncodeToString(id[:]) ||
		rr.Device!=hex.EncodeToString(fp[:]) || rr.KeyID!=hex.EncodeToString(keyID[:]) || rr.Nonce!=cr.Nonce ||
		rr.Deployment!=hex.EncodeToString(c.scope.Deployment[:]) || rr.Product!=c.scope.Product ||
		rr.Issued<ch.IssuedAt || rr.Revision<ch.Epoch || rr.Revision>ch.Epoch+1 ||
		(op!=proof.Activate && rr.Revision!=ch.Epoch) { return empty,ErrResponse }
	claims:=proof.Credential{Scope:c.scope,License:id,Device:fp,KeyID:keyID,Nonce:ch.Nonce,Revision:rr.Revision,
		IssuedAt:rr.Issued,ExpiresAt:rr.Expires,LicenseExpiresAt:rr.LicenseExpires}
	transcript,e=claims.Transcript()
	if e!=nil || hex.EncodeToString(transcript)!=rr.Transcript ||
		claims.ExpiresAt-claims.IssuedAt>int64(maxCredentialTTL/time.Second) { return empty,ErrResponse }
	sig,ok=canonicalHex(rr.Signature,ed25519.SignatureSize)
	if !ok || proof.VerifyCredential(claims,c.scope,id,fp,c.trusted,sig,time.Now())!=nil { return empty,ErrResponse }
	if grantOut!=nil {
		var encoded string
		if json.Unmarshal(response["offline_grant"],&encoded)!=nil { return empty,ErrResponse }
		wire,valid:=canonicalHex(encoded,271)
		if !valid { return empty,ErrResponse }
		lease,ls,e:=proof.ParseOfflineGrant(wire,c.scope)
		if e!=nil || proof.VerifyOfflineGrant(lease,c.scope,id,fp,pending,claims.Revision,c.trusted,ls,time.Now())!=nil ||
			lease.Revision!=claims.Revision || lease.IssuedAt!=claims.IssuedAt ||
			lease.LicenseExpiresAt!=claims.LicenseExpiresAt { return empty,ErrResponse }
		*grantOut=wire
	}
	return claims,nil
}
