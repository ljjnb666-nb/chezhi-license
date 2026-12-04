//go:build windows && amd64 && cgo

// Stateless online ABI and additive offline proof primitives; no session admission.
package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef int32_t (*chezhi_sign_fn)(void *ctx, const uint8_t *digest32, uint8_t *signature64);
static inline int32_t call_sign(chezhi_sign_fn fn, void *ctx, uint8_t *buf) {
    return fn(ctx, buf, buf + 32);
}
*/
import "C"

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"time"
	"unsafe"

	"chezhi.local/licenseprototype/internal/proof"
	"chezhi.local/licenseprototype/internal/sdk"
)

//export ChezhiLicenseABIVersion
func ChezhiLicenseABIVersion() C.uint32_t { return 1 }

//export ChezhiLicenseAuthorize
func ChezhiLicenseAuthorize(origin *C.uint8_t, originLen C.uint32_t,
	deployment *C.uint8_t, trusted *C.uint8_t, card *C.uint8_t, cardLen C.uint32_t,
	device *C.uint8_t, signer C.chezhi_sign_fn, userContext unsafe.Pointer,
	operation C.uint32_t, output *C.uint8_t, outputLen C.uint32_t) C.int32_t {
	return authorize(origin,originLen,deployment,trusted,card,cardLen,device,signer,userContext,operation,output,outputLen,nil,0)
}

//export ChezhiLicenseAuthorizeWithCA
func ChezhiLicenseAuthorizeWithCA(origin *C.uint8_t, originLen C.uint32_t,
	deployment *C.uint8_t, trusted *C.uint8_t, card *C.uint8_t, cardLen C.uint32_t,
	device *C.uint8_t, signer C.chezhi_sign_fn, userContext unsafe.Pointer,
	operation C.uint32_t, output *C.uint8_t, outputLen C.uint32_t,
	ca *C.uint8_t, caLen C.uint32_t) C.int32_t {
	// Explicit independent DER trust anchor, no global certificate-store
	// changes and no insecure transport option.
	if ca==nil || caLen==0 || caLen>16384 {
		if output!=nil && outputLen==sdk.ResultSize {clear(unsafe.Slice((*byte)(unsafe.Pointer(output)),sdk.ResultSize))}
		return C.int32_t(sdk.InvalidInput)
	}
	return authorize(origin,originLen,deployment,trusted,card,cardLen,device,signer,userContext,operation,output,outputLen,ca,caLen)
}

func authorize(origin *C.uint8_t, originLen C.uint32_t,
	deployment *C.uint8_t, trusted *C.uint8_t, card *C.uint8_t, cardLen C.uint32_t,
	device *C.uint8_t, signer C.chezhi_sign_fn, userContext unsafe.Pointer,
	operation C.uint32_t, output *C.uint8_t, outputLen C.uint32_t,
	ca *C.uint8_t, caLen C.uint32_t) (status C.int32_t) {
	// Buffers are owned by the caller. Fixed-length pointers must be valid;
	// pointers and output must not overlap. ABI cannot validate arbitrary
	// foreign address ranges. Nothing is retained after return.
	if output==nil || outputLen!=sdk.ResultSize { return C.int32_t(sdk.InvalidInput) }
	out:=unsafe.Slice((*byte)(unsafe.Pointer(output)),sdk.ResultSize)
	clear(out)
	defer func(){
		if recover()!=nil { clear(out);status=C.int32_t(sdk.InternalFailure) }
	}()
	if origin==nil || originLen==0 || originLen>2048 || deployment==nil || trusted==nil ||
		card==nil || cardLen==0 || cardLen>100 || device==nil || signer==nil ||
		operation<1 || operation>3 { return C.int32_t(sdk.InvalidInput) }
	var roots *x509.CertPool
	if caLen!=0 {
		cert,err:=x509.ParseCertificate(C.GoBytes(unsafe.Pointer(ca),C.int(caLen)))
		if err!=nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign==0 {
			return C.int32_t(sdk.InvalidInput)
		}
		roots=x509.NewCertPool()
		roots.AddCert(cert)
	}
	var scope proof.Digest
	copy(scope[:],C.GoBytes(unsafe.Pointer(deployment),32))
	pub:=ed25519.PublicKey(C.GoBytes(unsafe.Pointer(trusted),32))
	point:=C.GoBytes(unsafe.Pointer(device),65)
	provider,err:=sdk.NewDeviceSigner(point,func(d [32]byte)(out [64]byte,err error){
		// Foreign callback receives only C-owned temporary memory, not a Go
		// pointer. It must be synchronous and must not retain either pointer.
		buf:=C.calloc(1,96)
		if buf==nil {return out,errors.New("callback buffer allocation failed")}
		defer C.free(buf)
		defer C.memset(buf,0,96)
		copy(unsafe.Slice((*byte)(buf),32),d[:])
		if C.call_sign(signer,userContext,(*C.uint8_t)(buf))!=0 { return out,errors.New("device provider failed") }
		copy(out[:],unsafe.Slice((*byte)(buf),96)[32:])
		return
	})
	if err!=nil {return C.int32_t(sdk.InvalidInput)}
	r,s:=sdk.Authorize(context.Background(),sdk.Config{
		Origin:string(C.GoBytes(unsafe.Pointer(origin),C.int(originLen))),Deployment:scope,TrustedKey:pub,Roots:roots,
	},proof.Operation(operation),string(C.GoBytes(unsafe.Pointer(card),C.int(cardLen))),provider)
	if s==sdk.OK {r.Encode(out)}
	return C.int32_t(s)
}


// Additive ABI v1 extension. Fixed product "chezhi" gives exact wire sizes.
// Request output = pending nonce (32) || canonical signed request (234).
// Grant output = license ID (12) || verified metadata (32).
const offlineRequestOutputSize = 266
const offlineGrantWireSize = 271
const offlineGrantOutputSize = 44

func offlineProvider(device *C.uint8_t, signer C.chezhi_sign_fn, userContext unsafe.Pointer) (*sdk.DeviceSigner,error) {
	if device==nil || signer==nil { return nil,proof.ErrInvalid }
	point:=C.GoBytes(unsafe.Pointer(device),65)
	return sdk.NewDeviceSigner(point,func(d [32]byte)(out [64]byte,err error){
		buf:=C.calloc(1,96)
		if buf==nil {return out,errors.New("callback buffer allocation failed")}
		defer C.free(buf)
		defer C.memset(buf,0,96)
		copy(unsafe.Slice((*byte)(buf),32),d[:])
		if C.call_sign(signer,userContext,(*C.uint8_t)(buf))!=0 {return out,errors.New("device provider failed")}
		copy(out[:],unsafe.Slice((*byte)(buf),96)[32:])
		return
	})
}

//export ChezhiLicenseOfflineABIVersion
func ChezhiLicenseOfflineABIVersion() C.uint32_t { return 1 }

//export ChezhiLicenseCreateOfflineRequest
func ChezhiLicenseCreateOfflineRequest(deployment *C.uint8_t, device *C.uint8_t,
	signer C.chezhi_sign_fn,userContext unsafe.Pointer,output *C.uint8_t,outputLen C.uint32_t)(status C.int32_t) {
	if output==nil || outputLen!=offlineRequestOutputSize {return C.int32_t(sdk.InvalidInput)}
	out:=unsafe.Slice((*byte)(unsafe.Pointer(output)),offlineRequestOutputSize)
	clear(out)
	defer func(){if recover()!=nil {clear(out);status=C.int32_t(sdk.InternalFailure)}}()
	if deployment==nil {return C.int32_t(sdk.InvalidInput)}
	var scope proof.Digest
	copy(scope[:],C.GoBytes(unsafe.Pointer(deployment),32))
	provider,err:=offlineProvider(device,signer,userContext)
	if err!=nil {return C.int32_t(sdk.InvalidInput)}
	raw,nonce,err:=sdk.CreateOfflineRequest(proof.Scope{Deployment:scope,Product:"chezhi"},provider,time.Now().UTC())
	if err!=nil || len(raw)!=offlineRequestOutputSize-32 {return C.int32_t(sdk.InvalidInput)}
	copy(out[:32],nonce[:]);copy(out[32:],raw)
	return C.int32_t(sdk.OK)
}

//export ChezhiLicenseCheckOfflineGrant
func ChezhiLicenseCheckOfflineGrant(deployment *C.uint8_t,trusted *C.uint8_t,
	raw *C.uint8_t,rawLen C.uint32_t,expectedLicense *C.uint8_t,pendingNonce *C.uint8_t,
	minRevision C.uint64_t,device *C.uint8_t,signer C.chezhi_sign_fn,userContext unsafe.Pointer,
	output *C.uint8_t,outputLen C.uint32_t) C.int32_t {
	return checkOfflineGrant(deployment,trusted,raw,rawLen,expectedLicense,pendingNonce,minRevision,device,signer,userContext,output,outputLen,nil,false)
}

//export ChezhiLicenseCheckOfflineGrantForRevalidation
func ChezhiLicenseCheckOfflineGrantForRevalidation(deployment *C.uint8_t,trusted *C.uint8_t,
	raw *C.uint8_t,rawLen C.uint32_t,expectedLicense *C.uint8_t,pendingNonce *C.uint8_t,
	minRevision C.uint64_t,device *C.uint8_t,signer C.chezhi_sign_fn,userContext unsafe.Pointer,
	output *C.uint8_t,outputLen C.uint32_t,cardHash *C.uint8_t) C.int32_t {
	return checkOfflineGrant(deployment,trusted,raw,rawLen,expectedLicense,pendingNonce,minRevision,device,signer,userContext,output,outputLen,cardHash,true)
}

func checkOfflineGrant(deployment *C.uint8_t,trusted *C.uint8_t,
	raw *C.uint8_t,rawLen C.uint32_t,expectedLicense *C.uint8_t,pendingNonce *C.uint8_t,
	minRevision C.uint64_t,device *C.uint8_t,signer C.chezhi_sign_fn,userContext unsafe.Pointer,
	output *C.uint8_t,outputLen C.uint32_t,cardHash *C.uint8_t,revalidate bool)(status C.int32_t) {
	if output==nil || outputLen!=offlineGrantOutputSize {return C.int32_t(sdk.InvalidInput)}
	out:=unsafe.Slice((*byte)(unsafe.Pointer(output)),offlineGrantOutputSize)
	clear(out)
	defer func(){if recover()!=nil {clear(out);status=C.int32_t(sdk.InternalFailure)}}()
	if deployment==nil || trusted==nil || raw==nil || rawLen!=offlineGrantWireSize ||
		expectedLicense==nil || pendingNonce==nil || minRevision>1<<63-1 {return C.int32_t(sdk.InvalidInput)}
	var scope,nonce proof.Digest
	var license proof.LicenseID
	copy(scope[:],C.GoBytes(unsafe.Pointer(deployment),32))
	copy(nonce[:],C.GoBytes(unsafe.Pointer(pendingNonce),32))
	copy(license[:],C.GoBytes(unsafe.Pointer(expectedLicense),12))
	// Zero identity is only for an explicit first import, never a stored grant.
	if (license==(proof.LicenseID{})) != (minRevision==0) {return C.int32_t(sdk.InvalidInput)}
	provider,err:=offlineProvider(device,signer,userContext)
	if err!=nil {return C.int32_t(sdk.InvalidInput)}
	config:=sdk.Config{Deployment:scope,TrustedKey:ed25519.PublicKey(C.GoBytes(unsafe.Pointer(trusted),32))}
	wire:=C.GoBytes(unsafe.Pointer(raw),C.int(rawLen))
	now:=time.Now().UTC()
	var grant proof.OfflineGrant
	if revalidate {
		if cardHash==nil || minRevision==0 {return C.int32_t(sdk.InvalidInput)}
		var hash proof.Digest
		copy(hash[:],unsafe.Slice((*byte)(unsafe.Pointer(cardHash)),32))
		defer clear(hash[:])
		grant,err=sdk.CheckOfflineGrantForRevalidation(config,wire,license,hash,nonce,uint64(minRevision),provider,now)
	} else {
		grant,err=sdk.CheckOfflineGrant(config,wire,license,nonce,uint64(minRevision),provider,now)
	}
	if err!=nil {
		switch {
		case errors.Is(err, proof.ErrOfflineGrantExpired):
			return C.int32_t(sdk.OfflineGrantExpired)
		case errors.Is(err, proof.ErrOfflineGrantClock):
			return C.int32_t(sdk.OfflineGrantClock)
		default:
			return C.int32_t(sdk.UntrustedResponse)
		}
	}
	copy(out[:12],grant.License[:])
	sdk.Result{Revision:grant.Revision,IssuedAt:grant.IssuedAt,ExpiresAt:grant.ExpiresAt,LicenseExpiresAt:grant.LicenseExpiresAt}.Encode(out[12:])
	return C.int32_t(sdk.OK)
}

//export ChezhiLicenseLeaseABIVersion
func ChezhiLicenseLeaseABIVersion() C.uint32_t { return 1 }

//export ChezhiLicenseAuthorizeWithLease
func ChezhiLicenseAuthorizeWithLease(origin *C.uint8_t,originLen C.uint32_t,
	deployment *C.uint8_t,trusted *C.uint8_t,card *C.uint8_t,cardLen C.uint32_t,
	device *C.uint8_t,signer C.chezhi_sign_fn,userContext unsafe.Pointer,
	operation C.uint32_t,request *C.uint8_t,requestLen C.uint32_t,
	output *C.uint8_t,outputLen C.uint32_t,ca *C.uint8_t,caLen C.uint32_t)(status C.int32_t) {
	// All fixed pointers must be valid, non-overlapping and caller-owned.
	// Output = online metadata (32) || independently verified grant (271).
	if output==nil || outputLen!=sdk.LeaseResultSize { return C.int32_t(sdk.InvalidInput) }
	out:=unsafe.Slice((*byte)(unsafe.Pointer(output)),sdk.LeaseResultSize)
	clear(out)
	defer func(){if recover()!=nil {clear(out);status=C.int32_t(sdk.InternalFailure)}}()
	if origin==nil || originLen==0 || originLen>2048 || deployment==nil || trusted==nil ||
		card==nil || cardLen==0 || cardLen>100 || device==nil || signer==nil ||
		operation<1 || operation>3 || request==nil || requestLen!=sdk.LeaseRequestSize ||
		(ca==nil)!=(caLen==0) || caLen>16384 { return C.int32_t(sdk.InvalidInput) }
	var roots *x509.CertPool
	if caLen!=0 {
		cert,err:=x509.ParseCertificate(C.GoBytes(unsafe.Pointer(ca),C.int(caLen)))
		if err!=nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign==0 {
			return C.int32_t(sdk.InvalidInput)
		}
		roots=x509.NewCertPool();roots.AddCert(cert)
	}
	var scope proof.Digest
	copy(scope[:],C.GoBytes(unsafe.Pointer(deployment),32))
	provider,err:=offlineProvider(device,signer,userContext)
	if err!=nil {return C.int32_t(sdk.InvalidInput)}
	result,grant,s:=sdk.AuthorizeWithLease(context.Background(),sdk.Config{
		Origin:string(C.GoBytes(unsafe.Pointer(origin),C.int(originLen))),Deployment:scope,
		TrustedKey:ed25519.PublicKey(C.GoBytes(unsafe.Pointer(trusted),32)),Roots:roots,
	},proof.Operation(operation),string(C.GoBytes(unsafe.Pointer(card),C.int(cardLen))),provider,
		C.GoBytes(unsafe.Pointer(request),C.int(requestLen)))
	if s!=sdk.OK {return C.int32_t(s)}
	if len(grant)!=sdk.LeaseGrantSize {return C.int32_t(sdk.UntrustedResponse)}
	result.Encode(out[:sdk.ResultSize]);copy(out[sdk.ResultSize:],grant)
	return C.int32_t(sdk.OK)
}

// Independent decision ABI v1: 32 bytes online result, one reason byte,
// and 8 bytes big-endian denial revision. Only OK carries online metadata.
// Only a verified precise Denied carries negative metadata. All other
// outcomes (including generic Denied) leave the entire buffer zero.
const decisionOutputSize = sdk.ResultSize + 1 + 8

//export ChezhiLicenseDecisionABIVersion
func ChezhiLicenseDecisionABIVersion() C.uint32_t { return 1 }

//export ChezhiLicenseAuthorizeDecision
func ChezhiLicenseAuthorizeDecision(origin *C.uint8_t,originLen C.uint32_t,
	deployment *C.uint8_t,trusted *C.uint8_t,card *C.uint8_t,cardLen C.uint32_t,
	device *C.uint8_t,signer C.chezhi_sign_fn,userContext unsafe.Pointer,
	operation C.uint32_t,output *C.uint8_t,outputLen C.uint32_t,
	ca *C.uint8_t,caLen C.uint32_t)(status C.int32_t) {
	if output==nil || outputLen!=decisionOutputSize { return C.int32_t(sdk.InvalidInput) }
	out:=unsafe.Slice((*byte)(unsafe.Pointer(output)),decisionOutputSize)
	clear(out)
	defer func(){if recover()!=nil {clear(out);status=C.int32_t(sdk.InternalFailure)}}()
	if origin==nil || originLen==0 || originLen>2048 || deployment==nil || trusted==nil ||
		card==nil || cardLen==0 || cardLen>100 || device==nil || signer==nil ||
		operation<1 || operation>3 || (ca==nil)!=(caLen==0) || caLen>16384 {
		return C.int32_t(sdk.InvalidInput)
	}
	var roots *x509.CertPool
	if caLen!=0 {
		cert,err:=x509.ParseCertificate(C.GoBytes(unsafe.Pointer(ca),C.int(caLen)))
		if err!=nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign==0 {
			return C.int32_t(sdk.InvalidInput)
		}
		roots=x509.NewCertPool();roots.AddCert(cert)
	}
	var scope proof.Digest
	copy(scope[:],C.GoBytes(unsafe.Pointer(deployment),32))
	provider,err:=offlineProvider(device,signer,userContext)
	if err!=nil {return C.int32_t(sdk.InvalidInput)}
	d,s:=sdk.AuthorizeDecision(context.Background(),sdk.Config{
		Origin:string(C.GoBytes(unsafe.Pointer(origin),C.int(originLen))),Deployment:scope,
		TrustedKey:ed25519.PublicKey(C.GoBytes(unsafe.Pointer(trusted),32)),Roots:roots,
	},proof.Operation(operation),string(C.GoBytes(unsafe.Pointer(card),C.int(cardLen))),provider)
	switch s {
	case sdk.OK:
		if d.Reason!=0 || d.DenialRevision!=0 {return C.int32_t(sdk.UntrustedResponse)}
		d.Online.Encode(out[:sdk.ResultSize])
	case sdk.Denied:
		if d.Online!=(sdk.Result{}) {return C.int32_t(sdk.UntrustedResponse)}
		if d.Reason==0 && d.DenialRevision==0 {return C.int32_t(sdk.Denied)}
		if d.Reason<proof.CardExpired || d.Reason>proof.DeviceRecoveryRequired ||
			d.DenialRevision==0 || d.DenialRevision>1<<63-1 {return C.int32_t(sdk.UntrustedResponse)}
		out[sdk.ResultSize]=byte(d.Reason)
		binary.BigEndian.PutUint64(out[sdk.ResultSize+1:],d.DenialRevision)
	}
	return C.int32_t(s)
}

// Separate ABI; no change to older result layouts.
const leaseDecisionOutputSize = sdk.LeaseResultSize + 9

//export ChezhiLicenseLeaseDecisionABIVersion
func ChezhiLicenseLeaseDecisionABIVersion() C.uint32_t { return 1 }

//export ChezhiLicenseAuthorizeWithLeaseDecision
func ChezhiLicenseAuthorizeWithLeaseDecision(origin *C.uint8_t,originLen C.uint32_t,
	deployment *C.uint8_t,trusted *C.uint8_t,card *C.uint8_t,cardLen C.uint32_t,
	device *C.uint8_t,signer C.chezhi_sign_fn,userContext unsafe.Pointer,
	operation C.uint32_t,request *C.uint8_t,requestLen C.uint32_t,
	output *C.uint8_t,outputLen C.uint32_t,ca *C.uint8_t,caLen C.uint32_t)(status C.int32_t) {
	// All fixed pointers must be valid, non-overlapping and caller-owned.
	// Output = positive pair (303) || negative reason (1) and epoch (8).
	if output==nil || outputLen!=leaseDecisionOutputSize { return C.int32_t(sdk.InvalidInput) }
	out:=unsafe.Slice((*byte)(unsafe.Pointer(output)),leaseDecisionOutputSize)
	clear(out)
	defer func(){if recover()!=nil {clear(out);status=C.int32_t(sdk.InternalFailure)}}()
	if origin==nil || originLen==0 || originLen>2048 || deployment==nil || trusted==nil ||
		card==nil || cardLen==0 || cardLen>100 || device==nil || signer==nil ||
		operation<1 || operation>3 || request==nil || requestLen!=sdk.LeaseRequestSize ||
		(ca==nil)!=(caLen==0) || caLen>16384 { return C.int32_t(sdk.InvalidInput) }
	var roots *x509.CertPool
	if caLen!=0 {
		cert,err:=x509.ParseCertificate(C.GoBytes(unsafe.Pointer(ca),C.int(caLen)))
		if err!=nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign==0 {
			return C.int32_t(sdk.InvalidInput)
		}
		roots=x509.NewCertPool();roots.AddCert(cert)
	}
	var scope proof.Digest
	copy(scope[:],C.GoBytes(unsafe.Pointer(deployment),32))
	provider,err:=offlineProvider(device,signer,userContext)
	if err!=nil {return C.int32_t(sdk.InvalidInput)}
	d,grant,s:=sdk.AuthorizeWithLeaseDecision(context.Background(),sdk.Config{
		Origin:string(C.GoBytes(unsafe.Pointer(origin),C.int(originLen))),Deployment:scope,
		TrustedKey:ed25519.PublicKey(C.GoBytes(unsafe.Pointer(trusted),32)),Roots:roots,
	},proof.Operation(operation),string(C.GoBytes(unsafe.Pointer(card),C.int(cardLen))),provider,
		C.GoBytes(unsafe.Pointer(request),C.int(requestLen)))
	switch s {
	case sdk.OK:
		if len(grant)!=sdk.LeaseGrantSize || d.Reason!=0 || d.DenialRevision!=0 {return C.int32_t(sdk.UntrustedResponse)}
		d.Online.Encode(out[:sdk.ResultSize]);copy(out[sdk.ResultSize:sdk.LeaseResultSize],grant)
	case sdk.Denied:
		if d.Online!=(sdk.Result{}) || len(grant)!=0 {return C.int32_t(sdk.UntrustedResponse)}
		if d.Reason==0 && d.DenialRevision==0 {return C.int32_t(sdk.Denied)}
		if d.Reason<proof.CardExpired || d.Reason>proof.DeviceRecoveryRequired ||
			d.DenialRevision==0 || d.DenialRevision>1<<63-1 {return C.int32_t(sdk.UntrustedResponse)}
		out[sdk.LeaseResultSize]=byte(d.Reason)
		binary.BigEndian.PutUint64(out[sdk.LeaseResultSize+1:],d.DenialRevision)
	}
	return C.int32_t(s)
}

func main() {}
