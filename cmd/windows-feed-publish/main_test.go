package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type fixtureObject struct {
	body         []byte
	etag, digest string
	cache        string
	metadata     map[string]string
}

func TestReviewedReleaseAndWithdrawalThroughS3Conditions(t *testing.T) {
	for _, schema := range []string{updatefeed.Schema, updatefeed.SelfSignedSchema} {
		t.Run(schema, func(t *testing.T) { testReviewedReleaseAndWithdrawal(t, schema) })
	}
}

func testReviewedReleaseAndWithdrawal(t *testing.T, schema string) {
	var mu sync.Mutex
	objects := map[string]fixtureObject{}
	errorResponse := func(w http.ResponseWriter, status int, code string) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code></Error>", code)
	}
	var calls int
	catalogKey := "catalogs/internal.json"
	if schema == updatefeed.SelfSignedSchema {
		catalogKey = "self-signed/" + catalogKey
	}
	catalogPath := "/isolated-releases/" + catalogKey
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=isolated-fixture/") {
			errorResponse(w, 403, "AccessDenied")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		calls++
		obj, exists := objects[r.URL.Path]
		switch r.Method {
		case http.MethodGet:
			if !exists {
				errorResponse(w, 404, "NoSuchKey")
				return
			}
			w.Header().Set("ETag", obj.etag)
			w.Header().Set("x-amz-meta-sha256", obj.digest)
			for key, value := range obj.metadata {
				w.Header().Set("x-amz-meta-"+key, value)
			}
			_, _ = w.Write(obj.body)
		case http.MethodPut:
			if r.Header.Get("If-Match") == "" && r.Header.Get("If-None-Match") != "*" {
				t.Error("unconditional object write")
				errorResponse(w, 400, "InvalidRequest")
				return
			}
			if (r.Header.Get("If-None-Match") == "*" && exists) ||
				(r.Header.Get("If-Match") != "" && (!exists || r.Header.Get("If-Match") != obj.etag)) {
				errorResponse(w, 412, "PreconditionFailed")
				return
			}
			body, err := io.ReadAll(r.Body)
			sum := sha256.Sum256(body)
			if err != nil || r.ContentLength != int64(len(body)) || r.Header.Get("x-amz-checksum-sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
				t.Error("PUT body or SHA256 checksum did not match the wire contract")
				errorResponse(w, 400, "BadDigest")
				return
			}
			etag := fmt.Sprintf("\"%x\"", sum)
			meta := make(map[string]string)
			for _, key := range []string{"recovery-authority", "recovery-epoch", "recovery-grant"} {
				if value := r.Header.Get("x-amz-meta-" + key); value != "" {
					meta[key] = value
				}
			}
			objects[r.URL.Path] = fixtureObject{body, etag, r.Header.Get("x-amz-meta-sha256"), r.Header.Get("Cache-Control"), meta}
			w.Header().Set("ETag", etag)
		default:
			t.Error("unexpected S3 method")
			errorResponse(w, 405, "MethodNotAllowed")
		}
	}))
	defer server.Close()
	store := r2Store{client: s3.New(s3.Options{
		Region: "auto", BaseEndpoint: aws.String(server.URL), UsePathStyle: true, HTTPClient: server.Client(),
		Credentials:                credentials.NewStaticCredentialsProvider("isolated-fixture", "test-only", ""),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}), bucket: "isolated-releases"}
	releasePub, releaseKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reviewPub, reviewKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	audience := strings.Repeat("a", 32) + "/isolated-releases"
	setup := []byte("only an isolated signed-catalog fixture payload")
	setupHash := sha256.Sum256(setup)
	setupKey, setupSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeRequest := func(version string, sequence uint64, previous string, withdraw bool) (updatefeed.PublishRequest, string) {
		t.Helper()
		catalog := updatefeed.Catalog{Schema: schema, Channel: "internal", Sequence: sequence, Issued: now,
			Expires: now.Add(time.Hour)}
		var payload io.ReadSeeker
		if !withdraw {
			catalog.Release = &updatefeed.Release{Version: version, Commit: strings.Repeat("c", 40), Policy: "normal", Bytes: int64(len(setup)),
				PackageSHA256: hex.EncodeToString(setupHash[:]), PublisherSHA256: strings.Repeat("b", 64)}
			if schema == updatefeed.SelfSignedSchema {
				catalog.Release.PublisherSHA256 = ""
				signature, err := updatefeed.SignPackageClaim("internal", *catalog.Release, setupSigner)
				if err != nil {
					t.Fatal(err)
				}
				catalog.Release.PackageSignature = signature
			}
			payload = bytes.NewReader(setup)
		}
		raw, err := json.Marshal(catalog)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := json.Marshal(map[string][]byte{"catalog": raw, "signature": ed25519.Sign(releaseKey, raw)})
		if err != nil {
			t.Fatal(err)
		}
		sha := sha256.Sum256(raw)
		digest := hex.EncodeToString(sha[:])
		proof, err := updatefeed.SignApproval(updatefeed.Approval{Audience: audience, Channel: "internal",
			Digest: digest, Sequence: sequence, Revision: 7, Withdraw: withdraw, Issued: now, Expires: now.Add(time.Hour)}, reviewKey, now)
		if err != nil {
			t.Fatal(err)
		}
		request := updatefeed.PublishRequest{Schema: schema, Channel: "internal", Audience: audience, Approval: proof, ReviewKey: reviewPub, Previous: previous,
			Floor: 20, Initialize: previous == "", Withdraw: withdraw, Envelope: envelope, Setup: payload,
			VerifySetupPublisher: func(pin string) error {
				if pin != strings.Repeat("b", 64) {
					return errors.New("unexpected fixture publisher")
				}
				return nil
			}}
		if schema == updatefeed.SelfSignedSchema {
			request.VerifySetupPublisher = nil
			request.PackageKeys = []ed25519.PublicKey{setupKey}
		}
		return request, digest
	}
	activeKeys := []ed25519.PublicKey{releasePub}
	publish := func(req updatefeed.PublishRequest) (updatefeed.PublishResult, error) {
		return updatefeed.Publish(context.Background(), store, activeKeys, req, clock)
	}
	first, digest := makeRequest("1.2.0", 20, "", false)
	bad := first
	bad.Audience = strings.Repeat("b", 32) + "/isolated-releases"
	if _, err := publish(bad); err == nil {
		t.Fatal("cross-bucket approval accepted")
	}
	bad = first
	bad.ReviewKey = releasePub
	if _, err := publish(bad); err == nil {
		t.Fatal("release key accepted as review key")
	}
	bad = first
	bad.Approval = nil
	if _, err := publish(bad); err == nil {
		t.Fatal("unsigned approval accepted")
	}
	if schema == updatefeed.SelfSignedSchema {
		bad = first
		bad.PackageKeys = []ed25519.PublicKey{releasePub}
		if _, err := publish(bad); err == nil {
			t.Fatal("catalog key accepted as Setup key")
		}
		bad.PackageKeys = []ed25519.PublicKey{reviewPub}
		if _, err := publish(bad); err == nil {
			t.Fatal("review key accepted as Setup key")
		}
	}
	mu.Lock()
	before := calls
	mu.Unlock()
	if before != 0 {
		t.Fatal("invalid approval accessed storage")
	}
	bad = first
	bad.Setup = strings.NewReader("tampered fixture")
	if _, err := publish(bad); err == nil {
		t.Fatal("tampered package published")
	}
	if result, err := publish(first); err != nil || result.Digest != digest || result.Revision != 7 {
		t.Fatalf("initial publish: %+v %v", result, err)
	}
	if result, err := publish(first); err != nil || result.Digest != digest {
		t.Fatalf("idempotent publish: %+v %v", result, err)
	}
	stale, _ := makeRequest("1.2.1", 20, digest, false)
	if _, err := publish(stale); !errors.Is(err, updatefeed.ErrConcurrentPublish) {
		t.Fatalf("accepted same sequence with different contents: %v", err)
	}
	a, _ := makeRequest("1.2.1", 21, digest, false)
	b, _ := makeRequest("1.2.2", 21, digest, false)
	competing := make(chan error, 2)
	go func() { _, err := publish(a); competing <- err }()
	go func() { _, err := publish(b); competing <- err }()
	one, two := <-competing, <-competing
	if !((one == nil && errors.Is(two, updatefeed.ErrConcurrentPublish)) || (two == nil && errors.Is(one, updatefeed.ErrConcurrentPublish))) {
		t.Fatalf("concurrent publication outcomes: %v, %v", one, two)
	}
	current, err := store.Get(context.Background(), catalogKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(current.Body)
	current.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct{ Catalog []byte }
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	currentDigest := sha256.Sum256(envelope.Catalog)
	remove, withdrawDigest := makeRequest("", 22, hex.EncodeToString(currentDigest[:]), true)
	if result, err := publish(remove); err != nil || result.Digest != withdrawDigest || !result.Withdraw {
		t.Fatalf("withdrawal: %+v %v", result, err)
	}
	now = now.Add(2 * time.Hour)
	planned, err := updatefeed.PlanRenewalForSchema(remove.Envelope, []ed25519.PublicKey{releasePub}, schema, "internal", withdrawDigest, now, time.Hour)
	if err != nil || planned.Sequence != 23 || planned.Release != nil {
		t.Fatalf("expired withdrawal renewal: %+v %v", planned, err)
	}
	renew, renewDigest := makeRequest("", planned.Sequence, withdrawDigest, true)
	plannedRaw, err := json.Marshal(planned)
	if err != nil {
		t.Fatal(err)
	}
	plannedDigest := sha256.Sum256(plannedRaw)
	if hex.EncodeToString(plannedDigest[:]) != renewDigest {
		t.Fatal("reviewed withdrawal differs from the prepared renewal")
	}
	invalidReview := renew
	invalidReview.Approval = remove.Approval
	if _, err := publish(invalidReview); err == nil {
		t.Fatal("prior review authorized the renewed envelope")
	}
	if result, err := publish(renew); err != nil || result.Digest != renewDigest || !result.Withdraw {
		t.Fatalf("withdrawal renewal: %+v %v", result, err)
	}
	retired, _ := makeRequest("", 24, renewDigest, true)
	nextPub, nextKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	releaseKey = nextKey
	activeKeys = []ed25519.PublicKey{nextPub}
	rotation, rotationDigest := makeRequest("", 24, renewDigest, true)
	if _, err := publish(rotation); err == nil {
		t.Fatal("rotation accepted an unknown prior signature")
	}
	rotation.PreviousKeys = []ed25519.PublicKey{releasePub}
	badPrevious := rotation
	badPrevious.Previous = strings.Repeat("d", 64)
	if _, err := publish(badPrevious); !errors.Is(err, updatefeed.ErrConcurrentPublish) {
		t.Fatalf("historical key authorized an unpinned prior catalog: %v", err)
	}
	retired.PreviousKeys = rotation.PreviousKeys
	if _, err := publish(retired); err == nil {
		t.Fatal("retired key authorized an incoming catalog")
	}
	if result, err := publish(rotation); err != nil || result.Digest != rotationDigest || !result.Withdraw {
		t.Fatalf("retired-key transition: %+v %v", result, err)
	}
	rotation.PreviousKeys = nil
	if result, err := publish(rotation); err != nil || result.Digest != rotationDigest {
		t.Fatalf("idempotent new-key publication: %+v %v", result, err)
	}
	maximum, maximumDigest := makeRequest("", ^uint64(0), rotationDigest, true)
	if _, err := publish(maximum); err != nil {
		t.Fatal(err)
	}
	resumedKey, resumedSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority, root, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	releaseKey = resumedSigner
	activeKeys = []ed25519.PublicKey{resumedKey}
	reset, resetDigest := makeRequest("", 20, maximumDigest, true)
	reset.PreviousKeys = []ed25519.PublicKey{nextPub}
	if _, err := publish(reset); !errors.Is(err, updatefeed.ErrConcurrentPublish) {
		t.Fatalf("recovery bypassed without independent authority: %v", err)
	}
	grant := updatefeed.RecoveryGrant{Schema: updatefeed.RecoverySchema, Channel: "internal", Epoch: 2, Floor: 20,
		CatalogKeys: []string{hex.EncodeToString(resumedKey)}}
	if schema == updatefeed.SelfSignedSchema {
		grant.Schema = updatefeed.SelfSignedRecoverySchema
		grant.PackageKeys = []string{hex.EncodeToString(setupKey)}
	}
	rawGrant, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	reset.Recovery = &updatefeed.PublicationRecovery{Authority: authority, Grant: rawGrant, Signature: ed25519.Sign(nextKey, rawGrant)}
	if _, err := publish(reset); err == nil {
		t.Fatal("retired catalog key authorized recovery")
	}
	reset.Recovery.Signature = ed25519.Sign(root, rawGrant)
	if result, err := publish(reset); err != nil || result.Sequence != 20 || result.Digest != resetDigest || !result.Withdraw {
		t.Fatalf("independent epoch reset: %+v %v", result, err)
	}
	if _, err := publish(reset); err != nil {
		t.Fatalf("retrying the committed recovery: %v", err)
	}
	normal, _ := makeRequest("1.2.3", 21, resetDigest, false)
	if _, err := publish(normal); err == nil {
		t.Fatal("normal publication removed the recovered epoch")
	}
	normal.Recovery = reset.Recovery
	if _, err := publish(normal); err != nil {
		t.Fatalf("first release in recovered epoch: %v", err)
	}
	if _, err := publish(reset); !errors.Is(err, updatefeed.ErrConcurrentPublish) {
		t.Fatalf("recovery grant replay accepted: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(objects) != 2 || objects[catalogPath].cache != "no-store" || !bytes.Equal(objects[catalogPath].body, normal.Envelope) || objects[catalogPath].metadata["recovery-epoch"] != "2" {
		t.Fatal("withdrawal did not replace only the non-cacheable catalog object")
	}
}
