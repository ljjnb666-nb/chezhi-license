// windows-feed-publish writes reviewed catalogs and installers to an existing R2 bucket.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

type r2Store struct {
	client *s3.Client
	bucket string
}

func (store r2Store) Get(ctx context.Context, key string) (updatefeed.Object, error) {
	got, err := store.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &store.bucket, Key: &key})
	var missing *types.NoSuchKey
	if errors.As(err, &missing) {
		return updatefeed.Object{}, updatefeed.ErrObjectMissing
	}
	if err != nil {
		return updatefeed.Object{}, err
	}
	return updatefeed.Object{Body: got.Body, ETag: aws.ToString(got.ETag), SHA256: got.Metadata["sha256"], Metadata: got.Metadata}, nil
}

func (store r2Store) Put(ctx context.Context, key string, body io.ReadSeeker, options updatefeed.PutOptions) error {
	digest, err := hex.DecodeString(options.SHA256)
	if err != nil || len(digest) != 32 {
		return errors.New("invalid object checksum")
	}
	checksum := base64.StdEncoding.EncodeToString(digest)
	put := &s3.PutObjectInput{Bucket: &store.bucket, Key: &key, Body: body, ContentLength: &options.Bytes,
		ContentType: &options.ContentType, CacheControl: &options.Cache, Metadata: options.Metadata, ChecksumSHA256: &checksum}
	if options.Match == "" {
		put.IfNoneMatch = aws.String("*")
	} else {
		put.IfMatch = &options.Match
	}
	_, err = store.client.PutObject(ctx, put)
	var api smithy.APIError
	if errors.As(err, &api) && api.ErrorCode() == "PreconditionFailed" {
		return updatefeed.ErrConcurrentPublish
	}
	return err
}

var accountID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)

func readInput(name string, limit int64) ([]byte, error) {
	input, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer input.Close()
	stat, err := input.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		return nil, errors.New("regular input file required")
	}
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("invalid input size")
	}
	return data, nil
}

func readPublicKeys(name string) ([]ed25519.PublicKey, error) {
	data, err := readInput(name, 1024)
	if err != nil {
		return nil, err
	}
	return updatefeed.ParsePublicKeys(data)
}

func readReviewKey(name string) (ed25519.PublicKey, error) {
	data, err := readInput(name, 1024)
	if err != nil {
		return nil, err
	}
	block, tail := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(tail) != 0 {
		return nil, errors.New("expected a PEM review public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("expected a dedicated Ed25519 review public key")
	}
	return key, nil
}

func run(args []string, out io.Writer) error {
	var req updatefeed.PublishRequest
	f := flag.NewFlagSet("windows-feed-publish", flag.ContinueOnError)
	account := f.String("account", "", "approved Cloudflare account ID")
	bucket := f.String("bucket", "", "existing private R2 bucket")
	envelope := f.String("envelope", "", "signed catalog envelope file")
	keyFile := f.String("keys", "", "active hex Ed25519 public keys")
	packageKeyFile := f.String("setup-keys", "", "independent hex Ed25519 Setup public keys for self-signed scope")
	previousKeyFile := f.String("previous-keys", "", "historical public keys for the pinned prior catalog")
	approval := f.String("approval", "", "signed review record from the Owner console")
	reviewKeyFile := f.String("review-key", "", "independently pinned review public key")
	setup := f.String("setup", "", "Windows Setup file")
	recoveryKey := f.String("recovery-key", "", "independently pinned recovery authority in hexadecimal")
	recoveryGrant := f.String("recovery-grant", "", "canonical offline recovery grant")
	recoverySignature := f.String("recovery-signature", "", "detached raw recovery signature")
	f.StringVar(&req.Channel, "channel", "", "stable or internal")
	f.StringVar(&req.Previous, "previous", "", "expected currently deployed catalog SHA256")
	f.Uint64Var(&req.Floor, "floor", 0, "first trusted publication sequence")
	f.BoolVar(&req.Initialize, "initialize", false, "explicitly initialize an unpublished channel")
	f.BoolVar(&req.Withdraw, "withdraw", false, "publish a signed withdrawal")
	selfSigned := f.Bool("self-signed", false, "select the independent Ed25519 Setup publication scope")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !accountID.MatchString(*account) || !bucketName.MatchString(*bucket) {
		return errors.New("approved account ID and existing private bucket required")
	}
	keys, err := readPublicKeys(*keyFile)
	if err != nil {
		return err
	}
	if *selfSigned {
		req.Schema = updatefeed.SelfSignedSchema
		req.PackageKeys, err = readPublicKeys(*packageKeyFile)
		if err != nil {
			return err
		}
	} else if *packageKeyFile != "" {
		return errors.New("Setup Ed25519 keys require the self-signed scope")
	}
	if *previousKeyFile != "" {
		if req.Initialize || req.Previous == "" {
			return errors.New("historical keys require the expected digest of an existing publication")
		}
		req.PreviousKeys, err = readPublicKeys(*previousKeyFile)
		if err != nil {
			return err
		}
	}
	req.ReviewKey, err = readReviewKey(*reviewKeyFile)
	if err != nil {
		return err
	}
	if *recoveryKey != "" || *recoveryGrant != "" || *recoverySignature != "" {
		authority, err := readPublicKeys(*recoveryKey)
		if err != nil || len(authority) != 1 {
			return errors.New("one independent recovery public key required")
		}
		raw, err := readInput(*recoveryGrant, updatefeed.MaxRecoveryGrant)
		if err != nil {
			return err
		}
		signature, err := readInput(*recoverySignature, ed25519.SignatureSize)
		if err != nil {
			return err
		}
		req.Recovery = &updatefeed.PublicationRecovery{Authority: authority[0], Grant: raw, Signature: signature}
	}
	req.Audience = *account + "/" + *bucket
	req.Approval, err = readInput(*approval, updatefeed.ApprovalLimit)
	if err != nil {
		return err
	}
	req.Envelope, err = readInput(*envelope, 48<<10)
	if err != nil {
		return err
	}
	if *setup != "" {
		f, err := openSetup(*setup)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("regular Setup file required")
		}
		req.Setup = f
		if !*selfSigned {
			req.VerifySetupPublisher = func(expected string) error { return verifySetupPublisher(f, expected) }
		}
	}
	access, secret := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
	if access == "" || secret == "" {
		return errors.New("credentials for the existing R2 bucket are required")
	}
	client := s3.New(s3.Options{
		Region: "auto", BaseEndpoint: aws.String("https://" + *account + ".r2.cloudflarestorage.com"), UsePathStyle: true,
		Credentials:                credentials.NewStaticCredentialsProvider(access, secret, os.Getenv("AWS_SESSION_TOKEN")),
		HTTPClient:                 &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	result, err := updatefeed.Publish(ctx, r2Store{client, *bucket}, keys, req, time.Now)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
