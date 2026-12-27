// windows-feed-sign signs an offline Windows catalog with a dedicated Ed25519 key.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

func run(args []string) error {
	if len(args) > 0 && args[0] == "recovery" {
		return signRecovery(args[1:], updatefeed.Schema)
	}
	if len(args) > 0 && args[0] == "recovery-self-signed" {
		return signRecovery(args[1:], updatefeed.SelfSignedSchema)
	}
	schema, releaseArgs := updatefeed.Schema, 4
	if len(args) > 0 && args[0] == "self-signed" {
		schema, releaseArgs = updatefeed.SelfSignedSchema, 5
		args = args[1:]
	}
	if len(args) != 3 && len(args) != releaseArgs {
		return errors.New("usage: windows-feed-sign [self-signed] catalog.json catalog-key.pem new-output-directory [verified-Setup.exe [setup-key.pem]]")
	}
	private, err := readSigningKey(args[1])
	if err != nil {
		return err
	}
	defer clear(private)
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	input, err := io.ReadAll(io.LimitReader(f, updatefeed.MaxFeed+1))
	if err != nil {
		return err
	}
	if len(input) > updatefeed.MaxFeed {
		return errors.New("catalog input exceeds size limit")
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.DisallowUnknownFields()
	var catalog updatefeed.Catalog
	if err := dec.Decode(&catalog); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("extra input after catalog")
	}
	if catalog.Schema != schema {
		return errors.New("catalog schema does not match the signing command")
	}
	if catalog.Channel == updatefeed.PublicStable && catalog.Expires.IsZero() && !catalog.Issued.IsZero() {
		catalog.Expires = updatefeed.PublicExpiry(catalog.Issued)
	}
	if catalog.Release == nil {
		if len(args) != 3 {
			return errors.New("withdrawal catalogs cannot include an installer")
		}
	} else {
		if len(args) != releaseArgs {
			return errors.New("a release catalog requires the exact verified Setup")
		}
		if err := verifySetup(args[3], *catalog.Release); err != nil {
			return err
		}
		if schema == updatefeed.SelfSignedSchema {
			setupKey, err := readSigningKey(args[4])
			if err != nil {
				return err
			}
			defer clear(setupKey)
			if bytes.Equal(private.Public().(ed25519.PublicKey), setupKey.Public().(ed25519.PublicKey)) {
				return errors.New("catalog and Setup must use separate signing keys")
			}
			catalog.Release.PackageSignature, err = updatefeed.SignPackageClaim(catalog.Channel, *catalog.Release, setupKey)
			if err != nil {
				return err
			}
		}
	}
	data, err := json.Marshal(catalog)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(private, data)
	if _, _, err := updatefeed.AcceptForSchema(data, sig, []ed25519.PublicKey{private.Public().(ed25519.PublicKey)}, schema, catalog.Channel, updatefeed.Checkpoint{}, time.Now()); err != nil {
		return err
	}
	if err := os.Mkdir(args[2], 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(args[2], "catalog.json"), data, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(args[2], "catalog.sig"), sig, 0600); err != nil {
		return err
	}
	envelope, err := json.Marshal(struct {
		Catalog   []byte `json:"catalog"`
		Signature []byte `json:"signature"`
	}{data, sig})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(args[2], "catalog-envelope.json"), envelope, 0600)
}

func readSigningKey(path string) (ed25519.PrivateKey, error) {
	keyData, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, tail := pem.Decode(keyData)
	if block == nil || block.Type != "PRIVATE KEY" || len(tail) != 0 {
		return nil, errors.New("expected an Ed25519 PKCS#8 key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("expected an Ed25519 signing key")
	}
	return private, nil
}

func verifySetup(path string, release updatefeed.Release) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != release.Bytes {
		return errors.New("invalid Setup file or size")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return errors.New("Setup file was replaced")
	}
	return release.VerifyPackage(f)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
