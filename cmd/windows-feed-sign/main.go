// windows-feed-sign signs an offline Windows catalog with a dedicated Ed25519 key.
package main

import (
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
	if len(args) != 3 {
		return errors.New("usage: windows-feed-sign catalog.json dedicated-pkcs8.pem new-output-directory")
	}
	keyData, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	block, tail := pem.Decode(keyData)
	if block == nil || block.Type != "PRIVATE KEY" || len(tail) != 0 {
		return errors.New("expected an Ed25519 PKCS#8 key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return errors.New("expected an Ed25519 signing key")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, updatefeed.MaxFeed))
	dec.DisallowUnknownFields()
	var catalog updatefeed.Catalog
	if err := dec.Decode(&catalog); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("extra input after catalog")
	}
	data, err := json.Marshal(catalog)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(private, data)
	if _, _, err := updatefeed.Accept(data, sig, []ed25519.PublicKey{private.Public().(ed25519.PublicKey)}, catalog.Channel, updatefeed.Checkpoint{}, time.Now()); err != nil {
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

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
