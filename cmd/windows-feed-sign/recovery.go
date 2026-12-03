package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"chezhi.local/licenseprototype/updatefeed"
)

func signRecovery(args []string, scope string) error {
	if len(args) != 3 {
		return errors.New("usage: windows-feed-sign recovery grant.json dedicated-recovery-pkcs8.pem new-output-directory")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, updatefeed.MaxRecoveryGrant+1))
	if err != nil || len(data) > updatefeed.MaxRecoveryGrant {
		return errors.New("cannot read bounded recovery grant")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var grant updatefeed.RecoveryGrant
	if err := decoder.Decode(&grant); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("extra input after recovery grant")
	}
	keys, err := updatefeed.ParsePublicKeys([]byte(strings.Join(grant.CatalogKeys, " ")))
	if err != nil {
		return err
	}
	var packageKeys []ed25519.PublicKey
	if scope == updatefeed.SelfSignedSchema {
		packageKeys, err = updatefeed.ParsePublicKeys([]byte(strings.Join(grant.PackageKeys, " ")))
		if err != nil {
			return err
		}
	}
	raw, err := json.Marshal(grant)
	if err != nil {
		return err
	}
	key, err := readSigningKey(args[1])
	if err != nil {
		return err
	}
	defer clear(key)
	signature := ed25519.Sign(key, raw)
	if _, _, err := updatefeed.VerifyRecoveryForSchema(raw, signature, key.Public().(ed25519.PublicKey),
		scope, grant.Channel, grant.Floor, keys, packageKeys); err != nil {
		return err
	}
	if err := os.Mkdir(args[2], 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(args[2], "recovery.json"), raw, 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(args[2], "recovery.sig"), signature, 0600)
}
