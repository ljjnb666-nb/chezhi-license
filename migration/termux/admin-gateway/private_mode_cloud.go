//go:build cloud_private_admin

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const cloudAdminGateway = true

var errPrivateMode = errors.New("private administrator identity rejected")

func registerPrivateFlags() func(string, bool) (*tls.Config, func(*http.Request) bool, error) {
	var ca, pin string
	flag.StringVar(&ca, "private-client-ca", "", "protected dedicated client CA file")
	flag.StringVar(&pin, "private-client-pin", "", "protected exact client certificate SHA256 file")
	return func(host string, accessExplicit bool) (*tls.Config, func(*http.Request) bool, error) {
		selected := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "private-client-ca" || f.Name == "private-client-pin" {
				selected = true
			}
		})
		if !selected {
			return nil, nil, nil
		}
		return privateMode(host, accessExplicit, ca, pin)
	}
}

func readPrivateIdentityFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errPrivateMode
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > limit {
		return nil, errPrivateMode
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errPrivateMode
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || !actual.Mode().IsRegular() || actual.Mode().Perm() != 0600 {
		return nil, errPrivateMode
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	after, statErr := f.Stat()
	if err != nil || statErr != nil || int64(len(raw)) != info.Size() || actual.Size() != after.Size() ||
		!actual.ModTime().Equal(after.ModTime()) {
		return nil, errPrivateMode
	}
	return raw, nil
}

func privateMode(host string, accessExplicit bool, caPath, pinPath string) (*tls.Config, func(*http.Request) bool, error) {
	// Explicit cloud identity only: the original phone host is never eligible.
	if accessExplicit || host == edgeHost || !validManagementHost(host) || caPath == pinPath {
		return nil, nil, errPrivateMode
	}
	caRaw, err := readPrivateIdentityFile(caPath, 8192)
	if err != nil {
		return nil, nil, err
	}
	pinRaw, err := readPrivateIdentityFile(pinPath, 65)
	if err != nil {
		return nil, nil, err
	}
	return privateIdentity(caRaw, pinRaw)
}

func privateIdentity(caRaw, pinRaw []byte) (*tls.Config, func(*http.Request) bool, error) {
	block, rest := pem.Decode(caRaw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.HasPrefix(caRaw, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, nil, errPrivateMode
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, errPrivateMode
	}
	pinText := bytes.TrimSuffix(pinRaw, []byte("\n"))
	pin, err := hex.DecodeString(string(pinText))
	if err != nil || len(pin) != sha256.Size || hex.EncodeToString(pin) != string(pinText) || bytes.Equal(pin, make([]byte, sha256.Size)) {
		return nil, nil, errPrivateMode
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	verify := func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) != 1 || len(state.VerifiedChains) == 0 {
			return errPrivateMode
		}
		leaf := state.PeerCertificates[0]
		digest := sha256.Sum256(leaf.Raw)
		if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
			subtle.ConstantTimeCompare(digest[:], pin) != 1 {
			return errPrivateMode
		}
		// Require explicit clientAuth EKU, not an unconstrained certificate.
		clientUsage := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageClientAuth {
				clientUsage = true
			}
		}
		if !clientUsage {
			return errPrivateMode
		}
		// Recheck validity on every request, including persistent connections.
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: time.Now(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return errPrivateMode
		}
		return nil
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, SessionTicketsDisabled: true, VerifyConnection: verify}
	return config, func(r *http.Request) bool {
		return r.TLS != nil && verify(*r.TLS) == nil
	}, nil
}
