//go:build !cloud_private_admin

package main

import (
	"crypto/tls"
	"net/http"
)

const cloudAdminGateway = false

// The existing Termux/default build has no private mode flags or verifier.
func registerPrivateFlags() func(string, bool) (*tls.Config, func(*http.Request) bool, error) {
	return func(string, bool) (*tls.Config, func(*http.Request) bool, error) {
		return nil, nil, nil
	}
}
