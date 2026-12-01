//go:build !windows

package main

import (
	"errors"
	"os"
)

var errWindowsPublisher = errors.New("Windows Authenticode verification is required to publish a Setup")

func openSetup(string) (*os.File, error) {
	return nil, errWindowsPublisher
}

func verifySetupPublisher(*os.File, string) error {
	return errWindowsPublisher
}
