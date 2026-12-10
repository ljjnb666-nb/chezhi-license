//go:build !android

package main

import "os"

func publishReleaseDraft(staged, final string) error {
	return os.Link(staged, final)
}
