package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Preserve the historical root-relative fixture contract when go test
// starts in the relocated package directory. Production never changes cwd.
func TestMain(m *testing.M) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot locate repository fixture root:", err)
		os.Exit(1)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		fmt.Fprintln(os.Stderr, "repository fixture root is missing go.mod:", err)
		os.Exit(1)
	}
	if err := os.Chdir(root); err != nil {
		fmt.Fprintln(os.Stderr, "cannot enter repository fixture root:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
