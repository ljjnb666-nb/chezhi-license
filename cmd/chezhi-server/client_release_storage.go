package main

import (
	"errors"
	"os"
	"path/filepath"
)

const (
	cloudReleaseInputs = "/release-inputs"
	cloudReleaseDrafts = "/release-drafts"
)

type releaseStorage struct {
	input, drafts string
	managed       bool
}

func configuredReleaseStorage() releaseStorage {
	switch os.Getenv("CHEZHI_RELEASE_STORAGE") {
	case "":
		return legacyReleaseStorage(clientReleaseRoot())
	case "readonly":
		return releaseStorage{input: cloudReleaseInputs, managed: true}
	case "drafts":
		return releaseStorage{input: cloudReleaseInputs, drafts: cloudReleaseDrafts, managed: true}
	default:
		return releaseStorage{managed: true}
	}
}

func legacyReleaseStorage(root string) releaseStorage {
	return releaseStorage{input: root, drafts: root}
}

func (s releaseStorage) writable() bool {
	if !s.managed {
		return s.drafts != ""
	}
	return privateReleaseDirectory(s.drafts) && releaseFilesystemWritable(s.drafts)
}

func privateReleaseDirectory(path string) bool {
	dir, err := os.Lstat(path)
	return err == nil && dir.IsDir() && dir.Mode().Perm()&0077 == 0
}

func releaseCatalogAbsent(root, channel string) bool {
	for _, suffix := range []string{".envelope.json", ".json", ".sig"} {
		if _, err := os.Lstat(filepath.Join(root, channel+suffix)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}
