package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

type downloadProbe struct {
	PackageSHA256 string `json:"package_sha256"`
	Bytes         int64  `json:"bytes"`
	ResumeOffset  int64  `json:"resume_offset"`
	ElapsedMS     int64  `json:"elapsed_ms"`
}

func probeDownload(client *http.Client, release updatefeed.Release) (downloadProbe, error) {
	const initialReadLimit = 64 << 10
	if release.Bytes < 2 {
		return downloadProbe{}, errors.New("package too small to verify resume")
	}
	offset := min(release.Bytes/2, initialReadLimit)
	started := time.Now()
	path := catalogOrigin + "/packages/" + release.PackageSHA256 + ".exe"
	get := func(start int64, status int, length int64) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept-Encoding", "identity")
		if start > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", start))
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != status || resp.ContentLength != length || resp.Header.Get("Content-Encoding") != "" {
			resp.Body.Close()
			return nil, errors.New("unexpected package transfer status, length, or encoding")
		}
		return resp, nil
	}
	first, err := get(0, http.StatusOK, release.Bytes)
	if err != nil {
		return downloadProbe{}, err
	}
	hash := sha256.New()
	_, err = io.CopyN(hash, first.Body, offset)
	first.Body.Close()
	if err != nil {
		return downloadProbe{}, err
	}
	remaining := release.Bytes - offset
	second, err := get(offset, http.StatusPartialContent, remaining)
	if err != nil {
		return downloadProbe{}, err
	}
	defer second.Body.Close()
	if second.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", offset, release.Bytes-1, release.Bytes) {
		return downloadProbe{}, errors.New("incorrect resume range")
	}
	n, err := io.Copy(hash, io.LimitReader(second.Body, remaining+1))
	if err != nil {
		return downloadProbe{}, err
	}
	if n != remaining || hex.EncodeToString(hash.Sum(nil)) != release.PackageSHA256 {
		return downloadProbe{}, errors.New("resumed package size or digest mismatch")
	}
	return downloadProbe{release.PackageSHA256, release.Bytes, offset, time.Since(started).Milliseconds()}, nil
}
