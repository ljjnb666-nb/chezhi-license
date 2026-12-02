package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"chezhi.local/licenseprototype/updatefeed"
)

func TestProbeRangeReconstructsTheVerifiedPackage(t *testing.T) {
	const payload = "isolated test data"
	for _, badRange := range []bool{false, true} {
		t.Run(fmt.Sprint(badRange), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				start := r.Header.Get("Range")
				call := calls.Add(1)
				if call == 1 && start == "" {
					fmt.Fprint(w, payload)
					return
				}
				if call != 2 || start != "bytes=9-" {
					t.Errorf("unexpected Range: %q", start)
				}
				header := "bytes 9-17/18"
				if badRange {
					header = "bytes 8-16/18"
				}
				w.Header().Set("Content-Range", header)
				w.WriteHeader(http.StatusPartialContent)
				fmt.Fprint(w, payload[9:])
			}))
			defer server.Close()
			client := server.Client()
			original := client.Transport
			client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				clone := req.Clone(req.Context())
				clone.URL.Host = server.Listener.Addr().String()
				return original.RoundTrip(clone)
			})
			release := updatefeed.Release{Bytes: int64(len(payload)), PackageSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))}
			result, err := probeDownload(client, release)
			if calls.Load() != 2 {
				t.Fatalf("unexpected request count: %d", calls.Load())
			}
			if badRange {
				if err == nil {
					t.Fatal("invalid range accepted")
				}
			} else if err != nil || result.PackageSHA256 != release.PackageSHA256 || result.ResumeOffset != 9 {
				t.Fatalf("unexpected probe result: %+v %v", result, err)
			}
		})
	}
}
