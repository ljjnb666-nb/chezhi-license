package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

const catalogOrigin = "https://update.082515.online"
const envelopeLimit = 48 << 10

func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	return readBounded(f, limit)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("input exceeds size limit")
	}
	return data, nil
}

func fetchCatalog(client *http.Client, schema, channel string) ([]byte, error) {
	path := "/" + channel + "/catalog-envelope.json"
	if schema == updatefeed.SelfSignedSchema {
		path = "/self-signed" + path
	}
	req, err := http.NewRequest(http.MethodGet, catalogOrigin+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cache-Control", "no-cache")
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("catalog HTTP status %d", response.StatusCode)
	}
	return readBounded(response.Body, envelopeLimit)
}

func run(args []string, out io.Writer, client *http.Client, now time.Time) (int, error) {
	if len(args) > 0 && args[0] == "summarize-outcomes" {
		if err := summarizeOutcomes(args[1:], out); err != nil {
			return 1, err
		}
		return 0, nil
	}
	if len(args) == 0 || (args[0] != "watch" && args[0] != "plan-renewal") {
		return 1, errors.New("use watch, plan-renewal, or summarize-outcomes")
	}
	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	channel := flags.String("channel", "", "stable, internal, or public-stable")
	keyFile := flags.String("keys", "", "independently pinned hex Ed25519 public keys")
	setupKeyFile := flags.String("setup-keys", "", "independent Ed25519 Setup public keys for self-signed package probing")
	selfSigned := flags.Bool("self-signed", false, "select the independent Ed25519 Setup scope")
	envelope := flags.String("envelope", "", "signed catalog file; watch defaults to the fixed HTTPS distribution site")
	digest := flags.String("digest", "", "expected deployed catalog SHA256")
	var probePackage bool
	var floor uint64
	var duration time.Duration
	if mode == "watch" {
		flags.BoolVar(&probePackage, "probe-package", false, "verify one full download with an intentional Range resume")
		flags.Uint64Var(&floor, "floor", 0, "minimum acceptable sequence")
		flags.DurationVar(&duration, "warn-before", 48*time.Hour, "expiration warning threshold")
	} else {
		flags.DurationVar(&duration, "lifetime", 0, "legacy renewal lifetime, no more than 168h; omit for public-stable")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return 1, err
	}
	if flags.NArg() > 0 || !updatefeed.SupportedChannel(*channel) || *keyFile == "" ||
		(mode == "watch" && floor == 0) || (mode == "plan-renewal" && (*envelope == "" || *digest == "")) {
		return 1, errors.New("channel, pinned keys and a watch floor or local signed renewal source are required")
	}
	if *channel == updatefeed.PublicStable && (!*selfSigned || *envelope == "" || probePackage) {
		return 1, errors.New("public-stable lifecycle requires a local signed envelope and self-signed mode")
	}
	if probePackage && (*envelope != "" || *digest == "") {
		return 1, errors.New("package probe requires a live HTTPS catalog and a pinned digest")
	}
	keyData, err := readFile(*keyFile, 1024)
	if err != nil {
		return 1, err
	}
	keys, err := updatefeed.ParsePublicKeys(keyData)
	if err != nil {
		return 1, err
	}
	schema := updatefeed.Schema
	if *selfSigned {
		schema = updatefeed.SelfSignedSchema
	}
	if *setupKeyFile != "" && (!*selfSigned || !probePackage) {
		return 1, errors.New("Setup key input is limited to self-signed package probing")
	}
	var body []byte
	if *envelope == "" {
		body, err = fetchCatalog(client, schema, *channel)
	} else {
		body, err = readFile(*envelope, envelopeLimit)
	}
	if err != nil {
		return 1, err
	}
	encoder := json.NewEncoder(out)
	if mode == "plan-renewal" {
		next, err := updatefeed.PlanRenewalForSchema(body, keys, schema, *channel, *digest, now, duration)
		if err != nil {
			return 1, err
		}
		if err := encoder.Encode(next); err != nil {
			return 1, err
		}
		return 0, nil
	}
	state, err := updatefeed.WatchCatalogForSchema(body, keys, schema, *channel, floor, *digest, now, duration)
	if err != nil {
		return 1, err
	}
	if probePackage {
		release, err := updatefeed.ProbeReleaseForSchema(body, keys, schema, *channel, floor, *digest, now)
		if err != nil {
			return 1, err
		}
		if *selfSigned {
			data, err := readFile(*setupKeyFile, 1024)
			if err != nil {
				return 1, err
			}
			setupKeys, err := updatefeed.ParsePublicKeys(data)
			if err != nil {
				return 1, err
			}
			if err := updatefeed.VerifyPackageClaim(*channel, release, setupKeys); err != nil {
				return 1, err
			}
		}
		probeClient := *client
		probeClient.Timeout = 5 * time.Minute
		result, err := probeDownload(&probeClient, release)
		if err != nil {
			return 1, err
		}
		return 0, encoder.Encode(result)
	}
	if err := encoder.Encode(state); err != nil {
		return 1, err
	}
	switch state.Status {
	case updatefeed.CatalogExpiring:
		return 2, nil
	case updatefeed.CatalogExpired:
		return 3, nil
	default:
		return 0, nil
	}
}

func main() {
	client := &http.Client{Timeout: 12 * time.Second, CheckRedirect: refuseRedirect}
	code, err := run(os.Args[1:], os.Stdout, client, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(code)
}

func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
