package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
)

const edgeHost = "admin.082515.online"
const sourceHost = "127.0.0.1:18443"
const sessionName = "__Host-chezhi_admin"
const maxFormSize = 32768

var teamName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var appAudience = regexp.MustCompile(`^[a-f0-9]{64}$`)
var sessionValue = regexp.MustCompile(`^[a-f0-9]{64}$`)
var leaseHistoryRoute = regexp.MustCompile(`^view=lease-history(&actor=(admin|automatic))?(&page=([1-9][0-9]{0,3}|10000))?$`)
var releaseHistoryRoute = regexp.MustCompile(`^view=client-releases&history=(stable|internal)&page=([1-9][0-9]{0,3}|10000)$`)
var adminViews = map[string]bool{
	"overview": true, "issue": true, "cards": true, "orders": true, "devices": true,
	"plans": true, "members": true, "audit": true, "account": true, "settings": true, "backup": true,
}
var filterNames = map[string]bool{
	"view": true, "q": true, "status": true, "channel": true, "page": true, "ap": true, "oq": true, "oc": true, "ds": true, "op": true,
}

type gate struct {
	host string // Empty preserves the existing phone deployment hostname.
	verify func(context.Context, string) bool
	privateVerify func(*http.Request) bool
	proxy  http.Handler
	budget chan struct{}
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := g.host
	if host == "" { host = edgeHost }
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.TLS == nil || r.Host != host || !allowedRoute(r, g.privateVerify != nil) {
		http.NotFound(w, r)
		return
	}
	select {
	case g.budget <- struct{}{}:
		defer func() { <-g.budget }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	assertions := r.Header.Values("Cf-Access-Jwt-Assertion")
	if g.privateVerify != nil {
		// Private mode is exclusive. Never accept proxy-supplied identity.
		if g.verify != nil || len(assertions) != 0 || !g.privateVerify(r) {
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
	} else {
		if len(assertions) != 1 || len(assertions[0]) > 8192 {
			log.Print("access_rejected=assertion_header")
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
		if g.verify == nil || !g.verify(r.Context(), assertions[0]) {
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
	}
	if r.Method == http.MethodPost {
		origins := r.Header.Values("Origin")
		sites := r.Header.Values("Sec-Fetch-Site")
		if len(origins) != 1 || origins[0] != "https://"+host ||
			(len(sites) > 0 && (len(sites) != 1 || sites[0] != "same-origin")) {
			http.Error(w, "invalid origin", http.StatusForbidden)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/x-www-form-urlencoded" {
			http.Error(w, "invalid form", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFormSize))
		if err != nil {
			http.Error(w, "invalid form size", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.TransferEncoding = nil
	} else if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "unexpected body", http.StatusBadRequest)
		return
	}
	g.proxy.ServeHTTP(w, r)
}

func allowedRoute(r *http.Request, private bool) bool {
	if r.URL.IsAbs() || r.URL.EscapedPath() != r.URL.Path || r.URL.ForceQuery ||
		len(r.URL.RawQuery) > 1024 || (r.Method != http.MethodGet && r.Method != http.MethodPost) {
		return false
	}
	if r.URL.Path != "/" && r.URL.RawQuery != "" {
		return false
	}
	switch r.URL.Path {
	case "/login":
		return true
	case "/login-ui.js", "/login-brand.webp":
		return cloudAdminGateway && r.Host != edgeHost && r.Method == http.MethodGet
	case "/admin-ui.js", "/server.webmanifest", "/admin-preview/activate", "/admin-preview/purchase":
		return r.Method == http.MethodGet
	case "/logout", "/logout-all", "/members", "/account/password":
		return r.Method == http.MethodPost
	case "/":
		args, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return false
		}
		if args.Has("card_id") {
			return r.Method == http.MethodGet && len(args) == 2 &&
				len(args["view"]) == 1 && args.Get("view") == "cards" &&
				len(args["card_id"]) == 1 && inspectorCardID.MatchString(args.Get("card_id"))
		}
		if hasAuditFilters(args) {
			return r.Method == http.MethodGet && validAuditFilters(args)
		}
		if args.Has("order_exact") {
			ref := args.Get("order_exact")
			return r.Method == http.MethodGet && len(args) == 2 && len(args["view"]) == 1 &&
				args.Get("view") == "orders" && len(args["order_exact"]) == 1 &&
				validNavigationRef(ref)
		}
		if values, present := args["expiring_within"]; present &&
			(!private || r.Method != http.MethodGet || args.Get("view") != "cards" ||
				len(values) != 1 || values[0] != "7d") {
			return false
		}
		if args.Get("view") == "client-releases" {
			return r.URL.RawQuery == "view=client-releases" || r.Method == http.MethodGet && releaseHistoryRoute.MatchString(r.URL.RawQuery)
		}
		if args.Get("view") == "lease-history" {
			return r.Method == http.MethodGet && leaseHistoryRoute.MatchString(r.URL.RawQuery)
		}
		if args.Get("view") == "card-reveal" {
			return r.Method == http.MethodPost && r.URL.RawQuery == "view=card-reveal"
		}
		if args.Get("view") == "offline-activation" {
			return r.URL.RawQuery == "view=offline-activation"
		}
		if args.Get("view") == "server" {
			if r.Method != http.MethodGet || len(r.URL.RawQuery) > 128 {
				return false
			}
			for name, values := range args {
				if len(values) != 1 || name != "view" && name != "ops_hours" && name != "ops_event" {
					return false
				}
			}
			return true // The origin validates the enumerated filters and owner role.
		}
		for name, values := range args {
			if name == "expiring_within" {
				continue
			}
			if name == "order_ref" {
				if (args.Get("view") != "" && args.Get("view") != "cards") ||
					len(values) != 1 || len(values[0]) == 0 || len(values[0]) > 80 ||
					strings.TrimSpace(values[0]) != values[0] || strings.ContainsRune(values[0], 0) {
					return false
				}
				continue
			}
			if !filterNames[name] || len(values) != 1 || len(values[0]) > 128 {
				return false
			}
		}
		view := args.Get("view")
		if view == "" && args.Has("order_ref") && (args.Has("oq") || args.Has("oc") || args.Has("op")) {
			return false
		}
		if view == "cards" && (args.Has("oq") || args.Has("oc") || args.Has("op")) {
			if !validNavigationRef(args.Get("order_ref")) || !validCardOrderListContext(args) {
				return false
			}
			if r.Method == http.MethodPost {
				for name := range args {
					switch name {
					case "view", "order_ref", "oq", "oc", "op":
					default:
						return false
					}
				}
				return true
			}
		}
		if r.Method == http.MethodPost {
			return len(args) == 1 && (view == "issue" || view == "cards" || view == "plans" || view == "settings") ||
				len(args) == 2 && view == "cards" && args.Has("order_ref")
		}
		return view == "" || adminViews[view]
	default:
		return false
	}
}

func validNavigationRef(ref string) bool {
	return len(ref) > 0 && len(ref) <= 80 && utf8.ValidString(ref) &&
		strings.TrimSpace(ref) == ref && !strings.ContainsRune(ref, 0)
}

func validCardOrderListContext(args url.Values) bool {
	search := args.Get("oq")
	if len(search) > 80 || !utf8.ValidString(search) || strings.ContainsRune(search, 0) {
		return false
	}
	switch args.Get("oc") {
	case "", "test", "wechat", "alipay":
	default:
		return false
	}
	if !args.Has("op") {
		return true
	}
	page := args.Get("op")
	n, err := strconv.ParseInt(page, 10, 32)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == page
}

func accessVerifier(team, audience, email string) (func(context.Context, string) bool, error) {
	if !teamName.MatchString(team) || !appAudience.MatchString(audience) ||
		email == "" || strings.Count(email, "@") != 1 || strings.ContainsAny(email, " \t\r\n") {
		return nil, errors.New("invalid Access configuration")
	}
	host := team + ".cloudflareaccess.com"
	issuer := "https://" + host
	executable, err := os.Executable()
	if err != nil {
		return nil, errors.New("cannot locate Android system resolver helper")
	}
	helper := filepath.Join(filepath.Dir(executable), "resolve-jwks")
	if info, err := os.Lstat(helper); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0700 {
		return nil, errors.New("missing or insecure Android system resolver helper")
	}
	hc := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext:           androidJWKSDialer(helper, host),
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			ResponseHeaderTimeout: 4 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx := oidc.ClientContext(context.Background(), hc)
	keys := oidc.NewRemoteKeySet(ctx, issuer+"/cdn-cgi/access/certs")
	return verifyAccessClaims(issuer, audience, email, keys), nil
}

func androidJWKSDialer(helper, expectedHost string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || host != expectedHost || port != "443" {
			return nil, errors.New("unexpected JWKS endpoint")
		}
		resolution, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		addresses, err := exec.CommandContext(resolution, helper, host).Output()
		if err != nil {
			return nil, errors.New("lookup failed in Android system resolver")
		}
		dialer := net.Dialer{Timeout: 1250 * time.Millisecond}
		for _, address := range strings.Fields(string(addresses)) {
			ip := net.ParseIP(address)
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
				continue
			}
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
		}
		return nil, errors.New("could not connect to resolved JWKS endpoint")
	}
}

func verifyAccessClaims(issuer, audience, email string, keys oidc.KeySet) func(context.Context, string) bool {
	verifier := oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256}})
	return func(ctx context.Context, raw string) bool {
		token, err := verifier.Verify(ctx, raw)
		if err != nil {
			reason := "token_validation"
			switch message := err.Error(); {
			case strings.Contains(message, "lookup "):
				reason = "jwks_dns"
			case strings.Contains(message, "certificate"):
				reason = "jwks_tls"
			case strings.Contains(message, "different provider"):
				reason = "issuer"
			case strings.Contains(message, "expected audience"):
				reason = "audience"
			case strings.Contains(message, "verify signature"):
				reason = "signature_or_jwks"
			}
			log.Print("access_rejected=" + reason)
			return false
		}
		if token.Subject == "" || len(token.Audience) != 1 || token.Audience[0] != audience {
			log.Print("access_rejected=subject_or_audience_cardinality")
			return false
		}
		var claim struct {
			Email     string `json:"email"`
			NotBefore int64  `json:"nbf"`
		}
		now := time.Now()
		if token.Claims(&claim) != nil {
			log.Print("access_rejected=claim_format")
			return false
		}
		if token.IssuedAt.IsZero() || token.IssuedAt.After(now.Add(30*time.Second)) ||
			(claim.NotBefore != 0 && claim.NotBefore > now.Unix()) {
			log.Print("access_rejected=claim_time")
			return false
		}
		if !strings.EqualFold(claim.Email, email) {
			log.Print("access_rejected=identity")
			return false
		}
		return true
	}
}

func sourceProxy(roots *x509.CertPool, private bool) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 16384},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme = "https"
			p.Out.URL.Host = sourceHost
			p.Out.Host = sourceHost
			// Forward only the application's own cookie and actual browser form headers.
			p.Out.Header = make(http.Header)
			if private {
				p.Out.Header.Set("X-Chezhi-Admin-Capability", "card-expiry-filter")
			}
			for _, name := range []string{"Accept", "Accept-Language", "Content-Type"} {
				if v := p.In.Header.Get(name); v != "" {
					p.Out.Header.Set(name, v)
				}
			}
			if p.In.Method == http.MethodPost {
				p.Out.Header.Set("Origin", "https://"+sourceHost)
			}
			if known := p.In.CookiesNamed(sessionName); len(known) == 1 && sessionValue.MatchString(known[0].Value) {
				p.Out.AddCookie(known[0])
			}
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Set("Cache-Control", "private, no-store, max-age=0")
			if location := r.Header.Get("Location"); location != "" && location != "/" && location != "/login" {
				request := r.Request
				// The draft POST uses a 303 back to its own workspace after the revision commits.
				if location != "/?view=client-releases" || r.StatusCode != http.StatusSeeOther ||
					request == nil || request.Method != http.MethodPost ||
					request.URL.Path != "/" || request.URL.RawQuery != "view=client-releases" {
					return errors.New("unexpected upstream redirect")
				}
			}
			cookies := r.Cookies()
			r.Header.Del("Set-Cookie")
			for _, cookie := range cookies {
				if cookie.Name == sessionName && cookie.Domain == "" && cookie.Path == "/" && cookie.Secure &&
					cookie.HttpOnly && cookie.SameSite == http.SameSiteStrictMode {
					r.Header.Add("Set-Cookie", cookie.String())
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "management source unavailable", http.StatusBadGateway)
		},
	}
}

// Exact DNS host only; no wildcard, port, URL, IP literal or case folding.
func validManagementHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !teamName.MatchString(label) { return false }
	}
	return true
}

// This file-based alternative avoids putting Access identity configuration
// in container arguments/environment. Legacy phone arguments remain supported.
func readAccessConfig(path string) (string, string, string, error) {
	invalid := errors.New("invalid private Access configuration")
	if !filepath.IsAbs(path) { return "", "", "", invalid }
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1024 {
		return "", "", "", invalid
	}
	f, err := os.Open(path)
	if err != nil { return "", "", "", invalid }
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || !actual.Mode().IsRegular() || actual.Mode().Perm() != 0600 {
		return "", "", "", invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(data) > 1024 { return "", "", "", invalid }
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 3 { return "", "", "", invalid }
	for _, line := range lines {
		if line == "" || strings.TrimSpace(line) != line || strings.ContainsAny(line, "\r\x00") {
			return "", "", "", invalid
		}
	}
	return lines[0], lines[1], lines[2], nil
}

func main() {
	var team, audience, email, ca, cert, key, config, host string
	flag.StringVar(&config, "access-config", "", "private three-line Access configuration file")
	flag.StringVar(&host, "edge-host", edgeHost, "exact management DNS hostname")
	flag.StringVar(&team, "team", "", "Cloudflare Access team name")
	flag.StringVar(&audience, "audience", "", "Cloudflare Access application audience")
	flag.StringVar(&email, "allow-email", "", "single approved Access email")
	flag.StringVar(&ca, "origin-ca", "", "existing pinned origin CA")
	flag.StringVar(&cert, "cert", "", "management gateway leaf certificate")
	flag.StringVar(&key, "key", "", "management gateway private key")
	privateMode := registerPrivateFlags()
	flag.Parse()
	if !validManagementHost(host) { log.Fatal("invalid management hostname") }
	accessExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "access-config" || f.Name == "team" || f.Name == "audience" || f.Name == "allow-email" {
			accessExplicit = true
		}
	})
	privateTLS, privateCheck, privateErr := privateMode(host, accessExplicit)
	if privateErr != nil {
		log.Fatal("invalid private management configuration")
	}
	if config != "" {
		mixed := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "team" || f.Name == "audience" || f.Name == "allow-email" { mixed = true }
		})
		if mixed { log.Fatal("mixed Access configuration sources") }
		var err error
		team, audience, email, err = readAccessConfig(config)
		if err != nil { log.Fatal("invalid private Access configuration") }
	}
	if host != edgeHost || config != "" || privateTLS != nil {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(host) != nil ||
			time.Now().Before(pair.Leaf.NotBefore) || time.Now().After(pair.Leaf.NotAfter) {
			log.Fatal("management certificate does not cover the configured hostname")
		}
	}
	var check func(context.Context, string) bool
	if privateTLS == nil {
		var err error
		check, err = accessVerifier(team, audience, email)
		if err != nil {
			log.Fatal("invalid Access configuration")
		}
	}
	pem, err := os.ReadFile(ca)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		log.Fatal("invalid management upstream trust file")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if privateTLS != nil {
		tlsConfig = privateTLS
	}
	server := &http.Server{Addr: "127.0.0.1:18447", Handler: &gate{host: host, verify: check, privateVerify: privateCheck, proxy: sourceProxy(roots, privateCheck != nil), budget: make(chan struct{}, 4)},
		ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16384, TLSConfig: tlsConfig,
		ErrorLog: log.New(io.Discard, "", 0)}
	if err := server.ListenAndServeTLS(cert, key); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal("management listener failed")
	}
}
