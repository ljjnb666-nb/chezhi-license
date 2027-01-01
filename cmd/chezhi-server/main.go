package main

import (
	webassets "chezhi.local/licenseprototype/web"

	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var adminJS = webassets.AdminJS

var html = webassets.Html

var opsHTML = webassets.OpsHTML

var purchaseHTML = webassets.PurchaseHTML
var purchasePage = template.Must(template.New("purchase").Parse(purchaseHTML))

var activationHTML = webassets.ActivationHTML
var funcs = template.FuncMap{"plan": plan, "when": when, "localTime": localTime, "status": cardStatus, "money": money, "unitMoney": func(c int) string { return money(int64(c)) }, "channel": channelName, "auditLabel": auditLabel, "roleLabel": roleLabel, "viewAllowed": viewAllowed, "actionAllowed": actionAllowed, "cloudReleaseTime": cloudReleaseTime}
var page = newAdminPage()

func newAdminPage() *template.Template {
	t := template.Must(template.New("index").Funcs(funcs).Parse(html))
	template.Must(t.New("ops-components").Parse(opsHTML))
	template.Must(t.New("offline-components").Parse(offlineActivationContent))
	return t
}

var activationPage = template.Must(template.New("activate").Funcs(funcs).Parse(activationHTML))

func randomToken() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}

type Web struct {
	s                 *Store
	token, csrf, host string
}
type View struct {
	IssueDraft *issueDraft
	IssueOrderURL string
	Dashboard            Dashboard
	Operations           Operations
	Section              string
	Plans                []Plan
	CSRF, Message, Error string
	Keys                 []string
	Now                  time.Time
	Principal            Principal
	Credential           string
	MemberPageNumber     int
	OwnerConfigured      bool
	OfflineIssuance      bool
	OfflinePreview       *offlinePreview
	CardRecoveryEnabled  bool
	CardExpiryFilterEnabled bool
	Production           bool
	LeaseHistoryEnabled bool
	LeaseHistory *leaseHistoryView
	SnapshotUnavailable  bool
	Ops                  *opsView
	ClientReleases       []clientReleaseView
	ClientVersionGroups  []clientVersionGroupView
}

// Display mode is derived from trusted server configuration, never a
// request parameter, hostname string, or browser header. Local and test
// deployments retain an explicit non-production indicator.
// Navigation availability is derived from the same trusted request context
// as the existing offline authorization handler, never from the UI route.
func (w Web) offlineIssuanceNav(r *http.Request, role string) bool {
	settings,ok:=r.Context().Value(serverRequestKey{}).(serverRequest)
	return role=="owner" && ok && settings.secure && offlineActivationAvailable(settings.config,w.s.pg)
}

func productionUI(r *http.Request) bool {
	settings,ok:=r.Context().Value(serverRequestKey{}).(serverRequest)
	return ok && settings.config!=nil && settings.config.secure && settings.secure && !settings.config.demo
}

func (w Web) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	// Preserve the same-origin Origin header on native browser form POSTs.
	// no-referrer may make Origin opaque (null), which our CSRF gate rejects.
	rw.Header().Set("Referrer-Policy", "same-origin")
	rw.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	if r.Host != w.host {
		browserError(rw, r, "invalid host", 400)
		return
	}
	if isV2Path(r.URL.Path) {
		w.licenseV2(rw, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/") || r.URL.Path == "/api/v1" {
		w.licenseAPI(rw, r)
		return
	}
	if r.URL.Path == "/purchase" {
		w.purchase(rw, r)
		return
	}
	if r.URL.Path == "/api/demo/activate" {
		w.demoActivate(rw, r)
		return
	}
	if r.URL.Path == "/activate" {
		w.activate(rw, r)
		return
	}
	u, p, ok := r.BasicAuth()
	_, hasPrincipal := r.Context().Value(principalKey{}).(Principal)
	if !hasPrincipal && (!ok || u != "admin" || subtle.ConstantTimeCompare([]byte(p), []byte(w.token)) != 1) {
		rw.Header().Set("WWW-Authenticate", `Basic realm="CheZhi Local Prototype"`)
		browserError(rw, r, "authentication required", 401)
		return
	}
	if r.URL.Path == "/admin-ui.js" {
		if r.Method != http.MethodGet {
			rw.Header().Set("Allow", "GET")
			browserError(rw, r, "method not allowed", 405)
			return
		}
		rw.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = rw.Write([]byte(adminJS))
		return
	}
	var query url.Values
	if r.URL.Path == "/" {
		var err error
		query, err = url.ParseQuery(r.URL.RawQuery)
		section := adminSection(query)
		if (err != nil && (section == "cards" || section == "orders" || section == "audit" || query.Has("card_id") || hasAuditFilter(query))) ||
			(query.Has(expiringWithinParam) && (r.Method != http.MethodGet || len(query["view"]) != 1 ||
				query.Get("view") != "cards" || !hasExpiryWindow(query[expiringWithinParam]))) {
			http.Error(rw, "invalid card query", http.StatusBadRequest)
			return
		}
		if !validInspectorNavigation(r.Method, query) || !validAuditNavigation(r.Method, query) {
			http.Error(rw, "查询参数无效", http.StatusBadRequest)
			return
		}
		if !validOrderNavigation(r.Method, query) {
			http.Error(rw, "订单查询无效", http.StatusBadRequest)
			return
		}
	}
	if r.URL.Path == "/server.webmanifest" || query.Get("view") == "server" {
		w.serveOps(rw, r, View{Section: "server", Principal: principal(r), Now: w.s.now().UTC()}, hasPrincipal)
		return
	}
	if query.Get("view") == "lease-history" {
		w.serveLeaseHistory(rw,r,hasPrincipal)
		return
	}
	if query.Get("view") == "client-releases" {
		w.serveClientReleases(rw, r, principal(r), hasPrincipal)
		return
	}
	if r.URL.Path == "/backup" || r.URL.Path == "/export" {
		w.downloadBackup(rw, r)
		return
	}
	if r.URL.Path != "/" {
		browserNotFound(rw, r)
		return
	}
	rw.Header().Set("Content-Security-Policy", adminWorkspaceCSP)
	v := View{Production: productionUI(r), LeaseHistoryEnabled:w.leaseHistoryEnabled(r), OwnerConfigured: principal(r).OwnerConfigured, CSRF: w.csrf, Now: w.s.now().UTC(), Section: adminSection(query), Principal: principal(r)}
	v.CardExpiryFilterEnabled = cardExpiryFilterEnabled(r)
	if settings,ok:=r.Context().Value(serverRequestKey{}).(serverRequest);ok && v.Principal.Role=="owner" && settings.secure {
		v.OfflineIssuance=w.offlineIssuanceNav(r,v.Principal.Role)
		v.CardRecoveryEnabled=hasPrincipal && v.Principal.Name=="admin" && cardRecoveryPreviewAvailable(settings,w.s.pg)
	}
	if !viewAllowed(v.Principal.Role, v.Section) {
		http.Error(rw, "权限不足", 403)
		return
	}
	if v.Section == "members" {
		number, ok := memberPageQuery(query)
		if !ok { http.Error(rw,"无效分页",http.StatusBadRequest); return }
		v.MemberPageNumber = number
	}
	if query.Has("order_ref") {
		values := query["order_ref"]
		if len(values) != 1 || !validOrderRef(values[0]) {
			http.Error(rw, "订单编号无效", http.StatusBadRequest)
			return
		}
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(rw, r.Body, 8192)
		if e := parseScalarForm(r); e != nil {
			browserError(rw, r, "invalid form", 400)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(w.csrf)) != 1 {
			browserError(rw, r, "invalid form token", 403)
			return
		}
		if !w.originOK(r) {
			browserError(rw, r, "invalid origin", 403)
			return
		}
		f := r.PostForm.Get
		if !actionAllowed(v.Principal.Role, f("action")) {
			http.Error(rw, "权限不足", 403)
			return
		}
		if v.Section == "cards" && hasOrderListContext(query) {
			switch f("action") {
			case "revoke", "unbind", "batch-revoke", "batch-unbind":
			default:
				http.Error(rw, "订单查询操作无效", http.StatusBadRequest)
				return
			}
		}
		var e error
		switch f("action") {
		case "issue":
			v.Section = "issue"
			var d, n, a int
			days := f("days")
			if preset := f("preset"); preset != "" && preset != "custom" {
				switch preset {
				case "0", "1", "7", "30", "90", "365":
					days = preset
				default:
					days = "invalid"
				}
			}
			d, e = strconv.Atoi(days)
			if e == nil {
				n, e = strconv.Atoi(f("quantity"))
			}
			if e == nil {
				a, e = parseIssueAmount(r.PostForm)
			}
			if e == nil && f("confirmed") != "yes" {
				e = errors.New("confirm receipt / test before issuing")
			}
			if e == nil {
				v.Keys, e = w.s.issueContext(r.Context(), d, n, a, f("channel"), f("sale_ref"), v.Principal.Name)
			}
			if e == nil {
				v.Message = "已生成，请立即复制卡密。"
			} else {
				v.IssueDraft = makeIssueDraft(r.PostForm)
				if errors.Is(e, errOrderExists) {
					v.IssueOrderURL = exactOrderURL(strings.TrimSpace(f("sale_ref")))
				}
			}
		case "revoke", "unbind":
			v.Section = "cards"
			e = w.s.changeContext(r.Context(), []string{f("id")}, f("action"), v.Principal.Name)
			if e == nil {
				v.Message = "操作完成"
			}
		case "batch-revoke", "batch-unbind":
			v.Section = "cards"
			if f("confirm_batch") != "yes" {
				e = errors.New("请确认批量操作")
			} else {
				e = w.s.changeContext(r.Context(), r.PostForm["ids"], strings.TrimPrefix(f("action"), "batch-"), v.Principal.Name)
			}
			if e == nil {
				v.Message = "批量操作完成"
			}
		case "plans":
			v.Section = "plans"
			e = w.s.savePlansContext(r.Context(), r.PostForm, v.Principal.Name)
			if e == nil {
				v.Message = "套餐设置已保存"
				if w.s.pg == nil && w.s.recordAudit(v.Principal.Name, "plans_config", "") != nil {
					v.Error = "套餐已保存，但操作日志写入失败，请检查数据目录。"
				}
			}
		case "qq":
			v.Section = "settings"
			e = w.s.setQQContext(r.Context(), f("qq"), v.Principal.Name)
			if e == nil {
				v.Message = "客服配置已保存"
			}
		default:
			e = errors.New("unknown action")
		}
		if e != nil {
			v.Error = adminError(e)
		}
	} else if r.Method != http.MethodGet {
		rw.Header().Set("Allow", "GET, POST")
		browserError(rw, r, "method not allowed", 405)
		return
	}
	var err error
	if _, shared := r.Context().Value(serverRequestKey{}).(serverRequest); shared {
		err = w.s.pg.dashboardPage(r.Context(), &v, query)
	} else {
		var snapshot State
		var plans []Plan
		snapshot, plans, err = w.s.readView(r.Context(), true)
		if err == nil {
			v.Plans = plans
			v.Dashboard = buildDashboard(snapshot, v.Now, query)
			v.Operations = buildOperations(snapshot, v.Now, v.Section, query)
		}
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err != nil {
		v.SnapshotUnavailable = true
		if v.Message == "" {
			rw.WriteHeader(http.StatusServiceUnavailable)
		}
	}
	projectDeviceSummaries(&v)
	w.projectRecoveryStates(r.Context(), &v)
	if v.Section == "cards" && v.CardRecoveryEnabled {
		// Only the isolated owner card page can use the same-origin reveal POST.
		rw.Header().Set("Content-Security-Policy", adminWorkspaceRevealCSP)
	}
	if e := page.Execute(rw, v); e != nil {
		log.Print("render failed")
	}
}
func (w Web) originOK(r *http.Request) bool {
	o := r.Header.Values("Origin")
	if settings, ok := r.Context().Value(serverRequestKey{}).(serverRequest); ok {
		return len(o) == 1 && o[0] == settings.config.origin
	}
	return len(o) == 0 || len(o) == 1 && o[0] == "http://"+w.host
}
func (w Web) activationCSRF() string {
	mac := hmac.New(sha256.New, []byte(w.csrf))
	mac.Write([]byte("local-activation-form-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

type ActivationView struct{ QQ, CSRF, Message, Error, Expiry string; Production bool }

func (w Web) activate(rw http.ResponseWriter, r *http.Request) {
	state, _, err := w.s.readView(r.Context(), false)
	if err != nil {
		browserError(rw, r, "service unavailable", 503)
		return
	}
	v := ActivationView{QQ: state.QQ, CSRF: w.activationCSRF(), Production: productionUI(r)}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(rw, r.Body, 8192)
		if err := parseScalarForm(r); err != nil {
			browserError(rw, r, "invalid form", 400)
			return
		}
		if !w.originOK(r) || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(v.CSRF)) != 1 {
			browserError(rw, r, "invalid form origin or token", 403)
			return
		}
		if !w.consumeLicenseBudget(rw, r, func(status int, _ string) { browserError(rw, r, http.StatusText(status), status) }) {
			return
		}
		res, err := w.s.validateContext(r.Context(), r.PostForm.Get("key"), r.PostForm.Get("device"))
		if err != nil {
			v.Error = "授权服务暂不可用"
		} else if !res.Valid {
			v.Error = "授权拒绝：" + browserLicenseReason(res.Reason)
		} else {
			v.Message = "授权验证成功"
			v.Expiry = "永久"
			if res.ExpiresAt != nil {
				v.Expiry = browserExpiry(res.ExpiresAt)
			}
		}
	} else if r.Method != http.MethodGet {
		rw.Header().Set("Allow", "GET, POST")
		browserError(rw, r, "method not allowed", 405)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := activationPage.Execute(rw, v); err != nil {
		log.Print("activation render failed")
	}
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
func run(ctx context.Context, args []string) error {
	if len(args) > 0 {
		// Help and unknown option probes must never initialize a demo directory
		// or start a listener. Explicit relative paths can use ./<directory>.
		if strings.HasPrefix(args[0], "-") {
			if (args[0] == "-h" || args[0] == "--help") && len(args) == 1 {
				fmt.Println("CheZhi License: run without arguments for the configured mode, or pass a local JSON data directory.")
				fmt.Println("Commands: health-probe, license-key-generate, db-init, db-check, db-import, db-owner-init, db-owner-reset, db-set-mode, db-recover-security, db-set-signing-key, db-signing-info.")
				fmt.Println("Dashboard projection maintenance: db-projection-install, db-projection-rebuild, db-projection-disable, db-check --projection.")
				fmt.Println("Card recovery maintenance: db-card-recovery-status, db-card-recovery-migrate, db-card-recovery-export, db-card-recovery-restore.")
				fmt.Println("See migration/SERVER.md for standalone configuration.")
				return nil
			}
			return errors.New("unknown or invalid command option; use --help")
		}
		switch args[0] {
		case "health-probe":
			if len(args) != 1 {
				return errors.New("unexpected health probe arguments")
			}
			return probeReadiness(ctx)
		case "db-init-fresh":
			return freshAdoption(ctx, args)
		case "license-key-generate":
			if len(args) != 2 {
				return errors.New("usage: license-key-generate <new-protected-file>")
			}
			return generateSigningKey(args[1])
		case "db-card-recovery-status":
			return cardRecoveryStatusCommand(ctx,args)
		case "db-card-recovery-migrate":
			return cardRecoveryMigrationCommand(ctx, args)
		case "db-card-recovery-verify-archive":
			return cardRecoveryVerifyArchiveCommand(ctx,args)
		case "db-card-recovery-pair-daily":
			return cardRecoveryPairDailyCommand(ctx,args)
		case "db-card-recovery-pair":
			return cardRecoveryPairCommand(ctx,args)
		case "db-card-recovery-export", "db-card-recovery-restore":
			return cardRecoveryArchiveCommand(ctx,args)
		case "db-owner-reset":
			return ownerResetCommand(ctx, args)
		case "db-init", "db-check", "db-import", "db-owner-init", "db-set-mode", "db-recover-security", "db-set-signing-key", "db-signing-info", "db-projection-install", "db-projection-rebuild", "db-projection-disable":
			return databaseCommand(ctx, args)
		}
	}
	backend := os.Getenv("CHEZHI_STORAGE")
	switch mode := os.Getenv("CHEZHI_MODE"); mode {
	case "server", "test":
		if backend != "" && backend != "postgres" {
			return errors.New("server and test modes require PostgreSQL")
		}
		config, err := loadServerConfig(mode)
		if err != nil {
			return err
		}
		dsn, err := configuredDatabaseURL()
		if err != nil {
			return err
		}
		p, err := openPostgres(ctx, dsn)
		if err != nil {
			return err
		}
		defer p.db.Close()
		if err := p.checkSchema(ctx); err != nil {
			return err
		}
		release, err := p.attachDeployment(ctx, mode)
		if err != nil {
			return err
		}
		defer release()
		return serveIndependent(ctx, config, p)
	case "", "local":
	default:
		return errors.New("CHEZHI_MODE must be local, server or test")
	}
	var s *Store
	switch backend {
	case "postgres":
		dsn, err := configuredDatabaseURL()
		if err != nil {
			return err
		}
		p, err := openPostgres(ctx, dsn)
		if err != nil {
			return err
		}
		defer p.db.Close()
		if err = p.checkSchema(ctx); err != nil {
			return err
		}
		var recoverySchema bool
		if err := p.db.QueryRowContext(ctx, "SELECT to_regnamespace('chezhi_card_recovery') IS NOT NULL").Scan(&recoverySchema); err != nil || recoverySchema {
			return errors.New("card recovery database cannot run in local mode")
		}
		release, err := p.attachDeployment(ctx, "local")
		if err != nil {
			return err
		}
		defer release()
		s = &Store{pg: p, now: time.Now}
	case "", "json":
		var release func()
		var err error
		s, release, err = openLocalRuntime(args)
		if err != nil {
			return err
		}
		defer release()
	default:
		return errors.New("CHEZHI_STORAGE must be json or postgres")
	}
	return serve(ctx, s)
}
func openLocalRuntime(args []string) (*Store, func(), error) {
	dir := "data"
	if len(args) > 0 {
		dir = args[0]
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, nil, e
	}
	lock, e := lockLocalDirectory(dir)
	if e != nil {
		return nil, nil, e
	}
	s, e := openStore(filepath.Join(dir, "state.json"))
	if e != nil {
		lock.release()
		return nil, nil, fmt.Errorf("cannot load state: %w", e)
	}
	return s, lock.release, nil
}

type localDirectoryLock struct {
	path     string
	file     *os.File
	identity os.FileInfo
}

// The exclusive-create sentinel is also honored by the P2.1.7 JSON server.
func lockLocalDirectory(dir string) (*localDirectoryLock, error) {
	path := filepath.Join(dir, "instance.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errors.New("data directory locked; stop previous instance first")
		}
		return nil, errors.New("cannot acquire data directory lock")
	}
	identity, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, errors.New("cannot verify data directory lock ownership")
	}
	return &localDirectoryLock{path: path, file: f, identity: identity}, nil
}

func (l *localDirectoryLock) owned() bool {
	current, err := os.Lstat(l.path)
	return err == nil && os.SameFile(l.identity, current)
}

func (l *localDirectoryLock) release() {
	// Hold the handle while comparing file identities, then close before
	// unlinking for Windows. Only the holder removes the sentinel.
	owned := l.owned()
	l.file.Close()
	if owned {
		_ = os.Remove(l.path)
	}
}

func serve(ctx context.Context, s *Store) error {
	local := os.Getenv("CHEZHI_LISTEN")
	if local == "" {
		local = "127.0.0.1:0"
	}
	if addr, err := listenAddress(local, true); err != nil || !addr.IsLoopback() {
		return errors.New("local mode requires a loopback listener")
	}
	ln, e := net.Listen("tcp", local)
	if e != nil {
		return e
	}
	host := ln.Addr().String()
	token := randomToken()
	gateway := newAdminGateway(Web{s, token, randomToken(), host})
	if gateway.loadErr != nil {
		ln.Close()
		return fmt.Errorf("cannot load account configuration: %w", gateway.loadErr)
	}
	displayPassword := token
	if gateway.owner != nil {
		displayPassword = "(configured; use your saved password)"
	}
	srv := &http.Server{Handler: gateway, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	fmt.Printf("CheZhi License P2.2\nURL: http://%s/\nUser: admin\nPassword: %s\nLocal-only; close with Ctrl+C.\n", host, displayPassword)
	done := make(chan struct{})
	shutdown := make(chan struct{})
	go func() {
		defer close(shutdown)
		select {
		case <-done:
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if srv.Shutdown(c) != nil {
				_ = srv.Close()
			}
		}
	}()
	e = srv.Serve(ln)
	close(done)
	<-shutdown
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
