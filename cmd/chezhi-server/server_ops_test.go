package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOpsOwnerSessionBoundary(t *testing.T) {
	g := newAdminGateway(Web{testStore(t), "fixture-owner", "legacy-csrf", "127.0.0.1:18443"})
	call := func(method, path string, data url.Values, cookie *http.Cookie, basic bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+g.w.host+path, strings.NewReader(data.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://"+g.w.host)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if basic {
			r.SetBasicAuth("admin", "fixture-owner")
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	if rr := call("GET", "/?view=server", nil, nil, false); rr.Code != 401 {
		t.Fatalf("unauthenticated view: %d", rr.Code)
	}
	if rr := call("GET", "/?view=server", nil, nil, true); rr.Code != 403 {
		t.Fatalf("legacy Basic Auth: %d", rr.Code)
	}
	login := call("POST", "/login", url.Values{"username": {"admin"}, "password": {"fixture-owner"}, "login_csrf": {g.loginToken()}}, nil, false)
	if login.Code != 303 || len(login.Result().Cookies()) != 1 {
		t.Fatal("fixture login")
	}
	cookie := login.Result().Cookies()[0]
	for _, method := range []string{"POST", "DELETE", "HEAD"} {
		rr := call(method, "/?view=server", url.Values{"action": {"issue"}, "csrf": {g.sessions[cookie.Value].csrf}}, cookie, false)
		if rr.Code != 405 || rr.Header().Get("Allow") != "GET" {
			t.Fatalf("mutation gate %s: %d", method, rr.Code)
		}
	}
	for _, path := range []string{"/?view=server&ops_hours=-1", "/?view=server&ops_hours=1&ops_hours=24", "/?view=server&ops_event=dns&url=https://invalid.example", "/?view=server&ops_event=%2E%2E"} {
		if rr := call("GET", path, nil, cookie, false); rr.Code != 400 {
			t.Fatalf("invalid query %q: %d", path, rr.Code)
		}
	}
	rr := call("GET", "/?view=server&ops_hours=1&ops_event=", nil, cookie, false)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "服务器管理") || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("owner read")
	}
	if rr := call("GET", "/server.webmanifest", nil, cookie, false); rr.Code != 200 || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("manifest")
	}
	for _, role := range []string{"operator", "viewer"} {
		id := strings.Repeat("b", 64)
		session := g.sessions[cookie.Value]
		session.role, session.name = role, role
		g.sessions[id] = session
		roleCookie := *cookie
		roleCookie.Value = id
		for _, path := range []string{"/?view=server", "/server.webmanifest"} {
			if rr := call("GET", path, nil, &roleCookie, false); rr.Code != 403 {
				t.Fatalf("role %s: %d", role, rr.Code)
			}
		}
	}
}

func TestOpsProjectionFreshnessAndCoverage(t *testing.T) {
	now := time.Date(2026, 1, 1, 6, 0, 0, 0, time.UTC)
	sample := opsSnapshot{SampledAt: now, Model: "AQM-AL10", Version: "test-version",
		External: map[string]opsExternal{"license_contract": {Status: "up", Up: 5, Down: 4, Unknown: 1,
			Expected: 12, SampledAt: now, WindowStart: now.Add(-time.Hour)}},
		Events: []opsEvent{{Kind: "dns", Service: "license", At: now.Add(-20 * time.Minute)},
			{Kind: "network", Service: "admin", At: now.Add(-2 * time.Hour)},
			{Kind: "secret-canary", Service: "license", At: now.Add(-time.Minute)}},
	}
	fresh := opsPresentation(sample, now, "1", "dns")
	if !fresh.Fresh || fresh.Device[0].Value != "AQM-AL10" || len(fresh.Events) != 1 ||
		!strings.Contains(fresh.External[0].Detail, "采样覆盖 10/12") ||
		!strings.Contains(fresh.External[0].Detail, "有明确结果 9/12") {
		t.Fatalf("invalid projection: %+v", fresh)
	}
	stale := opsPresentation(sample, now.Add(101*time.Second), "24", "")
	if stale.Fresh || stale.Device[0].Value != "未知" || len(stale.Events) != 0 || stale.External[0].Value != "未知" {
		t.Fatal("stale data leaked")
	}
}

func TestOpsExternalRejectsInconsistentStatistics(t *testing.T) {
	now := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	valid := opsExternal{Status: "up", Up: 1, Expected: 12, SampledAt: now, WindowStart: now.Add(-time.Hour)}
	for _, tc := range []struct {
		name   string
		mutate func(*opsExternal)
	}{
		{"missing window", func(p *opsExternal) { p.WindowStart = time.Time{} }},
		{"future window", func(p *opsExternal) { p.WindowStart = now.Add(time.Second) }},
		{"old window", func(p *opsExternal) { p.WindowStart = now.Add(-24 * time.Hour) }},
		{"zero expected", func(p *opsExternal) { p.Expected, p.Up = 0, 0 }},
		{"overflowing counts", func(p *opsExternal) { p.Up, p.Down = int(^uint(0)>>1), int(^uint(0)>>1) }},
		{"overbooked slots", func(p *opsExternal) { p.Up, p.Down = 12, 1 }},
		{"impossible latest result", func(p *opsExternal) { p.Up, p.Down = 0, 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := valid
			tc.mutate(&probe)
			row := opsExternalRow("公网授权", probe, now)
			if row.Value != "未知" || row.Detail != "暂无当前统计" {
				t.Fatalf("invalid statistics were published: %+v", row)
			}
		})
	}
	unknown := valid
	unknown.Status, unknown.Up, unknown.Unknown = "unknown", 0, 1
	if row := opsExternalRow("公网授权", unknown, now); row.Value != "未知" ||
		!strings.Contains(row.Detail, "可用率 未知 · 采样覆盖 1/12") {
		t.Fatalf("unknown sample lost its coverage: %+v", row)
	}
}

func TestOpsOperationalSummary(t *testing.T){
	now:=time.Date(2026,1,1,6,0,0,0,time.UTC)
	n:=func(v int64)*int64{return &v}
	s:=opsSnapshot{SampledAt:now,CPUPercent:n(30),MemoryTotal:n(400),MemoryAvailable:n(100),
		DiskTotal:n(100),DiskAvailable:n(101),Battery:n(65),
		Local:map[string]opsProbe{"source":{Status:"pass"},"database":{Status:"fail"}},
		Backup:opsBackup{At:now.Add(-49*time.Hour),Checksum:"pass",Decode:"pass"},
		Certificates:map[string]time.Time{"license":now.Add(7*24*time.Hour),"admin":now.Add(-time.Second)}}
	v:=opsPresentation(s,now,"24","")
	if v.Freshness!="当前快照"||v.Age!="0 秒前"||v.Summary[0].Tone!="bad"||v.Summary[1].Tone!="neutral"||v.Summary[2].Tone!="bad"||v.Summary[3].Tone!="warn"{t.Fatalf("summary %+v",v.Summary)}
	if !v.Resources[0].Known||v.Resources[0].Percent!=30||v.Resources[1].Percent!=75||v.Resources[2].Known||v.Resources[3].Percent!=65{t.Fatalf("resources %+v",v.Resources)}
	if v.Certificates[0].Value!="即将到期"||v.Certificates[1].Value!="已到期"{t.Fatal("certificate deadlines")}
	if v.Backup[3].Value!="未知"||v.Backup[5].Tone!="warn"{t.Fatal("backup inferred restore or missed age")}
	for _,tc:=range []struct{sample time.Time;want string}{{time.Time{},"快照缺失"},{now.Add(-101*time.Second),"快照已过期"},{now.Add(6*time.Second),"采样时间异常"}}{
		s.SampledAt=tc.sample;v=opsPresentation(s,now,"24","")
		if v.Fresh||v.Freshness!=tc.want{t.Fatal("snapshot reason",v.Freshness)}
		for _,r:=range v.Resources{if r.Known{t.Fatal("stale resource")}}
		for _,r:=range v.Summary{if r.Tone!="neutral"{t.Fatal("stale summary")}}
	}
	if s:=summarizeOps("x","y",[]opsRow{{Tone:"good"},{Tone:"neutral"}});s.Tone!="neutral"{t.Fatal("partial evidence advertised as healthy")}
}

func TestOpsPairedBackupNoLegacyFallback(t *testing.T){
	now:=time.Date(2026,12,9,12,0,0,0,time.UTC)
	n:=func(v int)*int{return &v};b:=func(v int64)*int64{return &v}
	s:=opsSnapshot{SampledAt:now,BackupMode:"paired",Backup:opsBackup{At:now,Checksum:"pass",Decode:"pass",Restore:"pass"},
		PairedBackup:opsPairedBackup{Schema:"chezhi.pair.ops.v1",SampledAt:now,State:"verified",Count:n(3),
			LogicalBytes:b(1000),FreeBytes:b(1<<30),CapacityBytes:b(8<<30),LatestAt:now.Add(-time.Hour),
			ReceiptState:"verified",Attested:n(1),Stale:n(1),Missing:n(1),RetirementReview:n(0)}}
	v:=opsPresentation(s,now,"24","")
	if v.BackupMode!="paired"||len(v.Backup)!=10||v.Backup[0].Value!="完整性通过"||v.Backup[6].Value!="有效 1 / 3 份"||v.Backup[7].Value!="未知"||v.Summary[3].Tone=="good"{t.Fatal("invalid paired projection",v.Backup)}
	for _,mutate:=range []func(*opsPairedBackup){
		func(p *opsPairedBackup){p.SampledAt=now.Add(-21*time.Minute)},
		func(p *opsPairedBackup){p.Count=nil},
		func(p *opsPairedBackup){p.Attested=n(4)},
		func(p *opsPairedBackup){p.FreeBytes=b(9<<30)},
		func(p *opsPairedBackup){p.State="hold"},
		func(p *opsPairedBackup){p.ReceiptState="unconfigured"},
	}{
		x:=s;mutate(&x.PairedBackup);v=opsPresentation(x,now,"24","")
		if v.Backup[0].Value!="待确认"||v.Summary[3].Tone=="good"{t.Fatal("invalid paired sample promoted")}
		for _,row:=range v.Backup{if row.Value=="正常"{t.Fatal("legacy restore leaked")}}
	}
	s.BackupMode="hold";v=opsPresentation(s,now,"24","")
	if v.Backup[0].Value!="待确认"||v.Summary[3].Tone!="warn"{t.Fatal("marker hold lost")}
}
