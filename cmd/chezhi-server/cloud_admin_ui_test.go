//go:build cloud_admin_ui

package main

import (
    "bytes"
    "net/http/httptest"
    "strings"
    "testing"
    "time"

    "chezhi.local/licenseprototype/web"
)

func TestCloudAdminUIEdition(t *testing.T) {
    if !web.CloudAdminUI || !strings.Contains(web.Html, `data-workspace="cloud"`) ||
        !strings.Contains(web.LoginHTML, "云端管理工作台") {
        t.Fatal("cloud edition not selected")
    }
    now:=time.Date(2026,1,1,8,0,0,0,time.UTC)
    // Even a populated legacy presentation must never be displayed here.
    view:=opsPresentation(opsSnapshot{},now,"24","")
    view.Device=[]opsRow{{Name:"legacy-fixture-phone",Value:"legacy-private-value"}}
    view.Services=[]opsRow{{Name:"legacy-service",Value:"正常"}}
    view.Resources=[]opsResource{{Name:"legacy-cpu",Value:"99%",Percent:99,Known:true}}
    v:=View{Production:true,Section:"server",Principal:Principal{Name:"admin",Role:"owner"},Ops:view}
    var b bytes.Buffer
    if err:=page.Execute(&b,v);err!=nil{t.Fatal(err)}
    body:=b.String()
    for _,want:=range []string{"云端授权管理","云服务器采集器尚未接入","最近采样：暂无","未核验"}{
        if !strings.Contains(body,want){t.Fatal("missing cloud state",want)}
    }
    for _,bad:=range []string{"legacy-fixture-phone","legacy-private-value","legacy-service","legacy-cpu","99%","<progress","手机上的采集服务"}{
        if strings.Contains(body,bad){t.Fatal("unexpected legacy data",bad)}
    }
}

func TestCloudBrowserLocalization(t *testing.T) {
    s:=testStore(t)
    w:=Web{s,"secret","admin-csrf","127.0.0.1:12345"}
    call:=func(method,path,form string,auth bool)*httptest.ResponseRecorder{
        r:=httptest.NewRequest(method,"http://"+w.host+path,strings.NewReader(form))
        r.Header.Set("Content-Type","application/x-www-form-urlencoded")
        r.Header.Set("Origin","http://"+w.host)
        if auth{r.SetBasicAuth("admin","secret")}
        rr:=httptest.NewRecorder()
        w.ServeHTTP(rr,r)
        return rr
    }
    for _,tc:=range []struct{method,path,body,want string;status int;auth bool}{
        {"GET","/","","请先登录。",401,false},
        {"GET","/missing","","页面不存在。",404,true},
        {"POST","/purchase","","请求方式不受支持。",405,false},
        {"POST","/?view=issue","action=issue","请求验证失败",403,true},
    }{
        rr:=call(tc.method,tc.path,tc.body,tc.auth)
        if rr.Code!=tc.status||!strings.Contains(rr.Body.String(),tc.want){t.Fatal("browser localization",tc.path,rr.Code)}
    }
    for _,reason:=range []string{"invalid_input","not_found","expired","revoked","device_mismatch","activation_required","secure_protocol_required","product_mismatch","unknown_private_detail"}{
        got:=browserLicenseReason(reason)
        if got==reason||strings.Contains(got,reason)||got==""{t.Fatal("reason translation",reason)}
    }
    // Native API errors must retain the existing machine-readable protocol.
    rr:=call("GET","/api/v1/licenses/activate","",false)
    if rr.Code!=403||!strings.Contains(rr.Body.String(),`"code":"browser_origin_forbidden"`){t.Fatal("API contract changed",rr.Code)}
    if got:=cloudReleaseTime("2026-01-01T00:00:00Z");got!="2026-01-01 08:00:00"{t.Fatal("release display time",got)}
    if got:=cloudReleaseTime("not a timestamp");got!="暂无"{t.Fatal("invalid release display time")}
    now:=time.Date(2026,1,1,0,0,0,0,time.UTC)
    if got:=browserExpiry(&now);got!="2026-01-01 08:00:00"{t.Fatal("expiry display",got)}
    t.Log("CLOUD_UI_ZH_BROWSER_ERRORS_AND_API_BOUNDARY PASS")
}

func TestCloudAdvancedOpsUI(t *testing.T) {
    if !strings.Contains(web.OpsHTML,"独立高级运维") {t.Fatal("missing cloud panel")}
    v:=View{Production:true,Section:"server",Principal:Principal{Name:"admin",Role:"owner"},Ops:&opsView{}}
    var b bytes.Buffer
    render:=func()string{
        b.Reset()
        if err:=page.Execute(&b,v);err!=nil{t.Fatal(err)}
        return b.String()
    }
    body:=render()
    if !strings.Contains(body,`id="cloud-ops-console-disabled"`)||strings.Contains(body,`id="cloud-ops-console-link"`){t.Fatal("unconfigured link")}
    v.Ops.CloudOpsEntry=&cloudOpsEntryView{Name:"Cockpit 主机控制台",URL:"https://127.0.0.1:9090/"}
    body=render()
    for _,want:=range []string{`id="cloud-ops-console-link"`,`href="https://127.0.0.1:9090/"`,`target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer"`,"独立控制台使用自己的账号与权限","签名控制器"}{
        if !strings.Contains(body,want){t.Fatal("entry presentation",want)}
    }
    if strings.Contains(body,`id="cloud-ops-console-disabled"`)||strings.Contains(body,"<iframe"){t.Fatal("embedded or disabled console")}
    t.Log("U5_CLOUD_OPS_ENTRY_DISABLED_DEFAULT_AND_SEPARATE_BROWSER PASS")
}
