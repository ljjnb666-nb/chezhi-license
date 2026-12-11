//go:build cloud_admin_ui

package main

import (
    "bytes"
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
