package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Only test code writes fixture HTML. No production routes, no real records,
// no credentials or private deployment artifacts in the screenshot directory.
func TestAdminUIAcceptanceFixtures(t *testing.T) {
	root:=os.Getenv("CHEZHI_UI_FIXTURE_DIR")
	now:=time.Date(2026,1,1,8,0,0,0,time.UTC)
	base:=View{Production:true,OwnerConfigured:true,Principal:Principal{Name:"admin",Role:"owner",OwnerConfigured:true},
		CSRF:"ui-fixture-not-a-token",Now:now,Plans:defaultPlans(),OfflineIssuance:true,LeaseHistoryEnabled:true}
	base.Dashboard.QQ="----------"
	base.Operations.Trend=emptyTrend(now)
	save:=func(name string,b *bytes.Buffer){
		t.Helper()
		body:=b.String()
		for _,bad:=range []string{">测试环境</span>","测试环境 · 请勿用于正式客户交易","本机演练","test-device-A"}{
			if strings.Contains(body,bad){t.Fatal("production copy",name,bad)}
		}
		if root!=""{if err:=os.WriteFile(filepath.Join(root,name+".html"),b.Bytes(),0600);err!=nil{t.Fatal(err)}}
	}
	for _,section:=range []string{"overview","issue","cards","orders","devices","audit","plans","members","backup","account","settings","server","client-releases","lease-history"}{
		v:=base;v.Section=section
		switch section{
		case "server":v.Ops=opsPresentation(opsSnapshot{},now,"24","")
		case "client-releases":v.ClientReleases=[]clientReleaseView{{Channel:"stable",State:"无有效签名清单"},{Channel:"internal",State:"无有效签名清单"}}
		case "lease-history":v.LeaseHistory=&leaseHistoryView{}
		}
		var b bytes.Buffer
		if err:=page.Execute(&b,v);err!=nil{t.Fatal(section,err)}
		if strings.Count(b.String(),`aria-current="page"`)!=1{t.Fatal("selected navigation",section)}
		save(section,&b)
	}
	var b bytes.Buffer
	if err:=purchasePage.Execute(&b,struct{QQ string;Plans []Plan;Production bool}{"----------",defaultPlans(),true});err!=nil{t.Fatal(err)}
	save("purchase",&b);b.Reset()
	if err:=activationPage.Execute(&b,ActivationView{QQ:"----------",Production:true,CSRF:"ui-fixture-not-a-token"});err!=nil{t.Fatal(err)}
	save("activate",&b);b.Reset()
	if err:=offlineActivationPage.Execute(&b,struct{CSRF string;Preview *offlinePreview;Production bool}{"ui-fixture-not-a-token",nil,true});err!=nil{t.Fatal(err)}
	save("offline-activation",&b)
}
