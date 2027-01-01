package main

import (
	"bytes"
	"chezhi.local/licenseprototype/web"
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
		CSRF:"ui-fixture-not-a-token",Now:now,Plans:defaultPlans(),OfflineIssuance:true,LeaseHistoryEnabled:true, CardExpiryFilterEnabled:true}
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
		case "lease-history":v.LeaseHistory=&leaseHistoryView{Page:1}
		}
		var b bytes.Buffer
		if err:=page.Execute(&b,v);err!=nil{t.Fatal(section,err)}
		if strings.Count(b.String(),`aria-current="page"`)!=1{t.Fatal("selected navigation",section)}
		save(section,&b)
	}
	if web.CloudAdminUI {
		v:=base;v.Section="server";v.Ops=&opsView{CloudOpsEntry:&cloudOpsEntryView{Name:"1Panel 主机控制台",URL:"https://127.0.0.1:19090/"}}
		var rendered bytes.Buffer
		if err:=page.Execute(&rendered,v);err!=nil{t.Fatal(err)}
		save("server-console",&rendered)
	}
	// Use the actual view projection and route link builder, not hand-written
	// HTML. These are synthetic display records, not signed grants.
	const longOrder = "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZAB"
	leaseRows:=func(start,count int,source string)[]leaseHistoryRow{
		rows:=make([]leaseHistoryRow,0,count)
		for i:=start;i<start+count;i++{
			state:="账本期限内，未确认客户端状态"
			switch i%5{
			case 1:state="卡密已吊销"
			case 2:state="卡密已过期"
			case 3:state="授权版本或绑定已变化"
			case 4:state="租约已到期"
			}
			issued:=now.Add(-time.Duration(i)*time.Hour)
			rows=append(rows,leaseHistoryRow{Prefix:"ABCDE",Order:longOrder,Source:source,Device:"abcdef123456",State:state,Revision:int64(i+1),Issued:issued,Expires:issued.Add(7*24*time.Hour)})
		}
		return rows
	}
	for _,item:=range []struct{name,actor string;number int;rows []leaseHistoryRow;more bool;failure bool}{
		{"lease-auto-1","automatic",1,leaseRows(0,20,"自动签发"),true,false},
		{"lease-auto-2","automatic",2,leaseRows(20,6,"自动签发"),false,false},
		{"lease-auto-3","automatic",3,nil,false,false},
		{"lease-admin-1","admin",1,leaseRows(0,2,"人工签发"),false,false},
		{"lease-error","automatic",2,nil,false,true},
	}{
		v:=base;v.Section="lease-history"
		history:=leaseHistoryView{Actor:item.actor,Page:item.number,Rows:item.rows,More:item.more}
		if item.number>1&&!item.failure{history.Prev=leaseHistoryLink(item.actor,item.number-1)}
		if item.more{history.Next=leaseHistoryLink(item.actor,item.number+1)}
		v.LeaseHistory=&history
		if item.failure{v.Error="暂时无法读取租约记录，请稍后刷新。"}
		var rendered bytes.Buffer
		if err:=page.Execute(&rendered,v);err!=nil{t.Fatal(item.name,err)}
		save(item.name,&rendered)
	}
	// Browser fixture uses synthetic non-issued card identity. The actual
	// reveal endpoint is tested independently against PostgreSQL.
	for _,role:=range []string{"owner","viewer"}{
		v:=base;v.Section="cards";v.Production=false;v.CardRecoveryEnabled=role=="owner";v.Principal.Role=role
		v.Dashboard=Dashboard{Cards:[]cardPageRow{
			newCardPageRow(Card{ID:strings.Repeat("a",24),Prefix:"ABCDE",Days:30,SaleRef:"fixture-order",Created:now}),
			newCardPageRow(Card{ID:strings.Repeat("b",24),Prefix:"FGHJK",Days:30,SaleRef:"fixture-revoked",Created:now,Revoked:true}),
		},Count:2,Page:1,Pages:1,Stats:Stats{Total:2,Unused:1,Revoked:1}}
		var rendered bytes.Buffer
		if err:=page.Execute(&rendered,v);err!=nil{t.Fatal(err)}
		body:=rendered.String()
		if role=="owner"{
			if strings.Count(body,`class="inline card-recovery-form"`)!=2||!strings.Contains(body,`id="card-reveal-dialog"`){t.Fatal("owner reveal actions missing")}
		}else if strings.Contains(body,`id="card-reveal-dialog"`)||strings.Contains(body,`class="inline card-recovery-form"`){t.Fatal("viewer reveal action")}
		if root!=""{if err:=os.WriteFile(filepath.Join(root,"reveal-"+role+".html"),rendered.Bytes(),0600);err!=nil{t.Fatal(err)}}
	}
	var b bytes.Buffer
	if err:=purchasePage.Execute(&b,struct{QQ string;Plans []Plan;Production bool}{"----------",defaultPlans(),true});err!=nil{t.Fatal(err)}
	save("purchase",&b);b.Reset()
	if err:=activationPage.Execute(&b,ActivationView{QQ:"----------",Production:true,CSRF:"ui-fixture-not-a-token"});err!=nil{t.Fatal(err)}
	save("activate",&b);b.Reset()
	if err:=offlineActivationPage.Execute(&b,struct{CSRF string;Preview *offlinePreview;Production bool}{"ui-fixture-not-a-token",nil,true});err!=nil{t.Fatal(err)}
	save("offline-activation",&b)
}
