package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReleaseHistoryFilePagination(t *testing.T){
	if runtime.GOOS=="windows"{t.Skip("private Termux release directory uses POSIX permissions")}
	root:=t.TempDir()
	if err:=os.Chmod(root,0700);err!=nil{t.Fatal(err)}
	now:=time.Now().UTC()
	for i:=uint64(1);i<=43;i++{
		d:=releaseDraft{Revision:i,Version:"1.2.3",Commit:strings.Repeat("a",40),Policy:"recommended",RolloutPercent:25,Actor:"admin",SavedAt:now}
		raw,err:=json.Marshal(d)
		if err!=nil{t.Fatal(err)}
		if i==22{raw=[]byte("corrupt fixture")}
		if err:=os.WriteFile(filepath.Join(root,draftName("internal",i)),raw,0600);err!=nil{t.Fatal(err)}
	}
	first:=readClientReleaseHistoryPage(root,"internal",now,1)
	second:=readClientReleaseHistoryPage(root,"internal",now,2)
	last:=readClientReleaseHistoryPage(root,"internal",now,3)
	if first==nil||first.Page!=1||first.Pages!=3||first.Retained!=43||len(first.Rows)!=20||first.Rows[0].Revision!=43||first.Rows[19].Revision!=24||first.Next==""||first.Prev!=""{t.Fatal("first page",first)}
	if second==nil||len(second.Rows)!=19||second.Skipped!=1||second.Rows[0].Revision!=23||second.Rows[18].Revision!=4||second.Prev==""||second.Next==""{t.Fatal("second page",second)}
	if last==nil||len(last.Rows)!=3||last.Rows[2].Revision!=1||last.Next!=""||last.Prev==""{t.Fatal("last page",last)}
	if out:=readClientReleaseHistoryPage(root,"internal",now,10000);out==nil||out.Page!=3{t.Fatal("clamped page",out)}
	var rendered strings.Builder
	if err:=page.Execute(&rendered,View{Section:"client-releases",Principal:Principal{Role:"owner"},ClientReleases:[]clientReleaseView{{Channel:"internal",History:second}}});err!=nil{t.Fatal(err)}
	if !strings.Contains(rendered.String(),"第 2 / 3 页")||!strings.Contains(rendered.String(),"本页 1 个修订无法读取"){t.Fatal("history pagination presentation")}
}

func TestReleaseHistoryPageRoutes(t *testing.T){
	for _,tc:=range []struct{method,query,role string;status int}{
		{"GET","view=client-releases&history=stable&page=2","owner",200},
		{"GET","view=client-releases&history=internal&page=10000","owner",200},
		{"GET","view=client-releases&history=stable&page=2","viewer",403},
		{"POST","view=client-releases&history=stable&page=2","owner",405},
		{"GET","view=client-releases&history=unknown&page=2","owner",404},
		{"GET","view=client-releases&history=stable&page=0","owner",404},
		{"GET","view=client-releases&history=stable&page=01","owner",404},
		{"GET","view=client-releases&history=stable&page=10001","owner",404},
		{"GET","view=client-releases&history=stable&page=2&page=3","owner",404},
	}{
		w:=httptest.NewRecorder()
		Web{}.serveClientReleases(w,httptest.NewRequest(tc.method,"/?"+tc.query,nil),Principal{Role:tc.role},true)
		if w.Code!=tc.status{t.Fatal(tc,w.Code)}
	}
}
