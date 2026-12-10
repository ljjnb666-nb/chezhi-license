package main

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestMemberListingPagination(t *testing.T) {
	v:=View{Section:"members",Principal:Principal{Name:"admin",Role:"owner"}}
	for i:=0;i<100;i++{v.Principal.Members=append(v.Principal.Members,Member{Name:fmt.Sprintf("member%03d",i),Role:"viewer"})}
	seen:=map[string]bool{}
	for i:=1;i<=6;i++{
		v.MemberPageNumber=i
		p:=v.MemberListing()
		want:=20
		if i==1{want=19}
		if i==6{want=1}
		if p.Page!=i||p.Pages!=6||p.Count!=101||p.Owner!=(i==1)||len(p.Rows)!=want||((p.Prev!="")!=(i>1))||((p.Next!="")!=(i<6)){t.Fatal("invalid member page",i,p)}
		for _,m:=range p.Rows{if seen[m.Name]{t.Fatal("duplicate row")};seen[m.Name]=true}
		var buf bytes.Buffer
		if err:=page.Execute(&buf,v);err!=nil{t.Fatal(err)}
		body:=buf.String()
		if strings.Count(body,`name="action" value="member-reset"`)!=want||!strings.Contains(body,fmt.Sprintf("第 %d / 6 页",i)){t.Fatal("wrong rendered page",i)}
	}
	if len(seen)!=100{t.Fatal("member rows missing")}
	v.Principal.Members=nil
	if p:=v.MemberListing();p.Page!=1||p.Pages!=1||!p.Owner||len(p.Rows)!=0{t.Fatal("empty snapshot pagination")}
	for _,raw:=range []string{"page=0","page=-1","page=07","page=7","page=1&page=2","page=999999999999999999999"}{
		q,err:=url.ParseQuery(raw)
		if err!=nil{t.Fatal(err)}
		if _,ok:=memberPageQuery(q);ok{t.Fatal("invalid member page accepted",raw)}
	}
}

func TestLeaseHistoryPageQuery(t *testing.T){
	for _,tc:=range []struct{raw,actor string;page int}{
		{"view=lease-history","",1},
		{"view=lease-history&page=2","",2},
		{"view=lease-history&actor=automatic&page=10000","automatic",10000},
	}{
		a,n,ok:=leaseHistoryQuery(tc.raw)
		if !ok||a!=tc.actor||n!=tc.page{t.Fatal("valid page refused",tc)}
	}
	for _,raw:=range []string{"view=lease-history&page=0","view=lease-history&page=01","view=lease-history&page=10001","view=lease-history&page=2&page=3","view=lease-history&page=2&actor=admin","view=lease-history&actor=unknown","view=lease-history&other=x","view=lease-history&page=%32"}{
		if _,_,ok:=leaseHistoryQuery(raw);ok{t.Fatal("invalid lease page accepted",raw)}
	}
}
