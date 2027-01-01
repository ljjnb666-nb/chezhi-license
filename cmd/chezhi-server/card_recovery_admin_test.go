package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
)

func TestPostgresCardRecoveryAdminPreview(t *testing.T) {
	store,_:=postgresFixture(t)
	pgInitialize(t,store)
	ctx:=context.Background()
	if err:=store.pg.initializeOwner(ctx,"isolated card recovery owner password");err!=nil { t.Fatal(err) }
	var dbname string
	if err:=store.pg.db.QueryRow("SELECT current_database()").Scan(&dbname);err!=nil { t.Fatal(err) }
	if err:=store.pg.offlineSecurity(ctx,dbname,"test");err!=nil { t.Fatal(err) }
	historical,err:=store.issue(30,1,0,"test","legacy-preview","admin")
	if err!=nil || len(historical)!=1 { t.Fatal("historical issue failed",err) }
	schema,err:=os.ReadFile("migration/card-reveal/schema-candidate.sql")
	if err!=nil { t.Fatal(err) }
	pgExec(t,store,string(schema))
	ring,err:=cardvault.NewKeyRing(bytes.Repeat([]byte{7},32))
	if err!=nil { t.Fatal(err) }
	var namespace proof.Digest
	namespace[0]=1
	active,err:=ring.ActiveID()
	if err!=nil { t.Fatal(err) }
	pgExec(t,store,`INSERT INTO chezhi_card_recovery.policy VALUES(true,$1,$2)`,namespace[:],active[:])
	adapter:=&cardRecoveryStore{namespace:namespace,vault:ring}
	store.pg.cardVault=adapter
	keys,err:=store.issue(30,2,0,"test","reveal-preview","admin")
	if err!=nil || len(keys)!=2 { t.Fatal("sealed issue failed",err) }
	cardID:=license.HashKey(keys[0])[:24]
	const host="fixture.invalid"
	const origin="https://fixture.invalid"
	config:=&serverConfig{secure:true,demo:true,host:host,origin:origin,csrf:strings.Repeat("a",64)}
	g:=newAdminGateway(Web{store,"","fixture-root",host})
	if g.loadErr!=nil { t.Fatal(g.loadErr) }
	token:=randomToken()
	if err:=store.pg.createSharedSession(ctx,"",token,"admin","owner",g.revisions["admin"]);err!=nil { t.Fatal(err) }
	owner,err:=store.pg.sharedSession(ctx,token)
	if err!=nil { t.Fatal(err) }
	call:=func(method,query string,values url.Values,cookie,requestOrigin string,accept ...string)*httptest.ResponseRecorder {
		t.Helper()
		r:=httptest.NewRequest(method,origin+"/?"+query,strings.NewReader(values.Encode()))
		r.Header.Set("Origin",requestOrigin)
		r.Header.Set("Content-Type","application/x-www-form-urlencoded")
		if len(accept)>0{r.Header.Set("Accept",accept[0])}
		if cookie!="" { r.AddCookie(&http.Cookie{Name:"__Host-"+sessionCookie,Value:cookie}) }
		r=r.WithContext(context.WithValue(r.Context(),serverRequestKey{},serverRequest{config:config,secure:true}))
		w:=httptest.NewRecorder()
		g.ServeHTTP(w,r)
		return w
	}
	form:=url.Values{"csrf":{owner.csrf},"card_id":{cardID},"confirmed":{"yes"}}
	reject:=func(w *httptest.ResponseRecorder,want int) {
		t.Helper()
		if w.Code!=want || strings.Contains(w.Body.String(),keys[0]) || strings.Contains(w.Body.String(),keys[1]) { t.Fatalf("unexpected response: %d want %d",w.Code,want) }
	}
	store.pg.cardVault=nil
	reject(call("POST",cardRecoveryViewQuery,form,token,origin),404)
	store.pg.cardVault=adapter
	config.demo=false
	reject(call("POST",cardRecoveryViewQuery,form,token,origin),404)
	config.demo=true
	reject(call("POST",cardRecoveryViewQuery,form,"",origin),401)
	reject(call("GET",cardRecoveryViewQuery,nil,token,origin),405)
	reject(call("POST",cardRecoveryViewQuery,form,token,"https://foreign.invalid"),403)
	form.Set("csrf","wrong")
	reject(call("POST",cardRecoveryViewQuery,form,token,origin),403)
	form.Set("csrf",owner.csrf)
	form.Add("card_id",license.HashKey(keys[1])[:24])
	reject(call("POST",cardRecoveryViewQuery,form,token,origin),403)
	form.Set("card_id",cardID)
	form.Set("confirmed","no")
	reject(call("POST",cardRecoveryViewQuery,form,token,origin),400)
	form.Set("confirmed","yes")
	for _, role := range []string{"operator", "viewer"} {
		name := "preview-" + role
		if _, err := g.updateMember(name, role, "member-create"); err != nil {
			t.Fatal(err)
		}
		memberToken := randomToken()
		if err := store.pg.createSharedSession(ctx, "", memberToken, name, role, g.revisions[name]); err != nil {
			t.Fatal(err)
		}
		member, err := store.pg.sharedSession(ctx, memberToken)
		if err != nil {
			t.Fatal(err)
		}
		memberForm := url.Values{"csrf": {member.csrf}, "card_id": {cardID}, "confirmed": {"yes"}}
		reject(call("POST", cardRecoveryViewQuery, memberForm, memberToken, origin, "application/json"), http.StatusForbidden)
		memberList := call("GET", "view=cards&q=reveal-preview", nil, memberToken, origin)
		reject(memberList, http.StatusOK)
		reject(call("GET", "view=audit", nil, memberToken, origin), http.StatusForbidden)
		if strings.Contains(memberList.Body.String(), `class="inline card-recovery-form"`) ||
			strings.Contains(memberList.Body.String(), `id="card-reveal-dialog"`) {
			t.Fatalf("reveal controls visible for %s", role)
		}
	}
	list:=call("GET","view=cards&q=reveal-preview",nil,token,origin)
	if list.Code!=200 || !strings.Contains(list.Body.String(),"查看完整卡密") || strings.Contains(list.Body.String(),keys[0]) || strings.Contains(list.Body.String(),keys[1]) {
		t.Fatalf("card list leaked or missing action: %d",list.Code)
	}
	w:=call("POST",cardRecoveryViewQuery,form,token,origin)
	if w.Code!=200 || !strings.Contains(w.Body.String(),keys[0]) || strings.Contains(w.Body.String(),keys[1]) ||
		w.Header().Get("Cache-Control")!="no-store" || w.Header().Get("Referrer-Policy")!="no-referrer" ||
		!strings.Contains(w.Body.String(),"copy-revealed-card") || !strings.Contains(w.Header().Get("Content-Security-Policy"),"script-src 'self'") {
		t.Fatalf("owner reveal response invalid: %d",w.Code)
	}
	if !strings.Contains(list.Body.String(),`id="card-reveal-dialog"`) || !strings.Contains(list.Header().Get("Content-Security-Policy"),"connect-src 'self'"){t.Fatal("modal missing or blocked")}
	if err:=store.change(cardID,"revoke");err!=nil{t.Fatal(err)}
	var ordinaryBefore int
	if err := store.pg.db.QueryRow("SELECT count(*) FROM chezhi_audit").Scan(&ordinaryBefore); err != nil {
		t.Fatal(err)
	}
	j:=call("POST",cardRecoveryViewQuery,form,token,origin,"application/json")
	var result map[string]string
	if j.Code!=200||json.Unmarshal(j.Body.Bytes(),&result)!=nil||len(result)!=2||result["card"]!=keys[0]||result["event"]!="card_reveal"||j.Header().Get("Cache-Control")!="no-store"||j.Header().Get("Vary")!="Accept"||!strings.HasPrefix(j.Header().Get("Content-Type"),"application/json"){t.Fatal("JSON reveal invalid",j.Code)}
	var ordinaryAfter int
	if err := store.pg.db.QueryRow("SELECT count(*) FROM chezhi_audit").Scan(&ordinaryAfter); err != nil || ordinaryAfter != ordinaryBefore {
		t.Fatal("card reveal entered the ordinary audit log", err)
	}
	reject(call("GET", "view=audit&ax=card_reveal", nil, token, origin), http.StatusBadRequest)
	reject(call("POST",cardRecoveryViewQuery,form,token,"https://foreign.invalid","application/json"),403)
	form.Set("card_id",license.HashKey(historical[0])[:24])
	reject(call("POST",cardRecoveryViewQuery,form,token,origin),409)
	reject(call("POST",cardRecoveryViewQuery,form,token,origin,"application/json"),409)
	pgExec(t,store,"INSERT INTO chezhi_card_recovery.expected(card_id) VALUES ($1)",form.Get("card_id"))
	reject(call("POST",cardRecoveryViewQuery,form,token,origin,"application/json"),503)
	form.Set("card_id",cardID)
	pgExec(t, store, "UPDATE chezhi_sessions SET expires=clock_timestamp()-interval '1 second' WHERE token_digest=$1", digestSecret(token))
	reject(call("POST", cardRecoveryViewQuery, form, token, origin, "application/json"), http.StatusUnauthorized)
	if err := store.pg.createSharedSession(ctx, "", token, "admin", "owner", g.revisions["admin"]); err != nil {
		t.Fatal(err)
	}
	pgExec(t,store,`ALTER TABLE chezhi_card_recovery.reveal_audit ADD CONSTRAINT reject_preview CHECK(false) NOT VALID`)
	reject(call("POST",cardRecoveryViewQuery,form,token,origin),503)
	var audits int
	var matchedAudits int
	err = store.pg.db.QueryRow(`SELECT count(*),count(*) FILTER (WHERE card_id=$1 AND actor='admin')
		FROM chezhi_card_recovery.reveal_audit`, cardID).Scan(&audits, &matchedAudits)
	if err != nil || audits != 2 || matchedAudits != 2 {
		t.Fatal("unexpected reveal audit count or binding", audits, matchedAudits, err)
	}
}
