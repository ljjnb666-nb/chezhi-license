package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"chezhi.local/licenseprototype/internal/proof"
)

// Issuance is disabled by default. Explicit development and production
// modes are fenced to distinct database deployments and HTTPS.
const offlineViewQuery = "view=offline-activation"

func validOfflineActivationMode(setting, mode string, secure bool) bool {
	return setting == "" || secure && (setting == "development" && mode == "test" || setting == "production" && mode == "server")
}

func offlineActivationAvailable(c *serverConfig, p *postgresStore) bool {
	return c != nil && p != nil && c.secure && c.signer != nil &&
		(c.offlineActivation == "development" && c.demo ||
			c.offlineActivation == "production" && !c.demo && p.deployment != nil && p.deployment.binding.mode == "server")
}

type offlinePreview struct {
	Card, Order, Fingerprint, Request, Ticket, Status string
	Epoch uint64
	Days int
}

// The offline signing flow uses the same authenticated workspace template.
// Only presentation changes: request fields, CSRF, ticket and password remain
// validated by the original handler and transaction.
const offlineActivationContent = `{{define "offlineActivationContent"}}
<div class="page-head"><div><h1>离线授权签发</h1><p class="muted">为暂时无法联网的设备签发授权文件。</p></div><a class="button secondary" href="/?view=cards">返回卡密管理</a></div>
<div class="oa-flow">
<ol class="oa-steps" aria-label="签发步骤"><li {{if .OfflinePreview}}class="oa-done"{{else}}aria-current="step"{{end}}><span>1</span>导入申请</li><li {{if .OfflinePreview}}aria-current="step"{{end}}><span>2</span>核对申请</li><li><span>3</span>下载授权文件</li></ol>
<p class="caption">{{if .Production}}正式授权入口。{{else}}隔离测试入口，请勿用于正式客户发卡。{{end}}离线授权最长 7 天，且不超过卡密期限。</p>
<div class="oa-grid">
{{if .OfflinePreview}}<section class="panel" aria-labelledby="oa-review-title"><div class="panel-head"><h2 id="oa-review-title">核对并签发</h2></div><div class="panel-body">
<dl class="oa-summary"><div><dt>卡密 ID</dt><dd><code>{{.OfflinePreview.Card}}</code></dd></div><div><dt>当前状态</dt><dd>{{.OfflinePreview.Status}}</dd></div><div class="oa-wide"><dt>订单</dt><dd>{{.OfflinePreview.Order}}</dd></div><div><dt>套餐天数（0 为永久）</dt><dd>{{.OfflinePreview.Days}}</dd></div><div><dt>授权版本</dt><dd>{{.OfflinePreview.Epoch}}</dd></div><div class="oa-wide"><dt>设备公钥指纹</dt><dd><code>{{.OfflinePreview.Fingerprint}}</code></dd></div></dl>
<form id="offline-issue-form" method="post" action="/?view=offline-activation"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="issue"><input type="hidden" name="card_id" value="{{.OfflinePreview.Card}}"><input type="hidden" name="request" value="{{.OfflinePreview.Request}}"><input type="hidden" name="epoch" value="{{.OfflinePreview.Epoch}}"><input type="hidden" name="ticket" value="{{.OfflinePreview.Ticket}}">
<div class="field"><label for="password">当前管理员密码</label><input id="password" name="current_password" type="password" autocomplete="current-password" required maxlength="128"></div><label class="oa-confirm"><input class="checkbox" type="checkbox" name="confirmed" value="yes" required><span>已核对订单、设备指纹及授权期限，确认签发。</span></label><div class="oa-actions"><a class="button secondary" href="/?view=offline-activation#card={{.OfflinePreview.Card}}">返回修改申请</a><button type="submit">签发并下载授权文件</button></div></form></div></section>
{{else}}<section class="panel" aria-labelledby="oa-import-title"><div class="panel-head"><h2 id="oa-import-title">导入设备申请</h2></div><div class="panel-body"><form id="offline-preview-form" method="post" action="/?view=offline-activation"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="preview">
<div class="field"><label for="card">已购买的卡密 ID</label><input id="card" name="card_id" required maxlength="24" pattern="[0-9a-f]{24}" placeholder="输入 24 位卡密 ID" autocomplete="off" aria-describedby="oa-card-help"><p class="caption" id="oa-card-help">不知道 ID？<a href="/?view=cards">前往卡密管理</a>，找到对应订单后点「离线签发」。</p></div>
<div class="oa-drop" id="offline-drop" hidden><label for="offline-file">设备申请文件（.czrequest）</label><div class="oa-file-control"><span aria-hidden="true">选择申请文件</span><input id="offline-file" type="file" accept=".czrequest" aria-describedby="offline-file-status"></div><p class="caption">选择文件或拖到这里。</p><p class="caption" id="offline-file-status" role="status" aria-live="polite">尚未选择申请文件。</p></div>
<div class="field" id="offline-manual"><label for="request">设备申请码</label><textarea id="request" name="request" required maxlength="1024" spellcheck="false" placeholder="也可粘贴完整的十六进制申请码"></textarea></div><p class="caption">文件格式检查不等于签名验证，点击核对后由服务端验证。</p><div class="oa-actions"><button id="offline-preview-submit" type="submit">核对申请</button></div></form></div></section>{{end}}
<section class="panel oa-side" aria-labelledby="oa-notes-title"><div class="panel-head"><h2 id="oa-notes-title">签发须知</h2></div><div class="panel-body"><ul><li>在客户端选择离线激活，导出 <code>.czrequest</code> 文件。申请文件不含卡密和私钥。</li><li>离线授权最长 7 天，且不超过卡密的剩余有效期。签发前请核对订单和设备。</li><li>把下载的 <code>.czlicense</code> 文件交给用户，在客户端导入。</li></ul>{{if .LeaseHistoryEnabled}}<a class="quick" href="/?view=lease-history"><div>查看授权租约记录</div><b class="chev">›</b></a>{{end}}</div></section>
</div></div>{{end}}`

// Retain the existing fixture renderer contract; the live handler passes the
// actual authenticated session and feature flags to the same shared page.
type offlinePageRenderer struct{}
var offlineActivationPage offlinePageRenderer
func (offlinePageRenderer) Execute(w io.Writer, data struct{CSRF string; Preview *offlinePreview; Production bool}) error {
	return page.Execute(w,View{Section:"offline-activation",CSRF:data.CSRF,OfflinePreview:data.Preview,Production:data.Production,OfflineIssuance:true,LeaseHistoryEnabled:true,OwnerConfigured:true,Principal:Principal{Name:"admin",Role:"owner",OwnerConfigured:true}})
}

func offlinePreviewMAC(secret, session, card string, epoch uint64, raw []byte, expires int64) string {
	m := hmac.New(sha256.New, []byte(secret))
	digest := sha256.Sum256(raw)
	fmt.Fprintf(m, "CHEZHI/OFFLINE-PREVIEW/V1\x00%s\x00%s\x00%d\x00%x\x00%d", session, card, epoch, digest, expires)
	return hex.EncodeToString(m.Sum(nil))
}

func offlinePreviewTicket(secret, session, card string, epoch uint64, raw []byte, now time.Time) string {
	expires := now.Add(5*time.Minute).Unix()
	return strconv.FormatInt(expires,10)+"."+offlinePreviewMAC(secret,session,card,epoch,raw,expires)
}

func validOfflinePreviewTicket(ticket, secret, session, card string, epoch uint64, raw []byte, now time.Time) bool {
	if len(ticket)<66 || len(ticket)>85 || len(secret)!=64 || len(session)!=64 { return false }
	i:=len(ticket)-65
	if ticket[i]!='.' {return false}
	expiry,err:=strconv.ParseInt(ticket[:i],10,64)
	if err!=nil || expiry<=now.Unix() || expiry>now.Add(5*time.Minute).Unix() || strconv.FormatInt(expiry,10)!=ticket[:i] {return false}
	want:=offlinePreviewMAC(secret,session,card,epoch,raw,expiry)
	return subtle.ConstantTimeCompare([]byte(want),[]byte(ticket[i+1:]))==1
}

func (p *postgresStore) previewOfflineGrant(ctx context.Context, cardID proof.LicenseID, raw []byte, signer *serverSigner) (offlinePreview,error) {
	var out offlinePreview
	err:=p.transaction(ctx,nil,func(ctx context.Context,tx *sql.Tx)error{
		if _,err:=lockAccountRevision(ctx,tx,false);err!=nil{return err}
		policy,err:=readSigningPolicy(ctx,tx)
		if err!=nil{return err}
		if policy==nil || signer==nil || policy.scope!=signer.policy.scope || !policy.public.Equal(signer.policy.public){return proof.ErrInvalid}
		now,err:=databaseProofTime(ctx,tx)
		if err!=nil{return err}
		req,sig,err:=proof.ParseOfflineRequest(raw,policy.scope)
		if err!=nil{return err}
		if err:=proof.VerifyOfflineRequest(req,policy.scope,sig,now);err!=nil{return err}
		id:=hex.EncodeToString(cardID[:])
		cards,err:=queryCards(ctx,tx," WHERE c.id=$1 FOR UPDATE OF c",id)
		if err!=nil{return err}
		if len(cards)!=1{return errSecureBinding}
		c:=cards[0]
		now,err=databaseProofTime(ctx,tx)
		if err!=nil{return err}
		if err:=proof.VerifyOfflineRequest(req,policy.scope,sig,now);err!=nil{return err}
		if c.Revoked || (c.Expires!=nil && !now.Before(*c.Expires)){return errSecureBinding}
		fp:=sha256.Sum256(req.PublicKey[:])
		device:=hex.EncodeToString(fp[:])
		var key string
		err=tx.QueryRowContext(ctx,"SELECT public_key FROM chezhi_secure_bindings WHERE card_id=$1",id).Scan(&key)
		if err!=nil && !errors.Is(err,sql.ErrNoRows){return errDatabase}
		if (c.Device!="" && (c.Device!=device || key!=hex.EncodeToString(req.PublicKey[:]))) ||
			(c.Device=="" && key!=""){return errSecureBinding}
		var used bool
		if err:=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT FROM chezhi_offline_activation.issuance WHERE deployment=$1 AND nonce=$2)",
			hex.EncodeToString(policy.scope.Deployment[:]),hex.EncodeToString(req.Nonce[:])).Scan(&used);err!=nil{return errDatabase}
		if used{return errOfflineReplay}
		var epoch int64
		if err:=tx.QueryRowContext(ctx,"SELECT auth_epoch FROM chezhi_cards WHERE id=$1",id).Scan(&epoch);err!=nil || epoch<=0{return errDatabase}
		out=offlinePreview{Card:id,Order:c.SaleRef,Fingerprint:device,Request:hex.EncodeToString(raw),Epoch:uint64(epoch),Days:c.Days,Status:"未激活"}
		if c.Activated!=nil {out.Status="已激活（保留原始有效期）"}
		return nil
	})
	if err!=nil{return offlinePreview{},err}
	return out,nil
}

func (g *adminGateway) handleOfflineActivation(w http.ResponseWriter,r *http.Request,s adminSession){
	if s.name!="admin" || s.role!="owner" || g.owner==nil {http.Error(w,"权限不足",403);return}
	settings,ok:=r.Context().Value(serverRequestKey{}).(serverRequest)
	session,sessionOK:=r.Context().Value(sharedSessionKey{}).(string)
	if !ok || !sessionOK || settings.config==nil || !settings.secure || !settings.config.secure ||
		settings.config.signer==nil || g.w.s.pg==nil || len(settings.config.csrf)!=64 {
		http.Error(w,"离线签发不可用",503);return
	}
	if settings.config.offlineActivation=="" {http.NotFound(w,r);return}
	if !offlineActivationAvailable(settings.config,g.w.s.pg) {http.Error(w,"离线签发不可用",503);return}
	binding,matched,err:=deploymentState(r.Context(),g.w.s.pg.db)
	production:=settings.config.offlineActivation=="production"
	wantMode:="test"
	if production {wantMode="server"}
	if err!=nil || !matched || binding.mode!=wantMode {http.Error(w,"离线签发环境不匹配",503);return}
	if production {
		// Check the active lease and restricted effective role. The issuance
		// transaction checks the deployment fence again before any write.
		if err:=g.w.s.pg.transaction(r.Context(),&sql.TxOptions{ReadOnly:true},verifyRuntimeRole);err!=nil{
			http.Error(w,"离线签发环境不可用",503);return
		}
	}
	if r.URL.Path!="/" || r.URL.RawQuery!=offlineViewQuery || (r.Method!="GET" && r.Method!="POST"){
		http.Error(w,"请求无效",405);return
	}
	render:=func(p *offlinePreview){
		w.Header().Set("Content-Type","text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		_ = page.Execute(w,View{Section:"offline-activation",CSRF:s.csrf,OfflinePreview:p,Production:production,OfflineIssuance:true,LeaseHistoryEnabled:g.w.leaseHistoryEnabled(r),OwnerConfigured:true,Principal:Principal{Name:s.name,Role:s.role,OwnerConfigured:true}})
	}
	if r.Method=="GET"{render(nil);return}
	r.Body=http.MaxBytesReader(w,r.Body,4096)
	if parseScalarForm(r)!=nil || !g.w.originOK(r) || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")),[]byte(s.csrf))!=1{
		http.Error(w,"请求无效",403);return
	}
	f:=r.PostForm.Get
	card,valid:=decodeCanonicalHex(f("card_id"),12)
	raw,err:=hex.DecodeString(f("request"))
	if !valid || err!=nil || len(raw)==0 || len(raw)>512 || hex.EncodeToString(raw)!=f("request"){
		http.Error(w,"申请格式无效",400);return
	}
	var id proof.LicenseID;copy(id[:],card)
	action:=f("action")
	allowedFields:=map[string]bool{"csrf":true,"action":true,"card_id":true,"request":true}
	if action=="issue" {for _,key:=range []string{"epoch","ticket","current_password","confirmed"}{allowedFields[key]=true}}
	if len(r.PostForm)!=len(allowedFields) {http.Error(w,"请求字段无效",400);return}
	for key:=range r.PostForm{if !allowedFields[key]{http.Error(w,"请求字段无效",400);return}}
	if action=="preview" {
		p,err:=g.w.s.pg.previewOfflineGrant(r.Context(),id,raw,settings.config.signer)
		if err!=nil{http.Error(w,"无法核对申请，请检查卡密与设备",409);return}
		p.Ticket=offlinePreviewTicket(settings.config.csrf,session,p.Card,p.Epoch,raw,time.Now())
		render(&p);return
	}
	epoch,err:=strconv.ParseUint(f("epoch"),10,64)
	if action!="issue" || f("confirmed")!="yes" || err!=nil || !validOfflinePreviewTicket(f("ticket"),settings.config.csrf,session,f("card_id"),epoch,raw,time.Now()){
		http.Error(w,"请重新核对申请并确认",409);return
	}
	allowed,err:=g.w.s.pg.allowShared(r.Context(),"account",digestSecret("account:admin"),12,5)
	if err!=nil{http.Error(w,"验证暂不可用",503);return}
	if !allowed{w.Header().Set("Retry-After","60");http.Error(w,"尝试次数过多",429);return}
	wire,err:=g.w.s.pg.issueOfflineGrant(r.Context(),id,epoch,raw,f("current_password"),settings.config.signer)
	if err!=nil{
		switch{
		case errors.Is(err,errSessionInvalid),errors.Is(err,errAccountChanged):http.Error(w,"管理员验证失败，请重新登录核对",403)
		case errors.Is(err,errOfflineReplay),errors.Is(err,errChallengeInvalid),errors.Is(err,errSecureBinding),errors.Is(err,errLegacyBinding),errors.Is(err,proof.ErrInvalid):http.Error(w,"申请已变更或不可签发",409)
		default:http.Error(w,"无法确认签发，请核对记录后使用新申请，勿重新绑定设备",503)
		}
		return
	}
	w.Header().Set("Content-Type","application/octet-stream")
	w.Header().Set("Content-Disposition","attachment; filename=chezhi-offline.czlicense")
	w.Header().Set("Content-Length",strconv.Itoa(len(wire)))
	_,_=w.Write(wire)
}
