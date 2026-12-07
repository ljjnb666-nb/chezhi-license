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
	"html/template"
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

var offlineActivationPage = template.Must(template.New("offline-activation").Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>离线授权 · 澈知科技</title><script src="/admin-ui.js" defer></script><style>
body{font:15px/1.6 system-ui,sans-serif;background:#f5f5f7;color:#1d1d1f;margin:0;padding:24px}
main{max-width:760px;margin:auto}section{background:white;padding:24px;border:1px solid #e5e5ea;border-radius:14px;margin:20px 0}
label{display:block;margin:14px 0 6px}input:not([type=checkbox]),textarea{box-sizing:border-box;width:100%;padding:10px;border:1px solid #c9c9ce;border-radius:8px;font:inherit}
textarea{height:110px;overflow-wrap:anywhere}button{background:#0066cc;color:white;border:0;border-radius:8px;padding:10px 20px;font:inherit;margin-top:18px;cursor:pointer}
a{color:#0066cc}code{overflow-wrap:anywhere}.file-drop{border:1px dashed #a7b1c2;border-radius:10px;padding:16px;background:#fafbfc;margin-top:8px}.file-drop[data-drag="yes"]{border-color:#0066cc;background:#edf5ff}button:disabled{opacity:.5;cursor:not-allowed}.helper{font-size:13px;margin:6px 0;color:#626268}details{margin-top:14px}summary{cursor:pointer;color:#0066cc}input:focus,textarea:focus,button:focus-visible,a:focus-visible,summary:focus-visible{outline:2px solid #0066cc;outline-offset:2px}small,p{color:#626268}dt{font-weight:600}dd{margin:0 0 12px;overflow-wrap:anywhere}
.steps{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:16px 0}.steps span{padding:10px 12px;background:#eaeaf0;border:1px solid #e0e0e6;border-radius:9px;font-size:13px;color:#626268}.steps span[aria-current=step]{background:#e7f0fc;color:#075eb8;border-color:#9abde7;font-weight:600}.back-action{display:inline-block;margin:16px 0 0 12px}input[type=file]{max-width:100%;color:#424249}@media(max-width:480px){body{padding:14px}section{padding:16px}.steps span{font-size:12px;padding:8px 6px}.back-action{margin-left:0;display:block}}

/* Match the approved admin workspace without changing the signing protocol. */
:root{--bg:#f4f5f7;--surface:#fff;--text:#1f2933;--muted:#667380;--line:#dde1e6;--blue:#1b5e9e;--blue-soft:#e8f0f8}
*{box-sizing:border-box}body{background:var(--bg);color:var(--text);font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;padding:26px 32px}
main{max-width:1160px;margin:auto;min-width:0}main>a{font-size:13px;color:var(--blue)}h1{font-size:24px;margin:16px 0 4px;font-weight:650}h2{font-size:17px;margin:0 0 10px}
a,summary{color:var(--blue)}section{margin:0;border:1px solid var(--line);border-radius:10px;padding:24px 26px;min-width:0}
.steps{gap:12px;margin:18px 0}.steps span{display:flex;align-items:center;min-height:56px;background:var(--surface);border-color:var(--line);color:var(--muted);border-radius:8px;font-size:14px}.steps span[aria-current=step]{background:var(--blue-soft);color:var(--blue);border-color:#c5d8ea}
.offline-layout{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,290px);gap:18px;align-items:start;margin-top:18px}
.offline-side{background:#fff;border:1px solid var(--line);border-radius:10px;padding:20px;min-width:0}.offline-side ul{padding-left:18px;margin:8px 0;display:grid;gap:10px;color:var(--muted)}
input:not([type=checkbox]),textarea{border-color:#cdd3da;background:#fff;border-radius:8px;min-width:0}
.file-drop{background:#f7fafd;border-color:#b4c6d8;border-radius:8px;padding:18px}.file-drop[data-drag=yes]{background:var(--blue-soft);border-color:var(--blue)}
textarea{resize:vertical;min-height:110px}button{background:var(--blue);border-radius:8px;min-height:44px;font-weight:500;margin:0}button:hover{background:#164c80}
.offline-actions{display:flex;justify-content:flex-end;align-items:center;gap:10px;flex-wrap:wrap;border-top:1px solid var(--line);padding-top:16px;margin-top:20px}.back-action{margin:0}
dl{display:grid;grid-template-columns:minmax(0,1fr);gap:0;margin:14px 0}dt{padding:10px 12px 0;background:#f8f9fa;border:1px solid var(--line);border-bottom:0;border-radius:6px 6px 0 0;font-size:12px;color:var(--muted)}dd{padding:4px 12px 10px;background:#f8f9fa;border:1px solid var(--line);border-top:0;border-radius:0 0 6px 6px}
.helper{overflow-wrap:anywhere;color:var(--muted)}input[type=file]{max-width:100%;min-width:0;font-size:12px}
@media(max-width:900px){.offline-layout{grid-template-columns:minmax(0,1fr)}}@media(max-width:720px){body{padding:18px 14px}section{padding:16px}.steps{gap:5px}.steps span{min-height:50px;font-size:12px;padding:8px 6px;overflow-wrap:anywhere}.offline-actions>*{max-width:100%;white-space:normal}}
</style></head><body><main><a href="/?view=cards">返回卡密管理</a>
<h1>离线授权签发</h1><nav class="steps" aria-label="签发步骤"><span {{if not .Preview}}aria-current="step"{{end}}>1. 导入申请</span><span {{if .Preview}}aria-current="step"{{end}}>2. 核对与确认</span><span>3. 下载授权文件</span></nav>{{if .Production}}<p>正式授权入口。请核对购买订单和设备申请；离线授权最长有效期为 7 天，并且不超过卡密期限。</p>{{else}}<p>隔离测试入口。请核对购买订单和设备申请；不用于正式客户发卡。</p>{{end}}
<div class="offline-layout">{{if .Preview}}<section><h2>核对申请</h2><p class="helper">请确认购买订单和对应设备。签发后将下载 .czlicense 文件，交给用户在客户端导入。</p><dl><dt>卡密 ID</dt><dd><code>{{.Preview.Card}}</code></dd>
<dt>订单</dt><dd>{{.Preview.Order}}</dd><dt>套餐天数（0 为永久）</dt><dd>{{.Preview.Days}}</dd>
<dt>当前状态</dt><dd>{{.Preview.Status}}</dd><dt>授权版本</dt><dd>{{.Preview.Epoch}}</dd>
<dt>设备公钥指纹</dt><dd><code>{{.Preview.Fingerprint}}</code></dd></dl>
<form method="post" action="/?view=offline-activation">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="issue">
<input type="hidden" name="card_id" value="{{.Preview.Card}}"><input type="hidden" name="request" value="{{.Preview.Request}}">
<input type="hidden" name="epoch" value="{{.Preview.Epoch}}"><input type="hidden" name="ticket" value="{{.Preview.Ticket}}">
<label for="password">当前管理员密码</label><input id="password" name="current_password" type="password" autocomplete="current-password" required maxlength="128">
<label><input type="checkbox" name="confirmed" value="yes" required> 已核对订单、设备指纹及授权期限，确认签发。</label>
<div class="offline-actions"><a class="back-action" href="/?view=offline-activation">返回修改申请</a><button>签发并下载授权文件</button></div></form></section>{{else}}
<section><h2>导入设备申请</h2><p class="helper">请用户在客户端选择离线激活并导出 .czrequest 文件。优先从卡密管理选择对应订单，再导入申请。</p><form id="offline-preview-form" method="post" action="/?view=offline-activation">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="preview">
<label for="card">已购买的卡密</label><input id="card" name="card_id" required maxlength="24" pattern="[0-9a-f]{24}" placeholder="24 位卡密 ID" autocomplete="off">
<p class="helper"><a href="/?view=cards">从卡密管理选择</a>（可按卡密前缀或订单编号搜索），也可直接输入 ID。</p>
<div id="offline-drop" class="file-drop" hidden><label for="offline-file">设备申请文件（.czrequest）</label>
<input id="offline-file" type="file" accept=".czrequest" aria-describedby="offline-file-status">
<p class="helper">选择文件或将文件拖到此区域，浏览器会读取申请码。</p><p id="offline-file-status" role="status" aria-live="polite">尚未选择申请文件。</p></div>
<div id="offline-manual"><label for="request">设备申请码（十六进制）</label><textarea id="request" name="request" required maxlength="1024" spellcheck="false" placeholder="可粘贴完整申请码"></textarea></div>
<p class="helper">申请文件不包含卡密或私钥。文件格式检查不等于签名验证，点击核对后由服务端验证。</p><div class="offline-actions"><button id="offline-preview-submit">核对申请</button></div></form></section>{{end}}<aside class="offline-side"><h2>签发说明</h2><ul><li>先核对购买订单与对应卡密。</li><li>导入设备申请后，由服务端进行签名和身份校验。</li><li>授权期限不超过卡密期限，最长 7 天。</li><li>确认签发后下载授权文件并交付给对应用户。</li></ul><a href="/?view=lease-history">查看授权租约记录</a></aside></div></main></body></html>`))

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
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		_ = offlineActivationPage.Execute(w,struct{CSRF string;Preview *offlinePreview;Production bool}{s.csrf,p,production})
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
