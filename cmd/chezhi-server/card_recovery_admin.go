package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
)

const cardRecoveryViewQuery = "view=card-reveal"
const cardRevealEvent = "card_reveal"

// The isolated fixture path is retained for existing tests. Production
// requires explicit configuration plus a live server deployment lease.
func cardRecoveryPreviewAvailable(settings serverRequest, p *postgresStore) bool {
	if settings.config==nil || !settings.secure || !settings.config.secure || p==nil || p.cardVault==nil {return false}
	if settings.config.demo {return true}
	return settings.config.cardRecoveryMode=="production" && p.deployment!=nil && p.deployment.binding.mode=="server"
}

var cardRecoveryPage = template.Must(template.New("card-recovery").Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>查看完整卡密 · 澈知科技</title><script src="/admin-ui.js" defer></script>
<style>body{margin:0;background:#f5f5f7;color:#1d1d1f;font:15px/1.6 system-ui,sans-serif;padding:24px}main{max-width:640px;margin:auto}section{background:white;border:1px solid #e5e5ea;border-radius:14px;padding:24px}textarea{box-sizing:border-box;width:100%;height:86px;padding:12px;border:1px solid #d8d8de;border-radius:9px;resize:vertical;overflow-wrap:anywhere;font:16px/1.6 monospace}button{background:#0066cc;color:white;border:0;border-radius:9px;padding:10px 16px;font:inherit;cursor:pointer}button:disabled{opacity:.45}a{color:#0066cc}.actions{display:flex;gap:16px;flex-wrap:wrap;align-items:center;justify-content:flex-end}p{color:#626268}@media(max-width:480px){body{padding:14px}section{padding:16px}}</style></head>
<body><main><a href="/?view=cards">返回卡密管理</a><h1>查看完整卡密</h1><section><p>本次查看已记录。请仅将卡密交付给对应客户。</p>
<label for="revealed-card">完整卡密</label><textarea id="revealed-card" readonly spellcheck="false" autocomplete="off">{{.}}</textarea>
<div class="actions"><span id="reveal-copy-status" role="status"></span><button type="button" id="copy-revealed-card">复制卡密</button></div>
<p>离开页面后隐藏卡密；如需再次查看，请返回卡密管理。</p></section></main></body></html>`))

func (g *adminGateway) handleCardRecovery(w http.ResponseWriter,r *http.Request,s adminSession) {
	if s.name!="admin" || s.role!="owner" || g.owner==nil {
		http.Error(w,"权限不足",http.StatusForbidden)
		return
	}
	settings,ok:=r.Context().Value(serverRequestKey{}).(serverRequest)
	if !ok || !cardRecoveryPreviewAvailable(settings,g.w.s.pg) {
		http.NotFound(w,r)
		return
	}
	if r.URL.Path!="/" || r.URL.RawQuery!=cardRecoveryViewQuery || r.Method!=http.MethodPost {
		w.Header().Set("Allow","POST")
		http.Error(w,"请求方式无效",http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control","no-store")
	w.Header().Set("Referrer-Policy","no-referrer")
	w.Header().Set("X-Content-Type-Options","nosniff")
	r.Body=http.MaxBytesReader(w,r.Body,1024)
	if parseScalarForm(r)!=nil || !g.w.originOK(r) || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")),[]byte(s.csrf))!=1 {
		http.Error(w,"请求无效",http.StatusForbidden)
		return
	}
	if len(r.PostForm)!=3 || r.PostForm.Get("confirmed")!="yes" || r.PostForm.Get("card_id")=="" {
		http.Error(w,"请从卡密管理选择一张卡密",http.StatusBadRequest)
		return
	}
	// Check database identity and mode independently of the UI flag.
	mode:="server"
	if settings.config.demo {mode="test"}
	binding,matched,err:=deploymentState(r.Context(),g.w.s.pg.db)
	if err!=nil || !matched || binding.mode!=mode {
		http.Error(w,"卡密查看环境不可用",http.StatusServiceUnavailable)
		return
	}
	raw,err:=g.w.s.pg.revealCard(r.Context(),r.PostForm.Get("card_id"))
	if err!=nil {
		switch {
		case errors.Is(err,errSessionInvalid),errors.Is(err,errAccountChanged):
			http.Error(w,"请重新登录",http.StatusForbidden)
		case errors.Is(err,errCardRecoveryUnavailable):
			http.Error(w,"该卡密没有可恢复的完整记录",http.StatusConflict)
		default:
			http.Error(w,"无法查看完整卡密，请稍后重试",http.StatusServiceUnavailable)
		}
		return
	}
	// JSON is a presentation alternative, not a second authorization path.
	// Both responses are generated only after the same committed audit.
	w.Header().Set("Vary","Accept")
	if r.Header.Get("Accept")=="application/json" {
		w.Header().Set("Content-Type","application/json; charset=utf-8")
		w.Header().Set("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		_ = json.NewEncoder(w).Encode(struct {
			Card  string `json:"card"`
			Event string `json:"event"`
		}{Card: raw, Event: cardRevealEvent})
		return
	}
	var rendered bytes.Buffer
	if err:=cardRecoveryPage.Execute(&rendered,raw);err!=nil {
		http.Error(w,"页面暂不可用",http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type","text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	_,_=w.Write(rendered.Bytes())
}
