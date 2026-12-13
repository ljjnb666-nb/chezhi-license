package main

import (
	webassets "chezhi.local/licenseprototype/web"

	"html/template"
	"net/http"
	"log"
)

// Separate read-only templates never invoke the legacy activation handler.
var adminPreviewActivateHTML = webassets.AdminPreviewActivateHTML
var adminPreviewPurchaseHTML = webassets.AdminPreviewPurchaseHTML

var adminPreviewActivate = template.Must(template.New("admin-preview-activate").Parse(adminPreviewActivateHTML))
var adminPreviewPurchase = template.Must(template.New("admin-preview-purchase").Parse(adminPreviewPurchaseHTML))

func (g *adminGateway) handleUserPreview(rw http.ResponseWriter, r *http.Request, s adminSession, authenticated bool) {
	if !authenticated {
		http.Error(rw, "请先登录", http.StatusUnauthorized)
		return
	}
	if s.name != "admin" || s.role != "owner" {
		http.Error(rw, "权限不足", http.StatusForbidden)
		return
	}
	if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		browserNotFound(rw, r)
		return
	}
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", "GET")
		browserError(rw, r, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	state, plans, err := g.w.s.readView(r.Context(), false)
	if err != nil {
		browserError(rw, r, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
	if r.URL.Path == "/admin-preview/activate" {
		err = adminPreviewActivate.Execute(rw, ActivationView{QQ:state.QQ, Production:true})
	} else {
		err = adminPreviewPurchase.Execute(rw, struct{QQ string; Plans []Plan; Production bool}{state.QQ, plans, true})
	}
	if err != nil { log.Print("admin user preview render failed") }
}
