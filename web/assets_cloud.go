//go:build cloud_admin_ui

// Package web embeds the separate cloud distribution assets.
package web

import "embed"

const CloudAdminUI = true

//go:embed cloud/admin_preview_activate.html
var AdminPreviewActivateHTML string

//go:embed cloud/admin_preview_purchase.html
var AdminPreviewPurchaseHTML string

//go:embed cloud/admin-ui.js
var AdminJS string

//go:embed cloud/index.html
var Html string

//go:embed cloud/server-ops.html
var OpsHTML string

//go:embed cloud/purchase.html
var PurchaseHTML string

//go:embed cloud/activate.html
var ActivationHTML string

// The login HTML keeps the pattern valid when optional login assets are absent.
//
//go:embed cloud/login*
var loginAssets embed.FS

var LoginHTML = mustReadLoginHTML()

func mustReadLoginHTML() string {
	data, err := loginAssets.ReadFile("cloud/login.html")
	if err != nil {
		panic(err)
	}
	return string(data)
}

var LoginJS = func() string {
	data, _ := loginAssets.ReadFile("cloud/login-ui.js")
	return string(data)
}()

var LoginBrandWebP = func() string {
	data, _ := loginAssets.ReadFile("cloud/login-brand.webp")
	return string(data)
}()
