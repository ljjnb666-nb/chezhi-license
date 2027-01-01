//go:build !cloud_admin_ui

// Package web embeds reviewed resources from their canonical paths.
package web

import _ "embed"

//go:embed admin_preview_activate.html
var AdminPreviewActivateHTML string

//go:embed admin_preview_purchase.html
var AdminPreviewPurchaseHTML string

//go:embed admin-ui.js
var AdminJS string

//go:embed index.html
var Html string

//go:embed server-ops.html
var OpsHTML string

//go:embed purchase.html
var PurchaseHTML string

//go:embed activate.html
var ActivationHTML string

//go:embed login.html
var LoginHTML string

// CloudAdminUI is fixed at build time; requests cannot select an edition.
const CloudAdminUI = false

const LoginJS = ""
const LoginBrandWebP = ""
