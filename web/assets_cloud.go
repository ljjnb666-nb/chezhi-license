//go:build cloud_admin_ui

// Package web embeds the separate cloud distribution assets.
package web

import _ "embed"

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

//go:embed cloud/login.html
var LoginHTML string
