package main

import (
	"net/http"
	"strings"
	"time"

	webassets "chezhi.local/licenseprototype/web"
)

// Translate fixed presentation messages only in the independent cloud edition.
// API status, JSON codes, health probes, routes and request values stay unchanged.
func cloudBrowserRequest(r *http.Request) bool {
	if !webassets.CloudAdminUI || r == nil {
		return false
	}
	path := r.URL.Path
	return path != "/api" && !strings.HasPrefix(path, "/api/") &&
		path != "/healthz" && path != "/readyz" && !strings.HasPrefix(path, "/diagnostics")
}

func browserError(w http.ResponseWriter, r *http.Request, message string, status int) {
	if cloudBrowserRequest(r) {
		switch message {
		case "invalid host":
			message = "访问地址无效，请核对管理入口。"
		case "authentication required":
			message = "请先登录。"
		case "method not allowed":
			message = "请求方式不受支持。"
		case "invalid form":
			message = "表单格式无效，请核对后重试。"
		case "invalid form token", "invalid origin", "invalid form origin or token":
			message = "请求验证失败，请重新打开页面后重试。"
		case "service unavailable":
			message = "服务暂不可用，请稍后重试。"
		default:
			// Only the exact standard HTTP reason phrase is translated.
			// Preserve pre-existing Chinese business guidance and never echo
			// a raw error from storage or cryptographic validation.
			if message == http.StatusText(status) {
				switch status {
				case 400:
					message = "请求无效。"
				case 401:
					message = "请先登录。"
				case 403:
					message = "请求被拒绝。"
				case 404:
					message = "页面不存在。"
				case 405:
					message = "请求方式不受支持。"
				case 413:
					message = "请求内容过大。"
				case 429:
					message = "请求过于频繁，请稍后重试。"
				case 503:
					message = "服务暂不可用，请稍后重试。"
				}
			}
		}
	}
	http.Error(w, message, status)
}

func browserNotFound(w http.ResponseWriter, r *http.Request) {
	if cloudBrowserRequest(r) {
		http.Error(w, "页面不存在。", http.StatusNotFound)
		return
	}
	http.NotFound(w, r)
}

func browserLicenseReason(reason string) string {
	if !webassets.CloudAdminUI {
		return reason
	}
	switch reason {
	case "invalid_input":
		return "请输入有效卡密及设备标识。"
	case "not_found":
		return "未找到有效卡密，请核对后重试。"
	case "expired":
		return "卡密已过期，请联系客户服务。"
	case "revoked":
		return "卡密已吊销，请联系客户服务。"
	case "device_mismatch":
		return "卡密已绑定其他设备，请联系客户服务。"
	case "activation_required":
		return "请先完成软件激活。"
	case "secure_protocol_required":
		return "请使用新版客户端完成授权验证。"
	case "product_mismatch":
		return "卡密不适用于当前软件。"
	default:
		return "暂无法完成授权验证，请联系客户服务。"
	}
}

func browserExpiry(t *time.Time) string {
	if webassets.CloudAdminUI {
		return when(t)
	}
	return when(t) + "（北京时间）"
}

// Only transform verified presentation timestamps, not the signed catalog.
func cloudReleaseTime(raw string) string {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return localTime(t)
	}
	return "暂无"
}
