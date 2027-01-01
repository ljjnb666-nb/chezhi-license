package main

import (
	"net/url"
	"regexp"
	"strconv"
	"time"
)

var inspectorCardID = regexp.MustCompile(`^[a-f0-9]{24}$`)
var auditActorName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{2,31}$`)

func hasAuditFilters(args url.Values) bool {
	return args.Has("aa") || args.Has("ax") || args.Has("ac") || args.Has("ar") || args.Has("af") || args.Has("at")
}

func validAuditFilters(args url.Values) bool {
	if args.Get("view") != "audit" {
		return false
	}
	var from, to time.Time
	for name, values := range args {
		if len(values) != 1 {
			return false
		}
		value := values[0]
		switch name {
		case "view":
		case "aa":
			if value != "" && !auditActorName.MatchString(value) {
				return false
			}
		case "ax":
			switch value {
			case "", "issue", "bind", "unbind", "revoke",
				"login_success", "login_failed", "logout", "logout_all",
				"password_changed", "password_failed", "runtime_mode_changed", "security_recovered",
				"support_config", "plans_config", "member-create", "member-reset", "member-role", "member-disable", "member-enable":
			default:
				return false
			}
		case "ac":
			if value != "" && !inspectorCardID.MatchString(value) {
				return false
			}
		case "ar":
			if value != "" && !validNavigationRef(value) {
				return false
			}
		case "af", "at":
			if value == "" {
				continue
			}
			date, err := time.Parse(time.DateOnly, value)
			if err != nil || date.Year() < 1 || date.Format(time.DateOnly) != value {
				return false
			}
			if name == "af" {
				from = date
			} else {
				to = date
			}
		case "ap":
			n, err := strconv.ParseInt(value, 10, 32)
			if err != nil || n < 1 || strconv.FormatInt(n, 10) != value {
				return false
			}
		default:
			return false
		}
	}
	return to.IsZero() || !to.Before(from)
}
