package main

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
)

type AuditFilter struct {
	Actor, Action, CardID, OrderRef, From, To string
	start, end                                time.Time
}

var auditActions = []string{
	"issue", "bind", "unbind", "revoke",
	"login_success", "login_failed", "logout", "logout_all",
	"password_changed", "password_failed", "runtime_mode_changed", "security_recovered",
	"support_config", "plans_config", "member-create", "member-reset", "member-role", "member-disable", "member-enable",
}

func (Dashboard) AuditActions() []string {
	return auditActions
}

func (f AuditFilter) Active() bool {
	return f.Actor != "" || f.Action != "" || f.CardID != "" || f.OrderRef != "" || f.From != "" || f.To != ""
}

func hasAuditFilter(q url.Values) bool {
	return q.Has("aa") || q.Has("ax") || q.Has("ac") || q.Has("ar") || q.Has("af") || q.Has("at")
}

func validAuditNavigation(method string, q url.Values) bool {
	if !hasAuditFilter(q) {
		return true
	}
	if method != http.MethodGet || q.Get("view") != "audit" {
		return false
	}
	for name, values := range q {
		if len(values) != 1 {
			return false
		}
		switch name {
		case "view", "aa", "ax", "ac", "ar", "af", "at":
		case "ap":
			n, err := strconv.ParseInt(values[0], 10, 32)
			if err != nil || n < 1 || strconv.FormatInt(n, 10) != values[0] {
				return false
			}
		default:
			return false
		}
	}
	_, ok := parseAuditFilter(q)
	return ok
}

func parseAuditFilter(q url.Values) (AuditFilter, bool) {
	f := AuditFilter{Actor: q.Get("aa"), Action: q.Get("ax"), CardID: q.Get("ac"),
		OrderRef: q.Get("ar"), From: q.Get("af"), To: q.Get("at")}
	if (f.Actor != "" && !memberName.MatchString(f.Actor)) ||
		(f.Action != "" && !slices.Contains(auditActions, f.Action)) ||
		(f.CardID != "" && !validInspectorCardID(f.CardID)) ||
		(f.OrderRef != "" && !validOrderNavigationRef(f.OrderRef)) {
		return AuditFilter{}, false
	}
	if f.From != "" {
		start, ok := auditDate(f.From)
		if !ok {
			return AuditFilter{}, false
		}
		f.start = start
	}
	if f.To != "" {
		last, ok := auditDate(f.To)
		if !ok || !f.start.IsZero() && last.Before(f.start) {
			return AuditFilter{}, false
		}
		f.end = last.AddDate(0, 0, 1)
	}
	return f, true
}

func auditDate(value string) (time.Time, bool) {
	date, err := time.ParseInLocation(time.DateOnly, value, beijing)
	return date, err == nil && date.Year() > 0 && date.Format(time.DateOnly) == value
}

func (f AuditFilter) pageURL(page int) string {
	number := strconv.Itoa(page)
	if !f.Active() {
		return "/?view=audit&ap=" + number
	}
	q := url.Values{"view": {"audit"}, "ap": {number}}
	for name, value := range map[string]string{"aa": f.Actor, "ax": f.Action, "ac": f.CardID,
		"ar": f.OrderRef, "af": f.From, "at": f.To} {
		if value != "" {
			q.Set(name, value)
		}
	}
	return orderLink(q)
}

func (d *Dashboard) readLocalAudit(s State, requestedPage string) {
	f := d.AuditFilter
	entries := s.Audit
	if f.Active() {
		var cardsInOrder map[string]bool
		if f.OrderRef != "" {
			cardsInOrder = make(map[string]bool)
			for _, c := range s.Cards {
				if c.SaleRef == f.OrderRef {
					cardsInOrder[c.ID] = true
				}
			}
		}
		entries = nil
		for _, a := range s.Audit {
			if (f.Actor == "" || a.Actor == f.Actor) && (f.Action == "" || a.Action == f.Action) &&
				(f.CardID == "" || a.CardID == f.CardID) && (cardsInOrder == nil || cardsInOrder[a.CardID]) &&
				(f.start.IsZero() || !a.At.Before(f.start)) && (f.end.IsZero() || a.At.Before(f.end)) {
				entries = append(entries, a)
			}
		}
	}
	d.AuditCount = len(entries)
	d.AuditPage, d.AuditPages = pageNum(requestedPage, d.AuditCount)
	for i := d.AuditCount - 1 - (d.AuditPage-1)*20; i >= 0 && len(d.Audits) < 20; i-- {
		d.Audits = append(d.Audits, entries[i])
	}
}
