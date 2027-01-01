package main

import (
	"net/url"
	"testing"
)

func TestOrdinaryAuditEventContract(t *testing.T) {
	for action, tone := range map[string]string{
		"issue": "ok", "revoke": "danger", "password_failed": "warn", "unbind": "info", "login_success": "",
	} {
		event := Audit{Action: action}
		if event.EventCode() != action || event.EventTone() != tone || auditLabel(action) == auditLabel("") {
			t.Errorf("event contract for %s: %s/%s", action, event.EventCode(), event.EventTone())
		}
	}
	for _, action := range []string{"card_reveal", "unknown", "unmapped_fixture"} {
		event := Audit{Action: action}
		if event.EventCode() != "unknown" || event.EventTone() != "" {
			t.Errorf("unrecognized audit event exposed as %s", event.EventCode())
		}
		if _, ok := parseAuditFilter(url.Values{"ax": {action}}); ok {
			t.Errorf("accepted non-ordinary filter %s", action)
		}
	}
}
