package main

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"time"

	"github.com/lib/pq"
)

func validInspectorCardID(id string) bool {
	return len(id) == 24 && stateHex.MatchString(id)
}

func validInspectorNavigation(method string, q url.Values) bool {
	return !q.Has("card_id") || method == http.MethodGet && len(q) == 2 &&
		len(q["view"]) == 1 && q.Get("view") == "cards" &&
		len(q["card_id"]) == 1 && validInspectorCardID(q.Get("card_id"))
}

func (r DeviceRow) CardURL() string {
	if !validInspectorCardID(r.Card.ID) {
		return ""
	}
	return orderLink(url.Values{"view": {"cards"}, "card_id": {r.Card.ID}})
}

func projectDeviceSummaries(v *View) {
	if v.Principal.Role != "owner" || v.Principal.Name != "admin" {
		return
	}
	set := func(c *Card) {
		if c.BindingState() == "bound" {
			c.DeviceSummary = c.Device[:12]
		}
	}
	switch v.Section {
	case "cards":
		for i := range v.Dashboard.Cards {
			set(&v.Dashboard.Cards[i])
		}
	case "devices":
		for i := range v.Operations.Devices {
			set(&v.Operations.Devices[i].Card)
		}
	}
}

func (c Card) BindingState() string {
	if len(c.Device) == 64 && stateHex.MatchString(c.Device) {
		return "bound"
	}
	if c.Activated != nil {
		return "unbound"
	}
	return "never_bound"
}

func (w Web) projectRecoveryStates(ctx context.Context, v *View) {
	cards := v.Dashboard.Cards
	if v.Section != "cards" || len(cards) == 0 {
		return
	}
	state := "forbidden"
	if v.Principal.Role == "owner" && v.Principal.Name == "admin" {
		state = "disabled"
		if settings, ok := ctx.Value(serverRequestKey{}).(serverRequest); ok &&
			settings.config != nil && settings.config.cardRecoveryMode != "" {
			state = "unavailable"
		}
		if v.CardRecoveryEnabled {
			state = "unavailable"
			// An unavailable metadata read must leave the card list usable.
			// Only use the metadata as a hint. Reveal POST still verifies and audits.
			ctx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			if states, err := w.s.pg.cardRecoveryStates(ctx, cards); err == nil {
				for i := range cards {
					cards[i].RecoveryState = states[cards[i].ID]
				}
				return
			}
		}
	}
	for i := range cards {
		cards[i].RecoveryState = state
	}
}

func (p *postgresStore) cardRecoveryStates(ctx context.Context, cards []Card) (map[string]string, error) {
	if len(cards) > 20 {
		return nil, errDatabase
	}
	ids := make([]string, 0, len(cards))
	for _, card := range cards {
		ids = append(ids, card.ID)
	}
	active, err := p.cardVault.vault.ActiveID()
	if err != nil {
		return nil, errDatabase
	}
	states := make(map[string]string, len(ids))
	err = p.transaction(ctx, &sql.TxOptions{ReadOnly: true}, func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT wanted.id, CASE
			WHEN NOT EXISTS (SELECT 1 FROM chezhi_card_recovery.policy
			  WHERE singleton AND namespace=$2 AND active_key_id=$3) THEN 'unavailable'
			WHEN sealed.card_id IS NULL AND expected.card_id IS NULL THEN 'missing'
			WHEN sealed.card_id IS NULL OR expected.card_id IS NULL OR sealed.namespace<>$2 THEN 'unavailable'
			ELSE 'sealed' END
			FROM unnest($1::text[]) AS wanted(id)
			LEFT JOIN chezhi_card_recovery.sealed ON sealed.card_id=wanted.id
			LEFT JOIN chezhi_card_recovery.expected ON expected.card_id=wanted.id`, pq.Array(ids), p.cardVault.namespace[:], active[:])
		if err != nil {
			return errDatabase
		}
		defer rows.Close()
		for rows.Next() {
			var id, state string
			if rows.Scan(&id, &state) != nil {
				return errDatabase
			}
			states[id] = state
		}
		if rows.Err() != nil || len(states) != len(ids) {
			return errDatabase
		}
		return nil
	})
	return states, err
}
