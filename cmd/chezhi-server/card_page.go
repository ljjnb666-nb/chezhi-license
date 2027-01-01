package main

import "time"

// cardPageRow holds only the card data needed by the admin templates.
type cardPageRow struct {
	ID, Prefix, SaleRef, Channel  string
	Days, AmountCents             int
	Created                       time.Time
	Activated, Expires            *time.Time
	Device, Revoked, ExpiringSoon bool
	DeviceSummary, RecoveryState  string
	bindingState, devicePrefix    string
}

func newCardPageRow(c Card) cardPageRow {
	row := cardPageRow{
		ID: c.ID, Prefix: c.Prefix, SaleRef: c.SaleRef, Channel: c.Channel,
		Days: c.Days, AmountCents: c.AmountCents, Created: c.Created,
		Activated: c.Activated, Expires: c.Expires,
		Device: c.Device != "", Revoked: c.Revoked,
		bindingState: "never_bound",
	}
	if len(c.Device) == 64 && stateHex.MatchString(c.Device) {
		row.bindingState = "bound"
		row.devicePrefix = c.Device[:12]
	} else if c.Activated != nil {
		row.bindingState = "unbound"
	}
	return row
}

func cardPageRows(cards []Card, window cardExpiryWindow) []cardPageRow {
	if len(cards) == 0 {
		return nil
	}
	rows := make([]cardPageRow, len(cards))
	for i, card := range cards {
		rows[i] = newCardPageRow(card)
		rows[i].ExpiringSoon = window.contains(card)
	}
	return rows
}

func (r cardPageRow) BindingState() string { return r.bindingState }
func (r cardPageRow) OrderURL() string     { return exactOrderURL(r.SaleRef) }

func cardPageStatus(r cardPageRow, now time.Time) string {
	return cardStatusAt(r.Revoked, r.Activated != nil, r.Device, r.Expires, now)
}
