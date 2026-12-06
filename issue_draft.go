package main

import (
	"net/url"
	"strconv"
)

type issueDraft struct {
	Preset, Days, Quantity, Amount, Channel, Ref string
}

func makeIssueDraft(f url.Values) *issueDraft {
	d := &issueDraft{
		Preset: f.Get("preset"), Days: f.Get("days"), Quantity: f.Get("quantity"),
		Amount: f.Get("amount_yuan"), Channel: f.Get("channel"), Ref: f.Get("sale_ref"),
	}
	switch d.Preset {
	case "0", "1", "7", "30", "90", "365":
		// Disabled by the browser for preset submissions. Keep a useful value
		// available if the user changes this draft to a custom term.
		if d.Days == "" {
			d.Days = d.Preset
		}
	default:
		d.Preset = "custom"
	}
	if !f.Has("amount_yuan") {
		if cents, err := strconv.Atoi(f.Get("amount")); err == nil && cents >= 0 && cents <= 100000000 {
			d.Amount = money(int64(cents))
		}
	}
	switch d.Channel {
	case "test", "wechat", "alipay":
	default:
		d.Channel = ""
	}
	return d
}

func (d *issueDraft) SelectPreset(days int) bool {
	if d == nil {
		return days == 30
	}
	return d.Preset == strconv.Itoa(days)
}
