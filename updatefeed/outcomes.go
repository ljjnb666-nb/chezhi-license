package updatefeed

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

const OutcomeSchema = "chezhi.update-outcomes.v1"

// OutcomeSummary contains only aggregate counts. It never carries device
// identifiers, timestamps finer than one UTC day, errors or account data.
type OutcomeSummary struct {
	Schema  string            `json:"schema"`
	Channel string            `json:"channel"`
	Day     string            `json:"day"`
	Counts  map[string]uint64 `json:"counts"`
}

func (s OutcomeSummary) Validate() error {
	if s.Schema != OutcomeSchema || (s.Channel != "stable" && s.Channel != "internal") ||
		len(s.Counts) == 0 || len(s.Counts) > 32 {
		return errors.New("invalid outcome summary")
	}
	if _, err := time.Parse(time.DateOnly, s.Day); err != nil {
		return errors.New("invalid outcome day")
	}
	for name, count := range s.Counts {
		action, reason, ok := strings.Cut(name, ".")
		if !ok || count == 0 || count > 1000000000 {
			return errors.New("invalid outcome count")
		}
		switch action {
		case "check", "stage", "install":
		default:
			return errors.New("invalid outcome action")
		}
		switch reason {
		case "offer", "ready", "applied", "rolled_back":
			if (reason == "offer" && action != "check") || (reason == "ready" && action != "stage") ||
				((reason == "applied" || reason == "rolled_back") && action != "install") {
				return errors.New("outcome does not match its action")
			}
		case "no_offer", "state_changed", "distribution", "publisher", "space", "occupied", "other":
		default:
			return errors.New("invalid outcome reason")
		}
	}
	return nil
}

// ParseOutcomeSummary rejects extra fields and trailing values, including
// attempts to add raw errors or user identifiers to the aggregate.
func ParseOutcomeSummary(raw []byte) (OutcomeSummary, error) {
	var summary OutcomeSummary
	if len(raw) == 0 || len(raw) > 2048 {
		return summary, errors.New("invalid outcome summary size")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&summary); err != nil || decoder.Decode(new(any)) != io.EOF {
		return OutcomeSummary{}, errors.New("invalid outcome summary format")
	}
	if err := summary.Validate(); err != nil {
		return OutcomeSummary{}, err
	}
	return summary, nil
}
