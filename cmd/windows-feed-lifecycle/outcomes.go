package main

import (
	"encoding/json"
	"errors"
	"io"

	"chezhi.local/licenseprototype/updatefeed"
)

func summarizeOutcomes(paths []string, out io.Writer) error {
	if len(paths) == 0 || len(paths) > 512 {
		return errors.New("provide one to 512 independently collected snapshots")
	}
	var aggregate updatefeed.OutcomeSummary
	seen := map[string]bool{}
	for i, path := range paths {
		if seen[path] {
			return errors.New("duplicate outcome input path")
		}
		seen[path] = true
		raw, err := readFile(path, 2048)
		if err != nil {
			return err
		}
		summary, err := updatefeed.ParseOutcomeSummary(raw)
		if err != nil {
			return err
		}
		if i == 0 {
			aggregate = summary
			continue
		}
		if summary.Channel != aggregate.Channel || summary.Day != aggregate.Day {
			return errors.New("outcome snapshots must share the UTC day and channel")
		}
		for action, count := range summary.Counts {
			aggregate.Counts[action] += count
		}
	}
	if err := aggregate.Validate(); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(aggregate)
}
