package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"chezhi.local/licenseprototype/updatefeed"
)

func TestSummarizeOutcomesOnlyMergesSameChannelAndDay(t *testing.T) {
	write := func(body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "sample.json")
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	one := write(`{"schema":"chezhi.update-outcomes.v1","channel":"internal","day":"2026-12-01","counts":{"stage.ready":1,"install.applied":2}}`)
	two := write(`{"schema":"chezhi.update-outcomes.v1","channel":"internal","day":"2026-12-01","counts":{"install.rolled_back":1,"install.applied":3}}`)
	mixed := write(`{"schema":"chezhi.update-outcomes.v1","channel":"stable","day":"2026-12-01","counts":{"stage.ready":1}}`)
	private := write(`{"schema":"chezhi.update-outcomes.v1","channel":"internal","day":"2026-12-01","counts":{"stage.ready":1},"device_id":"unexpected"}`)
	wrong := write(`{"schema":"chezhi.update-outcomes.v1","channel":"internal","day":"2026-12-01","counts":{"stage.applied":1}}`)
	huge := write(strings.Repeat("x", 2049))
	var output bytes.Buffer
	for _, bad := range []string{one, mixed, private, wrong, huge} {
		if err := summarizeOutcomes([]string{one, bad}, &output); err == nil || output.Len() != 0 {
			t.Fatalf("invalid report emitted an aggregate: %v", err)
		}
	}
	if err := summarizeOutcomes([]string{one, two}, &output); err != nil {
		t.Fatal(err)
	}
	got, err := updatefeed.ParseOutcomeSummary(output.Bytes())
	if err != nil || got.Counts["install.applied"] != 5 || got.Counts["install.rolled_back"] != 1 || got.Counts["stage.ready"] != 1 {
		t.Fatalf("unexpected outcome summary %+v: %v", got, err)
	}
}
