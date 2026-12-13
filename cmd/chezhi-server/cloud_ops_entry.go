package main

import (
	"encoding/json"
	"fmt"
	"time"
)

// Root-provisioned launch descriptor, never an authorization or health claim.
const cloudOpsEntrySchema = "chezhi.cloud.ops-entry.v1"
const cloudOpsEntryFile = "ops-entry.json"

type cloudOpsEntryView struct {
	Name string
	URL string
}

func parseCloudOpsEntry(raw []byte, node, deployment, manifest string, now time.Time) *cloudOpsEntryView {
	if len(raw) == 0 || len(raw) > cloudResourceLimit || !cloudValidNode(node) ||
		!cloudValidNode(deployment) || !cloudDigestPattern.MatchString(manifest) ||
		manifest == "0000000000000000000000000000000000000000000000000000000000000000" {
		return nil
	}
	obj, ok := cloudObject(raw, "schema", "node_id", "deployment_id", "manifest_sha256", "console", "local_https_port", "expires_at_unix")
	if !ok {
		return nil
	}
	for key, expected := range map[string]string{
		"schema": cloudOpsEntrySchema, "node_id": node,
		"deployment_id": deployment, "manifest_sha256": manifest,
	} {
		var actual string
		if json.Unmarshal(obj[key], &actual) != nil || actual != expected {
			return nil
		}
	}
	var console string
	if json.Unmarshal(obj["console"], &console) != nil {
		return nil
	}
	var name string
	switch console {
	case "cockpit":
		name = "Cockpit 主机控制台"
	case "1panel":
		name = "1Panel 主机控制台"
	default:
		return nil
	}
	port, ok := cloudUint(obj["local_https_port"], 65535)
	if !ok || port < 1024 {
		return nil
	}
	expires, ok := cloudUint(obj["expires_at_unix"], 7258118400)
	if !ok || now.Unix() < 946684800 || int64(expires) <= now.Unix() ||
		int64(expires)-now.Unix() > 30*24*60*60 {
		return nil
	}
	// Construct from integer; do not parse arbitrary URLs or relay traffic.
	return &cloudOpsEntryView{Name: name, URL: fmt.Sprintf("https://127.0.0.1:%d/", port)}
}
