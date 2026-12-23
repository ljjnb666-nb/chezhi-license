package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCloudOpsEntryContract(t *testing.T) {
	now := time.Unix(1800000000, 0)
	node, dep, manifest := strings.Repeat("b",32), strings.Repeat("d",32), strings.Repeat("e",64)
	encode := func(changes map[string]any) []byte {
		v := map[string]any{
			"schema": cloudOpsEntrySchema, "node_id": node, "deployment_id": dep, "manifest_sha256": manifest,
			"console": "cockpit", "local_https_port": 9090, "expires_at_unix": now.Unix()+3600,
		}
		for k, value := range changes { v[k] = value }
		raw, err := json.Marshal(v)
		if err != nil { t.Fatal(err) }
		return raw
	}
	raw := encode(nil)
	v := parseCloudOpsEntry(raw,node,dep,manifest,now)
	if v == nil || v.Name != "Cockpit 主机控制台" || v.URL != "https://127.0.0.1:9090/" { t.Fatal("valid entry",v) }
	v = parseCloudOpsEntry(encode(map[string]any{"console":"1panel","local_https_port":19090}),node,dep,manifest,now)
	if v == nil || v.URL != "https://127.0.0.1:19090/" || v.Name != "1Panel 主机控制台" { t.Fatal("alternate console",v) }
	for _, change := range []map[string]any{
		{"schema":"other"}, {"node_id":strings.Repeat("c",32)}, {"deployment_id":strings.Repeat("a",32)},
		{"manifest_sha256":strings.Repeat("f",64)}, {"console":"https://evil.invalid/"},
		{"local_https_port":443}, {"local_https_port":65536}, {"local_https_port":1.5},
		{"local_https_port":"9090"}, {"local_https_port":nil}, {"local_https_port":-1},
		{"url":"javascript:alert(1)"}, {"url":"https://evil.invalid/"}, {"path":"/login?token=secret"},
		{"expires_at_unix":now.Unix()}, {"expires_at_unix":now.Unix()-1}, {"expires_at_unix":now.Unix()+31*86400},
		{"expires_at_unix":nil}, {"console":"unknown"}, {"console":nil},
	} {
		if parseCloudOpsEntry(encode(change),node,dep,manifest,now)!=nil { t.Fatal("invalid descriptor accepted",change) }
	}
	for _, bad := range [][]byte{nil, []byte("{}"), append(append([]byte(nil),raw...),[]byte("{}")...),
		[]byte(strings.Replace(string(raw),`"console":"cockpit"`,`"console":"cockpit","console":"1panel"`,1)),
		[]byte(strings.Repeat(" ",cloudResourceLimit+1)),
	} {
		if parseCloudOpsEntry(bad,node,dep,manifest,now)!=nil { t.Fatal("malformed descriptor accepted") }
	}
	if parseCloudOpsEntry(raw,strings.Repeat("a",32),dep,manifest,now)!=nil ||
		parseCloudOpsEntry(raw,node,dep,strings.Repeat("f",64),now)!=nil ||
		parseCloudOpsEntry(raw,node,dep,manifest,now.Add(time.Hour))!=nil { t.Fatal("wrong binding or expired accepted") }
	t.Log("U5_CLOUD_OPS_ENTRY_EXACT_LOOPBACK_HTTPS_AND_BINDING PASS")
}
