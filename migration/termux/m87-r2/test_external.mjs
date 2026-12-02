import assert from "node:assert/strict";
import { test } from "node:test";
import { probe, record, summary } from "./external-probe.mjs";

const identifier = "e".repeat(32);
const team = "fixture.cloudflareaccess.com";
const redirect = () => new Response(null, {
    status: 302, headers: { Location: "https://" + team + "/cdn-cgi/access/login/fixture" },
});

test("the bad JSON probe traverses the existing origin, and Access is edge-only", async () => {
    const readings = await probe((url, init) => {
        assert.equal(init.redirect, "manual");
        if (url.includes("admin.")) return redirect();
        assert.equal(init.method, "POST");
        assert.deepEqual(JSON.parse(init.body), { unexpected_probe_field: true });
        return Response.json({ version: "v2", request_id: identifier, error: { code: "invalid_json" } },
                             { status: 400, headers: { "X-Request-ID": identifier } });
    }, team);
    assert.deepEqual(readings, { license_contract: "up", admin_access_edge: "up", admin_backend: "unknown" });
});

test("rejects fake edge success and invalid error contract", async () => {
    const readings = await probe(url => url.includes("admin.") ? new Response(null, {
        status: 302, headers: { Location: "https://other.example/cdn-cgi/access/login/wrong" },
    }) : Response.json({ version: "v2", request_id: identifier, error: { code: "invalid_input" } },
                      { status: 400, headers: { "X-Request-ID": identifier } }), team);
    assert.deepEqual(readings, { license_contract: "down", admin_access_edge: "down", admin_backend: "unknown" });
});

test("alert only on confirmed outage/recovery, reject replay, exclude unknown from SLA", () => {
    const step = 300_000;
    const reading = license_contract => ({ license_contract, admin_backend: "unknown" });
    const first = record(null, 0, reading("down"));
    assert.equal(first.outbox.length, 0);
    const outage = record(first, step, reading("down"));
    assert.equal(outage.outbox[0].event, "outage");
    assert.strictEqual(record(outage, step, reading("up")), outage);
    const ongoing = record(outage, 2 * step, reading("down"));
    assert.equal(ongoing.outbox.length, 1);
    const oneUp = record(ongoing, 3 * step, reading("up"));
    const skipped = record(oneUp, 5 * step, reading("up"));
    assert.equal(skipped.outbox.length, 1);
    const recovered = record(skipped, 6 * step, reading("up"));
    assert.equal(recovered.outbox[1].event, "recovered");
    assert.equal(summary(recovered).license_contract.availabilityPercent, 50);
    assert.equal(summary(recovered).admin_backend.availabilityPercent, null);
    const day = record(recovered, 86400000, reading("up"));
    assert.equal(summary(day).license_contract.previousDay.up, 3);
});