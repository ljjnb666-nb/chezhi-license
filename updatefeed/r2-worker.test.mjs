import test from "node:test";
import assert from "node:assert/strict";
import { serve } from "./r2-worker.mjs";

const digest = "a".repeat(64);
const origin = "https://update.082515.online";
const request = (path, options) => new Request(origin + path, options);
const packagePath = `/packages/${digest}.exe`;
const info = { size: 6, etag: "revision", customMetadata: { sha256: digest } };

test("resume delivers only the authenticated object revision and exact range", async () => {
    const bucket = {
        head: async () => info,
        get: async (_, options) => {
            assert.deepEqual(options, { onlyIf: { etagMatches: "revision" }, range: { offset: 2 } });
            return { body: "cdef" };
        },
    };
    const response = await serve(request(packagePath, { headers: { Range: "bytes=2-" } }), bucket);
    assert.equal(response.status, 206);
    assert.equal(response.headers.get("Content-Range"), "bytes 2-5/6");
    assert.equal(await response.text(), "cdef");
    assert.equal((await serve(request(packagePath, { headers: { Range: "bytes=6-" } }), bucket)).status, 416);
    assert.equal((await serve(request(packagePath), { ...bucket, get: async () => ({}) })).status, 503);
});

test("catalog envelope is one uncached read, with the distributor independent of the phone", async () => {
    let reads = 0;
    const bucket = { get: async key => { assert.equal(key, "catalogs/stable.json"); reads++; return { size: 3, body: "one" }; } };
    const response = await serve(request("/stable/catalog-envelope.json"), bucket);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    assert.equal(await response.text(), "one");
    assert.equal(reads, 1);
    assert.equal((await serve(request(packagePath, { method: "PUT" }), bucket)).status, 405);
    assert.equal((await serve(request("/stable/catalog-envelope.json?other=x"), bucket)).status, 404);
});

test("invalid mirror configuration keeps the primary routes closed", async () => {
    for (const host of ["", "update.082515.online", "https://other.invalid", "127.0.0.1", "other.invalid:443"]) {
        const response = await serve(request("/stable/catalog-envelope.json"), {}, host);
        assert.equal(response.status, 503);
        assert.equal(response.headers.get("cache-control"), "no-store");
    }
});

test("the self-signed catalog and the commercial catalog use disjoint keys", async () => {
    const reads = [];
    const bucket = { get: async key => {
        reads.push(key);
        return { size: 3, body: "one" };
    } };
    const path = "/self-signed/internal/catalog-envelope.json";
    assert.equal((await serve(request(path), bucket)).status, 200);
    assert.equal((await serve(request("/internal/catalog-envelope.json"), bucket)).status, 200);
    assert.deepEqual(reads, ["self-signed/catalogs/internal.json", "catalogs/internal.json"]);
    assert.equal((await serve(request("/self-signed/staging/catalog-envelope.json"), bucket)).status, 404);
    assert.equal((await serve(new Request("https://mirror.082515.online" + path), bucket, "mirror.082515.online")).status, 404);
    assert.equal(reads.length, 2);
});
