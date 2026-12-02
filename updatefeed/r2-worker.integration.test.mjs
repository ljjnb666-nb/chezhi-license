import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";

test("workerd serves ranged R2 bytes and replaces a channel envelope without caching", async (t) => {
    const worker = new Miniflare({
        modules: true,
        scriptPath: fileURLToPath(new URL("./r2-worker.mjs", import.meta.url)),
        compatibilityDate: "2026-01-01",
        cf: false,
        r2Buckets: ["RELEASES"],
    });
    t.after(() => worker.dispose());

    const bucket = await worker.getR2Bucket("RELEASES");
    const bytes = Buffer.from("isolated update object");
    const digest = createHash("sha256").update(bytes).digest("hex");
    const objectKey = `packages/${digest}.exe`;
    await bucket.put(objectKey, bytes, { customMetadata: { sha256: digest } });

    const origin = "https://update.082515.online";
    const full = await worker.dispatchFetch(`${origin}/${objectKey}`);
    assert.equal(full.status, 200);
    assert.equal(full.headers.get("cache-control"), "public, max-age=31536000, immutable");
    assert.deepEqual(Buffer.from(await full.arrayBuffer()), bytes);

    const interruptedAt = 5;
    const resumed = await worker.dispatchFetch(`${origin}/${objectKey}`, {
        headers: { Range: `bytes=${interruptedAt}-` },
    });
    assert.equal(resumed.status, 206);
    assert.equal(resumed.headers.get("content-range"), `bytes ${interruptedAt}-${bytes.length - 1}/${bytes.length}`);
    const combined = Buffer.concat([bytes.subarray(0, interruptedAt), Buffer.from(await resumed.arrayBuffer())]);
    assert.equal(createHash("sha256").update(combined).digest("hex"), digest);

    const head = await worker.dispatchFetch(`${origin}/${objectKey}`, { method: "HEAD" });
    assert.equal(head.status, 200);
    assert.equal(head.headers.get("content-length"), String(bytes.length));
    assert.equal((await head.arrayBuffer()).byteLength, 0);

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const channel = "internal";
    const catalogKey = `catalogs/${channel}.json`;
    const fetchCatalog = async () => {
        const result = await worker.dispatchFetch(`${origin}/${channel}/catalog-envelope.json`);
        assert.equal(result.status, 200);
        assert.equal(result.headers.get("cache-control"), "no-store");
        const envelope = await result.json();
        const catalog = Buffer.from(envelope.catalog, "base64");
        assert.ok(verify(null, catalog, publicKey, Buffer.from(envelope.signature, "base64")));
        return JSON.parse(catalog.toString("utf8"));
    };
    for (const offer of [{ sequence: 10, release: { sha256: digest } }, { sequence: 11, release: null }]) {
        const catalog = Buffer.from(JSON.stringify(offer));
        await bucket.put(catalogKey, JSON.stringify({
            catalog: catalog.toString("base64"),
            signature: sign(null, catalog, privateKey).toString("base64"),
        }));
        assert.deepEqual(await fetchCatalog(), offer);
    }

    const stable = await worker.dispatchFetch(`${origin}/stable/catalog-envelope.json`);
    assert.equal(stable.status, 404);
    assert.equal((await worker.dispatchFetch(`${origin}/${objectKey}`, { method: "PUT" })).status, 405);
    assert.equal((await worker.dispatchFetch(`https://elsewhere.invalid/${objectKey}`)).status, 404);
    const stored = await bucket.get(objectKey);
    assert.deepEqual(Buffer.from(await stored.arrayBuffer()), bytes);
});

test("independent mirror bucket only serves content-addressed package ranges", async t => {
    const mirrorHost = "update-fixture-mirror.invalid";
    const worker = new Miniflare({
        modules: true,
        scriptPath: fileURLToPath(new URL("./r2-worker.mjs", import.meta.url)),
        compatibilityDate: "2026-01-01",
        cf: false,
        bindings: { PACKAGE_MIRROR_HOST: mirrorHost },
        r2Buckets: { RELEASES: "standalone-mirror" },
    });
    t.after(() => worker.dispose());

    const bucket = await worker.getR2Bucket("RELEASES");
    const bytes = Buffer.from("independent installer bytes");
    const digest = createHash("sha256").update(bytes).digest("hex");
    const key = `packages/${digest}.exe`;
    const origin = `https://${mirrorHost}`;
    const ranged = { headers: { Range: "bytes=5-" } };
    assert.equal((await worker.dispatchFetch(`${origin}/${key}`, ranged)).status, 404);
    await bucket.put(key, bytes, { customMetadata: { sha256: digest } });
    await bucket.put("catalogs/internal.json", "never served by a mirror");

    const result = await worker.dispatchFetch(`${origin}/${key}`, ranged);
    assert.equal(result.status, 206);
    assert.equal(result.headers.get("content-range"), `bytes 5-${bytes.length - 1}/${bytes.length}`);
    assert.deepEqual(Buffer.from(await result.arrayBuffer()), bytes.subarray(5));
    assert.equal((await worker.dispatchFetch(`${origin}/internal/catalog-envelope.json`)).status, 404);
    assert.equal((await worker.dispatchFetch(`https://update.082515.online/${key}`)).status, 404);
    assert.equal((await worker.dispatchFetch(`${origin}/${key}`, { method: "PUT" })).status, 405);
});
