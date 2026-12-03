const catalogRoute = /^\/(self-signed\/)?(stable|internal)\/catalog-envelope\.json$/;
const packageRoute = /^\/packages\/([a-f0-9]{64})\.exe$/;
const maxPackage = 512 * 1024 * 1024;
const primaryHost = "update.082515.online";
const dnsLabel = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

function validMirrorHost(host) {
    return typeof host === "string" && host.length <= 253 && host !== primaryHost && host.includes(".") &&
        !/^\d+(\.\d+)+$/.test(host) && host.split(".").every(label => dnsLabel.test(label));
}

function noStore(status, extra = {}) {
    return new Response(null, { status, headers: { "Cache-Control": "no-store", ...extra } });
}

// Read-only binding. The offline publisher replaces each catalog as one object.
export async function serve(request, bucket, mirrorHost) {
    const url = new URL(request.url);
    const mirror = mirrorHost !== undefined;
    if (mirror && !validMirrorHost(mirrorHost)) return noStore(503);
    if (url.protocol !== "https:" || url.hostname !== (mirror ? mirrorHost : primaryHost) || url.port || url.search) return noStore(404);
    if (request.method !== "GET" && request.method !== "HEAD") return noStore(405, { Allow: "GET, HEAD" });
    const catalog = catalogRoute.exec(url.pathname);
    if (catalog) {
        if (mirror) return noStore(404);
        const prefix = catalog[1] === undefined ? "" : "self-signed/";
        const object = await bucket.get(`${prefix}catalogs/${catalog[2]}.json`);
        if (!object || object.size <= 0 || object.size > 48 * 1024) return noStore(404);
        return new Response(request.method === "GET" ? object.body : null, { headers: {
            "Cache-Control": "no-store", "Content-Type": "application/json", "X-Content-Type-Options": "nosniff",
        } });
    }
    const match = packageRoute.exec(url.pathname);
    if (!match) return noStore(404);
    const key = `packages/${match[1]}.exe`;
    const info = await bucket.head(key);
    if (!info || info.size < 1 || info.size > maxPackage || info.customMetadata?.sha256 !== match[1]) return noStore(404);
    const range = request.headers.get("Range");
    const start = range === null ? 0 : Number(/^bytes=(0|[1-9][0-9]{0,8})-$/.exec(range)?.[1]);
    if (!Number.isSafeInteger(start) || start >= info.size) return noStore(416, { "Content-Range": `bytes */${info.size}` });
    // Refuse a concurrent replace between HEAD and GET, including for a resume.
    const obj = request.method === "GET" ? await bucket.get(key, { onlyIf: { etagMatches: info.etag }, ...(range ? { range: { offset: start } } : {}) }) : null;
    if (request.method === "GET" && !obj?.body) return noStore(503);
    const headers = {
        "Content-Type": "application/octet-stream", "X-Content-Type-Options": "nosniff",
        "Cache-Control": "public, max-age=31536000, immutable", "Content-Length": String(info.size - start),
        "Accept-Ranges": "bytes",
    };
    if (range) headers["Content-Range"] = `bytes ${start}-${info.size - 1}/${info.size}`;
    return new Response(obj?.body ?? null, { status: range ? 206 : 200, headers });
}

export default { fetch(request, env) { return serve(request, env.RELEASES, env.PACKAGE_MIRROR_HOST); } };
