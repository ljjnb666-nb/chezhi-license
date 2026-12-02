const SLOT = 300_000;
const LICENSE_URL = "https://license.082515.online/api/v2/licenses/challenge";
const ADMIN_URL = "https://admin.082515.online/login";

async function smallJson(response) {
    const reader = response.body?.getReader();
    if (!reader) return null;
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let body = "", size = 0;
    try {
        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            size += value.length;
            if (size > 4096) return null;
            body += decoder.decode(value, { stream: true });
        }
        return JSON.parse(body + decoder.decode());
    } finally {
        await reader.cancel().catch(() => {});
    }
}

export async function probe(fetcher, accessHost) {
    const signal = () => AbortSignal.timeout(8000);
    const checkLicense = async () => {
        try {
            const res = await fetcher(LICENSE_URL, {
                method: "POST", redirect: "manual", cache: "no-store", signal: signal(),
                headers: { "Content-Type": "application/json" },
                body: '{"unexpected_probe_field":true}',
            });
            const requestId = res.headers.get("X-Request-ID");
            if (res.status !== 400 || !/^application\/json(?:;|$)/i.test(res.headers.get("Content-Type") || "") ||
                !/^[0-9a-f]{32}$/.test(requestId || "")) return "down";
            const reply = await smallJson(res);
            return reply && reply.version === "v2" && reply.request_id === requestId &&
                reply.error?.code === "invalid_json" ? "up" : "down";
        } catch {
            return "down";
        }
    };
    const checkAdminEdge = async () => {
        if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(accessHost || "")) return "unknown";
        try {
            const res = await fetcher(ADMIN_URL, { redirect: "manual", cache: "no-store", signal: signal() });
            const location = new URL(res.headers.get("Location") || "");
            return res.status === 302 &&
                location.origin === ("https://" + accessHost) &&
                location.pathname.startsWith("/cdn-cgi/access/login/") ? "up" : "down";
        } catch {
            return "down";
        }
    };
    const [license_contract, admin_access_edge] = await Promise.all([checkLicense(), checkAdminEdge()]);
    return { license_contract, admin_access_edge, admin_backend: "unknown" };
}

export function record(previous, scheduled, readings) {
    const slot = Math.floor(scheduled / SLOT);
    if (slot <= (previous?.slot ?? -1)) return previous;
    const day = new Date(scheduled).toISOString().slice(0, 10);
    const entries = {};
    const outbox = [...(previous?.outbox || [])];
    let droppedAlerts = previous?.droppedAlerts || 0;
    for (const [name, reading] of Object.entries(readings)) {
        const old = previous?.entries[name];
        const continuous = previous?.slot === slot - 1 && old?.reading === reading;
        const streak = reading === "unknown" ? 0 : (continuous ? old.streak : 0) + 1;
        let state = old?.state || "unknown";
        if (streak >= 2 && reading !== state) {
            if (reading === "down" || state === "down") {
                const event = { id: name + "-" + slot, check: name, event: reading === "down" ? "outage" : "recovered" };
                if (outbox.length < 32) outbox.push(event);
                else droppedAlerts++;
            }
            state = reading;
        }
        const current = previous?.day === day ? old?.today : null;
        const today = { up: current?.up || 0, down: current?.down || 0, unknown: current?.unknown || 0 };
        today[reading]++;
        const previousDay = previous?.day === day ? old?.previousDay : (old ? { day: previous.day, ...old.today } : undefined);
        entries[name] = { reading, streak, state, today, previousDay };
    }
    return { schema: "chezhi.external.v1", slot, day, entries, outbox, droppedAlerts };
}

export function summary(data) {
    const expected = (data.slot % 288) + 1;
    const availability = counts => {
        const observed = counts.up + counts.down;
        return observed ? Math.round(10000 * counts.up / observed) / 100 : null;
    };
    return Object.fromEntries(Object.entries(data.entries).map(([name, item]) => [
        name,
        { latest: item.reading, incident: item.state, ...item.today,
          availabilityPercent: availability(item.today), expected,
          missed: expected - item.today.up - item.today.down - item.today.unknown,
          previousDay: item.previousDay },
    ]));
}