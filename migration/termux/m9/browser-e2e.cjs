const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { chromium } = require("playwright");

async function run() {
    const temporary = await fs.mkdtemp(path.join(os.tmpdir(), "chezhi-m9-e2e-"));
    const env = { ...process.env, HOME: temporary, USERPROFILE: temporary,
        CHEZHI_MODE: "local", CHEZHI_STORAGE: "json", CHEZHI_LISTEN: "127.0.0.1:0" };
    const snapshotDir = path.join(temporary, ".chezhi-m9");
    await fs.mkdir(snapshotDir, { mode: 0o700 });
    const sample = new Date().toISOString();
    const snapshot = { schema: "chezhi.ops.v1", sampled_at: sample, model: "M9-LAB-SYNTHETIC",
        cpuPercent: 30, memoryTotal: 400, memoryAvailable: 100, battery: 65,
        local: { source: { status: "pass", http: 200 }, database: { status: "fail" } },
        events: [{ at: sample, service: "license", kind: "dns" },
                 { at: sample, service: "admin", kind: "network" }],
        backup_mode: "paired", paired_backup: {schema:"chezhi.pair.ops.v1",sampled_at:sample,state:"verified",
            count:3,logical_bytes:2048,free_bytes:2147483648,capacity_bytes:8589934592,latest_at:sample,
            receipt_state:"verified",attested:1,stale:1,missing:1,retirement_review:0,secret:"M14_SECRET_CANARY"},
        unused: "M9_RAW_LOG_CANARY" };
    const snapshotPath = path.join(snapshotDir, "snapshot.json");
    await fs.writeFile(snapshotPath, JSON.stringify(snapshot), { mode: 0o600 });
    const binary = path.resolve(process.env.M9_SERVER_BIN);
    const server = spawn(binary, [path.join(temporary, "data")], { env });
    let browser;
    try {
        const [url, password] = await new Promise((resolve, reject) => {
            let chunks = "";
            const timer = setTimeout(() => reject(new Error("fixture did not start")), 12000);
            server.once("error", reject);
            server.once("exit", () => reject(new Error("fixture exited early")));
            server.stdout.setEncoding("utf8").on("data", text => {
                chunks += text;
                const result = chunks.match(/URL: (http:\/\/127\.0\.0\.1:\d+)\/.*\r?\nUser: admin\r?\nPassword: ([0-9a-f]{64})/);
                if (result) { clearTimeout(timer); resolve(result.slice(1)); }
            });
        });
        browser = await chromium.launch(process.env.M9_BROWSER_CHANNEL ? { channel: process.env.M9_BROWSER_CHANNEL } : {});
        const page = await browser.newPage({ viewport: { width: 1366, height: 900 } });
        const errors = [];
        page.on("pageerror", error => errors.push(error.message));
        await page.goto(url + "/?view=server");
        assert.match(page.url(), /\/login$/);
        await page.locator('[name="username"]').fill("admin");
        await page.locator('[name="password"]').fill(password);
        await page.getByRole("button", { name: "登录", exact: true }).click();
        await page.getByRole("link", { name: "服务器管理", exact: true }).click();
        await page.getByRole("heading", { name: "服务器管理", exact: true }).waitFor();
        assert.match(await page.title(), /服务器管理/);
        assert.match(await page.locator("#ops-services").innerText(), /PostgreSQL/);
        assert.equal(await page.locator(".ops-health-card").count(),4);
        if (process.platform !== "win32") {
            assert.match(await page.locator(".ops-health-card").first().innerText(),/存在异常/);
            assert.equal(await page.locator("progress[aria-label=\"内存使用率\"]").getAttribute("value"),"75");
        }
        assert.match(await page.locator("#ops-external").innerText(), /认证后的管理后台/);
        await page.locator('.ops-tabs a[href="#ops-backup"]').click();
        await page.locator("#ops-backup").waitFor({state:"visible"});
        if(process.platform!=="win32"){
            assert.match(await page.locator("#ops-backup").innerText(),/完整性通过/);
            assert.match(await page.locator("#ops-backup").innerText(),/有效 1 \/ 3 份/);
            assert.match(await page.locator("#ops-backup").innerText(),/当前异地状态仍未知/);
        }
        assert.doesNotMatch(await page.content(),/M14_SECRET_CANARY/);
        for(const width of [320,390,768,1440]){
            await page.setViewportSize({width,height:900});
            assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
        }
        assert.doesNotMatch(await page.content(), /M9_RAW_LOG_CANARY/);
        const manifest = await page.request.get(url + "/server.webmanifest");
        assert.equal(manifest.status(), 200);
        assert.equal(manifest.headers()["cache-control"], "no-store");
        if (process.env.M9_SCREENSHOTS)
            await page.screenshot({ path: path.join(process.env.M9_SCREENSHOTS, "desktop.png"), fullPage: true });
        await page.locator('.ops-tabs a[href="#ops-events"]').click();
        await page.locator("#ops-events").waitFor({state:"visible"});
        await page.getByLabel("时间范围").selectOption("1");
        await page.getByLabel("事件类型").selectOption("dns");
        await page.getByRole("button", { name: "筛选", exact: true }).click();
        await page.waitForURL(/ops_event=dns/);
        await page.locator("#ops-events").waitFor({state:"visible"});
        if (process.platform !== "win32") {
            assert.match(await page.locator(".ops-events").innerText(), /DNS/);
            assert.doesNotMatch(await page.locator(".ops-events").innerText(), /网络不可达/);
        }
        await page.setViewportSize({ width: 390, height: 844 });
        await page.reload();
        await page.getByRole("heading", { name: "服务器管理", exact: true }).waitFor();
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
        if (process.env.M9_SCREENSHOTS)
            await page.screenshot({ path: path.join(process.env.M9_SCREENSHOTS, "mobile.png"), fullPage: true });
        const post = await page.request.post(url + "/?view=server", { form: { action: "issue" } });
        assert.equal(post.status(), 405);
        await fs.writeFile(snapshotPath, JSON.stringify({ ...snapshot, sampled_at: "2020-01-01T00:00:00Z" }));
        await page.reload();
        assert.match(await page.locator(".ops-sample").innerText(), /过期|缺失/);
        assert.equal(await page.locator(".ops-warning").count(),1);
        assert.equal(await page.locator(".ops-resources progress").count(),0);
        assert.equal(await page.locator(".ops-health-card .good").count(),0);
        assert.doesNotMatch(await page.content(), /M9-LAB-SYNTHETIC|M9_RAW_LOG_CANARY/);
        assert.deepEqual(errors, []);
        console.log("M9 browser: owner session, filters, manifest, read-only boundary, stale projection and responsive layout PASS");
    } finally {
        if (browser) await browser.close();
        server.kill();
        await new Promise(resolve => { if (server.exitCode != null || server.signalCode != null) resolve(); else server.once("close", resolve); });
        await fs.rm(temporary, { recursive: true, force: true });
    }
}

run().catch(error => { console.error(error.message); process.exitCode = 1; });