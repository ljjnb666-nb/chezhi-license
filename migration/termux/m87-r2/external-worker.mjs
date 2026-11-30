import { DurableObject } from "cloudflare:workers";
import { probe, record, summary } from "./external-probe.mjs";

export class IncidentMonitor extends DurableObject {
    async capture(scheduled, readings) {
        return this.ctx.blockConcurrencyWhile(async () => {
            const old = await this.ctx.storage.get("state");
            const state = record(old, scheduled, readings);
            if (state !== old) await this.ctx.storage.put("state", state);
            const alert = state.outbox[0];
            if (alert) {
                try {
                    await this.env.ALERTS.send({
                        from: this.env.ALERT_FROM,
                        to: this.env.ALERT_TO,
                        subject: "CheZhi " + alert.event + " " + alert.id,
                        text: alert.check + " " + alert.event + "\nEvent " + alert.id,
                    });
                    state.outbox.shift();
                    await this.ctx.storage.put("state", state);
                } catch {
                    console.error("alert_delivery_pending", alert.id);
                }
            }
            return {
                schema: "chezhi.external.v2",
                sampled_at: new Date(state.slot * 300000).toISOString().replace(".000Z", "Z"),
                window_start: state.day + "T00:00:00Z",
                checks: summary(state),
                queued: state.outbox.length,
                dropped: state.droppedAlerts,
            };
        });
    }
}

export default {
    async scheduled(controller, env) {
        const readings = await probe(fetch, env.ACCESS_HOST);
        const monitor = env.INCIDENTS.getByName("m87-r2");
        console.log(JSON.stringify(await monitor.capture(controller.scheduledTime, readings)));
    },
};