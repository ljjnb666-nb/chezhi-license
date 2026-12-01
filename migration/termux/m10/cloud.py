"""Reconcile only the two audited public names and their fixed resources."""
import json
import re
import urllib.parse
import urllib.request

from protocol import Hold, json_data, read_file

HOSTS = {"license": "license.082515.online", "admin": "admin.082515.online"}
SERVICES = {"license": "https://127.0.0.1:18445", "admin": "https://127.0.0.1:18447"}
CF_ID = re.compile(r"[0-9a-f]{32}")
TUNNEL_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Cloud:
    def __init__(self, root):
        try:
            cfg = json_data(read_file(root / "cloud-profile.json", 8192))
            token = read_file(root / "cloud-token", 512).decode("ascii").strip()
        except FileNotFoundError as e:
            raise Hold("waiting_cloud_authorization") from e
        keys = {"account", "zone", "license_tunnel", "admin_tunnel", "access_app", "access_email", "access_team"}
        if (not isinstance(cfg, dict) or set(cfg) != keys or not all(isinstance(v, str) for v in cfg.values())
                or any(not CF_ID.fullmatch(cfg[k]) for k in ("account", "zone"))
                or any(not TUNNEL_ID.fullmatch(cfg[k]) for k in ("license_tunnel", "admin_tunnel", "access_app"))
                or cfg["license_tunnel"] == cfg["admin_tunnel"] or not re.fullmatch(r"[^@\s]+@[^@\s]+", cfg["access_email"])
                or not re.fullmatch(r"[a-z0-9-]{1,63}", cfg["access_team"])
                or not re.fullmatch(r"[A-Za-z0-9_-]{20,256}", token)):
            raise Hold("invalid_cloud_profile")
        self.cfg, self.token = cfg, token

    def request(self, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request("https://api.cloudflare.com/client/v4/" + path, data=data,
                                     headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        try:
            with client.open(req, timeout=12) as response:
                result = json_data(response.read(1024 * 1024))
        except (OSError, ValueError) as e:
            raise Hold("cloud_api_unavailable_or_unauthorized") from e
        if not result.get("success") or (result.get("result_info") or {}).get("total_pages", 1) > 1:
            raise Hold("cloud_api_incomplete_result")
        return result["result"]

    def access(self, account):
        app = self.request(f"{account}/access/apps/{self.cfg['access_app']}")
        policies = self.request(f"{account}/access/apps/{self.cfg['access_app']}/policies")
        domains = app.get("destinations") or []
        if (app.get("domain") != HOSTS["admin"] or app.get("type") != "self_hosted"
                or any(x.get("uri") != HOSTS["admin"] for x in domains) or len(policies) != 1):
            return None
        p = policies[0]
        aud = str(app.get("aud") or "")
        if (p.get("decision") == "allow" and p.get("include") == [{"email": {"email": self.cfg["access_email"]}}]
                and re.fullmatch(r"[0-9a-f]{64}", aud)):
            return aud
        return None

    def plan(self):
        account = f"accounts/{self.cfg['account']}"
        zone = f"zones/{self.cfg['zone']}"
        if self.request(zone).get("name") != "082515.online":
            raise Hold("cloud_zone_mismatch")
        access_audience = self.access(account)
        schedules = self.request(f"{account}/workers/scripts/chezhi-reliability-monitor/schedules")
        subdomain = self.request(f"{account}/workers/scripts/chezhi-reliability-monitor/subdomain")
        monitoring = (any(x.get("cron") == "*/5 * * * *" for x in schedules.get("schedules", []))
                      and subdomain.get("enabled") is False and subdomain.get("previews_enabled") is False)
        routes = {}
        for key, host in HOSTS.items():
            ident = self.cfg[f"{key}_tunnel"]
            tunnel = self.request(f"{account}/cfd_tunnel/{ident}")
            mode = tunnel.get("config_src")
            ingress = False
            if mode == "cloudflare":
                config = self.request(f"{account}/cfd_tunnel/{ident}/configurations")["config"]
                rows = config.get("ingress", [])
                shared = config.get("originRequest", {})
                origin = shared | (rows[0].get("originRequest", {}) if len(rows) == 2 else {})
                origin_host = "license.example.invalid" if key == "license" else HOSTS[key]
                access = origin.get("access") or {}
                ingress = (len(rows) == 2 and rows[0].get("hostname") == host and rows[0].get("service") == SERVICES[key]
                           and not rows[0].get("path") and rows[1] == {"service": "http_status:404"}
                           and not shared.get("noTLSVerify", False) and not origin.get("noTLSVerify", False)
                           and origin.get("originServerName") == origin_host and origin.get("httpHostHeader") == origin_host
                           and bool(origin.get("caPool"))
                           and (key != "admin" or (access_audience and access.get("required") is True
                                and access.get("teamName") == self.cfg["access_team"] and access.get("audTag") == [access_audience])))
            records = self.request(f"{zone}/dns_records?" + urllib.parse.urlencode({"name": host}))
            expected = {"type": "CNAME", "name": host, "content": ident + ".cfargotunnel.com", "proxied": True}
            dns = "missing" if not records else "reuse" if len(records) == 1 and all(records[0].get(k) == v for k, v in expected.items()) else "conflict"
            routes[key] = {"dns": dns, "ingress": "verified" if ingress else "manual_review",
                           "connector": "ready" if tunnel.get("status") == "healthy" else "not_ready"}
        return {"access": "verified" if access_audience else "manual_review", "monitoring": "verified" if monitoring else "manual_review", "routes": routes}

    def apply_dns(self):
        state = self.plan()
        if state["access"] != "verified" or state["monitoring"] != "verified" or any(
                r["ingress"] != "verified" or r["connector"] != "ready" or r["dns"] == "conflict" for r in state["routes"].values()):
            raise Hold("cloud_manual_review_required")
        for key in ("admin", "license"):
            if state["routes"][key]["dns"] == "missing":
                self.request(f"zones/{self.cfg['zone']}/dns_records", {"type": "CNAME", "name": HOSTS[key],
                             "content": self.cfg[f"{key}_tunnel"] + ".cfargotunnel.com", "proxied": True})
        verified = self.plan()
        if any(r["dns"] != "reuse" for r in verified["routes"].values()):
            raise Hold("cloud_readback_failed")
        return verified
