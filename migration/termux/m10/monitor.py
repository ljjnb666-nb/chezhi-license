"""Fixed receiver for a separately authenticated monitoring exporter."""
import datetime as dt
import json
import re

from protocol import Hold, atomic, json_data, private_dir, read_file

CHECKS = {"license_contract", "admin_access_edge", "admin_backend"}
STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")


def timestamp(value):
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        raise Hold("invalid_monitor_timestamp")
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def normalize(raw, now):
    if not isinstance(raw, dict) or raw.get("schema") != "chezhi.external.v2" or not isinstance(raw.get("checks"), dict) or set(raw["checks"]) != CHECKS:
        raise Hold("invalid_monitor_schema")
    stamp = timestamp(raw.get("sampled_at"))
    start = timestamp(raw.get("window_start"))
    if not 0 <= (now - stamp).total_seconds() <= 900 or start != stamp.replace(hour=0, minute=0, second=0):
        raise Hold("stale_monitor_sample")
    normalized = {}
    slots = int((stamp - start).total_seconds() // 300) + 1
    for name, row in raw["checks"].items():
        if not isinstance(row, dict) or row.get("latest") not in ("up", "down", "unknown"):
            raise Hold("invalid_monitor_check")
        counts = {field: row.get(field) for field in ("up", "down", "unknown", "expected")}
        if (any(type(v) is not int or not 0 <= v <= 288 for v in counts.values()) or counts["expected"] != slots
                or sum(counts[x] for x in ("up", "down", "unknown")) > slots):
            raise Hold("invalid_monitor_coverage")
        if name == "admin_backend" and (row["latest"] != "unknown" or counts["up"] or counts["down"]):
            raise Hold("unproven_authenticated_backend")
        normalized[name] = {"latest": row["latest"], **counts}
    return {"schema": raw["schema"], "sampled_at": raw["sampled_at"], "window_start": raw["window_start"], "checks": normalized}


def receive(home, input_stream):
    data = input_stream.read(16385)
    if len(data) > 16384:
        raise Hold("monitor_payload_too_large")
    sample = normalize(json_data(data), dt.datetime.now(dt.timezone.utc))
    target = private_dir(home / ".chezhi-m9") / "external.json"
    try:
        previous = json_data(read_file(target, 16384))
    except FileNotFoundError:
        previous = None
    if previous and timestamp(previous["sampled_at"]) >= timestamp(sample["sampled_at"]):
        if previous == sample:
            return {"disposition": "already_imported"}
        raise Hold("replayed_or_regressed_sample")
    atomic(target, json.dumps(sample, sort_keys=True).encode())
    return {"disposition": "imported", "sampled_at": sample["sampled_at"]}
