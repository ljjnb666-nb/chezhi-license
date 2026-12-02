#!/usr/bin/env python3
"""Local M10 operator entry point. Stdout is newline-delimited safe JSON."""
import argparse
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.parse
import urllib.request
import zipfile

from cloud import Cloud
from device import Device, PREFIX
from engine import Engine, SCHEMA, safe_code
from protocol import Hold, MAX_ARCHIVE, atomic, lease, private_dir, read_file, verified_release

OPERATIONS = ("detect", "status", "fetch", "install", "adopt", "upgrade", "resume", "rollback", "restore-test", "cloud-plan", "cloud-dns", "import-monitor")


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        if (target.scheme != "https" or target.hostname not in ("github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com")
                or target.port not in (None, 443) or target.username is not None or target.password is not None):
            raise Hold("unexpected_release_redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(root, sequence, env):
    if not 10 <= sequence < 2**31:
        raise Hold("invalid_release_sequence")
    source = f"https://github.com/ljjnb666-nb/chezhi-license/releases/download/stable-{sequence:d}/"
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), ReleaseRedirect())
    pieces = {}
    for name, limit in (("manifest.json", 16384), ("manifest.sig", 64), ("bundle.zip", MAX_ARCHIVE)):
        try:
            with client.open(source + name, timeout=15) as response:
                amount = response.headers.get("Content-Length")
                data = response.read(limit + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise Hold("release_download_incomplete") from exc
        if len(data) > limit or (amount is not None and (not amount.isdecimal() or int(amount) != len(data))):
            raise Hold("release_download_incomplete")
        pieces[name] = data
    trusted = read_file(root / "release-ed25519.pub", 16384)
    meta, _ = verified_release(trusted, pieces["manifest.json"], pieces["manifest.sig"], pieces["bundle.zip"], PREFIX / "bin/openssl", env)
    if meta["sequence"] != sequence:
        raise Hold("wrong_release_sequence")
    inbox = private_dir(root / "inbox", create=True)
    for name, data in pieces.items():
        atomic(inbox / name, data)
    return {"sequence": sequence, "commit": meta["commit"], "disposition": "download_verified"}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=OPERATIONS)
    parser.add_argument("--confirm", action="store_true")
    parser.add_argument("--sequence", type=int)
    args = parser.parse_args()
    home = Path.home()
    root = home / ".chezhi-m10"
    device = Device(home, root)

    def write(value):
        print(json.dumps(value, sort_keys=True, ensure_ascii=True), flush=True)

    try:
        if (args.operation == "fetch") != (args.sequence is not None):
            raise Hold("sequence_for_fetch_only")
        if args.operation == "detect":
            value = device.detect()
        elif args.operation in ("fetch", "cloud-plan", "cloud-dns", "import-monitor"):
            device.assert_environment()
            with lease(private_dir(root, create=True) / "deploy.lock", create=True):
                if args.operation == "fetch":
                    value = fetch(root, args.sequence, device.env)
                elif args.operation == "import-monitor":
                    from monitor import receive
                    value = receive(home, sys.stdin.buffer)
                elif args.operation == "cloud-plan":
                    value = Cloud(root).plan()
                else:
                    if not args.confirm or not sys.stdin.isatty():
                        raise Hold("waiting_authorization")
                    print("This may publish missing DNS records for the two reviewed names. Type PUBLISH-CHEZHI-DNS:", file=sys.stderr)
                    if sys.stdin.readline().strip() != "PUBLISH-CHEZHI-DNS":
                        raise Hold("waiting_authorization")
                    value = Cloud(root).apply_dns()
        else:
            if args.operation not in ("status", "adopt"):
                device.assert_environment()
            value = Engine(root, device, write).run(args.operation, confirmed=args.confirm)
        write({"schema": SCHEMA, "operation": args.operation, "result": value})
        return 3 if value.get("disposition") == "rolled_back" else 0
    except (Hold, OSError, ValueError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        code = safe_code(error)
        state = "waiting_authorization" if code.startswith("waiting_") else "failed"
        write({"schema": SCHEMA, "operation": args.operation, "state": state, "code": code})
        return 2


if __name__ == "__main__":
    sys.exit(main())
