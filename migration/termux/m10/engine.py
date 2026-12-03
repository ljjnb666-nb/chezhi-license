"""Journaled deployment coordinator. All external effects use a fixed local adapter."""
from datetime import datetime, timezone
import json
import re
import uuid

from protocol import Hold, atomic, json_data, lease, private_dir, read_file

TERMINAL = {"complete", "failed", "rolled_back"}
SCHEMA = "chezhi.deploy.v1"


class Engine:
    def __init__(self, root, device, emit):
        self.root = private_dir(root, create=True)
        self.device = device
        self.emit = emit
        self.path = root / "transaction.json"

    def load(self):
        try:
            result = json_data(read_file(self.path, 1024 * 1024))
        except FileNotFoundError:
            return None
        if (not isinstance(result, dict) or result.get("schema") != SCHEMA
                or not re.fullmatch(r"[0-9a-f]{32}", str(result.get("id")))):
            raise Hold("untrusted_transaction")
        return result

    def event(self, tx, state, code=None, **fields):
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        tx.update(fields, state=state, updated=now)
        item = {"schema": SCHEMA, "id": tx["id"], "operation": tx["operation"], "state": state, "at": now}
        if code:
            item["code"] = code
        tx["history"].append(item)
        atomic(self.path, json.dumps(tx, sort_keys=True).encode())
        # Preserve a bounded history per transaction after a new operation begins.
        atomic(tx_dir(self.root, tx) / "journal.json", json.dumps(tx, sort_keys=True).encode())
        self.emit(item)

    def start(self, operation):
        current = self.load()
        if current and current["state"] not in TERMINAL:
            raise Hold("transaction_requires_resume")
        tx = {"schema": SCHEMA, "id": uuid.uuid4().hex, "operation": operation, "history": []}
        tx_dir(self.root, tx, create=True)
        self.event(tx, "detecting")
        return tx

    def installed(self):
        try:
            return json_data(read_file(self.root / "installed.json", 8192))
        except FileNotFoundError:
            return None

    def record(self, value):
        atomic(self.root / "installed.json", json.dumps(value, sort_keys=True).encode())

    def run(self, operation, confirmed=False):
        with lease(self.root / "deploy.lock", create=True):
            if operation == "status":
                return {"installed": self.installed(), "transaction": self.load()}
            if operation == "detect":
                return self.device.detect()
            if not confirmed:
                raise Hold("waiting_authorization")
            if operation == "resume":
                return self.resume()
            tx = self.start(operation)
            try:
                self.device.assert_environment()
                return self.perform(tx)
            except (Hold, OSError, ValueError, RuntimeError) as e:
                if tx.get("swap_intent"):
                    raise
                interrupted_install = tx.get("install_intent")
                self.event(tx, "manual" if interrupted_install else "failed", safe_code(e))
                raise

    def perform(self, tx):
        op, old = tx["operation"], self.installed()
        target = tx_dir(self.root, tx)
        if op == "adopt":
            version = self.device.adopt(old)
            self.record(version)
            self.event(tx, "complete", "adopted")
            return version
        if op == "restore-test":
            self.event(tx, "backup")
            result = self.device.backup_and_restore(target)
            self.event(tx, "complete", "isolated_restore_verified")
            return result
        if op == "rollback":
            if not old or not old.get("rollback"):
                raise Hold("no_program_rollback")
            previous = old["rollback"]
            saved = tx_dir(self.root, {"id": previous["id"]}) / "previous"
            self.device.validate_current(old)
            self.device.validate_payload(saved, previous["version"])
            return self.switch(tx, old, previous["version"], saved)
        if op not in ("install", "upgrade"):
            raise Hold("invalid_operation")
        if op == "install" and old:
            raise Hold("installation_already_registered")
        if op == "upgrade" and not old:
            raise Hold("adopt_required")
        self.event(tx, "downloading")
        source = self.device.intake(target)
        self.event(tx, "verifying")
        version, staged = self.device.verify(source, target)
        if old and version["sequence"] <= old["ceiling"]:
            self.device.validate_current(old)
            if (version["sequence"], version["commit"], version["files"]) == (old["sequence"], old["commit"], old["files"]):
                self.event(tx, "complete", "already_installed")
                return old
            raise Hold("release_rollback_or_equivocation")
        if old:
            self.device.validate_current(old)
            return self.switch(tx, old, version, staged)
        self.device.assert_new()
        self.event(tx, "installing", install_intent=True, candidate=version)
        return self.finish_install(tx, staged, initialize=True)

    def finish_install(self, tx, staged, initialize):
        if initialize:
            self.device.initialize(staged, tx["candidate"])
        self.event(tx, "configuring")
        self.device.configure_new(staged, tx["candidate"])
        self.event(tx, "starting")
        self.device.start_new()
        self.event(tx, "accepting")
        self.device.accept_new(tx["candidate"])
        self.record(tx["candidate"])
        self.event(tx, "complete")
        return tx["candidate"]

    def switch(self, tx, old, version, staged):
        if old["files"]["chezhi-gateway-android-arm64"] != version["files"]["chezhi-gateway-android-arm64"]:
            raise Hold("v2_change_requires_separate_review")
        target = tx_dir(self.root, tx)
        self.event(tx, "backup")
        self.device.preupgrade()
        self.device.check_candidate_schema(staged, version)
        self.device.backup_and_restore(target)
        self.device.save_previous(target, old)
        # The backup and restore rehearsal can outlast the initial network check.
        with self.device.swap_lock():
            self.device.check_before_stop(target)
            self.device.check_candidate_schema(staged, version)
            updated = dict(version, ceiling=max(old["ceiling"], version["sequence"]),
                           rollback={"id": tx["id"], "version": bare(old)})
            self.event(tx, "installing", swap_intent=True, previous=old, candidate=updated)
            try:
                self.device.stop_for_swap(target)
                self.device.replace(target, staged, updated, old, False)
                self.event(tx, "starting")
                self.device.start_after_swap(target)
                self.event(tx, "accepting")
                self.device.accept_after_swap(target, updated)
                self.device.restore_boot(target)
                self.record(updated)
                self.event(tx, "complete")
            except (Hold, OSError, ValueError, RuntimeError) as error:
                if self.switch_committed(tx):
                    raise
                return self.rollback_under_lock(tx, safe_code(error))
            return updated

    def switch_committed(self, tx):
        # The candidate's rollback record contains this transaction's unique ID.
        # installed.json is written only after acceptance and boot restoration.
        candidate = tx.get("candidate")
        return (tx["state"] in {"accepting", "complete"} and candidate is not None
                and candidate.get("rollback", {}).get("id") == tx["id"]
                and self.installed() == candidate)

    def rollback_under_lock(self, tx, reason):
        self.event(tx, "rolling_back", reason)
        target = tx_dir(self.root, tx)
        try:
            self.device.stop_for_swap(target)
            self.device.replace(target, target / "previous", tx["previous"], tx["candidate"], True)
            self.device.start_after_swap(target)
            self.device.accept_after_swap(target, tx["previous"], recovering=True)
            self.device.restore_boot(target)
        except (Hold, OSError, ValueError, RuntimeError) as e:
            self.event(tx, "manual", safe_code(e))
            raise
        self.event(tx, "rollback_verified", reason)
        return self.finish_rollback(tx, reason)

    def finish_rollback(self, tx, reason):
        self.record(tx["previous"])
        self.event(tx, "rolled_back", reason)
        return {"disposition": "rolled_back"}

    def resume(self):
        tx = self.load()
        if not tx or tx["state"] in TERMINAL:
            return {"disposition": "nothing_to_resume"}
        self.device.assert_environment()
        if tx.get("swap_intent"):
            if self.switch_committed(tx):
                self.device.validate_current(tx["candidate"])
                self.event(tx, "complete", "resumed_committed_switch")
                return tx["candidate"]
            if tx["state"] == "rollback_verified":
                self.device.validate_current(tx["previous"])
                return self.finish_rollback(tx, "resumed_verified_rollback")
            with self.device.swap_lock():
                return self.rollback_under_lock(tx, "interrupted_switch")
        if tx.get("install_intent"):
            try:
                return self.finish_install(tx, tx_dir(self.root, tx) / "staged", initialize=False)
            except (Hold, OSError, ValueError, RuntimeError) as e:
                self.event(tx, "manual", safe_code(e))
                raise
        self.event(tx, "failed", "interrupted_before_mutation")
        return {"disposition": "retry_with_new_transaction"}


def bare(value):
    return {key: value[key] for key in ("commit", "sequence", "ceiling", "files", "postgres")}


def tx_dir(root, tx, create=False):
    name = tx["id"]
    if not re.fullmatch(r"[0-9a-f]{32}", name):
        raise Hold("invalid_transaction_id")
    return private_dir(root / name, create=create)


def safe_code(error):
    return str(error) if isinstance(error, Hold) else type(error).__name__
