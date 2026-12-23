#!/usr/bin/env python3
"""L2 durable transaction kernel. No Docker mutations or production executor."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import secrets
import stat
import sys

from compose_plan import HEX, IDENTITY, Hold, canonical_path, exact_keys, require, unique_object

SCHEMA = "chezhi.compose.transaction.v1"
LOCK = "transaction.lock"
STATE = "transaction.json"
ARCHIVE_PREFIX = "committed-"
MAX_STATE = 16384
# Plans are ordered contracts, not implemented production actions.
START = ("verify_identity", "start_database", "verify_database",
         "start_origin", "verify_origin", "start_gateways", "verify_gateways")
STOP = ("verify_identity", "quiesce_ingress", "stop_gateways",
        "stop_origin", "stop_database", "verify_stopped")
PLANS = {
    "start": START,
    "stop": STOP,
    "create_cluster": ("verify_absent", "create_volume", "create_network", "boot_cluster",
                       "provision_migrator", "verify_cluster"),
    "initialize_database": ("verify_empty_schema", "create_runtime_role", "initialize_schema",
                            "grant_runtime", "configure_mode", "initialize_owner",
                            "register_signer", "migrate_recovery", "verify_database"),
    "install_preprovisioned": ("verify_empty_project", "create_database", "verify_database",
                               "create_origin", "verify_origin", "create_gateways", "verify_gateways"),
    "activate_upgrade": ("verify_active_release",),
    "upgrade": ("verify_identity", "verify_candidate", "quiesce_ingress",
                "stop_gateways", "stop_origin", "verify_writers_quiesced",
                "verify_paired_backup", "stop_database", "verify_stopped",
                "switch_runtime", "start_database", "verify_database",
                "start_origin", "verify_origin", "start_gateways", "verify_gateways"),
}


RUNNING_OPERATIONS = ("start", "install_preprovisioned", "activate_upgrade")


def allowed_transition(previous, following):
    return (previous in RUNNING_OPERATIONS and following == "stop") or (previous == "stop" and following == "start")


def match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


UPGRADE_FIELDS=("old_release_sha256","new_release_sha256","new_manifest_sha256",
                "old_sequence","new_sequence","compatibility_sha256")


def validate_upgrade_transition(value,old_manifest):
    require(exact_keys(value,UPGRADE_FIELDS),"journal_upgrade_transition_fields")
    for field in ("old_release_sha256","new_release_sha256","new_manifest_sha256","compatibility_sha256"):
        require(match(HEX,value[field]) and value[field]!="0"*64,"journal_upgrade_transition_digest")
    require(value["old_release_sha256"]!=value["new_release_sha256"] and
            value["new_manifest_sha256"]!=old_manifest,"journal_upgrade_same_release")
    require(type(value["old_sequence"]) is int and type(value["new_sequence"]) is int and
            1<=value["old_sequence"]<value["new_sequence"]<2**63,"journal_upgrade_sequence")
    return value


def record_digest(record):
    return hashlib.sha256(json.dumps(record,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def validate(record):
    fields = ("schema", "transaction_id", "deployment_id", "manifest_sha256",
              "operation", "phase", "receipts")
    require(exact_keys(record, fields) or exact_keys(record, fields + ("previous_transaction_id",))
            or exact_keys(record,fields+("previous_transaction_id","upgrade_transition")),
            "journal_field_contract")
    require(record["schema"] == SCHEMA, "journal_schema")
    require(match(IDENTITY, record["transaction_id"]) and match(IDENTITY, record["deployment_id"])
            and match(HEX, record["manifest_sha256"]), "journal_identity")
    op = record["operation"]
    require(isinstance(op, str) and op in PLANS, "journal_operation")
    if "previous_transaction_id" in record:
        require(op in ("start","stop","upgrade","activate_upgrade") and match(IDENTITY,record["previous_transaction_id"])
                and record["previous_transaction_id"]!=record["transaction_id"],"journal_predecessor_binding")
        require(("upgrade_transition" in record)==(op=="upgrade"),"journal_upgrade_transition_required")
        if op=="upgrade":
            validate_upgrade_transition(record["upgrade_transition"],record["manifest_sha256"])
    require(op!="activate_upgrade" or "previous_transaction_id" in record,
            "journal_activation_predecessor_required")
    phase = record["phase"]
    require(phase in ("ready", "pending", "committed"), "journal_phase")
    steps = PLANS[op]
    receipts = record["receipts"]
    require(isinstance(receipts, list) and len(receipts) <= len(steps), "journal_receipts")
    for index, receipt in enumerate(receipts):
        require(exact_keys(receipt, ("step", "evidence_sha256"))
                and receipt["step"] == steps[index]
                and match(HEX, receipt["evidence_sha256"]), "journal_receipt_contract")
    require((phase == "committed") == (len(receipts) == len(steps)), "journal_completion")
    require(op!="activate_upgrade" or phase=="committed","journal_activation_observation_only")
    return record


def private_regular(info):
    return (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.geteuid() and info.st_nlink == 1)


@contextmanager
def open_directory(path):
    require(canonical_path(path) and os.path.realpath(path) == path, "journal_private_absolute_directory")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid(),
                "journal_directory_permissions")
        yield fd
    finally:
        os.close(fd)


def read_state(directory, name=STATE):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        require(private_regular(os.fstat(stream.fileno())), "journal_file_permissions")
        raw = stream.read(MAX_STATE + 1)
    require(len(raw) <= MAX_STATE, "journal_size")
    try:
        data = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise Hold("journal_invalid_json") from None
    return validate(data)


def save_private_json(directory, record, destination):
    raw = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
    require(len(raw) <= MAX_STATE, "journal_size")
    name = ".transaction-" + secrets.token_hex(16)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, destination, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(name, dir_fd=directory)
        except FileNotFoundError:
            pass


def save_state(directory, record, destination=STATE):
    validate(record)
    save_private_json(directory, record, destination)


def predecessor_matches(previous,record):
    if previous is None or previous["deployment_id"]!=record["deployment_id"]:
        return False
    if record["operation"]=="activate_upgrade":
        return (previous["operation"]=="upgrade" and previous["phase"]=="committed"
                and "upgrade_transition" in previous
                and previous["upgrade_transition"]["new_manifest_sha256"]==record["manifest_sha256"])
    return (previous["manifest_sha256"]==record["manifest_sha256"]
            and (previous["operation"] in RUNNING_OPERATIONS if record["operation"]=="upgrade"
                 else allowed_transition(previous["operation"],record["operation"])))


def backup_archive_name(upgrade_id):
    require(match(IDENTITY,upgrade_id),"journal_backup_archive_id")
    return "daily-before-upgrade-"+upgrade_id+".json"


def backup_compatible(directory,current,backup):
    if current is None or current["deployment_id"]!=backup["deployment_id"]:
        return False
    if current["manifest_sha256"]==backup["manifest_sha256"]:
        return True
    if backup["phase"]!="committed":
        return False
    # Cross-version carry is allowed only for an exact preserved receipt
    # anchored in the actual controller chain, not an arbitrary older digest.
    from daily_backup import read_backup
    seen=set()
    preserved=False
    record=current
    while record is not None:
        tid=record["transaction_id"]
        require(tid not in seen and len(seen)<4096,"journal_backup_lineage")
        seen.add(tid)
        if tid==backup["transaction_id"]:
            return (preserved and record["phase"]=="committed"
                    and record["operation"] in RUNNING_OPERATIONS
                    and record["manifest_sha256"]==backup["manifest_sha256"])
        prior=record.get("previous_transaction_id")
        if prior is None:
            return False
        old=archive_record(directory,prior)
        require(predecessor_matches(old,record),"journal_backup_predecessor")
        if record["operation"]=="activate_upgrade":
            saved=read_backup(directory,backup_archive_name(prior))
            preserved=preserved or saved==backup
        record=old
    return False


def release_floor(directory,record):
    """Return the latest activated release pin, if a handoff exists."""
    seen=set()
    while record is not None:
        tid=record["transaction_id"]
        require(tid not in seen and len(seen)<4096,"journal_release_lineage")
        seen.add(tid)
        prior=record.get("previous_transaction_id")
        if prior is None:
            return None
        old=archive_record(directory,prior)
        require(predecessor_matches(old,record),"journal_release_predecessor")
        if record["operation"]=="activate_upgrade":
            transition=old["upgrade_transition"]
            return (transition["new_sequence"],transition["new_release_sha256"])
        record=old
    return None


def require_backup_clear(directory):
    # Lazy import keeps the transaction and backup kernel on one lock.
    from daily_backup import read_backup
    backup = read_backup(directory)
    require(backup is None or backup["phase"] == "committed", "daily_backup_requires_reconciliation")
    if backup is not None:
        current = read_state(directory)
        require(backup_compatible(directory,current,backup),"daily_backup_controller_identity_hold")


def archive_name(transaction_id):
    require(match(IDENTITY, transaction_id), "journal_archive_id")
    return ARCHIVE_PREFIX + transaction_id + ".json"


def archive_record(directory, transaction_id):
    record = read_state(directory, archive_name(transaction_id))
    if record is not None:
        require(record["phase"] == "committed" and record["transaction_id"] == transaction_id,
                "journal_archive_invalid")
    return record


class Journal:
    """Only valid within the exclusive lock context; never use after close."""
    def __init__(self, directory):
        self.directory = directory
        self.live = True

    def read(self):
        require(self.live, "journal_lock_required")
        record = read_state(self.directory)
        if record is not None and "previous_transaction_id" in record:
            predecessor = archive_record(self.directory, record["previous_transaction_id"])
            require(predecessor_matches(predecessor,record),"journal_predecessor_missing_or_invalid")
        return record

    def write(self, record):
        require(self.live, "journal_lock_required")
        try:
            save_state(self.directory, record)
        except BaseException:
            # If rename succeeded but directory fsync failed, visibility does
            # not establish durability. No further actions under this lock.
            self.live = False
            raise

    def begin(self, transaction_id, deployment_id, manifest_sha256, operation):
        require(self.live, "journal_lock_required")
        require(operation!="activate_upgrade","journal_activation_requires_handoff")
        require_backup_clear(self.directory)
        candidate = validate(dict(schema=SCHEMA, transaction_id=transaction_id,
                                  deployment_id=deployment_id, manifest_sha256=manifest_sha256,
                                  operation=operation, phase="ready", receipts=[]))
        old = self.read()
        if old is not None:
            require(all(old[key] == candidate[key] for key in
                        ("transaction_id", "deployment_id", "manifest_sha256", "operation")),
                    "journal_existing_transaction_hold")
            return old
        require(not any(name.startswith(ARCHIVE_PREFIX) for name in os.listdir(self.directory)),
                "journal_missing_with_history")
        self.write(candidate)
        return candidate

    def begin_next(self, previous_id, transaction_id, deployment_id, manifest_sha256, operation):
        """Rotate a completed start/stop transaction under the same lock.

        Only the same deployment and manifest may continue. Upgrade rotation,
        history pruning and arbitrary rollback remain outside this contract.
        """
        require(self.live, "journal_lock_required")
        require_backup_clear(self.directory)
        require(match(IDENTITY, previous_id) and previous_id != transaction_id,
                "journal_predecessor_required")
        candidate = validate(dict(schema=SCHEMA, transaction_id=transaction_id,
                                  deployment_id=deployment_id, manifest_sha256=manifest_sha256,
                                  operation=operation, phase="ready", receipts=[]))
        require(operation in ("start", "stop"), "journal_rotation_operation")
        candidate["previous_transaction_id"] = previous_id
        validate(candidate)
        old = self.read()
        require(old is not None, "journal_missing")
        require((old["deployment_id"], old["manifest_sha256"]) == (deployment_id, manifest_sha256),
                "journal_binding_mismatch")
        predecessor = archive_record(self.directory, previous_id)
        if old["transaction_id"] == transaction_id:
            # Idempotent retry after current-record replacement, never replay effects.
            require(old.get("previous_transaction_id") == previous_id
                    and predecessor is not None and predecessor["deployment_id"] == deployment_id
                    and predecessor["manifest_sha256"] == manifest_sha256
                    and allowed_transition(predecessor["operation"],operation) and old["operation"] == operation,
                    "journal_predecessor_mismatch")
            return old
        require(old["transaction_id"] == previous_id and old["phase"] == "committed"
                and allowed_transition(old["operation"],operation),
                "journal_predecessor_not_committed_or_wrong_operation")
        require(archive_record(self.directory, transaction_id) is None, "journal_history_replay")
        if predecessor is not None:
            require(predecessor == old, "journal_archive_conflict")
        try:
            # Archive first. If interrupted before the next current record is
            # durable, the old record and its exact archive permit a safe retry.
            if predecessor is None:
                save_state(self.directory, old, archive_name(previous_id))
            else:
                os.fsync(self.directory)
            self.write(candidate)
        except BaseException:
            self.live = False
            raise
        return candidate

    def begin_upgrade(self,previous_id,transaction_id,deployment_id,manifest_sha256,transition):
        """Archive a committed running predecessor and pin a forward candidate.

        This is a journal operation only. Independently verified signed release,
        compatibility, operator approval and fencing remain caller obligations.
        The old manifest stays the transaction binding for its entire lifetime;
        generic start/stop rotation is deliberately not enabled after upgrade.
        """
        require(self.live,"journal_lock_required")
        require_backup_clear(self.directory)
        candidate=validate(dict(schema=SCHEMA,transaction_id=transaction_id,
                      deployment_id=deployment_id,manifest_sha256=manifest_sha256,
                      operation="upgrade",phase="ready",receipts=[],
                      previous_transaction_id=previous_id,upgrade_transition=dict(transition)))
        old=self.read()
        require(old is not None and (old["deployment_id"],old["manifest_sha256"])==
                (deployment_id,manifest_sha256),"journal_upgrade_predecessor_binding")
        predecessor=archive_record(self.directory,previous_id)
        if old["transaction_id"]==transaction_id:
            require(old["operation"]=="upgrade" and old.get("previous_transaction_id")==previous_id
                    and old.get("upgrade_transition")==candidate["upgrade_transition"]
                    and predecessor is not None,"journal_upgrade_candidate_changed")
            return old
        require(old["transaction_id"]==previous_id and old["phase"]=="committed" and
                old["operation"] in RUNNING_OPERATIONS,"journal_upgrade_predecessor")
        floor=release_floor(self.directory,old)
        require(floor is None or floor==(transition["old_sequence"],transition["old_release_sha256"]),
                "journal_upgrade_release_floor")
        require(archive_record(self.directory,transaction_id) is None,"journal_history_replay")
        require(predecessor is None or predecessor==old,"journal_archive_conflict")
        try:
            if predecessor is None:
                save_state(self.directory,old,archive_name(previous_id))
            else:
                os.fsync(self.directory)
            self.write(candidate)
        except BaseException:
            self.live=False
            raise
        return candidate

    def activate_upgrade(self,previous_id,transaction_id,deployment_id,manifest_sha256,*,verify):
        """Commit an observation-only handoff to the exact candidate manifest.

        verify(upgrade_record) must independently validate authorization,
        signed release/sequence, complete old/new receipt lineage, actual DB,
        runtime IDs, health, backup custody and external fence. No default
        and no production caller are supplied. Never execute service effects.
        """
        require(self.live and callable(verify),"journal_activation_lock_or_verifier")
        require(match(IDENTITY,previous_id) and match(IDENTITY,transaction_id)
                and previous_id!=transaction_id,"journal_activation_ids")
        require_backup_clear(self.directory)
        current=self.read()
        require(current is not None,"journal_activation_missing")
        replay=current["transaction_id"]==transaction_id
        upgrade=archive_record(self.directory,previous_id) if replay else current
        require(upgrade is not None and upgrade["operation"]=="upgrade"
                and upgrade["phase"]=="committed" and upgrade["transaction_id"]==previous_id
                and upgrade["deployment_id"]==deployment_id and "upgrade_transition" in upgrade
                and upgrade["upgrade_transition"]["new_manifest_sha256"]==manifest_sha256,
                "journal_activation_upgrade_binding")
        evidence=verify(json.loads(json.dumps(upgrade)))
        require(match(HEX,evidence) and evidence!="0"*64,"journal_activation_evidence")
        require(self.read()==current,"journal_activation_record_changed")
        receipt=record_digest([upgrade,transaction_id,manifest_sha256,evidence])
        candidate=validate(dict(schema=SCHEMA,transaction_id=transaction_id,
                      deployment_id=deployment_id,manifest_sha256=manifest_sha256,
                      operation="activate_upgrade",phase="committed",previous_transaction_id=previous_id,
                      receipts=[{"step":"verify_active_release","evidence_sha256":receipt}]))
        if replay:
            require(current==candidate,"journal_activation_replay_changed")
            return current
        require(archive_record(self.directory,transaction_id) is None,"journal_history_replay")
        archived=archive_record(self.directory,previous_id)
        require(archived is None or archived==upgrade,"journal_archive_conflict")
        from daily_backup import read_backup
        daily=read_backup(self.directory)
        name=backup_archive_name(previous_id)
        preserved=read_backup(self.directory,name)
        require(preserved is None or preserved==daily,"journal_activation_backup_conflict")
        try:
            if daily is not None and preserved is None:
                save_private_json(self.directory,daily,name)
            if archived is None:
                save_state(self.directory,upgrade,archive_name(previous_id))
            else:
                os.fsync(self.directory)
            self.write(candidate)
        except BaseException:
            self.live=False
            raise
        return candidate

    def bound(self, transaction_id, deployment_id, manifest_sha256):
        record = self.read()
        require(record is not None, "journal_missing")
        require((record["transaction_id"], record["deployment_id"], record["manifest_sha256"]) ==
                (transaction_id, deployment_id, manifest_sha256), "journal_binding_mismatch")
        return record

    def _acknowledge(self, record, evidence):
        require(record["phase"] == "pending", "journal_pending_step_required")
        require(match(HEX, evidence), "journal_step_evidence_unconfirmed")
        step = PLANS[record["operation"]][len(record["receipts"])]
        updated = dict(record, receipts=record["receipts"] + [{"step": step, "evidence_sha256": evidence}])
        updated["phase"] = "committed" if len(updated["receipts"]) == len(PLANS[updated["operation"]]) else "ready"
        self.write(updated)
        return updated

    def advance(self, transaction_id, deployment_id, manifest_sha256, apply, observe):
        """Persist intent before apply; never auto-replay an uncertain action.

        Adapter receives exact step and binding, and must independently verify
        the postcondition. It returns a trusted evidence digest or None.
        No production adapter is provided.
        """
        require(self.live, "journal_lock_required")
        require_backup_clear(self.directory)
        record = self.bound(transaction_id, deployment_id, manifest_sha256)
        if record["phase"] == "committed":
            return record
        require(record["phase"] == "ready", "journal_pending_requires_reconciliation")
        step = PLANS[record["operation"]][len(record["receipts"])]
        pending = dict(record, phase="pending")
        self.write(pending)
        # If callback fails, intent remains. A failed commit write invalidates
        # this session; a fresh lock fsyncs the directory before reading.
        apply(step, (transaction_id, deployment_id, manifest_sha256))
        return self._acknowledge(pending, observe(step, (transaction_id, deployment_id, manifest_sha256)))

    def reconcile(self, transaction_id, deployment_id, manifest_sha256, observe):
        """Read-only observation only. Unknown outcome remains HOLD."""
        require(self.live, "journal_lock_required")
        require_backup_clear(self.directory)
        record = self.bound(transaction_id, deployment_id, manifest_sha256)
        require(record["phase"] == "pending", "journal_no_pending_step")
        step = PLANS[record["operation"]][len(record["receipts"])]
        return self._acknowledge(record, observe(step, (transaction_id, deployment_id, manifest_sha256)))


@contextmanager
def locked(path):
    # One fixed, private controller directory must be provisioned by the future
    # installer. The lock is cooperative and cannot exclude arbitrary Docker users.
    with open_directory(path) as directory:
        fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     0o600, dir_fd=directory)
        try:
            require(private_regular(os.fstat(fd)), "journal_lock_permissions")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Hold("journal_busy") from None
            require(os.path.samestat(os.fstat(fd), os.stat(LOCK, dir_fd=directory, follow_symlinks=False)),
                    "journal_lock_replaced")
            os.fsync(directory)
            journal = Journal(directory)
            try:
                yield journal
            finally:
                journal.live = False
        finally:
            os.close(fd)


def status(path):
    # Atomic snapshot, not live service health. Does not create a lock or file.
    with open_directory(path) as directory:
        record = read_state(directory)
    report = {"schema": SCHEMA, "state": "empty" if record is None else record["phase"],
              "deployment_authorized": False, "production_ready": False}
    if record is not None:
        steps = PLANS[record["operation"]]
        count = len(record["receipts"])
        report.update(operation=record["operation"], completed_steps=count, total_steps=len(steps),
                      next_step=steps[count] if count < len(steps) else None,
                      reconciliation_required=record["phase"] == "pending")
        if "upgrade_transition" in record:
            report.update(candidate_release_sequence=record["upgrade_transition"]["new_sequence"],
                          post_upgrade_rotation_hold=record["phase"]=="committed")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["status"])
    parser.add_argument("--state-dir", required=True)
    args = parser.parse_args()
    try:
        report = status(args.state_dir)
    except (Hold, OSError):
        report = {"schema": SCHEMA, "state": "hold", "blockers": ["journal_unavailable_or_invalid"],
                  "deployment_authorized": False, "production_ready": False}
    print(json.dumps(report, separators=(",", ":")))
    return 1 if report["state"] in ("hold", "pending") else 0


if __name__ == "__main__":
    sys.exit(main())
