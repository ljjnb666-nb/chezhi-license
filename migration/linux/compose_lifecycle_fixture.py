#!/usr/bin/env python3
"""Hosted CI only: bind the transaction kernel to an existing disposable stack.

No production CLI, install, upgrade, restore, deletion, pull or volume creation.
The fixture must already have four reviewed containers and a synthetic PG18 DB.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

from compose_plan import Hold, require
from deployment_txn import locked, status, PLANS
from controller_executor import drive
from lifecycle_actions import container_action
import runtime_adoption
import database_identity as db_identity
from offline_pg_identity import observe_clean_cluster

SERVICES = ("postgres", "origin", "license-gateway", "admin-gateway")
GATEWAYS = SERVICES[2:]
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
HEX_ID = re.compile(r"[0-9a-f]{64}")


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def fixture_scope(root, env):
    require(env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "hosted_fixture_only")
    run, attempt = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "")
    require(re.fullmatch(r"[0-9]+", run) and re.fullmatch(r"[0-9]+", attempt), "fixture_run_identity")
    prefix = f"chezhi-l2-real-{run}-{attempt}"
    temp = Path(env.get("RUNNER_TEMP", "")).resolve()
    require(bool(env.get("RUNNER_TEMP")) and root.is_absolute() and root.resolve() == root
            and root.parent == temp and root.name.startswith("chezhi-l2-real.") and root.is_dir(),
            "fixture_private_directory")
    require(root.stat().st_uid == os.geteuid() and root.stat().st_mode & 0o777 == 0o700,
            "fixture_directory_permissions")
    require(env.get("CHEZHI_PG_VOLUME") == prefix+"-data", "fixture_volume")
    require(env.get("CHEZHI_LICENSE_HOST") == "license.fixture.invalid"
            and env.get("CHEZHI_ADMIN_HOST") == "admin.fixture.invalid", "fixture_hosts")
    for key, name in (("CHEZHI_ORIGIN_INPUTS", "runtime"), ("CHEZHI_GATEWAY_INPUTS", "gateway"),
                      ("CHEZHI_ADMIN_INPUTS", "admin")):
        require(env.get(key) == str(root/name), "fixture_mount_identity")
    for key, image in (("CHEZHI_ORIGIN_IMAGE", "origin"), ("CHEZHI_LICENSE_GATEWAY_IMAGE", "license-gateway"),
                       ("CHEZHI_ADMIN_GATEWAY_IMAGE", "admin-gateway")):
        require(env.get(key) == f"chezhi-l2-{image}:ci", "fixture_image_identity")
    require(re.fullmatch(r"(docker\.io/library/)?postgres@sha256:[0-9a-f]{64}",
                         env.get("CHEZHI_PG_IMAGE", "")), "fixture_pg_digest")
    return prefix


def verified_db_baseline(root,project):
    value=(root/"expected-db-identity").read_text().strip()
    require(re.fullmatch(r"[0-9a-f]{64}",value),"fixture_db_baseline_format")
    with locked(str(root/"db-init-controller")) as journal:
        record=journal.read()
        require(record is not None and record["phase"]=="committed"
                and record["operation"]=="initialize_database"
                and record["deployment_id"]==digest(project)[:32],"fixture_db_initialization_missing")
        binding=tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
        require(record["receipts"][-1]["step"]=="verify_database"
                and record["receipts"][-1]["evidence_sha256"]==digest([binding,"verify_database",value]),
                "fixture_db_initialization_receipt")
    return value


class Fixture:
    def __init__(self, root, *, recovering=False):
        self.root = root
        self.project = fixture_scope(root, os.environ)
        self.env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C"}
        for name in ("CHEZHI_PG_VOLUME", "CHEZHI_LICENSE_HOST", "CHEZHI_ADMIN_HOST",
                     "CHEZHI_ORIGIN_INPUTS", "CHEZHI_GATEWAY_INPUTS", "CHEZHI_ADMIN_INPUTS",
                     "CHEZHI_ORIGIN_IMAGE", "CHEZHI_LICENSE_GATEWAY_IMAGE", "CHEZHI_ADMIN_GATEWAY_IMAGE",
                     "CHEZHI_PG_IMAGE"):
            self.env[name] = os.environ[name]
        here = Path(__file__).resolve().parent
        self.compose = ["compose", "-p", self.project, "--env-file", "/dev/null",
                        "-f", str(here/"compose.runtime-candidate.yml"),
                        "-f", str(here/"compose.admin-candidate.yml"), "--profile", "runtime", "--profile", "admin"]
        self.images = dict(zip(SERVICES, (self.env["CHEZHI_PG_IMAGE"], self.env["CHEZHI_ORIGIN_IMAGE"],
                                         self.env["CHEZHI_LICENSE_GATEWAY_IMAGE"], self.env["CHEZHI_ADMIN_GATEWAY_IMAGE"])))
        self.image_ids = {service: self.run(["image", "inspect", "--format", "{{.Id}}", image])
                          for service, image in self.images.items()}
        require(all(re.fullmatch(r"sha256:[0-9a-f]{64}", value) for value in self.image_ids.values()), "fixture_image_id")
        self.ids = self.discover()
        states = self.inventory()
        require(recovering or all(state=="running" for state in states.values()),
                "fixture_initial_stack_not_running")
        self.trusted_db_digest = verified_db_baseline(self.root,self.project)
        self.system_id = (self.database_identity() if states["postgres"]=="running"
                          else self.offline_identity())
        require(self.system_id is not None, "fixture_db_identity_unconfirmed")
        # Stable from before installation; exact created IDs live in the
        # committed install receipt, verified again before later operations.
        self.manifest = digest([self.project, self.image_ids, self.trusted_db_digest,
                                self.env["CHEZHI_PG_VOLUME"]])
        self.deployment_id = digest(self.project)[:32]

    def run(self, args, *, timeout=45, allow_failure=False):
        try:
            result = subprocess.run(DOCKER+args, env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=True)
            require(len(result.stdout) <= 262144, "fixture_output_limit")
            return result.stdout.decode("utf-8").strip()
        except (OSError, subprocess.SubprocessError, UnicodeError):
            if allow_failure:
                return None
            raise Hold("fixture_docker_command_failed") from None

    def discover(self):
        raw = self.run(["ps", "-aq", "--no-trunc", "--filter", "label=com.docker.compose.project="+self.project])
        ids = raw.splitlines()
        require(len(ids) == len(SERVICES) and all(HEX_ID.fullmatch(i) for i in ids), "fixture_container_count")
        result = {}
        for cid in ids:
            data = json.loads(self.run(["container", "inspect", "--format", "{{json .Config.Labels}}", cid]))
            service = data.get("com.docker.compose.service")
            require(data.get("com.docker.compose.project") == self.project and service in SERVICES
                    and service not in result and data.get("com.docker.compose.oneoff", "").lower() == "false",
                    "fixture_container_labels")
            result[service] = cid
        return result

    def inventory(self):
        require(self.discover() == self.ids, "fixture_container_set_changed")
        network = json.loads(self.run(["network", "inspect", "--format", "{{json .}}", self.project+"_private"]))
        require(network.get("Internal") is True and network.get("Driver") == "bridge"
                and network.get("Labels", {}).get("com.docker.compose.project") == self.project,
                "fixture_network_boundary")
        require(set((network.get("Containers") or {}).keys()).issubset({self.ids["postgres"]}),
                "fixture_foreign_network_member")
        volume = json.loads(self.run(["volume", "inspect", "--format", "{{json .}}", self.env["CHEZHI_PG_VOLUME"]]))
        require(volume.get("Name") == self.env["CHEZHI_PG_VOLUME"] and volume.get("Driver") == "local"
                and volume.get("Scope") == "local" and not volume.get("Options")
                and (volume.get("Labels") or {}).get("com.chezhi.fixture-project") == self.project,
                "fixture_volume_identity")
        require(runtime_adoption.plan.volume_users(self.env["CHEZHI_PG_VOLUME"], self.run)=={self.ids["postgres"]},
                "fixture_foreign_volume_user")
        states = {}
        for service, cid in self.ids.items():
            data = json.loads(self.run(["container", "inspect", "--format", "{{json .}}", cid]))
            host, config, mounts = data["HostConfig"], data["Config"], data["Mounts"]
            require(data["Image"] == self.image_ids[service] and not host.get("PortBindings")
                    and not host.get("Privileged") and host["RestartPolicy"]["Name"] == "no",
                    "fixture_container_contract")
            require(len(mounts) == 1, "fixture_mount_count")
            mount = mounts[0]
            if service == "postgres":
                require(host["NetworkMode"] == self.project+"_private"
                        and mount["Type"] == "volume" and mount["Name"] == self.env["CHEZHI_PG_VOLUME"]
                        and mount["Destination"] == "/var/lib/postgresql" and mount["RW"],
                        "fixture_database_mount")
            else:
                name, target, user = {"origin": ("runtime", "/runtime", "65532:65532"),
                                      "license-gateway": ("gateway", "/gateway", "65533:65533"),
                                      "admin-gateway": ("admin", "/admin", "65534:65534")}[service]
                require(host["NetworkMode"] == "container:"+self.ids["postgres"]
                        and config["User"] == user and host["ReadonlyRootfs"]
                        and "ALL" in (host.get("CapDrop") or [])
                        and mount["Type"] == "bind" and mount["Source"] == str(self.root/name)
                        and mount["Destination"] == target and not mount["RW"],
                        "fixture_service_boundary")
            state = data["State"]
            require(not state.get("OOMKilled") and state["Status"] in ("running", "exited"),
                    "fixture_unexpected_container_state")
            states[service] = state["Status"]
        return states

    def all_running(self, services):
        states = self.inventory()
        return all(states[s] == "running" for s in services)

    def all_stopped(self, services):
        states = self.inventory()
        return all(states[s] == "exited" for s in services)

    def database_identity(self):
        value = self.run(["exec", self.ids["postgres"], "psql", "-X", "-w", "-U", "chezhi_migrator",
                          "-d", "chezhi", "-v", "ON_ERROR_STOP=1", "-Atqc", db_identity.QUERY],
                         allow_failure=True)
        if value is None:
            return None
        return db_identity.verify(value,self.trusted_db_digest)["system_identifier"]

    def offline_identity(self):
        return observe_clean_cluster(self.env["CHEZHI_PG_VOLUME"],self.image_ids["postgres"],
                                     self.inventory,self.run)

    def stopped_identity(self):
        return self.all_stopped(SERVICES) and self.offline_identity()==self.system_id

    def origin_ready(self):
        return (self.all_running(("postgres", "origin"))
                and self.run(["exec", self.ids["origin"], "/chezhi-server", "health-probe"], allow_failure=True) is not None)

    def gateway_status(self, admin):
        ca = self.root/("probe-admin-ca" if admin else "probe-ca")
        args = ["run", "--rm", "--pull", "never", "--network", "container:"+self.ids["postgres"], "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "96m",
                "--pids-limit", "64", "--mount", f"type=bind,src={ca},dst=/probe-ca,readonly",
                "--entrypoint", "curl", self.images["admin-gateway"], "--noproxy", "*",
                "--cacert", "/probe-ca", "--max-time", "4", "--silent", "--show-error",
                "-o", "/dev/null", "-w", "%{http_code}"]
        if admin:
            args += ["--resolve", "admin.fixture.invalid:18447:127.0.0.1", "-H", "Host: admin.fixture.invalid",
                     "https://admin.fixture.invalid:18447/login"]
        else:
            args += ["-H", "Host: license.fixture.invalid", "https://127.0.0.1:18445/"]
        return self.run(args, timeout=12, allow_failure=True)

    def eventually(self, check, seconds=40):
        deadline = time.monotonic()+seconds
        while time.monotonic() < deadline:
            if check():
                return True
            time.sleep(0.5)
        return False

    def apply(self, step, binding):
        self.inventory()
        actions = {"start_database": ("start", ("postgres",)), "start_origin": ("start", ("origin",)),
                   "start_gateways": ("start", GATEWAYS), "stop_gateways": ("stop", tuple(reversed(GATEWAYS))),
                   "stop_origin": ("stop", ("origin",)), "stop_database": ("stop", ("postgres",))}
        if step not in actions:
            require(step in ("verify_identity", "quiesce_ingress", "verify_stopped", "verify_database",
                             "verify_origin", "verify_gateways"), "fixture_unknown_step")
            return
        verb, services = actions[step]
        if step == "stop_database":
            require(self.all_stopped(SERVICES[1:]), "fixture_writers_not_stopped")
        if step == "start_database":
            require(self.stopped_identity(),"fixture_offline_identity_changed")
        if step == "start_origin":
            require(self.database_identity() == self.system_id, "fixture_db_identity_changed")
        if step == "start_gateways":
            require(self.origin_ready(), "fixture_origin_not_ready")
        for service in services:
            # Act on the verified immutable container ID, not a name that can be rebound.
            self.inventory()
            self.run(container_action(verb,service,self.ids[service]), timeout=55)
            self.inventory()

    def observe(self, step, binding):
        checks = {
            "verify_identity": lambda: bool(self.inventory()) and
                (self.stopped_identity() if self.all_stopped(SERVICES) else self.database_identity() == self.system_id),
            # No connector is present in this explicitly private fixture.
            "quiesce_ingress": lambda: bool(self.inventory()),
            "stop_gateways": lambda: self.all_stopped(GATEWAYS),
            "stop_origin": lambda: self.all_stopped(SERVICES[1:]),
            "stop_database": self.stopped_identity,
            "verify_stopped": self.stopped_identity,
            "start_database": lambda: self.all_running(("postgres",)) and self.database_identity() == self.system_id,
            "verify_database": lambda: self.database_identity() == self.system_id,
            "start_origin": self.origin_ready,
            "verify_origin": lambda: self.origin_ready() and
                self.run(["exec", self.ids["origin"], "/chezhi-server", "db-check", "--runtime"], allow_failure=True) is not None,
            "start_gateways": lambda: self.all_running(SERVICES) and self.gateway_status(False) == "404"
                and self.gateway_status(True) == "403",
            "verify_gateways": lambda: self.all_running(SERVICES) and self.gateway_status(False) == "404"
                and self.gateway_status(True) == "403",
        }
        require(step in checks, "fixture_unknown_observation")
        if not self.eventually(checks[step]):
            return None
        return digest([binding, step, self.ids, self.system_id])


def verify_install_lineage(fixture, journal, *, recovering=False):
    """Hosted fixture only: verify the original install's final observed IDs.
    All archives on this short fixture chain must be present and bound.
    """
    from deployment_txn import archive_record, allowed_transition
    record=journal.read()
    require(record is not None and (record["phase"]=="committed" or recovering and record["operation"] in ("start","stop")),
            "fixture_install_history_uncommitted")
    seen=set()
    while True:
        require(record["transaction_id"] not in seen and len(seen)<128
                and record["deployment_id"]==fixture.deployment_id
                and record["manifest_sha256"]==fixture.manifest,"fixture_install_lineage")
        seen.add(record["transaction_id"])
        if record["operation"]=="install_preprovisioned":
            require("previous_transaction_id" not in record,"fixture_install_predecessor")
            binding=(record["transaction_id"],fixture.deployment_id,fixture.manifest)
            expected=digest([binding,"verify_gateways",fixture.ids,fixture.trusted_db_digest])
            require(record["receipts"][-1]["evidence_sha256"]==expected,"fixture_installed_container_identity")
            return record["transaction_id"]
        require(record["operation"] in ("start","stop"),"fixture_install_history_operation")
        binding=(record["transaction_id"],fixture.deployment_id,fixture.manifest)
        verify_lifecycle_receipts(record,binding,fixture.ids,fixture.system_id)
        previous=record.get("previous_transaction_id")
        require(previous is not None,"fixture_install_history_missing")
        old=archive_record(journal.directory,previous)
        require(old is not None and allowed_transition(old["operation"],record["operation"]),
                "fixture_install_history_invalid")
        record=old


def verify_lifecycle_receipts(record,binding,ids,system_id):
    require(record["operation"] in ("start","stop"),"fixture_lifecycle_operation")
    for receipt in record["receipts"]:
        require(receipt["evidence_sha256"]==digest([binding,receipt["step"],ids,system_id]),
                "fixture_lifecycle_receipt_changed")


def expected_recovery_states(record):
    """Only reconcile an exact complete postcondition, never a partial effect."""
    require(record["operation"] in ("start","stop") and record["phase"]=="pending",
            "fixture_lifecycle_pending_required")
    return expected_record_states(record)


def expected_record_states(record):
    """Exact stack state at a recorded boundary, including fresh ready intent."""
    op=record["operation"]
    require(op in ("start","stop"),"fixture_lifecycle_operation")
    count=len(record["receipts"])+(record["phase"]=="pending")
    if count==0:
        return {service:"running" if op=="stop" else "exited" for service in SERVICES}
    step=PLANS[op][count-1]
    if op=="stop":
        running={"verify_identity":SERVICES,"quiesce_ingress":SERVICES,
                 "stop_gateways":SERVICES[:2],"stop_origin":SERVICES[:1],
                 "stop_database":(),"verify_stopped":()}[step]
    else:
        running={"verify_identity":(),"start_database":SERVICES[:1],
                 "verify_database":SERVICES[:1],"start_origin":SERVICES[:2],
                 "verify_origin":SERVICES[:2],"start_gateways":SERVICES,"verify_gateways":SERVICES}[step]
    return {service:"running" if service in running else "exited" for service in SERVICES}


def validate_lifecycle_context(fixture,journal,record):
    verify_install_lineage(fixture,journal,recovering=record["phase"]!="committed")
    require(fixture.inventory()==expected_record_states(record),
            "fixture_lifecycle_postcondition_mismatch")


def resume_lifecycle(root):
    with locked(str(root/"controller")) as journal:
        record=journal.read()
        require(record is not None and record["phase"]=="pending","fixture_pending_missing")
        fixture=Fixture(root,recovering=True)
        offline=fixture.all_stopped(SERVICES)
        verify_install_lineage(fixture,journal,recovering=True)
        binding=(record["transaction_id"],fixture.deployment_id,fixture.manifest)
        journal.bound(*binding)
        require(fixture.inventory()==expected_recovery_states(record),"fixture_lifecycle_postcondition_mismatch")
        def reject_replay(*_):
            raise AssertionError("uncertain operation replayed")
        try:
            journal.advance(*binding,reject_replay,reject_replay)
        except Hold as exc:
            require(str(exc)=="journal_pending_requires_reconciliation","fixture_unexpected_replay_error")
        else:
            raise Hold("fixture_replay_not_blocked")
        drive(journal,binding,record["operation"],apply=fixture.apply,observe=fixture.observe,
              validate_context=lambda current:validate_lifecycle_context(fixture,journal,current),
              resume=True)
    if offline:
        print("compose_lifecycle_offline_"+record["operation"]+"_resume PASS",flush=True)
    print("compose_lifecycle_cold_"+record["operation"]+"_resume PASS",flush=True)


def execute(fixture, operation, *, interrupt=False, previous_id=None):
    directory = fixture.root/"controller"
    require(previous_id is not None,"fixture_predecessor_required")
    binding = (secrets.token_hex(16), fixture.deployment_id, fixture.manifest)
    with locked(str(directory)) as journal:
        verify_install_lineage(fixture,journal)
        journal.begin_next(previous_id, *binding, operation)
        if interrupt:
            def apply(step, context):
                fixture.apply(step, context)
                if step == (interrupt if isinstance(interrupt,str) else
                            ("stop_origin" if operation=="stop" else "start_origin")):
                    raise InterruptedError("fixture lost acknowledgement")
            try:
                drive(journal,binding,operation,apply=apply,observe=fixture.observe,
                      validate_context=lambda current:validate_lifecycle_context(fixture,journal,current))
            except InterruptedError:
                require(journal.read()["phase"] == "pending", "fixture_pending_missing")
            else:
                raise Hold("fixture_interrupt_missing")
        else:
            drive(journal,binding,operation,apply=fixture.apply,observe=fixture.observe,
                  validate_context=lambda current:validate_lifecycle_context(fixture,journal,current))
    if interrupt:
        subprocess.run([sys.executable,str(Path(__file__).resolve()),"--resume",str(fixture.root)],
                       check=True,timeout=300,stdin=subprocess.DEVNULL)
    report = status(str(directory))
    require(report["state"] == "committed" and report["completed_steps"] == report["total_steps"],
            "fixture_transaction_not_committed")
    print("compose_transaction_"+operation+" PASS", flush=True)
    return binding[0]


def main():
    require(len(sys.argv) == 2, "fixture_root_required")
    fixture = Fixture(Path(sys.argv[1]))
    with locked(str(fixture.root/"controller")) as journal:
        installed=verify_install_lineage(fixture,journal)
        require(journal.read()["operation"]=="install_preprovisioned","fixture_install_not_current")
    stopped = execute(fixture, "stop", interrupt=True, previous_id=installed)
    require(fixture.all_stopped(SERVICES), "fixture_stop_incomplete")
    started = execute(fixture, "start", interrupt=True, previous_id=stopped)
    with locked(str(fixture.root/"controller")) as journal:
        from deployment_txn import archive_record
        require(verify_install_lineage(fixture,journal)==installed,"fixture_install_lineage_changed")
        initial=archive_record(journal.directory,installed)
        require(initial is not None and initial["operation"]=="install_preprovisioned","fixture_install_archive_missing")
        old = archive_record(journal.directory, stopped)
        require(old is not None and old["operation"] == "stop" and old["phase"] == "committed",
                "fixture_stop_archive_missing")
        require(journal.read()["transaction_id"] == started and journal.read()["phase"] == "committed",
                "fixture_current_transaction_mismatch")
        try:
            journal.begin_next(started, stopped, fixture.deployment_id, fixture.manifest, "stop")
        except Hold as exc:
            require(str(exc) == "journal_history_replay", "fixture_unexpected_history_error")
        else:
            raise Hold("fixture_history_replay_not_blocked")
    # Repeat on the same deployment, this time losing acknowledgement with PG stopped.
    offline_stop=execute(fixture,"stop",interrupt="stop_database",previous_id=started)
    require(fixture.stopped_identity(),"fixture_offline_stop_identity")
    final_start=execute(fixture,"start",interrupt="verify_identity",previous_id=offline_stop)
    # Run the new adapter and real signed authorization on the same isolated stack.
    from signed_lifecycle_fixture import exercise
    exercise(fixture,final_start)
    print("compose_install_stop_start_single_controller PASS",flush=True)
    print("compose_transaction_single_controller_archive PASS", flush=True)
    require(fixture.all_running(SERVICES) and fixture.database_identity() == fixture.system_id,
            "fixture_restart_identity_changed")
    print("compose_transaction_restart_same_pg18_identity PASS", flush=True)
    print("compose_v12_database_identity_pretransition_and_restart PASS",flush=True)
    # Independently run the generalized structural adoption contract against
    # the actual reviewed four-container fixture. No state writes.
    containers={role:json.loads(fixture.run(["container","inspect","--format","{{json .}}",cid]))
                for role,cid in fixture.ids.items()}
    network=json.loads(fixture.run(["network","inspect","--format","{{json .}}",fixture.project+"_private"]))
    paths={"origin":str(fixture.root/"runtime"),"license-gateway":str(fixture.root/"gateway"),
           "admin-gateway":str(fixture.root/"admin")}
    result=runtime_adoption.verify_inventory(fixture.project,fixture.env["CHEZHI_PG_VOLUME"],paths,
        {"license":"license.fixture.invalid","admin":"admin.fixture.invalid"},fixture.image_ids,containers,network)
    require(result["state"]=="structure_verified" and result["lifecycle"]=="running","fixture_adoption_contract")
    print("compose_readonly_existing_stack_adoption PASS",flush=True)


if __name__ == "__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1]=="--resume":
            resume_lifecycle(Path(sys.argv[2]))
        else:
            main()
    except Hold as exc:
        # Only fixed, typed error codes from the reviewed fixture/kernel.
        code = str(exc)
        print("compose_transaction_fixture HOLD " + (code if re.fullmatch(r"[a-z_]+", code) else "unknown"), file=sys.stderr)
        raise SystemExit(1)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("compose_transaction_fixture HOLD invalid_inventory_or_io", file=sys.stderr)
        raise SystemExit(1)
