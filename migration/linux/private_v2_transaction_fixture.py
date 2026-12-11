"""Hosted fixture only: journaled V2 stop/start with uncertain effects.

Uses the existing exclusive transaction lock and atomic receipt engine.
No production executor, no signed authorization claim or auto-repair.
"""
import secrets
import subprocess
import time

import compose_lifecycle_fixture as base
import database_identity as db
import deployment_txn as txn
from controller_executor import drive
from compose_plan import require, Hold
from offline_pg_identity import observe_clean_cluster
import private_lifecycle_adapter as lifecycle


class Interrupted(Exception):
    pass


def verify_transaction(root,manifest,ids,images,run,snapshot,check_inputs,request,helper_gate):
    base.fixture_scope(root,__import__("os").environ)
    expected_db=base.verified_db_baseline(root,base.fixture_scope(root,__import__("os").environ))
    def sql():
        return run(["exec",ids["postgres"],"psql","-X","-w","-U","chezhi_migrator","-d","chezhi",
                    "-v","ON_ERROR_STOP=1","-Atqc",db.QUERY],timeout=10)
    system_id=db.verify(sql(),expected_db)["system_identifier"]
    directory=root/"private-v2-controller"
    directory.mkdir(mode=0o700)
    # Separate journal scope, bound to the exact synthetic V2 manifest,
    # runtime IDs, immutable image IDs and independent database baseline.
    manifest_digest=lifecycle.digest(["private-v2-fixture",manifest,ids,images,expected_db])
    def offline():
        def inventory():
            s=snapshot()["states"]
            require(all(x=="exited" for x in s.values()),"private_v2_txn_writers_not_stopped")
            # The existing PG probe expects four roles; verify ALL FIVE
            # before projecting the four legacy keys for its fixed contract.
            return {k:v for k,v in s.items() if k!="private-unix"}
        def command(args,*,timeout,allow_failure):
            try:
                return run(args,timeout=timeout)
            except subprocess.SubprocessError:
                if allow_failure:
                    return None
                raise
        return observe_clean_cluster(manifest["pg_volume"],images["postgres"],inventory,command,
                  deployment_id=manifest["deployment_id"])==system_id
    def boundary(step):
        s=snapshot()["states"]
        # No external ingress is configured in the hosted fixture.
        helper_gate()
        check_inputs(s["private-unix"]=="running")
        if s["postgres"]=="exited":
            return offline()
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            try:
                require(db.verify(sql(),expected_db)["system_identifier"]==system_id,
                        "private_v2_txn_database_changed")
                if s["origin"]=="running":
                    run(["exec",ids["origin"],"/chezhi-server","health-probe"],timeout=5)
                if s["private-unix"]=="running":
                    request()
                return True
            except subprocess.SubprocessError:
                time.sleep(.25)
        return False
    previous=None
    for operation,interrupt_at in (("stop","stop_gateways"),("start","start_database")):
        binding=(secrets.token_hex(16),manifest["deployment_id"],manifest_digest)
        def adapter(action):
            return lifecycle.Adapter(binding=binding,operation=operation,ids=ids,images=images,
                identity_digest=expected_db,snapshot=snapshot,action=action,observe_boundary=boundary)
        actions=[]
        def action(args):
            actions.append(tuple(args))
            run(args,timeout=55)
        with txn.locked(str(directory)) as journal:
            if previous is None:
                journal.begin(*binding,operation)
            else:
                journal.begin_next(previous,*binding,operation)
            worker=adapter(action)
            worker.validate_context(journal.bound(*binding))
            def apply_then_interrupt(step,b):
                worker.apply(step,b)
                if step==interrupt_at:
                    raise Interrupted()
            while True:
                try:
                    journal.advance(*binding,apply_then_interrupt,worker.observe)
                except Interrupted:
                    break
            require(journal.read()["phase"]=="pending","private_v2_txn_pending")
        # Independent lock acquisition, freshly opened durable journal.
        # The completed side effect must be observed, not issued again.
        with txn.locked(str(directory)) as journal:
            record=journal.bound(*binding)
            require(txn.PLANS[operation][len(record["receipts"])]==interrupt_at,
                    "private_v2_txn_pending_step")
            worker=adapter(action)
            before=list(actions)
            try:
                drive(journal,binding,operation,apply=worker.apply,observe=worker.observe,
                      validate_context=worker.validate_context,resume=False)
            except Hold as exc:
                require(str(exc)=="executor_reconciliation_required","private_v2_txn_unexpected_hold")
            else:
                require(False,"private_v2_txn_replay_not_blocked")
            require(actions==before,"private_v2_txn_unapproved_effect")
            # Reconcile explicitly, then complete the remaining steps.
            worker.validate_context(record)
            journal.reconcile(*binding,worker.observe)
            require(actions==before,"private_v2_txn_reconcile_replayed")
            final=drive(journal,binding,operation,apply=worker.apply,observe=worker.observe,
                        validate_context=worker.validate_context)
            require(final["phase"]=="committed","private_v2_txn_not_committed")
            previous=binding[0]
        require(len(actions)==5 and len(set(actions))==5,"private_v2_txn_effect_count")
        print("L4_V2_REAL_DURABLE_"+operation.upper()+"_RECONCILE_NO_REPLAY PASS",flush=True)
    require(snapshot()["states"]==lifecycle.states(lifecycle.ROLES),"private_v2_txn_final_running")
