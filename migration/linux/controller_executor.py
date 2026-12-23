#!/usr/bin/env python3
"""Shared bounded transaction execution kernel for reviewed deployment adapters.

No production CLI, Docker commands, credentials or authorization. Callers must
hold the canonical controller lock, establish trust and fence external writers.
Only install/start/stop are implemented; upgrades need a distinct reviewed plan.
"""
from compose_plan import require
from deployment_txn import PLANS

SUPPORTED=("install_preprovisioned","start","stop")


def drive(journal,binding,operation,*,apply,observe,validate_context,resume=False):
    """Advance a bound journal, or explicitly reconcile uncertain intent once.

    validate_context must independently check inventory/identity/lineage for
    the exact supplied record. apply and observe implement reviewed operations;
    the latter must return independently verified evidence, not an action result.
    This function cannot establish host or publisher trust by itself.
    """
    require(operation in SUPPORTED,"executor_operation_not_supported")
    require(type(resume) is bool,"executor_resume_flag")
    record=journal.bound(*binding)
    require(record["operation"]==operation,"executor_operation_mismatch")
    require(record["phase"]!="pending" or resume,"executor_reconciliation_required")
    validate_context(record)
    if record["phase"]=="pending":
        record=journal.reconcile(*binding,observe)
    # Every successful advance must acknowledge exactly one planned step.
    # Any exception leaves the durable pending intent to a separate resume.
    for _ in range(len(PLANS[operation])-len(record["receipts"])):
        require(record["phase"]=="ready","executor_unexpected_phase")
        previous=len(record["receipts"])
        record=journal.advance(*binding,apply,observe)
        require(record["operation"]==operation and len(record["receipts"])==previous+1,
                "executor_progress_mismatch")
    require(record["phase"]=="committed","executor_not_committed")
    validate_context(record)
    return record
