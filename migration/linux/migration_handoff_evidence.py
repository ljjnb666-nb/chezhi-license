"""L3 experimental offline evidence verifier; no authority to mutate or activate.

Both independent signatures bind the same externally derived context. A signed
source receipt is only a claim, NOT proof of persistent fencing. This module
does not consume permits, contact hosts, rebind databases or grant runtime access.
Do not wire it into the production CLI or release manifest before full review.
"""
import json

from compose_plan import Hold, require, exact_keys, unique_object, HEX, IDENTITY
import release_trust as trust

RECEIPT = "chezhi.cloud.migration-source-receipt.v1"
PERMIT = "chezhi.cloud.migration-target-permit.v1"
MAX_LIFETIME = 900
DIGESTS = (
    "source_host_sha256", "target_host_sha256",
    "source_database_sha256", "target_database_sha256",
    "source_fence_evidence_sha256", "backup_sha256",
    "source_inventory_sha256", "target_release_sha256",
    "signing_scope", "signing_public_key_sha256",
)
CONTEXT = (*DIGESTS, "transaction_id", "source_generation", "target_generation")


def _nonzero(pattern, value):
    return trust.match(pattern, value) and any(c != "0" for c in value)


def _context(expected):
    require(exact_keys(expected, CONTEXT), "handoff_expected_context")
    for name in DIGESTS:
        require(_nonzero(HEX, expected[name]), "handoff_digest")
    require(_nonzero(IDENTITY, expected["transaction_id"]), "handoff_transaction")
    for left, right in (("source_host_sha256", "target_host_sha256"),
                        ("source_database_sha256", "target_database_sha256")):
        require(expected[left] != expected[right], "handoff_source_target_alias")
    src, dst = expected["source_generation"], expected["target_generation"]
    require(type(src) is int and type(dst) is int and
            0 < src < dst < 2**63 and dst == src + 1, "handoff_generation")


def _signed(raw, signature, key, pin, schema, expected, now, extra):
    require(type(raw) is bytes and 0 < len(raw) <= 8192 and
            type(signature) is bytes and len(signature) == 64 and
            type(key) is bytes and len(key) == 44, "handoff_wire")
    trust.verify_signature(raw, signature, key, pin)
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise Hold("handoff_json") from None
    require(exact_keys(obj, ("schema", *CONTEXT, "issued_at", "expires_at", *extra))
            and obj["schema"] == schema, "handoff_schema")
    _context({k: obj[k] for k in CONTEXT})
    require(all(obj[k] == expected[k] for k in CONTEXT), "handoff_context_mismatch")
    issued, expires = obj["issued_at"], obj["expires_at"]
    require(type(issued) is int and type(expires) is int and
            0 < issued <= now < expires < 2**63 and
            expires - issued <= MAX_LIFETIME, "handoff_time")
    return obj


def verify(receipt_raw, receipt_sig, receipt_key, receipt_pin,
           permit_raw, permit_sig, permit_key, permit_pin, expected, now):
    """Validate two short-lived attestations, not actual isolation or execution.

    expected and both key pins MUST come from independent trusted inventory and
    operator policy, never from the signed inputs themselves. Source and
    approval keys must be distinct, and neither is the license signer.
    Reverification is deliberately read-only, not one-time consumption.
    """
    _context(expected)
    require(type(now) is int and 0 < now < 2**63, "handoff_clock")
    require(trust.match(HEX, receipt_pin) and trust.match(HEX, permit_pin) and
            receipt_pin != permit_pin, "handoff_separate_authorities")
    # The license signer pin is the SHA256 of the raw Ed25519 public key,
    # whereas release_trust pins the complete DER SPKI.
    for key in (receipt_key, permit_key):
        require(type(key) is bytes and len(key) == 44 and
                key.startswith(trust.SPKI_PREFIX) and
                trust.sha(key[len(trust.SPKI_PREFIX):]) != expected["signing_public_key_sha256"],
                "handoff_license_authority_reuse")
    receipt = _signed(receipt_raw, receipt_sig, receipt_key, receipt_pin,
                      RECEIPT, expected, now, ())
    permit = _signed(permit_raw, permit_sig, permit_key, permit_pin,
                     PERMIT, expected, now, ("source_receipt_sha256",))
    require(permit["source_receipt_sha256"] == trust.sha(receipt_raw),
            "handoff_receipt_binding")
    require(receipt["issued_at"] <= permit["issued_at"] and
            permit["expires_at"] <= receipt["expires_at"], "handoff_receipt_window")
    return {"state": "evidence_verified_only", "source_fenced": False,
            "permit_consumed": False, "activation_authorized": False,
            "production_ready": False, "transaction_id": expected["transaction_id"]}
