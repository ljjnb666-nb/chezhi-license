#!/usr/bin/env python3
"""Read-only database identity evidence for an isolated V12 deployment."""
import hashlib
import json
import re
import sys

from compose_plan import Hold, require, exact_keys, unique_object

# Fixed query; execute in the reviewed DB namespace with a read-only session.
# Never use this to discover or auto-accept an untrusted replacement cluster.
QUERY = """BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT json_build_object(
    'database', current_database(),
    'system_identifier', (SELECT system_identifier::text FROM pg_control_system()),
    'database_oid', (SELECT oid::text FROM pg_database WHERE datname=current_database()),
    'generation', d.generation,
    'mode', d.mode,
    'binding_matches', d.database_name=current_database()
        AND d.database_oid=(SELECT oid FROM pg_database WHERE datname=current_database())
        AND d.cluster_id=(SELECT system_identifier FROM pg_control_system()),
    'postgres_major', current_setting('server_version_num')::int / 10000,
    'schema_version', (SELECT max(version) FROM public.chezhi_schema),
    'namespace', encode(p.namespace,'hex'),
    'signing_scope', s.deployment,
    'signing_public_key', s.public_key,
    'signing_history_matches', EXISTS (SELECT FROM public.chezhi_signing_history h
        WHERE h.deployment=s.deployment AND h.public_key=s.public_key)
)
FROM public.chezhi_deployment d CROSS JOIN chezhi_card_recovery.policy p
CROSS JOIN public.chezhi_signing_policy s
WHERE d.singleton AND p.singleton AND s.singleton;
COMMIT;"""
FIELDS=("database","system_identifier","database_oid","generation","mode","binding_matches",
        "postgres_major","schema_version","namespace","signing_scope","signing_public_key","signing_history_matches")


def parse(raw):
    require(isinstance(raw,str) and 0<len(raw)<=4096,"database_identity_output")
    try:
        data=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,TypeError,RecursionError):
        raise Hold("database_identity_json") from None
    require(exact_keys(data,FIELDS),"database_identity_fields")
    require(data["database"]=="chezhi" and data["mode"]=="server" and data["binding_matches"] is True,
            "database_identity_binding")
    require(type(data["postgres_major"]) is int and data["postgres_major"]==18
            and type(data["schema_version"]) is int and data["schema_version"]==12,
            "database_identity_version")
    require(isinstance(data["system_identifier"],str) and re.fullmatch(r"[1-9][0-9]{9,19}",data["system_identifier"])
            and int(data["system_identifier"]) < 2**64,"database_system_identifier")
    require(isinstance(data["database_oid"],str) and re.fullmatch(r"[1-9][0-9]{0,9}",data["database_oid"])
            and int(data["database_oid"]) < 2**32,"database_oid")
    require(type(data["generation"]) is int and 0<data["generation"]<2**63,"database_generation")
    require(isinstance(data["namespace"],str) and re.fullmatch(r"[0-9a-f]{64}",data["namespace"])
            and data["namespace"]!="0"*64,"database_namespace")
    require(data["signing_history_matches"] is True,"database_signing_history")
    for field in ("signing_scope","signing_public_key"):
        require(isinstance(data[field],str) and re.fullmatch(r"[0-9a-f]{64}",data[field])
                and data[field]!="0"*64,"database_signing_identity")
    return data


def digest(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def verify(raw,expected):
    require(isinstance(expected,str) and re.fullmatch(r"[0-9a-f]{64}",expected),"database_trusted_digest")
    data=parse(raw)
    require(digest(data)==expected,"database_identity_changed")
    return data


def main():
    # Only print the fixed query or hash a bounded pre-authorized observation.
    # No DB connection, credentials or production operations in this CLI.
    if sys.argv[1:]==["query"]:
        print(QUERY)
        return 0
    if sys.argv[1:]==["digest"] or (len(sys.argv)==3 and sys.argv[1]=="digest-with-public"):
        try:
            data=parse(sys.stdin.read(4097))
            if len(sys.argv)==3:
                require(data["signing_public_key"]==sys.argv[2],"database_signing_public_mismatch")
            print(digest(data))
            return 0
        except Hold:
            print("DATABASE_IDENTITY_HOLD",file=sys.stderr)
    return 1


if __name__=="__main__":
    raise SystemExit(main())
