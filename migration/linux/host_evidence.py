"""Concrete local observations for reviewed cloud host integration.

Pinned local evidence is not independent proof of remote backup custody or
external writer exclusion. Keep those separately reviewed live checks.
The gateway probe performs only bounded unauthenticated GET requests in
the existing private namespace; it does not prove authorized ingress.
"""
from pathlib import Path
import json
import time

import bootstrap_tls
import compose_plan as plan
import database_identity as db
import deployment_txn as txn
import host_custody as custody
import release_trust as trust
import runtime_adoption as adoption
from compose_plan import require,exact_keys

EVIDENCE_FILES={
    "backup_pair_sha256":"pair-manifest.json",
    "restore_report_sha256":"restore-report.json",
    "retained_keys_sha256":"retained-keys.json",
    "private_ingress_report_sha256":"private-ingress.json",
    "external_fence_report_sha256":"external-fence.json",
    "database_baseline_sha256":"database-baseline.json",
}
CA_ROLES=("license","admin")
FOREIGN="foreign-probe.invalid"


def verify_evidence(root,pins,system_id):
    """Verify actual bytes against independent pins, with a semantic DB check.

    No self-declared success flags are consumed. Files contain review evidence,
    not private keys or credentials. Remote claims still need independent review.
    """
    root=Path(root)
    require(root.is_dir() and plan.canonical_path(str(root)) and root.resolve()==root,
            "host_evidence_root")
    require(exact_keys(pins,custody.EVIDENCE) and
            all(txn.match(plan.HEX,v) and v!="0"*64 for v in pins.values())
            and custody.valid_system_id(system_id),"host_evidence_pins")
    expected=set(EVIDENCE_FILES.values())
    require({p.name for p in root.iterdir()}==expected,"host_evidence_inventory")
    for field,name in EVIDENCE_FILES.items():
        raw=trust.read_regular(root/name,1<<20,private=True)
        if field=="database_baseline_sha256":
            try:
                identity=db.verify(raw.decode("utf-8"),pins[field])
            except UnicodeError:
                require(False,"host_evidence_database_encoding")
            require(identity["system_identifier"]==system_id,"host_evidence_system_id")
        else:
            require(trust.sha(raw)==pins[field],"host_evidence_digest")
    require({p.name for p in root.iterdir()}==expected,"host_evidence_inventory_changed")
    return True


def public_ca(path,pin):
    path=Path(path)
    require(txn.match(plan.HEX,pin) and pin!="0"*64,"host_probe_ca_pin")
    raw=trust.read_regular(path,8192)
    require(trust.sha(raw)==pin and bootstrap_tls.single_pem(raw,b"CERTIFICATE"),
            "host_probe_ca_digest_or_pem")
    # Curl runs unprivileged, so the dedicated public probe certificate must
    # be readable without mounting any service's protected key directory.
    require(path.stat().st_mode & 0o004,"host_probe_ca_readable")
    return str(path)


def probe_args(anchor,image,ca,host,role,route,foreign=False):
    require(txn.match(adoption.ID,anchor) and txn.match(trust.IMAGE_ID,image)
            and plan.canonical_path(ca) and plan.dns_host(host) and host!=FOREIGN
            and type(foreign) is bool,"host_probe_identity")
    require((role=="license" and route=="/") or
            (role=="admin" and route in ("/login","/readyz","/api/v2/licenses/challenge")),
            "host_probe_route")
    args=["run","--rm","--pull","never","--network","container:"+anchor,
          "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
          "--user","65534:65534","--memory","96m","--pids-limit","64",
          "--mount","type=bind,src="+ca+",dst=/probe-ca,readonly",
          "--entrypoint","curl",image,"--noproxy","*","--cacert","/probe-ca",
          "--max-time","4","--silent","--show-error","-o","/dev/null",
          "-w","%{http_code}","-H","Host: "+(FOREIGN if foreign else host)]
    if role=="admin":
        args.extend(["--resolve",host+":18447:127.0.0.1","https://"+host+":18447"+route])
    else:
        args.append("https://127.0.0.1:18445"+route)
    return args


def probe_routes(anchor,image,hosts,ca_paths,ca_pins,command):
    require(exact_keys(hosts,CA_ROLES) and exact_keys(ca_paths,CA_ROLES)
            and exact_keys(ca_pins,CA_ROLES) and ca_paths["license"]!=ca_paths["admin"],
            "host_probe_inputs")
    paths={r:public_ca(ca_paths[r],ca_pins[r]) for r in CA_ROLES}
    # A 403 from the login route is deliberate: an anonymous probe must
    # never be treated as a successful authenticated management request.
    checks=(("license","/",False,"404"),("admin","/login",False,"403"),
            ("admin","/login",True,"404"),("admin","/readyz",False,"404"),
            ("admin","/api/v2/licenses/challenge",False,"404"))
    for role,route,foreign,status in checks:
        if command(probe_args(anchor,image,paths[role],hosts[role],role,route,foreign))!=status:
            return False
        require(public_ca(paths[role],ca_pins[role])==paths[role],"host_probe_ca_changed")
    for role in CA_ROLES:
        public_ca(paths[role],ca_pins[role])
    return True


def gateway_check(manifest,release,ids,ca_paths,ca_pins,command,*,fence_check):
    """Concrete gateway callback for a verified production-shaped stack."""
    require(exact_keys(ids,adoption.ROLES) and len(set(ids.values()))==4
            and all(txn.match(adoption.ID,v) for v in ids.values())
            and callable(fence_check),"host_probe_runtime")
    manifest=plan.validate(json.dumps(manifest))
    trust.verify_local(release,manifest,command)
    expected={r:release["images"][r.replace("-","_")]["image_id"] for r in adoption.ROLES}

    def inventory():
        require(fence_check() is True,"host_probe_fence")
        found=adoption.collect(manifest,command,allow_partial=True)
        require(found["container_ids"]==ids and found["image_ids"]==expected
                and found["states"]==dict.fromkeys(adoption.ROLES,"running"),
                "host_probe_inventory")
        return found

    before=inventory()
    deadline=time.monotonic()+40
    while time.monotonic()<deadline:
        if probe_routes(ids["postgres"],expected["admin-gateway"],manifest["hosts"],
                        ca_paths,ca_pins,command):
            require(inventory()==before,"host_probe_runtime_changed")
            return True
        require(inventory()==before,"host_probe_runtime_changed")
        time.sleep(.5)
    return False
