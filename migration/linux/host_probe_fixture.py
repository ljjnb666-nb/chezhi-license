"""Hosted-only real TLS integration for the fixed local probe."""
import os
from pathlib import Path
import sys
import compose_lifecycle_fixture as base
import host_evidence as h
from compose_plan import require

def main(root):
    f=base.Fixture(root)
    paths={"license":str(root/"probe-ca"),"admin":str(root/"probe-admin-ca")}
    pins={r:h.trust.sha(h.trust.read_regular(Path(p),8192)) for r,p in paths.items()}
    hosts={"license":"license.fixture.invalid","admin":"admin.fixture.invalid"}
    before=f.inventory()
    require(f.eventually(lambda:h.probe_routes(f.ids["postgres"],f.image_ids["admin-gateway"],
                 hosts,paths,pins,lambda args:f.run(args,timeout=12,allow_failure=True))),
            "host_probe_fixture_failed")
    require(f.inventory()==before,"host_probe_fixture_changed")
    print("compose_fixed_host_tls_negative_routes PASS",flush=True)

if __name__=="__main__":
    require(len(sys.argv)==2,"host_probe_fixture_args")
    main(Path(sys.argv[1]))
