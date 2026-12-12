"""Review-only monitoring overlay comparison; no adoption or deploy effects."""
import copy
import re
from compose_plan import require, exact_keys, IDENTITY, HEX

DIRECTORIES=("/run/chezhi-cloud-metrics","/run/chezhi-cloud-controller-status","/run/chezhi-cloud-runtime-status")
ENV_KEYS=("CHEZHI_CLOUD_OPS_NODE_ID","CHEZHI_CLOUD_OPS_DEPLOYMENT_ID","CHEZHI_CLOUD_OPS_MANIFEST_SHA256")

def expected_env(node,deployment,manifest):
    for value,pattern in ((node,IDENTITY),(deployment,IDENTITY),(manifest,HEX)):
        require(isinstance(value,str) and pattern.fullmatch(value) and value!="0"*len(value),
                "cloud_monitoring_binding")
    return dict(zip(ENV_KEYS,(node,deployment,manifest)))

def verify_overlay(base,rendered,node,deployment,manifest):
    """Only the three fixed RO directories and three exact pins may change."""
    expected=copy.deepcopy(base)
    origin=expected["services"]["origin"]
    env=expected_env(node,deployment,manifest)
    require(not set(env)&set(origin["environment"]),"cloud_monitoring_base_env")
    origin["environment"].update(env)
    current={v["target"] for v in origin["volumes"]}
    require(not current.intersection(DIRECTORIES),"cloud_monitoring_base_mounts")
    additions=[]
    for path in DIRECTORIES:
        additions.append(dict(type="bind",source=path,target=path,read_only=True,
                            bind=dict(create_host_path=False,propagation="rprivate")))
    origin["volumes"]+=additions
    actual=copy.deepcopy(rendered)
    for mount in actual["services"]["origin"]["volumes"]:
        if mount.get("target") in DIRECTORIES:
            mount.get("bind",{}).setdefault("create_host_path",False)
    require(actual==expected,"cloud_monitoring_overlay_diff")
    return True
