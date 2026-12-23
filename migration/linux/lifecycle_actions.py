"""Fixed Docker lifecycle command contract; no shell or name-based effects."""
from compose_plan import require
from runtime_adoption import ROLES, ID


def container_action(verb,role,cid):
    require(verb in ("start","stop") and role in ROLES,"lifecycle_action_not_allowed")
    require(isinstance(cid,str) and ID.fullmatch(cid),"lifecycle_container_id")
    return [verb,cid] if verb=="start" else [verb,"--time","30" if role=="postgres" else "25",cid]
