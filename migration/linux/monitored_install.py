"""Reviewed monitored install bridge. No standalone CLI or production defaults.

The independent caller supplies actual host custody, local-image verification,
fence, protected input checks and a fixed Compose runner. It must not derive
expected context from a submitted permit. The original V2 gate remains closed
to additional mounts. Every install observation validates the signed profile's
exact prefix, with the monitored digest in the durable journal.
"""
import copy
import time

import monitored_manifest as m
import private_install as install
from compose_plan import require

def execute(state_dir,raw,sig,key,operator_pin,expected,*,review,
            observe_inventory,render,create,live_trust,preprovisioned,healthy,
            directory_check=m.verify_directories,resume=False,clock=lambda:int(time.time())):
    require(review["operator_pin"]==operator_pin,"monitored_install_operator_pin")
    expected=copy.deepcopy(expected)
    # Copy mutable inputs before the first verification. Recheck signatures,
    # file digests and reviewed context at every guarded lifecycle boundary.
    review=dict(review)
    profile=m.verify(**review)
    base=m.install_context(profile,expected)
    require(all(callable(x) for x in (observe_inventory,render,create,live_trust,
            preprovisioned,healthy,directory_check)),"monitored_install_callbacks")
    def live(ctx):
        require(ctx==expected and m.verify(**review)==profile
                and m.install_context(profile,ctx)==base,
                "monitored_install_profile_changed")
        require(live_trust(copy.deepcopy(ctx),profile) is True
                and directory_check() is True and m.verify_release_directories(profile) is True,"monitored_install_live_trust")
        original,monitored=render()
        require(m.verify_rendered(profile,original,monitored) is True,
                "monitored_install_rendered")
        return True
    def snapshot(roles):
        containers,network=observe_inventory(roles)
        return m.verify_install_inventory(profile,roles,containers,network)
    def guarded_create(args):
        require(any(args==install.create_args(step) for step in install.CREATE),
                "monitored_install_create_args")
        # Caller is responsible for exclusive external fencing of the
        # actual Compose command and signed configuration throughout effect.
        require(live(expected) is True,"monitored_install_create_trust")
        create(list(args))
    adapter=install.Adapter(expected,base,profile.images,snapshot=snapshot,
        create=guarded_create,verify_trust=live,preprovisioned=preprovisioned,healthy=healthy)
    return install.execute(state_dir,raw,sig,key,operator_pin,expected,adapter,
        publisher_pin=review["publisher_pin"],custody_pin=review["custody_pin"],
        resume=resume,clock=clock)
