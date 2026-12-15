"""Keep the auditor's own ARM and PeerPod readback from before and after execution."""

import json
import os
from pathlib import Path

from aks_lifecycle import instant, retired
from aks_programs import immutable
from aks_queue import encode
from aks_scheduler import check, verify_ticket
from aks_worker import same_allocation


class Witness:
    """This service has no privilege to mutate jobs, VMs, or delivery state."""

    def __init__(self, observer, directory, *, capture=None):
        check(
            directory.is_absolute()
            and directory.resolve() == directory
            and directory.is_dir()
            and directory.stat().st_uid == os.geteuid()
            and not directory.stat().st_mode & 0o077,
            "private auditor state required",
        )
        self.observer, self.directory = observer, directory
        self.capture = capture

    def __call__(self, action, ticket, **fields):
        observer = self.observer
        verify_ticket(observer.policy, ticket, int(observer.clock()), allow_closed=True)
        folder = Path(ticket["job"])
        before, after = folder / "witness.json", folder / "retirement.json"
        first, last = self.directory / before, self.directory / after
        check(not first.is_symlink() and not last.is_symlink(), "unexpected auditor storage")
        if action == "witness":
            check(not last.exists(), "already retired")
            if self.capture is not None:
                self.capture.check_live()
            fresh = observer.observe(ticket, fields["sandbox"])
            if fresh is None:
                return None
            projection = dict(ticket=ticket, arm=fresh["arm"], peer_uid=fresh["peer"]["metadata"]["uid"])
            if first.exists():
                saved = json.loads(first.read_bytes())
                check(
                    saved["ticket"] == ticket
                    and saved["peer_uid"] == projection["peer_uid"]
                    and same_allocation(saved["arm"], projection["arm"]),
                    "incarnation changed during observation",
                )
            else:
                immutable(self.directory, before, encode(projection))
            return fresh
        check(action == "retirement" and first.is_file(), "missing independent ARM observation")
        saved = json.loads(first.read_bytes())
        arm = saved["arm"]
        check(
            saved["ticket"] == ticket and same_allocation(arm, fields["arm"]),
            "retirement does not belong to the original allocation",
        )
        if last.exists():
            evidence = json.loads(last.read_bytes())
        else:
            evidence = observer.retirement(ticket, arm)
            if evidence is None:
                return None
        retired(
            ticket["request"]["uid"],
            arm["resource_id"],
            arm["vm_id"],
            evidence,
            after=max(instant(arm["observed_at"]), instant(fields["arm"]["observed_at"])),
        )
        immutable(self.directory, after, encode(evidence))
        if self.capture is not None and self.capture(self.directory / folder, saved, evidence) is None:
            return None
        return evidence
