"""Question screening and row assembly.

A question names a host, a floor on the accumulated risk of a path and a cap on
rows.  Screening is strict: exactly those three keys, a host shaped like a host,
a floor inside the documented span and a cap inside its own.  A refused question
moves nothing.

A row is one path of the named host: how many findings it collected and what
they add up to.  Paths below the floor are dropped, the rest come out by total
risk, then by finding count, then by path name, and only then is the list cut.
"""

from __future__ import annotations

import re

from . import MAX_RISK, Tally

_HOST = re.compile(r"^h-[a-z][a-z0-9]{1,5}$")


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if set(spec) != {"host", "min_risk", "take"}:
        return False, "spec_keys"
    host = spec.get("host")
    if not isinstance(host, str) or not _HOST.match(host):
        return False, "spec_host"
    floor = spec.get("min_risk")
    if not isinstance(floor, int) or isinstance(floor, bool):
        return False, "spec_floor"
    if floor < 0 or floor > MAX_RISK:
        return False, "spec_floor"
    take = spec.get("take")
    if not isinstance(take, int) or isinstance(take, bool):
        return False, "spec_take"
    if take < 1 or take > 12:
        return False, "spec_take"
    return True, ""


def run(index, memo, spec, tally=None):
    """Assemble the rows for an already screened question."""
    tally = Tally() if tally is None else tally
    host = spec["host"]
    floor = spec["min_risk"]
    take = spec["take"]
    key = (host, floor, take)
    ready = memo.take(key)
    if ready is not None:
        return ready
    by_id = index["by_id"]
    rows = []
    for path, ids in index["groups"].get(host, {}).items():
        tally.charge(1)
        findings = 0
        risk = 0
        for rid in ids:
            tally.charge(1)
            record = by_id[rid]
            findings += 1
            risk += record["risk"]
        if risk < floor:
            continue
        rows.append({"path": path, "findings": findings, "risk": risk})
    rows.sort(key=lambda row: (-row["risk"], -row["findings"], row["path"]))
    rows = rows[:take]
    memo.hold(key, rows)
    return rows
