"""Binary table over admitted findings.

A question starts at one host, so the table keeps that host's paths and, under
each path, the finding ids in arrival order.  The packed form keeps one flat list
per finding: id, host slot, path, mode as a number, owner slot, stamp and score.
Path lists are rebuilt from that list, so nothing is written twice.
"""

from __future__ import annotations

import json

from . import OWNERS, Tally

_MAGIC = "SU1"


def build(records, tally=None):
    """Group admitted findings by host, then by path."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        groups.setdefault(record["host"], {}).setdefault(record["path"], []).append(
            record["id"]
        )
        tally.charge(1)
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index, tally=None):
    """Write the table out as bytes."""
    tally = Tally() if tally is None else tally
    names = index["keys"]
    place = {name: position for position, name in enumerate(names)}
    owners = {name: position for position, name in enumerate(OWNERS)}
    rows = []
    for record in index["records"]:
        tally.charge(1)
        rows.append(
            [
                record["id"],
                place[record["host"]],
                record["path"],
                int(record["mode"]),
                owners[record["owner"]],
                record["seq"],
                record["risk"],
            ]
        )
    packed = rows
    payload = {
        "m": _MAGIC,
        "q": names,
        "o": list(OWNERS),
        "r": packed,
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    names = list(payload["q"])
    owners = list(payload["o"])
    records = []
    groups = {}
    for packed in payload["r"]:
        rid, host_slot, path, mode, owner_slot, stamp, risk = packed
        host = names[host_slot]
        records.append(
            {
                "id": int(rid),
                "host": host,
                "path": path,
                "mode": "%04d" % int(mode),
                "owner": owners[owner_slot],
                "seq": int(stamp),
                "risk": int(risk),
            }
        )
        groups.setdefault(host, {}).setdefault(path, []).append(int(rid))
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
