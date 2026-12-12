"""Intake for a setuid and setgid binary scan.

Five colon separated fields per line: host, path, mode, owner and sequence stamp.
A host is ``h-`` and two to six lower case letters or digits after a leading
letter, a path is an absolute path of one to four lower case segments, a mode is
four octal digits, an owner is one of the documented four, and the stamp is a
decimal from one to nine thousand nine hundred and ninety nine.

A line is taken whole or refused under the first rule it broke; a refused line
never reaches the table.  Each line costs one unit, each admitted finding two
more.
"""

from __future__ import annotations

import re

from . import OWNERS, Tally

_HOST = re.compile(r"^h-[a-z][a-z0-9]{1,5}$")
_PATH = re.compile(r"^/([a-z0-9._-]+)(/[a-z0-9._-]+){0,3}$")
_MODE = re.compile(r"^[0-7]{4}$")
_STAMP = re.compile(r"^[0-9]{1,4}$")

_RISKY = ("/tmp/", "/home/", "/var/tmp/", "/opt/")


def _score(mode, owner, path):
    score = 0
    if mode[0] in "46":
        score += 5
    elif mode[0] == "2":
        score += 3
    if owner != "root":
        score += 4
    if path.startswith(_RISKY):
        score += 3
    if mode[0] == "6":
        score += 3
    return score


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    tally = Tally() if tally is None else tally
    pending = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        parts = line.strip().split(":")
        if len(parts) != 5:
            refuse("bad_fields")
            continue
        host, path, mode, owner, stamp_text = parts
        if not _HOST.match(host):
            refuse("bad_host")
            continue
        if not _PATH.match(path):
            refuse("bad_path")
            continue
        if not _MODE.match(mode):
            refuse("bad_mode")
            continue
        if owner not in OWNERS:
            refuse("bad_owner")
            continue
        if not _STAMP.match(stamp_text):
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        if stamp < 1 or stamp > 9999:
            refuse("bad_stamp")
            continue
        tally.charge(2)
        pending.append(
            {
                "id": len(pending),
                "host": host,
                "path": path,
                "mode": mode,
                "owner": owner,
                "seq": stamp,
                "risk": _score(mode, owner, path),
            }
        )
    return pending, refused
