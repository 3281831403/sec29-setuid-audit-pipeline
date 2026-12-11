"""Findings from a setuid and setgid binary scan.

Stages exchange plain dicts; these shapes are the frozen contract:

    Record = {"id": int, "host": str, "path": str, "mode": str, "owner": str,
              "seq": int, "risk": int}
    Row    = {"path": str, "findings": int, "risk": int}
    Spec   = {"host": str, "min_risk": int, "take": int}

One line is one finding: the host, the binary path, the four digit octal mode,
the owner and the sequence stamp the scan put on it.  A mode is four octal digits
so that the setuid and setgid bits stay visible.

A finding is scored once, when it is admitted: a setuid bit weighs five, a setgid
only bit three, a non-root owner four, a path under a writable tree three, and a
mode that carries both bits three more.  A row is one path of one host: how many
findings it collected and what they add up to.

Every stage charges abstract work units for what it touches; a caller may hand
in a :class:`Tally`, otherwise the stage keeps a throw-away counter.
"""

from __future__ import annotations

__all__ = ["Tally", "OWNERS", "MODES", "MAX_RISK", "__version__"]

__version__ = "1"

OWNERS = ("dev", "ops", "root", "svc")
MODES = ("0755", "2755", "4755", "6755", "4700", "2775")
MAX_RISK = 60


class Tally:
    """Counts abstract work units charged by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def charge(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
