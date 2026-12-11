"""Public checks for the binary scan report.

The scan is generated deterministically, so a failure is reproducible.  These
checks pin what a batch says about itself, what a row looks like, how the floor
trims a row list, and that a broken line never reaches the table.
"""

from __future__ import annotations

import json
import random
import re

from suidscan import MODES, OWNERS, pipeline

CORPUS = 260
BAD = 13

SUBJECTS = ("h-a1", "h-b2", "h-c3", "h-d4", "h-e5")
PATHS = (
    "/usr/bin/passwd",
    "/usr/bin/sudo",
    "/bin/mount",
    "/usr/sbin/pppd",
    "/opt/agent/run",
    "/home/dev/tool",
    "/tmp/helper",
    "/var/tmp/sync",
    "/srv/bin/start",
    "/usr/lib/helper",
)
FLOORS = (0, 15, 30, 45)

ROW_FIELDS = ("path", "findings", "risk")

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "binaries",
    "requests",
    "served",
    "memo_hits",
    "memo_misses",
    "top_hosts",
    "version",
}

HOST_RE = re.compile(r"^h-[a-z][a-z0-9]{1,5}$")
PATH_RE = re.compile(r"^/([a-z0-9._-]+)(/[a-z0-9._-]+){0,3}$")
MODE_RE = re.compile(r"^[0-7]{4}$")
STAMP_RE = re.compile(r"^[0-9]{1,4}$")


def _score(mode, owner, path):
    score = 0
    if mode[0] in "46":
        score += 5
    elif mode[0] == "2":
        score += 3
    if owner != "root":
        score += 4
    if path.startswith(("/tmp/", "/home/", "/var/tmp/", "/opt/")):
        score += 3
    if mode[0] == "6":
        score += 3
    return score


def make_lines(seed, n):
    rng = random.Random(seed)
    out = []
    for seat in range(n):
        host = SUBJECTS[seat] if seat < len(SUBJECTS) else rng.choice(SUBJECTS)
        out.append(
            "%s:%s:%s:%s:%d"
            % (
                host,
                PATHS[rng.randrange(len(PATHS))],
                rng.choice(MODES),
                rng.choice(OWNERS),
                seat + 1,
            )
        )
    return out


def bad_lines():
    return [
        "h-a1:/usr/bin/passwd:4755:root",
        "",
        "h-a1:/usr/bin/passwd:4755:root:1:x",
        "H-A1:/usr/bin/passwd:4755:root:1",
        "h-:/usr/bin/passwd:4755:root:1",
        "h-a1:usr/bin/passwd:4755:root:1",
        "h-a1:/Usr/Bin:4755:root:1",
        "h-a1:/usr/bin/passwd:8755:root:1",
        "h-a1:/usr/bin/passwd:47:root:1",
        "h-a1:/usr/bin/passwd:4755:daemon:1",
        "h-a1:/usr/bin/passwd:4755:root:0",
        "h-a1:/usr/bin/passwd:4755:root:10000",
        "h-a1:/usr/bin/passwd:4755:root:1.0",
    ]


def parse_reference(lines):
    pending = []
    for line in lines:
        parts = line.strip().split(":")
        if len(parts) != 5:
            continue
        host, path, mode, owner, stamp_text = parts
        if not HOST_RE.match(host) or not PATH_RE.match(path):
            continue
        if not MODE_RE.match(mode) or owner not in OWNERS:
            continue
        if not STAMP_RE.match(stamp_text):
            continue
        stamp = int(stamp_text)
        if not 1 <= stamp <= 9999:
            continue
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
    return pending


def rank(row):
    return (-row["risk"], -row["findings"], row["path"])


def reference_rows(records, spec):
    slots = {}
    for record in records:
        if record["host"] != spec["host"]:
            continue
        slot = slots.setdefault(record["path"], {"findings": 0, "risk": 0})
        slot["findings"] += 1
        slot["risk"] += record["risk"]
    rows = [
        {"path": path, "findings": slot["findings"], "risk": slot["risk"]}
        for path, slot in slots.items()
        if slot["risk"] >= spec["min_risk"]
    ]
    rows.sort(key=rank)
    return rows[: spec["take"]]


def spec_at(host, floor, take):
    return {"host": host, "min_risk": floor, "take": take}


def test_batch_counts_taken_and_refused_lines():
    lines = make_lines(11, 48) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 48
    assert report["rejected"] == BAD
    assert report["records"] == 48
    assert sum(report["reject_reasons"].values()) == BAD


def test_row_shape_and_ranking():
    lines = make_lines(12, CORPUS)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(SUBJECTS[0], 15, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    rows = answer["rows"]
    assert isinstance(rows, list)
    assert rows
    assert len(rows) <= 5
    for row in rows:
        assert set(row) == set(ROW_FIELDS)
        assert isinstance(row["findings"], int) and not isinstance(row["findings"], bool)
        assert isinstance(row["risk"], int)
        assert row["findings"] >= 1
        assert row["risk"] >= 15
    assert [tuple(row[k] for k in ROW_FIELDS) for row in rows] == [
        tuple(row[k] for k in ROW_FIELDS) for row in reference_rows(reference, spec)
    ]
    order = [rank(row) for row in rows]
    assert order == sorted(order)


def test_floor_narrows_the_row_list():
    lines = make_lines(13, 220)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    for floor in FLOORS:
        spec = spec_at(SUBJECTS[1], floor, 3)
        got = pipeline.ask(state, spec)["rows"]
        assert got == reference_rows(reference, spec), floor
        assert all(row["risk"] >= floor for row in got), floor


def test_refused_lines_stay_out_of_the_table():
    good = make_lines(14, 32)
    lines = good[:16] + bad_lines() + good[16:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 32
    assert report["rejected"] == BAD
    assert report["records"] == 32
    assert len(state["index"]["records"]) == 32


def test_summary_columns():
    lines = make_lines(15, 64)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 64
    assert isinstance(report["top_hosts"], list)
    assert len(report["top_hosts"]) <= 3
    assert json.loads(pipeline.text(state)) == report
