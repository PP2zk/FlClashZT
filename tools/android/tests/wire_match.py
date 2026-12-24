"""Pair redacted recovery records with an independent local capture.

In the paired sampler, after checking peer direction, add
row["tag"] = wire_tag(udp_payload) before discarding the packet. Retain
only timestamps, direction and tags. No Windows client changes required.
Run: python wire_match.py export.json observations.jsonl
"""
import hashlib
import json
import sys
from collections import defaultdict


def wire_tag(payload):
    if len(payload) < 28:
        raise ValueError("missing ZeroTier header")
    return hashlib.sha256(b"zt-wire-v1:" + payload[:8]).hexdigest()[:12]


def match(report, observations):
    hits = defaultdict(list)
    for row in observations:
        if type(row.get("incoming")) is bool and type(row.get("t")) is int and row.get("tag"):
            hits[row["incoming"], row["tag"]].append(row["t"])
    for row in report["pathEvents"]:
        wire = row.get("wire", {})
        result = wire.get("result")
        if result not in ("received", "submitted") or not wire.get("tag"):
            continue
        yield dict(trace=row["trace"], ageMs=row["ageMs"], kind=wire["kind"],
                   result=result, pcTimesMs=hits[result == "submitted", wire["tag"]])


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as source, open(sys.argv[2], encoding="utf-8") as samples:
        for item in match(json.load(source), map(json.loads, samples)):
            print(json.dumps(item))
