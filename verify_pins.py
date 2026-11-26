#!/usr/bin/env python3
"""Check every followed pin against the lists it came from, and against itself.

A pin that is wrong does not fail until a real log pushes and gets a 403, which
is the worst time to find out. Two checks, over ALL configured logs, not a sample:

  1. the stored vkey string appears verbatim in one of the lists we follow
  2. the vkey is self-consistent -- rebuilding it from its own origin and public
     key reproduces the same key id, so a truncated or transcribed key fails here
"""
import json, os, sys, urllib.request

sys.path.insert(0, os.path.expanduser("~/pb_test/src"))
from proofbundle.checkpoint import vkey as build_vkey, _parse_vkey

BASE = "https://raw.githubusercontent.com/transparency-dev/witness-network/main/lists"
LISTS = ["testing/log-list.1", "staging/log-list-10qps-4klogs.1",
         "staging/log-list-100qps-40klogs.1"]
W = os.path.expanduser("~/markovian/witness")


def fetch(u):
    r = urllib.request.Request(u, headers={"User-Agent": "markovianprotocol.com/witness pin-check"})
    return urllib.request.urlopen(r, timeout=30).read().decode()


listed = set()
for path in LISTS:
    for line in fetch(f"{BASE}/{path}").splitlines():
        line = line.strip()
        if line.startswith("vkey "):
            listed.add(line[5:].strip())

net = json.load(open(os.path.join(W, "logs_network.json")))
manual = json.load(open(os.path.join(W, "logs.json")))
print(f"lists carry {len(listed)} vkeys; {len(net)} followed, {len(manual)} manual\n")

bad = []
for label, pins in (("followed", net), ("manual", manual)):
    for origin, vk in sorted(pins.items()):
        problems = []
        if label == "followed" and vk not in listed:
            problems.append("NOT VERBATIM IN ANY LIST WE FOLLOW")
        try:
            name, keyid, pub = _parse_vkey(vk)
            if name != origin:
                problems.append(f"vkey name {name!r} != map key {origin!r}")
            if build_vkey(name, pub) != vk:
                problems.append("key id does not match origin+pubkey")
        except Exception as e:
            problems.append(f"unparseable: {e!r}")
        if problems:
            bad.append((label, origin, problems))

for label, origin, problems in bad:
    print(f"FAIL [{label}] {origin}")
    for p in problems:
        print("       " + p)

checked = len(net) + len(manual)
print(f"\nchecked {checked} pins, {len(bad)} bad")
# A manual pin is allowed to be off-list; that is what manual means.
offlist_only = [b for b in bad if b[0] == "followed"]
sys.exit(1 if bad else 0)
