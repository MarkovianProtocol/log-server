#!/usr/bin/env python3
"""Publish the witness's per-origin high-water marks into markovianprotocol.com/log.

Hourly, via cron. Reads witness.db, signs one leaf holding (origin, size, root)
for every origin cosigned so far, and appends it. The reason this exists is in
witness_marks.py: a witness's entire promise lives in a SQLite row, and a row
restored from an older copy moves that promise backwards silently.

An hour in which no origin advanced appends nothing -- the leaf is compared by
state, not by timestamp, so an idle witness does not pad the log.

    publish_marks.py [--dry-run] [--force]
"""
import json
import os
import sqlite3
import sys
import urllib.request

sys.path.insert(0, os.path.expanduser("~/pb_test/src"))
sys.path.insert(0, os.path.expanduser("~/markovian/witness"))

import witness_marks as wm                                          # noqa: E402
from witness_server import DB_PATH, WITNESS_NAME, load_signer       # noqa: E402

LOG_LOCAL = os.environ.get("LOG_LOCAL", "http://127.0.0.1:8098")
TOKEN_PATH = os.path.expanduser("~/.secrets/log_admin_token")
LAST_PATH = os.path.expanduser("~/markovian/witness/marks_last.json")


def read_state(db_path=DB_PATH):
    conn = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True)
    try:
        # cosigned_at IS NULL is test residue that never had a cosignature
        # written; it is not a mark and must not be published as one.
        return [(o, s, r) for o, s, r in conn.execute(
            "SELECT origin, size, root FROM cosigned "
            "WHERE cosigned_at IS NOT NULL AND size > 0 AND root IS NOT NULL")]
    finally:
        conn.close()


def append_leaf(leaf: bytes):
    token = open(TOKEN_PATH).read().strip()
    req = urllib.request.Request(f"{LOG_LOCAL}/add-leaf", data=leaf, method="POST",
                                 headers={"Authorization": f"Bearer {token}",
                                          "Content-Type": "application/json"})
    return int(urllib.request.urlopen(req, timeout=30).read().decode().strip())


def main():
    marks = read_state()
    if not marks:
        print("no marks to publish (empty witness state)")
        return 0
    body = wm.marks_body(WITNESS_NAME, marks)
    key = wm.state_key(body)

    if "--force" not in sys.argv and os.path.exists(LAST_PATH):
        try:
            if json.load(open(LAST_PATH)).get("state_key") == key:
                print(f"unchanged since last publish ({len(marks)} origins); nothing appended")
                return 0
        except (ValueError, OSError):
            pass                                    # unreadable marker: publish

    leaf = wm.sign_marks(body, load_signer())
    if "--dry-run" in sys.argv:
        print(f"DRY-RUN would append {len(leaf)} bytes for {len(marks)} origins")
        print(leaf.decode()[:400])
        return 0

    size = append_leaf(leaf)
    with open(LAST_PATH, "w") as f:
        json.dump({"state_key": key, "issued_at": body["issued_at"],
                   "tree_size_after": size, "origins": len(marks)}, f, indent=2)
    print(f"published {len(marks)} marks at leaf {size - 1} (tree size {size})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
