#!/usr/bin/env python3
"""_adopt_marks only ever raises a stored size (27 Nov 2026 fix; race reported by Sepehr Ghanbari, Ario).
A checkpoint accepted between reconcile and adoption may hold a larger tree than the mark; adopting the
mark must not lower it."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import witness_server as W
conn = W.init_db(":memory:")
conn.execute("INSERT INTO cosigned(origin,size,root,checkpoint,cosigned_note,cosigned_at) VALUES(?,?,?,?,?,?)",
             ("o", 10, b"r10", "cp", "note", 1)); conn.commit()
W._adopt_marks(conn, {"o": (5, b"r5")})       # stale mark arriving after a newer checkpoint
row = conn.execute("SELECT size, root, cosigned_note FROM cosigned WHERE origin=\"o\"").fetchone()
assert row == (10, b"r10", "note"), row; print("PASS a smaller mark does not lower the stored size")
W._adopt_marks(conn, {"o": (10, b"r10")})
assert conn.execute("SELECT cosigned_note FROM cosigned WHERE origin=\"o\"").fetchone()[0] == "note"; print("PASS an equal mark changes nothing")
W._adopt_marks(conn, {"o": (12, b"r12")})
assert conn.execute("SELECT size, root FROM cosigned WHERE origin=\"o\"").fetchone() == (12, b"r12"); print("PASS a larger mark raises it")
W._adopt_marks(conn, {"new": (3, b"r3")})
assert conn.execute("SELECT size FROM cosigned WHERE origin=\"new\"").fetchone()[0] == 3; print("PASS a new origin is inserted")
print("ALL ADOPT TESTS PASSED")
