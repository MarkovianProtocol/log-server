#!/usr/bin/env python3
"""C2SP tlog-witness for Markovian Protocol: we COSIGN other operators' transparency logs.

Verify the log's signature against its PINNED key, verify the checkpoint is an append-only
(consistent) extension of the last one we cosigned, and if so append our cosignature/v1 line.
Reject equivocation/inconsistency: we NEVER cosign two different roots for the same size and
NEVER accept a smaller tree than one we already cosigned. All crypto is proofbundle
(spec-verified against C2SP); this file is the tlog-witness HTTP protocol + per-log state.

Wire protocol (c2sp.org/tlog-witness):
  POST .../add-checkpoint
  body: "old <N>\n" + zero-or-more base64 consistency-hash lines + "\n" + <signed checkpoint>
  200 -> our cosignature line(s) (start with U+2014, end with \n)
  400 -> old>size / malformed        403 -> signature not from a trusted key
  404 -> unknown origin              409 -> old!=stored size; body = stored size, Content-Type text/x.tlog.size
  422 -> bad consistency proof / root mismatch / non-empty proof on empty tree

Public GET surface (also proxied at https://markovianprotocol.com/witness/...):
  /about                             witness name, verifier key, policy, watched logs
  /checkpoints                       latest cosigned checkpoint per log
  /<sha256(origin) hex>/checkpoint   monitor endpoint per c2sp.org/tlog-witness
  /<sha256(origin) hex>/history      every checkpoint we cosigned for that log, JSON lines
                                     (?since=<size>&limit=<n>), each note carrying the log's
                                     signature and our cosignature
  /health                            liveness

Log-key pinning: logs.json maps origin -> C2SP vkey. The pin source for each log is recorded
in poll_logs.json and shown on the about page. Our own log (markovianprotocol.com/log) is in
the set as a DEMO only: self-witnessing has no independence value and is excluded from the
independent-witness count our log publishes.

Usage: witness_server.py --selftest   |   witness_server.py --serve
"""
import sqlite3, threading, time, base64, os, pathlib, json, sys, hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, os.path.expanduser("~/pb_test/src"))
from proofbundle.checkpoint import verify_checkpoint, cosign_checkpoint, cosign_vkey, key_id as pb_key_id  # noqa: E402
from proofbundle import merkle  # noqa: E402
import witness_marks as wm  # noqa: E402  (sits beside this file)

WITNESS_NAME = os.environ.get("WITNESS_NAME", "markovianprotocol.com/witness")
SEED_PATH = os.path.expanduser(os.environ.get("WITNESS_SEED", "~/.secrets/witness_ed25519.seed"))
DB_PATH   = os.path.expanduser(os.environ.get("WITNESS_DB", "~/markovian/witness/witness.db"))
LOGS_PATH = os.path.expanduser(os.environ.get("WITNESS_LOGS", "~/markovian/witness/logs.json"))
NET_LOGS_PATH = os.path.expanduser(os.environ.get("WITNESS_NET_LOGS", "~/markovian/witness/logs_network.json"))
POLL_PATH = os.path.expanduser(os.environ.get("WITNESS_POLL", "~/markovian/witness/poll_logs.json"))
NOTES_PATH = os.path.expanduser(os.environ.get("WITNESS_NOTES", "~/markovian/witness/log_notes.json"))
PORT      = int(os.environ.get("WITNESS_PORT", "8097"))
POLICY_PATH = os.path.expanduser(os.environ.get("WITNESS_POLICY", "~/markovian/log/tlog.policy"))
MARKS_LOG   = os.environ.get("WITNESS_MARKS_LOG", "https://log.markovianprotocol.com")
_lock = threading.Lock()

# Origins this witness will not cosign right now, and why. Populated by the
# startup gate when a published mark contradicts live state at the same size
# -- this witness disagreeing with its own signed statement, which no restore
# explains. Held origins get 503, not a cosignature.
_held = {}
_gate = {"state": "unchecked", "detail": "the published-mark check has not run yet"}


def _badge_svg(label, value, color):
    """Markovian badge: dark slate label segment with the gold atom mark, colored
    value segment, sheen, rounded corners. Width from 11px system-font metrics."""
    ICON_W = 21
    lw = ICON_W + int(6.1 * len(label)) + 10
    vw = int(6.1 * len(value)) + 18
    w = lw + vw
    tx_l = ICON_W + (lw - ICON_W) / 2.0
    tx_v = lw + vw / 2.0
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="22" role="img" aria-label="{label}: {value}">
<title>{label}: {value}</title>
<defs>
<linearGradient id="s" x2="0" y2="1"><stop offset="0" stop-color="#fff" stop-opacity=".14"/><stop offset=".92" stop-opacity="0"/></linearGradient>
<clipPath id="r"><rect width="{w}" height="22" rx="5"/></clipPath>
</defs>
<g clip-path="url(#r)">
<rect width="{lw}" height="22" fill="#24292f"/>
<rect x="{lw}" width="{vw}" height="22" fill="{color}"/>
<rect width="{w}" height="22" fill="url(#s)"/>
</g>
<g transform="translate(5.5,4.6)" stroke="#e6b845" stroke-width="1.05" fill="none">
<circle cx="6.4" cy="6.4" r="1.25" fill="#e6b845" stroke="none"/>
<ellipse cx="6.4" cy="6.4" rx="5.7" ry="2.15"/>
<ellipse cx="6.4" cy="6.4" rx="5.7" ry="2.15" transform="rotate(60 6.4 6.4)"/>
<ellipse cx="6.4" cy="6.4" rx="5.7" ry="2.15" transform="rotate(120 6.4 6.4)"/>
</g>
<g font-family="-apple-system,'Segoe UI',Helvetica,Arial,sans-serif" font-size="11" font-weight="500" text-anchor="middle" letter-spacing=".2">
<text x="{tx_l}" y="15.6" fill="#010101" fill-opacity=".25">{label}</text>
<text x="{tx_l}" y="14.8" fill="#fff">{label}</text>
<text x="{tx_v}" y="15.6" fill="#010101" fill-opacity=".25">{value}</text>
<text x="{tx_v}" y="14.8" fill="#fff">{value}</text>
</g>
</svg>'''



def load_signer(seed_path=SEED_PATH):
    seed = base64.b64decode(pathlib.Path(seed_path).read_text().strip())
    if len(seed) != 32:
        raise SystemExit(f"witness seed must decode to 32 bytes, got {len(seed)}")
    return Ed25519PrivateKey.from_private_bytes(seed)


def our_vkey(signer, name=WITNESS_NAME):
    pub = signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return cosign_vkey(name, pub)


def load_logs():
    """Trusted origin->vkey map: logs_network.json (witness-network list-followed) merged UNDER
    logs.json (manual pins win on any conflict). Both files optional. Shared by the server and
    the poller so both see the same trusted set."""
    merged = {}
    for p in (NET_LOGS_PATH, LOGS_PATH):
        try:
            merged.update(json.load(open(p)))
        except Exception:
            pass
    return merged


def load_notes():
    """origin -> short standing note shown on the roster. A cosignature means the same
    thing for every log here; these say what the log's own contents are, so a reader
    does not take a test instance for a production one. Optional file."""
    try:
        return json.load(open(NOTES_PATH))
    except Exception:
        return {}


def init_db(path=DB_PATH):
    d = os.path.dirname(path)
    if d:                      # empty for ":memory:" and bare filenames
        os.makedirs(d, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.execute("CREATE TABLE IF NOT EXISTS cosigned("
                 "origin TEXT PRIMARY KEY, size INTEGER, root BLOB, checkpoint TEXT)")
    # Two checkpoints signed by the same log for the same tree size with different
    # roots is the one thing a witness sees that nobody else can reconstruct
    # afterwards. Until 2026-09-11 we returned 422 and dropped the offered note, so
    # the pair existed only while the request did, and a controller could retry
    # until one stuck with nothing left to show two were offered.
    conn.execute("CREATE TABLE IF NOT EXISTS equivocations("
                 "id INTEGER PRIMARY KEY AUTOINCREMENT, origin TEXT, size INTEGER,"
                 " held_root BLOB, offered_root BLOB, held_checkpoint TEXT,"
                 " offered_checkpoint TEXT, seen_at INTEGER)")
    conn.execute("CREATE INDEX IF NOT EXISTS equivocations_origin"
                 " ON equivocations(origin, size)")
    # Every checkpoint this witness cosigned, not only the latest. The latest-only
    # row answers "what do you hold now"; it cannot answer "what did the log show
    # you at size N last Tuesday", which is what a reader holding a different
    # checkpoint needs to prove a split view. Each row carries the log's signature,
    # so it is evidence against the log, and our cosignature, so it is evidence of
    # what we attested (torchwood #72 is the same gap in litewitness).
    conn.execute("CREATE TABLE IF NOT EXISTS cosigned_history("
                 "id INTEGER PRIMARY KEY AUTOINCREMENT, origin TEXT, size INTEGER,"
                 " root BLOB, cosigned_note TEXT, cosigned_at INTEGER, tofu INTEGER DEFAULT 0)")
    conn.execute("CREATE INDEX IF NOT EXISTS cosigned_history_origin"
                 " ON cosigned_history(origin, size)")
    for col in ("cosigned_note TEXT", "cosigned_at INTEGER"):
        try:
            conn.execute(f"ALTER TABLE cosigned ADD COLUMN {col}")
        except sqlite3.OperationalError:
            pass                                        # column already exists
    try:
        conn.execute("ALTER TABLE cosigned_history ADD COLUMN tofu INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    conn.commit()
    return conn


REJECTS_PATH = os.path.expanduser(os.environ.get("WITNESS_REJECTS", "~/markovian/witness/rejects.log"))
REJECTS_MAX_BYTES = 50 * 1024 * 1024


def reject_record(body: bytes, status: int, resp: bytes, logs: dict, ua: str = "") -> dict:
    """What a refused add-checkpoint was, for rejects.log.

    The access log records only the status, so a storm of 403s or 404s could
    not be tied to an origin after the fact. This keeps the origin, the sizes,
    and the key IDs on the signature lines beside the key we have pinned for
    that origin, which separates a log signing with a new key from a bad
    signature under the right one. Caller IP is deliberately not kept, the
    same policy as the log server. Never raises: the refusal must go out
    whether or not this can describe it.
    """
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "status": status,
           "reason": resp[:120].decode("utf-8", "replace").strip(), "ua": (ua or "")[:120]}
    try:
        text = body.decode("utf-8", "replace")
        header, _, cp = text.partition("\n\n")
        if header.startswith("old "):
            rec["old"] = header.split("\n", 1)[0][4:24]
        note, _, sigs = cp.partition("\n\n")
        lines = note.split("\n")
        rec["origin"] = lines[0][:200]
        if len(lines) > 1:
            rec["size"] = lines[1][:24]
        seen = []
        for sl in sigs.split("\n")[:16]:
            if not sl.startswith("— "):
                continue
            parts = sl[2:].split(" ")
            if len(parts) != 2:
                continue
            try:
                raw = base64.b64decode(parts[1], validate=True)
                seen.append({"name": parts[0][:120], "keyhash": raw[:4].hex()})
            except Exception:
                seen.append({"name": parts[0][:120], "keyhash": None})
        rec["sig_keys"] = seen
        vkey = logs.get(rec["origin"])
        if vkey:
            bits = vkey.split("+")
            rec["pinned_keyhash"] = bits[1] if len(bits) >= 3 else None
    except Exception as e:
        rec["parse_error"] = type(e).__name__
    rec["body_bytes"] = len(body)
    return rec


def log_reject(rec: dict, path: str = None) -> None:
    path = path or REJECTS_PATH
    try:
        if os.path.exists(path) and os.path.getsize(path) > REJECTS_MAX_BYTES:
            os.replace(path, path + ".1")
        with open(path, "a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
    except Exception:
        pass


def _strip_our_cosig(note: str, name: str) -> str:
    """The log-signed checkpoint inside a note we cosigned. cosign_checkpoint only ever
    appends, so dropping our own signature lines leaves exactly what the log served."""
    lines = note.splitlines(keepends=True)
    return "".join(l for l in lines if not l.startswith("\u2014 " + name + " "))


def add_checkpoint(body: bytes, conn, signer, logs, name=WITNESS_NAME):
    """Pure request handler. Returns (status:int, headers:dict, body:bytes)."""
    try:
        text = body.decode("utf-8")
    except Exception:
        return 400, {}, b"bad encoding\n"
    if "\n\n" not in text:
        return 400, {}, b"missing proof/checkpoint separator\n"
    header, checkpoint = text.split("\n\n", 1)          # first blank line splits header from checkpoint
    hlines = header.split("\n")
    if not hlines[0].startswith("old "):
        return 400, {}, b"missing 'old' line\n"
    try:
        old_size = int(hlines[0][4:])
        assert old_size >= 0
    except (ValueError, AssertionError):
        return 400, {}, b"bad old size\n"
    proof_lines = [l for l in hlines[1:] if l != ""]
    if len(proof_lines) > 63:
        return 400, {}, b"too many consistency-proof lines\n"
    try:
        proof = [base64.b64decode(l, validate=True) for l in proof_lines]
    except Exception:
        return 400, {}, b"bad consistency-proof base64\n"

    origin = checkpoint.split("\n", 1)[0]
    vkey = logs.get(origin)
    if vkey is None:
        return 404, {}, b"unknown origin\n"
    held = _held.get(origin)
    if held:
        return 503, {"Retry-After": "3600"}, (
            "this witness is holding its state for this origin and will not "
            "cosign until an operator resolves it: %s\n" % held).encode()
    # C2SP tlog-checkpoint (Oct 2026, C2SP #370/#327): every base64 field MUST be
    # canonical, and no two signature lines may share a key name and key id. Checked
    # before the signature, so a malformed note is refused as malformed, not as unsigned.
    note_lines = checkpoint.split("\n")
    if len(note_lines) > 2:
        try:
            _rb = base64.b64decode(note_lines[2], validate=True)
            _canon = base64.b64encode(_rb).decode() == note_lines[2]
        except Exception:
            _canon = False
        if not _canon:
            return 422, {}, b"root is not the canonical base64 of its own bytes\n"
    seen_keys = set()
    sig_block = checkpoint.split("\n\n", 1)[1] if "\n\n" in checkpoint else ""
    for sl in sig_block.split("\n"):
        if not sl.startswith("\u2014 "):
            continue
        parts = sl[2:].split(" ", 1)
        if len(parts) != 2:
            return 400, {}, b"malformed signature line\n"
        try:
            blob = base64.b64decode(parts[1], validate=True)
            if base64.b64encode(blob).decode() != parts[1]:
                raise ValueError("non-canonical")
        except Exception:
            return 400, {}, b"signature line is not canonical base64\n"
        if len(blob) < 4:
            return 400, {}, b"signature line too short\n"
        key = (parts[0], blob[:4])
        if key in seen_keys:
            return 400, {}, b"two signature lines with the same key name and key id\n"
        seen_keys.add(key)
    try:
        res = verify_checkpoint(checkpoint, vkey)
    except Exception:
        return 400, {}, b"malformed checkpoint\n"
    if not res["ok"]:
        return 403, {}, b"no trusted signature for origin\n"
    new_size, new_root = res["tree_size"], res["root"]
    if old_size > new_size:
        return 400, {}, b"old size exceeds checkpoint size\n"
    # The root line must be the CANONICAL base64 of the root bytes. Python's decoder
    # ignores the unused trailing bits, so "...Kjh=" and "...Kjg=" decode alike: two
    # byte-different checkpoints for one tree state, each carrying the log's signature
    # and, without this, each carrying ours. Refusing here is stricter than the Go
    # implementation, which accepts either.
    root_line = checkpoint.split("\n")[2] if len(checkpoint.split("\n")) > 2 else ""
    if root_line != base64.b64encode(new_root).decode():
        return 422, {}, b"root is not the canonical base64 of its own bytes\n"
    # An empty tree has exactly one root: RFC 6962 MTH({}) = SHA-256(""). A size-0
    # checkpoint carrying anything else describes a state no log can be in, so
    # cosigning it would put our signature on a tree that cannot exist.
    if new_size == 0 and new_root != hashlib.sha256(b"").digest():
        return 422, {}, b"size-0 checkpoint must carry the empty-tree root\n"

    with _lock:
        # Before anything else: does this checkpoint contradict one we cosigned EARLIER
        # and have since moved past? The latest-row check below cannot see that, because
        # the request is refused for being stale before its root is ever compared. We
        # keep every cosigned note, so the comparison costs one indexed read, and a log
        # that forks below our current size is exactly the case a reader holding an old
        # checkpoint needs proven.
        for h_root, h_note in conn.execute(
                "SELECT root, cosigned_note FROM cosigned_history WHERE origin=? AND size=?",
                (origin, new_size)).fetchall():
            if h_root == new_root or not h_note or len(h_root) != len(new_root):
                continue                                  # see the length note below
            held_cp = _strip_our_cosig(h_note, name)
            dup = conn.execute(
                "SELECT 1 FROM equivocations WHERE origin=? AND size=? AND offered_checkpoint=?",
                (origin, new_size, checkpoint)).fetchone()
            if dup is None:
                conn.execute(
                    "INSERT INTO equivocations(origin,size,held_root,offered_root,"
                    "held_checkpoint,offered_checkpoint,seen_at) VALUES(?,?,?,?,?,?,?)",
                    (origin, new_size, h_root, new_root, held_cp, checkpoint, int(time.time())))
                conn.commit()
            break
        row = conn.execute("SELECT size, root FROM cosigned WHERE origin=?", (origin,)).fetchone()
        stored_size = row[0] if row else 0
        stored_root = row[1] if row else None
        if old_size != stored_size:
            return 409, {"Content-Type": "text/x.tlog.size"}, (f"{stored_size}\n").encode()
        tofu = stored_size == 0
        if stored_size == 0:                              # trust-on-first-use: nothing prior to prove
            if proof:
                return 422, {}, b"non-empty proof for empty/unknown tree\n"
        elif old_size == new_size:                        # same size => same root, else equivocation
            if stored_root is not None and len(stored_root) != len(new_root):
                # A root of a different length is a different hash function, or a malformed
                # checkpoint. Either way it is not a second tree at this size, and recording
                # it as equivocation would publish an accusation the bytes do not support.
                return 422, {}, b"root length differs from the root we hold for this size\n"
            if stored_root is None or stored_root != new_root:
                # Keep both signed notes before refusing. The refusal is what the
                # protocol asks for; the pair is the evidence, and it is only
                # evidence because each side carries the log's own signature.
                held_note = conn.execute(
                    "SELECT checkpoint FROM cosigned WHERE origin=?", (origin,)).fetchone()
                dup = conn.execute(
                    "SELECT 1 FROM equivocations WHERE origin=? AND size=?"
                    " AND offered_checkpoint=?", (origin, new_size, checkpoint)).fetchone()
                if dup is None:
                    conn.execute(
                        "INSERT INTO equivocations(origin,size,held_root,offered_root,"
                        "held_checkpoint,offered_checkpoint,seen_at) VALUES(?,?,?,?,?,?,?)",
                        (origin, new_size, stored_root, new_root,
                         held_note[0] if held_note else None, checkpoint, int(time.time())))
                    conn.commit()
                return 422, {}, b"root mismatch at equal size (equivocation)\n"
        else:                                             # 0 < old < new => must be a consistent extension
            if not merkle.verify_consistency(old_size, new_size, proof, stored_root, new_root):
                return 422, {}, b"invalid consistency proof\n"
        try:
            cosigned = cosign_checkpoint(checkpoint, signer, name, int(time.time()))
        except Exception as e:
            return 400, {}, (f"cannot cosign: {e}\n").encode()
        cosig_line = cosigned[len(checkpoint):]           # cosign_checkpoint only appends
        now = int(time.time())
        conn.execute("INSERT OR REPLACE INTO cosigned(origin,size,root,checkpoint,cosigned_note,cosigned_at)"
                     " VALUES(?,?,?,?,?,?)",
                     (origin, new_size, new_root, checkpoint, cosigned, now))
        conn.execute("INSERT INTO cosigned_history(origin,size,root,cosigned_note,cosigned_at,tofu)"
                     " VALUES(?,?,?,?,?,?)", (origin, new_size, new_root, cosigned, now, int(tofu)))
        conn.commit()
    return 200, {"Content-Type": "text/plain; charset=utf-8"}, cosig_line.encode()


# ----------------------------- public GET pages -----------------------------
def _poll_meta():
    try:
        return json.load(open(POLL_PATH))
    except Exception:
        return {}


def about_text(signer, logs):
    poll = _poll_meta()
    lines = [
        WITNESS_NAME,
        "",
        "This is a witness for transparency logs (https://c2sp.org/tlog-witness).",
        "Before it signs a log's latest state, it checks the log's signature against",
        "a key it already holds, and checks that the new version only adds to every",
        "version it signed before.",
        "",
        "Log keys can be Ed25519 or, since 26 October 2026, ML-DSA-44 (signed",
        "as in https://c2sp.org/tlog-cosignature). This witness cosigns in Ed25519.",
        "",
        "Verifier key:",
        "",
        "  " + our_vkey(signer),
        "",
        "What a signature from this witness means: at the time it signed, this",
        "witness saw this state, the log's signature checked out against the pinned",
        "key, and the log only grew from everything this witness signed for it",
        "before. That's all. It says nothing about whether what's in the log is true.",
        "",
        "When it refuses, and the code it answers with:",
        "  404  a log it doesn't know",
        "  403  a signature that doesn't check out against the pinned key",
        "  409  an out-of-date starting size (the reply says the size we have)",
        "  422  a version that doesn't follow from what we signed: a different",
        "       fingerprint at a size we already signed, a size-0 state whose",
        "       fingerprint isn't the empty-log one (SHA-256(\"\")), a fingerprint",
        "       not written in standard base64, or a log smaller than one we",
        "       already signed",
        "",
        "Updates are all-or-nothing, so this witness never signs two conflicting",
        "versions of the same log. If a log offers a second fingerprint for a size",
        "we already signed, we keep both signed notes and publish them at",
        "/equivocations. Refusing is what the protocol asks for, but the pair is the",
        "only evidence that outlasts the request.",
        "",
        "Endpoints:",
        "  POST https://witness.markovianprotocol.com/add-checkpoint",
        "  GET  https://witness.markovianprotocol.com/checkpoints",
        "  GET  https://witness.markovianprotocol.com/equivocations",
        "  GET  https://witness.markovianprotocol.com/<sha256(origin) lowercase hex>/history",
        "  GET  https://witness.markovianprotocol.com/<sha256(origin) lowercase hex>/checkpoint",
        "The same endpoints are reachable under https://markovianprotocol.com/witness/...",
        "",
        "Which logs it signs for: it follows three witness-network.org lists, refreshed",
        "every hour: testing/log-list.1 and both staging lists (log-list-10qps-4klogs.1 and",
        "log-list-100qps-40klogs.1) from transparency-dev/witness-network. New logs on those",
        "lists get added automatically. A log that's already set up is never removed or",
        "re-keyed because a list changed. Being set up means this witness will accept and",
        "sign states the log sends it; it doesn't mean this witness goes and fetches them.",
        "",
        "How often a fetched log gets signed: the fetcher is scheduled every 15 minutes, but",
        "each run goes through every log in turn, and a big one takes longer than 15 minutes.",
        "So the real gap is longer than the schedule, and longest for the busiest logs. Over",
        "the 30 hours to 2026-09-17, on the fastest-growing log here (Android's google1p APK",
        "log, 29 signatures), it was 15 minutes at best, 38 typically, 225 at worst. Don't",
        "take that from this page: every signature is served with its time at /history, so",
        "you can measure the gap for any log here yourself.",
        "",
        "Logs this witness signs for, with the keys it holds:",
        "",
    ]
    for origin, vk in sorted(logs.items()):
        lines.append("  " + vk)
        meta = poll.get(origin, {})
        if origin == "markovianprotocol.com/log":
            lines.append("    our own log. DEMO: self-witnessing has no independence value;")
            lines.append("    this cosignature is excluded from the independent-witness count")
            lines.append("    the log publishes.")
        elif meta:
            lines.append(f"    fetched from {meta.get('monitor') or meta.get('base')}")
            lines.append(f"    key taken from {meta.get('key_src')}")
        else:
            lines.append("    sends us its states (tlog-witness protocol)")
        lines.append("")
    lines += [
        "Rollback protection:",
        "",
        "  Once an hour this witness writes (log name, size, fingerprint) for every",
        "  log it has signed into markovianprotocol.com/log, whose states seven outside",
        "  witnesses sign and which is stamped into Bitcoin. On startup it reads the",
        "  newest of those back, proves it's in a state that meets that 4-of-7 rule,",
        "  and for each log keeps whichever mark is higher, published or stored.",
        "  Recovery only ever raises a mark, so restoring an older witness.db can't",
        "  lower one. An empty database is refused rather than trusted from scratch.",
        "  If a published fingerprint contradicts what's stored at the same size,",
        "  that log is held at 503 until an operator sorts it out.",
        "",
        "  Because the marks are hourly, recovering from them alone could reopen up to",
        "  an hour of progress. So recovery also asks each log it can fetch for its",
        "  own current state, and raises the mark to that only if the state checks out",
        "  against the pinned key and the log proves the mark is part of it. That's",
        "  safe in the same one direction: a mark is a floor, it's stored without our",
        "  signature, and a log that overstates its own size here can only make this",
        "  witness refuse that log until it serves the version it signed. Logs that",
        "  only send to us can't be asked, so they keep the one-hour gap. A log",
        "  already held for contradicting itself is never raised.",
        "",
        "  State of that check: " + _gate["state"] + " (re-checked hourly; last "
        + _gate.get("checked_at", "not yet") + ")",
        "  " + _gate["detail"],
        "",
    ]
    lines += [
        "Fixed after outside review: on 27 November 2026 Sepehr Ghanbari (Ario,",
        "github.com/SepehrGhanbari/Ario) found three defects, all fixed the same day:",
        "adopting a published mark could lower a stored size in a narrow race; the",
        "succession tool misread the seed file and could not verify a same-name",
        "rotation; the log monitor could skip a range when a watch failed. Fixes:",
        "log-server 6e62d1f, log-monitor d280f12.",
        "",
        "Who runs it: Colin Winter, Markovian Protocol (SigmaSynth LLC),",
        "hello@markovianprotocol.com. It runs on a Hetzner Cloud virtual machine in",
        "Finland (2 vCPU, 4 GB, Ubuntu 22.04), the same machine as the Markovian",
        "Protocol log, and is paid for by its operator; there is no outside funding.",
        "It has run since 19 July 2026; its state moved with it to this machine on",
        "25 July. A second server checks the log it shares the machine with every",
        "hour. While we do intend to keep it up and running for the foreseeable",
        "future, it is run on a best-effort basis. This means it might break, be",
        "unavailable, or even have its state rolled back.",
        "",
    ]
    lines += ["Contact: hello@markovianprotocol.com", ""]
    return "\n".join(lines)


def equivocations_text(conn):
    """Every case where one log signed two different roots for one tree size.

    Published because evidence nobody can read is not evidence. Each record holds
    both signed notes, so a reader verifies them against that log's own key rather
    than taking our word. What it proves: the log signed both. What it does not:
    which one its other readers were served, or why."""
    with _lock:
        rows = conn.execute(
            "SELECT origin,size,held_checkpoint,offered_checkpoint,seen_at"
            " FROM equivocations ORDER BY seen_at").fetchall()
    if not rows:
        return ("No equivocation recorded by " + WITNESS_NAME + ".\n\n"
                "This is the expected state. It says no log has offered this witness\n"
                "two different roots at one tree size; it does not say none did so to\n"
                "someone else.\n")
    out = ["Logs that signed two different roots at the same tree size, as seen by",
           WITNESS_NAME + ". Both notes are reproduced; verify each against that",
           "log's published key.", ""]
    for origin, size, held, offered, ts in rows:
        when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts)) if ts else "unknown time"
        out += ["== %s  (size %d, seen %s)" % (origin, size, when), "",
                "-- the note we had already cosigned:", (held or "(not retained)").rstrip("\n"), "",
                "-- the note offered afterwards:", offered.rstrip("\n"), ""]
    return "\n".join(out) + "\n"


def history_jsonl(conn, origin, since=0, limit=1000):
    """Cosigned checkpoints for one origin, oldest first, as JSON lines.

    Each note verifies under the log's pinned key and under our verifier key, so a
    reader checks both rather than trusting this listing. Retained from the day
    history was added; earlier cosignatures were kept only as the latest row."""
    with _lock:
        rows = conn.execute(
            "SELECT size, cosigned_at, cosigned_note, COALESCE(tofu, 0) FROM cosigned_history"
            " WHERE origin=? AND size>=? ORDER BY id LIMIT ?",
            (origin, int(since), int(limit))).fetchall()
    # tofu=1 marks a first cosignature for that origin: accepted with no earlier state to
    # prove it extends, so it attests the tree was served, not that nothing was removed before.
    return "".join(json.dumps({"origin": origin, "size": sz, "cosigned_at": ts, "note": note,
                               "trust_on_first_use": bool(t)}, sort_keys=True) + "\n"
                   for sz, ts, note, t in rows)


def checkpoints_text(conn, logs):
    notes = load_notes()
    out = ["Latest checkpoint cosigned by " + WITNESS_NAME + " for each log.",
           "Policy and verifier key: /about", ""]
    with _lock:
        rows = conn.execute("SELECT origin,size,cosigned_note,cosigned_at FROM cosigned").fetchall()
    shown = False
    for origin, size, note, ts in sorted(rows):
        if origin not in logs or not note:
            continue
        shown = True
        when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts)) if ts else "unknown time"
        tag = notes.get(origin)
        out.append(f"== {origin}  (size {size}, cosigned {when})"
                   + (f"  [{tag}]" if tag else ""))
        out.append(note.rstrip("\n"))
        out.append("")
    if not shown:
        out.append("(no cosigned checkpoints yet)")
    return "\n".join(out) + "\n"


# ----------------------------- HTTP server -----------------------------
def make_handler(conn, signer, logs):
    # The trusted-log map is re-read per request, not captured at startup. A new
    # pin (list_follower writing logs_network.json, or a manual line in logs.json)
    # is live on the next request with no restart. That matters because the
    # follower runs as an unprivileged user that cannot restart this service: the
    # old design wrote a pin the server would not load until something unrelated
    # bounced it, and the request that pin was meant to accept got a 404.
    # A read that fails or comes back empty keeps the last good map rather than
    # rejecting every origin we already accept.
    state = {"logs": dict(logs),
             "hashes": {hashlib.sha256(o.encode()).hexdigest(): o for o in logs}}

    def current_logs():
        try:
            fresh = load_logs()
        except Exception:
            return state["logs"]
        if not fresh:
            return state["logs"]
        if fresh != state["logs"]:
            state["logs"] = fresh
            state["hashes"] = {hashlib.sha256(o.encode()).hexdigest(): o for o in fresh}
        return state["logs"]

    class H(BaseHTTPRequestHandler):
        def end_headers(self):
            # Same two headers log_server.py sends (flagged by the quarterly eIDAS
            # scan). Here so every response path gets them. HSTS starts at one day,
            # matching the log; raise both together after a quiet week.
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Strict-Transport-Security", "max-age=86400")
            super().end_headers()

        def _send(self, status, body: bytes, ctype="text/plain; charset=utf-8"):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            path = self.path.split("?")[0]
            if path.startswith("/witness/"):
                path = path[len("/witness"):]
            if path.rstrip("/") != "/add-checkpoint":
                self.send_response(404); self.end_headers(); return
            n = int(self.headers.get("Content-Length", 0) or 0)
            body, logs_now = self.rfile.read(n), current_logs()
            status, headers, resp = add_checkpoint(body, conn, signer, logs_now)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
            if status != 200:
                log_reject(reject_record(body, status, resp, logs_now,
                                         self.headers.get("User-Agent", "")))

        def do_HEAD(self):
            # HEAD = GET without the body; the base handler answers 501. Headers
            # (Content-Length included) go out for real, then body writes are
            # discarded. Same approach as serve.py on Neo. The connection can't
            # be reused after that, so close it.
            class _Sink:
                # closed/close: StreamRequestHandler.finish() checks and
                # closes wfile after every request.
                closed = False
                def write(self, b): return len(b)
                def flush(self): pass
                def close(self): pass
            real_end = self.end_headers
            def _end_then_sink():
                real_end()
                self.wfile = _Sink()
            self.end_headers = _end_then_sink
            self.close_connection = True
            try:
                self.do_GET()
            finally:
                self.end_headers = real_end

        def do_GET(self):
            path = self.path.split("?")[0]
            if path.startswith("/witness/"):
                path = path[len("/witness"):]
            if path == "/health":
                return self._send(200, b"ok\n")
            if path in ("/", "", "/about"):
                return self._send(200, about_text(signer, current_logs()).encode())
            if path == "/checkpoints":
                return self._send(200, checkpoints_text(conn, current_logs()).encode())
            if path == "/equivocations":
                return self._send(200, equivocations_text(conn).encode())
            parts = path.strip("/").split("/")
            if len(parts) == 2 and parts[0] == "badge" and parts[1].endswith(".svg"):
                # Live witnessed-by badge: /badge/<sha256(origin) hex>.svg
                h = parts[1][:-4].lower()
                current_logs()
                origin = state["hashes"].get(h)
                if origin is None:
                    # Unknown origins get an honest grey badge, not a broken
                    # image: hotlinking without enrolling shows "not enrolled".
                    svg = _badge_svg("witnessed", "not enrolled", "#86868b").encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "image/svg+xml")
                    self.send_header("Cache-Control", "max-age=300")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Content-Length", str(len(svg)))
                    self.end_headers()
                    self.wfile.write(svg)
                    return
                with _lock:
                    row = conn.execute("SELECT cosigned_note, size FROM cosigned WHERE origin=?",
                                       (origin,)).fetchone()
                ok = bool(row and row[0])
                value = ("size " + format(row[1], ",")) if ok else "pending"
                color = "#1d8a4e" if ok else "#86868b"
                svg = _badge_svg("witnessed", value, color).encode()
                self.send_response(200)
                self.send_header("Content-Type", "image/svg+xml")
                self.send_header("Cache-Control", "max-age=300")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(svg)))
                self.end_headers()
                self.wfile.write(svg)
                return
            if len(parts) == 2 and parts[1] == "history" and len(parts[0]) == 64:
                current_logs()
                origin = state["hashes"].get(parts[0].lower())
                if not origin:
                    return self._send(404, b"unknown origin\n")
                q = dict(kv.split("=", 1) for kv in self.path.partition("?")[2].split("&") if "=" in kv)
                try:
                    since = max(0, int(q.get("since", "0")))
                    limit = min(10000, max(1, int(q.get("limit", "1000"))))
                except ValueError:
                    return self._send(400, b"since and limit must be integers\n")
                body = history_jsonl(conn, origin, since, limit).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/jsonl; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if len(parts) == 2 and parts[1] == "checkpoint" and len(parts[0]) == 64:
                current_logs()
                origin = state["hashes"].get(parts[0].lower())
                if origin:
                    with _lock:
                        row = conn.execute("SELECT cosigned_note FROM cosigned WHERE origin=?",
                                           (origin,)).fetchone()
                    if row and row[0]:
                        return self._send(200, row[0].encode())
                return self._send(404, b"no cosigned checkpoint for that origin\n")
            self.send_response(404); self.end_headers()

        def log_message(self, fmt, *args):
            line = "%s - %s\n" % (self.log_date_time_string(), fmt % args)
            with open(os.path.expanduser("~/markovian/witness/witness.log"), "a") as f:
                f.write(line)
    return H


# --------------------------- published-mark gate ----------------------------
def _stored_marks(conn):
    with _lock:
        rows = conn.execute("SELECT origin, size, root FROM cosigned "
                            "WHERE size > 0 AND root IS NOT NULL").fetchall()
    return {o: (s, r) for o, s, r in rows}


def _adopt_marks(conn, marks):
    """Raise stored state to ``marks`` ({origin: (size, root)}). Callers have already
    established that each value is above what we hold. The stored cosigned note
    described a smaller tree, so it is dropped rather than left to misreport the
    size we now hold."""
    now = int(time.time())
    with _lock:
        for origin, (size, root) in marks.items():
            conn.execute(
                "INSERT INTO cosigned(origin,size,root,checkpoint,cosigned_note,cosigned_at)"
                " VALUES(?,?,?,NULL,NULL,?)"
                " ON CONFLICT(origin) DO UPDATE SET size=excluded.size, root=excluded.root,"
                " checkpoint=NULL, cosigned_note=NULL, cosigned_at=excluded.cosigned_at"
                # 27 Nov 2026: only ever raise. A checkpoint accepted between reconcile and this
                # write may already hold a larger tree; an unconditional upsert would lower it.
                # Reported by Sepehr Ghanbari (Ario).
                " WHERE excluded.size > cosigned.size",
                (origin, size, root, now))
        conn.commit()


def check_marks(conn, signer, adopt=True, log_base=None, policy_path=None, recovery=False):
    """Reconcile live state against the newest marks this witness published.

    Raising a mark is safe in one direction only, which is the whole design: a
    replayed or restored log can fail to raise a mark but can never lower one,
    so freshness is not needed here and is not claimed. A published root that
    contradicts a stored root AT THE SAME SIZE is different -- that is this
    witness contradicting its own signature, so the origin is held rather than
    repaired.

    With recovery=True, any origin the published marks RAISED is then asked for its
    own current tree, which closes the gap between the last publish and the rollback:
    see witness_poller.live_mark for why taking a floor from the marked log is safe.
    Nothing else is asked. A raised origin is one that was demonstrably rolled back;
    an origin the marks confirmed was not, and a witness that polls a busy log trails
    it by a cycle, so a live floor there would sit above the last size actually
    cosigned for no gain.

    Returns a dict describing what happened; raises on fetch/verify failure so
    the caller decides whether an unreachable log should stop the service.
    """
    # Resolved here rather than bound as default arguments: a default is captured
    # at import, so an operator overriding the module global could not take effect.
    log_base = log_base or MARKS_LOG
    policy_path = policy_path or POLICY_PATH
    pub = signer.public_key()
    found = wm.fetch_published_marks(log_base, pathlib.Path(policy_path).read_text(), pub)
    if found is None:
        return {"state": "no-marks", "detail": "this log holds no marks leaf yet",
                "raised": {}, "conflicts": {}}
    raise_, conflict, ahead = wm.reconcile(_stored_marks(conn), found["marks"])

    for origin, ((psize, proot), (ssize, sroot)) in conflict.items():
        _held[origin] = ("published mark at size %d has root %s, live state has %s"
                         % (psize, base64.b64encode(proot).decode(),
                            base64.b64encode(sroot).decode()))

    if adopt and raise_:
        _adopt_marks(conn, raise_)

    live = {}
    if recovery and raise_:
        # ONLY the origins the published marks just raised, which are exactly the
        # ones that were rolled back. Asking about anything else costs state for
        # nothing: the poller normally trails a busy log by a cycle, so a floor
        # taken from live would routinely sit above the size we last cosigned,
        # drop a real cosigned note, and leave the cosigned table claiming a tree
        # this witness never signed. An origin the marks confirmed was not rolled
        # back and is left alone.
        floors = {o: v for o, v in raise_.items() if o not in conflict}
        try:
            import witness_poller as _wp    # lazy: the poller imports this module
            live = _wp.live_marks(floors)
        except Exception as e:
            print("live-mark raise unavailable:", e, flush=True)
            live = {}
        if adopt and live:
            _adopt_marks(conn, live)

    state = "held" if conflict else ("recovered" if (raise_ or live) else "confirmed")
    detail = ("leaf %d, published %s, checkpoint size %d; %d origins at or above the mark"
              % (found["leaf_index"], found["issued_at"], found["checkpoint_size"], len(ahead)))
    if raise_:
        detail += "; RAISED " + ", ".join("%s -> %d" % (o, v[0]) for o, v in sorted(raise_.items()))
    if live:
        detail += "; RAISED TO LIVE " + ", ".join("%s -> %d" % (o, v[0]) for o, v in sorted(live.items()))
    if conflict:
        detail += "; HELD " + ", ".join(sorted(conflict))
    return {"state": state, "detail": detail, "raised": raise_, "conflicts": conflict, "live": live}


def _marks_loop(conn, signer, every=3600, retry=900):
    """Re-check against the published marks for as long as this process runs.

    This started out as a retry that stopped once the first check succeeded, and
    that was wrong twice over. /about reported the state of a check taken at boot
    as though it were current, so a reader saw a mark that aged all day. And a
    rollback only had to happen while the process was up to go unseen, because
    nothing looked again until the next restart.

    An unreachable log must not take the witness down -- the ordinary monotonic
    checks are still correct against whatever state we hold -- so a failure is
    recorded as "unconfirmed" and retried sooner, never escalated to an exit.
    """
    while True:
        time.sleep(retry if _gate.get("state") == "unconfirmed" else every)
        try:
            res = check_marks(conn, signer)
        except Exception as e:
            _gate.update(state="unconfirmed", detail="published-mark check failing: %s" % e)
            continue
        if res["state"] != _gate.get("state") or res["raised"] or res["conflicts"]:
            print("marks check   :", res["state"], "--", res["detail"], flush=True)
        _gate.update(state=res["state"], detail=res["detail"],
                     checked_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


def startup_gate(conn, signer, bootstrap=False):
    """Run before the first request is served.

    An empty database is refused outright. Trust-on-first-use is correct for an
    origin this witness has genuinely never seen and catastrophic for one it has:
    a witness restarted on an empty file would cosign whatever tree it was handed
    first, for every origin at once. Starting from nothing is therefore a
    deliberate act (--bootstrap), never something a lost file can cause.
    """
    n = conn.execute("SELECT COUNT(*) FROM cosigned").fetchone()[0]
    if n == 0 and not bootstrap:
        raise SystemExit(
            "refusing to serve: witness.db holds no state.\n"
            "An empty database means trust-on-first-use for every origin, which is\n"
            "how a lost or truncated file turns into a cosignature on a forked tree.\n"
            "If this really is a first run, start once with --bootstrap.")
    try:
        res = check_marks(conn, signer, recovery=True)
    except Exception as e:
        _gate.update(state="unconfirmed", detail="published-mark check failed at startup: %s" % e)
        threading.Thread(target=_marks_loop, args=(conn, signer), daemon=True).start()
        print("marks check   : UNCONFIRMED --", e)
        return
    _gate.update(state=res["state"], detail=res["detail"],
                 checked_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    print("marks check   :", res["state"], "--", res["detail"])
    # Keep looking. The startup check is the one that gates a restored database;
    # this one keeps /about honest and catches drift while the process is up.
    threading.Thread(target=_marks_loop, args=(conn, signer), daemon=True).start()


def serve():
    signer = load_signer()
    logs = load_logs()
    conn = init_db()
    print(f"witness name : {WITNESS_NAME}")
    print(f"witness vkey : {our_vkey(signer)}")
    print(f"trusted logs : {list(logs)}")
    startup_gate(conn, signer, bootstrap="--bootstrap" in sys.argv)
    print(f"listening    : localhost:{PORT}/add-checkpoint")
    ThreadingHTTPServer(("127.0.0.1", PORT), make_handler(conn, signer, logs)).serve_forever()


# ----------------------------- self-test -----------------------------
def selftest():
    from proofbundle.checkpoint import sign_checkpoint, vkey as ckvkey, verify_cosignature
    ok = lambda c, m: print(("PASS" if c else "FAIL"), m) or (c or sys.exit(1))

    wsigner = load_signer()
    wname = "markovianprotocol.com/witness"
    wvkey = our_vkey(wsigner, wname)
    print("our witness vkey:", wvkey)

    # a fake log we will witness
    lsk = Ed25519PrivateKey.generate()
    lpub = lsk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    origin = "test.example/log"
    lvkey = ckvkey(origin, lpub)
    logs = {origin: lvkey}
    # init_db, not a hand-rolled copy: a second schema here is how the selftest
    # came to be missing the equivocations table the server had already grown.
    conn = init_db(":memory:")

    leaves = [f"leaf-{i}".encode() for i in range(50)]

    def cp(n):
        root = merkle.merkle_tree_hash(leaves[:n])
        return sign_checkpoint(origin, n, root, lsk, origin)

    def req(old, proof, checkpoint):
        h = f"old {old}\n" + "".join(base64.b64encode(p).decode() + "\n" for p in proof) + "\n"
        return (h + checkpoint).encode()

    # 1) first use: old 0, empty proof -> 200 + valid cosignature
    c10 = cp(10)
    st, hd, bd = add_checkpoint(req(0, [], c10), conn, wsigner, logs, wname)
    ok(st == 200, f"first-use 200 (got {st})")
    v = verify_cosignature(c10 + bd.decode(), wvkey)
    ok(v.get("ok"), "our cosignature verifies against our vkey")

    # 2) growth 10 -> 25 with real consistency proof -> 200
    proof = merkle.consistency_proof(leaves[:25], 10)
    c25 = cp(25)
    st, hd, bd = add_checkpoint(req(10, proof, c25), conn, wsigner, logs, wname)
    ok(st == 200, f"consistent growth 10->25 200 (got {st})")

    # 3) wrong old size -> 409 with stored size in body
    st, hd, bd = add_checkpoint(req(10, proof, c25), conn, wsigner, logs, wname)
    ok(st == 409 and bd == b"25\n" and hd.get("Content-Type") == "text/x.tlog.size",
       f"stale old -> 409 body={bd!r} ct={hd.get('Content-Type')}")

    # 4) INCONSISTENT proof 25 -> 40 (garbage proof) -> 422
    bad = [b"\x00" * 32 for _ in range(4)]
    c40 = cp(40)
    st, hd, bd = add_checkpoint(req(25, bad, c40), conn, wsigner, logs, wname)
    ok(st == 422, f"inconsistent proof -> 422 (got {st})")

    # 5) equivocation: same size 25, different root -> 422
    forked = leaves[:24] + [b"EVIL"]
    froot = merkle.merkle_tree_hash(forked)
    c25b = sign_checkpoint(origin, 25, froot, lsk, origin)
    st, hd, bd = add_checkpoint(req(25, [], c25b), conn, wsigner, logs, wname)
    ok(st == 422, f"split-view same-size different-root -> 422 (got {st})")

    # 6) unknown origin -> 404
    st, hd, bd = add_checkpoint(req(0, [], cp(5).replace(origin, "other.example/log", 1)),
                                conn, wsigner, logs, wname)
    ok(st == 404, f"unknown origin -> 404 (got {st})")

    # 7) bad signature (tamper the sig) -> 403
    tampered = c25[:-6] + "AAAAA\n"
    st, hd, bd = add_checkpoint(req(10, proof, tampered), conn, wsigner, logs, wname)
    ok(st in (400, 403), f"tampered signature -> 403/400 (got {st})")

    # 8) legitimate continued growth 25 -> 50 after the rejects -> 200 (state intact)
    proof2 = merkle.consistency_proof(leaves[:50], 25)
    c50 = cp(50)
    st, hd, bd = add_checkpoint(req(25, proof2, c50), conn, wsigner, logs, wname)
    ok(st == 200, f"resume growth 25->50 200 (got {st})")

    # 9) rollback: cosigned 50, now a signed checkpoint for size 40 with old=50 -> 400
    st, hd, bd = add_checkpoint(req(50, [], c40), conn, wsigner, logs, wname)
    ok(st == 400, f"rollback to smaller tree -> 400 (got {st})")

    # 10) a size-0 checkpoint whose root is not MTH({}) -> 422, and the empty root is fine
    zbogus = sign_checkpoint(origin, 0, hashlib.sha256(b"not-empty").digest(), lsk, origin)
    st, hd, bd = add_checkpoint(req(0, [], zbogus), conn, wsigner, logs, wname)
    ok(st == 422, f"size-0 with a non-empty root -> 422 (got {st})")

    # 11) a non-canonical base64 root, signed as such by the log: same 32 bytes, different
    #     text. Python's b64decode accepts it, so without the canonical check we would
    #     cosign a second, byte-different checkpoint for a tree state we already cosigned.
    alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    rb = base64.b64encode(merkle.merkle_tree_hash(leaves[:50])).decode()
    bad_b64 = rb[:-2] + alph[(alph.index(rb[-2]) + 1) % 64] + "="
    assert base64.b64decode(bad_b64) == merkle.merkle_tree_hash(leaves[:50])
    body = f"{origin}\n50\n{bad_b64}\n"
    kid = pb_key_id(origin, lsk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    sig = base64.b64encode(kid + lsk.sign(body.encode())).decode()
    noncanon = body + "\n" + f"\u2014 {origin} {sig}\n"
    st, hd, bd = add_checkpoint(req(50, [], noncanon), conn, wsigner, logs, wname)
    ok(st == 422 and b"canonical" in bd, f"non-canonical base64 root -> 422 (got {st} {bd!r})")

    # 11b) a signature line whose base64 is not canonical (same bytes, different text) -> 400
    good = cp(50)
    note_part, sig_part = good.split("\n\n", 1)
    sl = sig_part.strip()
    sb = sl.rsplit(" ", 1)[1]
    i = len(sb.rstrip("=")) - 1                      # last data character
    bad_sb = sb[:i] + alph[alph.index(sb[i]) ^ 1] + sb[i + 1:]
    assert bad_sb != sb and base64.b64decode(bad_sb) == base64.b64decode(sb)
    st, hd, bd = add_checkpoint(req(50, [], note_part + "\n\n" + sl.rsplit(" ", 1)[0] + " " + bad_sb + "\n"),
                                conn, wsigner, logs, wname)
    ok(st == 400 and b"canonical" in bd, f"non-canonical base64 signature line -> 400 (got {st} {bd!r})")

    # 11c) two signature lines with the same key name and key id -> 400 (C2SP #327)
    st, hd, bd = add_checkpoint(req(50, [], good + sl + "\n"), conn, wsigner, logs, wname)
    ok(st == 400 and b"same key name" in bd, f"duplicate (name, key id) signature line -> 400 (got {st} {bd!r})")

    # 12) a fork at a size we cosigned EARLIER and have moved past: the protocol answer is
    #     still 409 (stale old size), but the pair is recorded as evidence rather than lost.
    fork25 = sign_checkpoint(origin, 25, merkle.merkle_tree_hash(leaves[:24] + [b"LATE-FORK"]),
                             lsk, origin)
    before = conn.execute("SELECT COUNT(*) FROM equivocations").fetchone()[0]
    st, hd, bd = add_checkpoint(req(25, [], fork25), conn, wsigner, logs, wname)
    after = conn.execute("SELECT COUNT(*) FROM equivocations").fetchone()[0]
    ok(st == 409, f"fork below our current size -> 409 (got {st})")
    ok(after == before + 1, f"the late fork is recorded as evidence ({before} -> {after})")
    held = conn.execute("SELECT held_checkpoint FROM equivocations ORDER BY id DESC").fetchone()[0]
    ok(held is not None and wname not in held and verify_checkpoint(held, lvkey).get("ok"),
       "the stored side is the log's own signed checkpoint, not our cosigned copy")

    # 13) a root of the wrong length at a size we hold: refused, but NOT recorded as
    #     equivocation - /equivocations is an accusation, and a malformed root is not a
    #     second tree.
    before = conn.execute("SELECT COUNT(*) FROM equivocations").fetchone()[0]
    longroot = sign_checkpoint(origin, 50, merkle.merkle_tree_hash(leaves[:50]) + b"\x00",
                               lsk, origin)
    st, hd, bd = add_checkpoint(req(50, [], longroot), conn, wsigner, logs, wname)
    after = conn.execute("SELECT COUNT(*) FROM equivocations").fetchone()[0]
    ok(st == 422 and b"length" in bd, f"wrong-length root -> 422 (got {st} {bd!r})")
    ok(after == before, f"a wrong-length root is not published as equivocation ({before} -> {after})")

    # 14) the cosigned note is stored (what the monitor endpoint serves) and verifies
    row = conn.execute("SELECT cosigned_note FROM cosigned WHERE origin=?", (origin,)).fetchone()
    ok(bool(row and row[0]) and verify_cosignature(row[0], wvkey).get("ok"),
       "stored cosigned note verifies against our vkey")
    print("\nALL SELFTESTS PASSED")


if __name__ == "__main__":
    if "--check-marks" in sys.argv or "--adopt-marks" in sys.argv:
        _conn, _signer = init_db(), load_signer()
        _res = check_marks(_conn, _signer, adopt="--adopt-marks" in sys.argv, recovery=True)
        print(_res["state"], "--", _res["detail"])
        sys.exit(2 if _res["conflicts"] else 0)
    if "--serve" in sys.argv:
        serve()
    else:
        selftest()
