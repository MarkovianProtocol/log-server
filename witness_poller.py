#!/usr/bin/env python3
"""Poll-based witnessing for logs that do not push checkpoints to us.

For each log in poll_logs.json:
  1. fetch its current checkpoint (tlog-tiles: GET <monitor>/checkpoint;
     sigsum: GET <base>/get-tree-head, reconstructed into the C2SP note the
     sigsum log key actually signed),
  2. verify the log signature against the key PINNED in logs.json,
  3. build the RFC 6962 consistency proof from our last-cosigned size to the
     new size (tlog-tiles: computed from the log's public hash tiles;
     sigsum: GET <base>/get-consistency-proof/<old>/<new>),
  4. verify that proof locally against our stored root,
  5. submit old+proof+checkpoint to OUR witness (localhost, the same
     c2sp.org/tlog-witness endpoint anyone else uses), and
  6. verify the returned cosignature against our own published verifier key,
     with the same check submit_witnesses.py applies to external witnesses.

The witness server stays the single enforcement point: the poller never writes
witness state, it only submits. A log that shrank or forked gets submitted
as-is and the server's refusal (400/409/422) is logged loudly.
"""
import base64, concurrent.futures as cf, hashlib, json, os, sqlite3, sys, urllib.request, urllib.error

sys.path.insert(0, os.path.expanduser("~/pb_test/src"))
from proofbundle.checkpoint import verify_checkpoint, verify_cosignature  # noqa: E402
from proofbundle import merkle  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402

sys.path.insert(0, os.path.expanduser("~/markovian/witness"))
import witness_server as W  # noqa: E402  (shared config: paths, seed, vkey)

WITNESS_URL = f"http://127.0.0.1:{W.PORT}/add-checkpoint"
TIMEOUT = 20


def http_get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "markovianprotocol.com/witness poller"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.read()


# ------------------------- tlog-tiles consistency prover -------------------------
class TileProver:
    """Computes RFC 6962 node hashes and consistency proofs for a c2sp.org/tlog-tiles
    log from its public hash tiles. Entry i of tile (l, n) is the Merkle tree hash of
    leaves [(n*256+i)*256**l, (n*256+i+1)*256**l)."""

    def __init__(self, monitor_url, tree_size):
        self.base = monitor_url.rstrip("/")
        self.size = tree_size
        self.cache = {}

    @staticmethod
    def _enc_index(n):
        s = str(n)
        s = "0" * ((3 - len(s) % 3) % 3) + s
        groups = [s[i:i + 3] for i in range(0, len(s), 3)]
        return "/".join("x" + g for g in groups[:-1]) + ("/" if len(groups) > 1 else "") + groups[-1]

    def _tile(self, l, n):
        if (l, n) in self.cache:
            return self.cache[(l, n)]
        total = self.size >> (8 * l)              # complete entries at this tile level
        if total <= n * 256:
            raise ValueError(f"tile {l}/{n} beyond tree size {self.size}")
        w = min(256, total - n * 256)
        url = f"{self.base}/tile/{l}/{self._enc_index(n)}" + ("" if w == 256 else f".p/{w}")
        data = http_get(url)
        if len(data) != 32 * w:
            raise ValueError(f"tile {url}: got {len(data)} bytes, want {32 * w}")
        hashes = [data[i:i + 32] for i in range(0, len(data), 32)]
        self.cache[(l, n)] = hashes
        return hashes

    def node(self, v, i):
        """Hash of the complete subtree covering leaves [i*2**v, (i+1)*2**v)."""
        l, rem = v // 8, v % 8
        first = i << rem                           # first tile-level-l entry under this node
        tile = self._tile(l, first >> 8)
        off = first & 255
        row = tile[off:off + (1 << rem)]
        if len(row) != 1 << rem:
            raise ValueError(f"node({v},{i}): incomplete tile row")
        while len(row) > 1:
            row = [hashlib.sha256(b"\x01" + row[j] + row[j + 1]).digest()
                   for j in range(0, len(row), 2)]
        return row[0]

    def hash_range(self, lo, hi):
        """MTH(D[lo:hi]) per RFC 6962."""
        n = hi - lo
        if n <= 0 or hi > self.size:
            raise ValueError("bad range")
        if n & (n - 1) == 0 and lo % n == 0:
            return self.node(n.bit_length() - 1, lo // n)
        k = 1 << (n - 1).bit_length() - 1          # largest power of two < n
        if k == n:
            k >>= 1
        return hashlib.sha256(b"\x01" + self.hash_range(lo, lo + k)
                              + self.hash_range(lo + k, hi)).digest()

    def consistency_proof(self, m, n):
        """PROOF(m, D[n]) per RFC 6962 section 2.1.2."""
        if m == 0 or m == n:
            return []

        def sub(m_abs, lo, hi, b):
            if m_abs == hi:
                return [] if b else [self.hash_range(lo, hi)]
            k = 1 << (hi - lo - 1).bit_length() - 1
            if k == hi - lo:
                k >>= 1
            mid = lo + k
            if m_abs <= mid:
                return sub(m_abs, lo, mid, b) + [self.hash_range(mid, hi)]
            return sub(m_abs, mid, hi, False) + [self.hash_range(lo, mid)]

        return sub(m, 0, n, True)


# ------------------------------- fetchers -------------------------------
def fetch_tiles_checkpoint(meta):
    note = http_get(meta["monitor"].rstrip("/") + "/checkpoint").decode("utf-8")
    return note, None


def fetch_checkpoint_entries(meta):
    """Flat, non-tiled c2sp.org/tlog-checkpoint logs (same shape as our own):
    all leaves served as raw newline-delimited bytes at one URL, no tiling.
    Each line, trailing newline stripped, is exactly the leaf the log's
    Merkle tree hashes -- verified for log.traceseal.io 2026-08-17 by
    recomputing its root from these bytes and matching the published
    checkpoint (proofbundle.merkle.merkle_tree_hash)."""
    data = http_get(meta["entries"])
    return [line for line in data.split(b"\n") if line]


def fetch_pulse_entries(meta, upto):
    """Logs that publish one JSON file per entry instead of one entries blob.

    notbefore.net/log is the case this was written for: its spec forbids tiles
    outright ("Do not implement tiles, incremental storage, or a database --
    recompute from chain/ each time"), and every record is served at
    chain/pulse-NNNN.json. The leaf is canonical(J(n)) -- the complete parsed
    object, keys sorted, no spaces, non-ASCII left as-is -- which is the same
    canonicalisation its signatures already use. Index n-1 is file n, 1-based
    and dense by construction.

    Verified 2026-09-16: rebuilding all 200 published pulses this way and taking
    the RFC 6962 MTH reproduced the root notbefore.net signed at size 200,
    ddtY28ROEbWpxpRwB6pZaFvexJpE8x8Ih2KQPIECg1M=, exactly."""
    pat = meta["entries_pattern"]
    out = [None] * upto
    with cf.ThreadPoolExecutor(max_workers=int(meta.get("fetch_workers", 8))) as ex:
        futs = {ex.submit(http_get, pat.format(n=n)): n for n in range(1, upto + 1)}
        for f in cf.as_completed(futs):
            n = futs[f]
            out[n - 1] = json.dumps(json.loads(f.result()), sort_keys=True,
                                    separators=(",", ":"), ensure_ascii=False).encode()
    if any(x is None for x in out):
        raise RuntimeError("missing pulses in range 1..%d" % upto)
    return out


def full_root(kind, meta, size):
    """Recompute the log's root at `size` from everything the log publishes.

    Used at first sight. The alternative is trust-on-first-use: cosign whatever
    head the log serves and only check consistency from then on, which signs a
    tree nobody outside the operator has ever checked. Where the log publishes
    its entries or its hash tiles, that is avoidable -- recompute the root and
    refuse to cosign if it disagrees. Returns None when the log publishes
    neither, in which case the caller falls back to TOFU and says so."""
    if kind == "pulses":
        return merkle.merkle_tree_hash(fetch_pulse_entries(meta, size))
    if kind == "checkpoint":
        return merkle.merkle_tree_hash(fetch_checkpoint_entries(meta)[:size])
    if kind == "tiles":
        return TileProver(meta["monitor"], size).hash_range(0, size)
    return None


def fetch_sigsum_checkpoint(meta, origin, pinned_vkey):
    """Sigsum logs speak their own ASCII API, but the log signature IS the Ed25519
    signature over the C2SP checkpoint note for origin sigsum.org/v1/tree/<keyhash>.
    Reconstruct that note so the standard pinned-key verification applies."""
    fields = {}
    for line in http_get(meta["base"].rstrip("/") + "/get-tree-head").decode().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields.setdefault(k, v)
    size = int(fields["size"])
    root = bytes.fromhex(fields["root_hash"])
    sig = bytes.fromhex(fields["signature"])
    keyid_hex = pinned_vkey.split("+", 2)[1]
    payload = base64.b64encode(bytes.fromhex(keyid_hex) + sig).decode()
    note = f"{origin}\n{size}\n{base64.b64encode(root).decode()}\n\n— {origin} {payload}\n"
    return note, fields


def sigsum_consistency_proof(meta, old, new):
    proof = []
    body = http_get(meta["base"].rstrip("/") + f"/get-consistency-proof/{old}/{new}").decode()
    for line in body.splitlines():
        if line.startswith("node_hash="):
            proof.append(bytes.fromhex(line.split("=", 1)[1]))
    return proof


# ------------------------- cosignature verification -------------------------
def verify_like_submit_witnesses(cosig_line, note_text, wname, keyid_hex, pub32):
    """The exact check submit_witnesses.py applies before publishing a cosignature:
    keyId must match the pinned key and Ed25519 must verify over
    'cosignature/v1\\ntime <T>\\n' + first-three-lines-of-note."""
    parts = cosig_line.strip().split(" ", 2)
    if len(parts) != 3 or parts[1] != wname:
        return False, "malformed cosignature line"
    raw = base64.b64decode(parts[2])
    if len(raw) != 76:
        return False, f"payload {len(raw)} bytes, want 76"
    if raw[:4].hex() != keyid_hex:
        return False, f"keyId {raw[:4].hex()} != pinned {keyid_hex}"
    ts = int.from_bytes(raw[4:12], "big")
    body = "\n".join(note_text.split("\n")[:3]) + "\n"
    msg = b"cosignature/v1\ntime " + str(ts).encode() + b"\n" + body.encode()
    try:
        Ed25519PublicKey.from_public_bytes(pub32).verify(raw[12:], msg)
    except Exception:
        return False, "Ed25519 signature failed"
    return True, f"ok (time {ts})"


# ------------------------------- main -------------------------------
def stored_state(origin):
    db = sqlite3.connect(f"file:{W.DB_PATH}?mode=ro", uri=True)
    row = db.execute("SELECT size, root FROM cosigned WHERE origin=?", (origin,)).fetchone()
    db.close()
    return (row[0], row[1]) if row else (0, None)


def submit(old, proof, note):
    body = (f"old {old}\n" + "".join(base64.b64encode(p).decode() + "\n" for p in proof)
            + "\n" + note).encode()
    req = urllib.request.Request(WITNESS_URL, data=body, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.getcode(), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def process(origin, vkey, meta, wname, keyid_hex, pub32):
    kind = meta.get("type", "tiles")
    if kind == "sigsum":
        note, _ = fetch_sigsum_checkpoint(meta, origin, vkey)
    else:
        note, _ = fetch_tiles_checkpoint(meta)
    res = verify_checkpoint(note, vkey)
    if not res["ok"]:
        return False, "log signature did NOT verify against pinned key -- refusing to submit"
    if res["origin"] != origin:
        return False, f"origin mismatch: checkpoint says {res['origin']!r}"
    new_size, new_root = res["tree_size"], res["root"]
    old_size, old_root = stored_state(origin)

    if new_size < old_size:
        st, bd = submit(old_size, [], note)     # server must refuse; record that loudly
        return False, (f"ROLLBACK? log serves size {new_size} < cosigned {old_size}; "
                       f"witness said {st} {bd.decode(errors='replace').strip()}")
    if new_size == old_size and new_root == old_root:
        return True, f"unchanged at size {new_size}; nothing to cosign"

    first_sight = ""
    if old_size == 0 or new_size == old_size:
        proof = []                              # same-size: root equality is the server's check
        if old_size == 0:
            recomputed = full_root(kind, meta, new_size)
            if recomputed is None:
                first_sight = " (trust on first use: log publishes neither entries nor tiles)"
            elif recomputed != new_root:
                return False, (f"first sight at size {new_size}: recomputed root "
                               f"{base64.b64encode(recomputed).decode()} != signed root "
                               f"{base64.b64encode(new_root).decode()} -- refusing to cosign")
            else:
                first_sight = f" (first sight: root recomputed from the log's own {kind} and matched)"
    elif kind == "sigsum":
        proof = sigsum_consistency_proof(meta, old_size, new_size)
    elif kind == "pulses":
        proof = merkle.consistency_proof(fetch_pulse_entries(meta, new_size), old_size)
    elif kind == "checkpoint":
        proof = merkle.consistency_proof(fetch_checkpoint_entries(meta)[:new_size], old_size)
    else:
        proof = TileProver(meta["monitor"], new_size).consistency_proof(old_size, new_size)

    if old_size and new_size > old_size:
        if not merkle.verify_consistency(old_size, new_size, proof, old_root, new_root):
            return False, f"local consistency check {old_size}->{new_size} FAILED -- not submitting"

    st, bd = submit(old_size, proof, note)
    if st != 200:
        return False, f"witness refused: {st} {bd.decode(errors='replace').strip()}"
    cosig_line = bd.decode()
    okA = verify_cosignature(note + cosig_line, W.our_vkey(W.load_signer())).get("ok")
    okB, why = verify_like_submit_witnesses(cosig_line, note, wname, keyid_hex, pub32)
    if not (okA and okB):
        return False, f"cosigned {old_size}->{new_size} but VERIFICATION FAILED: pb={okA} sw={why}"
    return True, f"cosigned {old_size}->{new_size}, cosignature verified ({why}){first_sight}"


def main():
    import time
    logs = W.load_logs()
    poll = json.load(open(W.POLL_PATH))
    our = W.our_vkey(W.load_signer())
    wname, keyid_hex, kb64 = our.split("+")
    keymat = base64.b64decode(kb64)
    assert keymat[0] == 0x04 and len(keymat) == 33
    pub32 = keymat[1:]

    # Logs are polled CONCURRENTLY. Sequentially, one slow log delays every log behind
    # it in the cycle, so the interval between cosignatures of any log was really the
    # time to walk the whole list -- which is how a 15-minute schedule produced gaps up
    # to 225 minutes on the fastest-growing log (measured from our own /history,
    # 2026-09-17). Each poll is independent: it reads the log over HTTP, reads our
    # state read-only, and submits to the witness server, which stays the single
    # serialization point and updates state atomically. Elapsed time per log is printed
    # so the next cadence question is answered with numbers instead of a guess.
    workers = int(os.environ.get("POLL_WORKERS", "6"))
    t0 = time.time()

    def one(item):
        origin, meta = item
        vkey = logs.get(origin)
        if not vkey:
            return origin, None, False, "SKIP -- no pinned key in logs.json"
        start = time.time()
        try:
            ok, msg = process(origin, vkey, meta, wname, keyid_hex, pub32)
        except Exception as e:
            ok, msg = False, f"error: {e!r}"
        return origin, time.time() - start, ok, msg

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        results = {r[0]: r for r in ex.map(one, list(poll.items()))}

    failures = 0
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for origin in poll:                      # config order, so runs are comparable
        _, elapsed, ok, msg = results[origin]
        took = f"{elapsed:6.1f}s" if elapsed is not None else "      -"
        print(f"{stamp} {took} {origin}: {'OK' if ok else 'FAIL'} -- {msg}")
        failures += 0 if ok else 1
    slowest = max((r for r in results.values() if r[1] is not None),
                  key=lambda r: r[1], default=None)
    print(f"{stamp} cycle {time.time() - t0:.1f}s over {len(poll)} logs, {workers} workers"
          + (f"; slowest {slowest[0]} at {slowest[1]:.1f}s" if slowest else ""))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()


# ------------------------- recovery: the log's own current tree -------------------------
def live_mark(origin, vkey, meta, floor_size, floor_root):
    """The log's current checkpoint, as a candidate high-water mark for recovery.

    Published marks are written hourly, so a witness recovered from them returns to
    the last publish and up to an hour of advance reopens: sizes it really did cosign
    are below the mark again, and a fork it already refused would be accepted a second
    time. The log itself knows how far it got, and asking it closes that window.

    Taking a mark from the log being marked sounds backwards and is not, because a mark
    is a floor and nothing else. It makes this witness refuse more, never sign more: the
    value is written with checkpoint=NULL, so it cannot become a cosignature. A log that
    inflates its own tree here can only brick itself -- it must then serve its real,
    smaller tree against a floor it signed for, and get 409 forever. That is a log
    signing a false statement about its own size, which is exactly what a witness is
    supposed to refuse, and it is attributable to the log's own key.

    Accepted only when all of these hold, and skipped entirely otherwise:
      - the checkpoint verifies under the SAME pinned key the cosign path uses,
      - its origin line matches the origin we asked about,
      - it is strictly ABOVE the floor (equal size is the server's root-conflict
        path and must not be quietly adopted here),
      - the log serves a consistency proof floor -> live that verifies against the
        floor root we already hold.
    A floor of 0 is never raised: an origin this witness has no mark for has nothing
    to roll back to, and adopting the log's word for it would be the trust-on-first-use
    the startup gate exists to refuse.

    Returns (size, root) or None. Never raises: every failure is a reason to keep the
    published mark, and an unreachable log must not stop a recovery.
    """
    if floor_size <= 0:
        return None
    try:
        kind = meta.get("type", "tiles")
        if kind == "sigsum":
            note, _ = fetch_sigsum_checkpoint(meta, origin, vkey)
        else:
            note, _ = fetch_tiles_checkpoint(meta)
        res = verify_checkpoint(note, vkey)
        if not res["ok"] or res["origin"] != origin:
            return None
        size, root = res["tree_size"], res["root"]
        if size <= floor_size:
            return None
        if kind == "sigsum":
            proof = sigsum_consistency_proof(meta, floor_size, size)
        elif kind == "pulses":
            proof = merkle.consistency_proof(fetch_pulse_entries(meta, size), floor_size)
        elif kind == "checkpoint":
            proof = merkle.consistency_proof(fetch_checkpoint_entries(meta)[:size], floor_size)
        else:
            proof = TileProver(meta["monitor"], size).consistency_proof(floor_size, size)
        if not merkle.verify_consistency(floor_size, size, proof, floor_root, root):
            return None
        return size, root
    except Exception:
        return None


def live_marks(floors):
    """live_mark for every pollable origin in ``floors`` ({origin: (size, root)}).
    Returns {origin: (size, root)} for those that raised. Best effort throughout."""
    try:
        logs = W.load_logs()
        poll = json.load(open(W.POLL_PATH))
    except Exception:
        return {}
    out = {}
    for origin, (fsize, froot) in floors.items():
        meta, vkey = poll.get(origin), logs.get(origin)
        if not meta or not vkey:
            continue
        got = live_mark(origin, vkey, meta, fsize, froot)
        if got:
            out[origin] = got
    return out
