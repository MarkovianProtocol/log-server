#!/usr/bin/env python3
"""Published high-water marks for the Markovian witness.

The only thing this witness promises is that it never signs a tree which is not
an append-only extension of the last tree it signed for that origin. The whole
promise lives in one SQLite row per origin, in witness.db, on one host. Restore
that file from an older copy and every row moves backwards at once; the checks
in witness_server.py keep enforcing, they just enforce a stale mark. Nothing in
the protocol notices, because from outside a rolled-back witness looks exactly
like a witness that has not seen much traffic.

So the marks are published. Once an hour the witness writes a leaf into
markovianprotocol.com/log holding (origin, size, root) for every origin it has
cosigned, signed with the witness key. That log's checkpoints are cosigned by
seven independent witnesses under tlog.policy and anchored in Bitcoin, and its
leaf bytes are exported off-host hourly, so the marks outlive this host and this
host cannot quietly lower one: doing so means serving a forked log to the
witnesses that cosign it.

Recovery is monotonic, and that is the property that carries the weight. On
startup the witness reads the newest published marks and takes the HIGHER of
published and stored, per origin. An old log replayed at an old size can only
fail to raise a mark. It can never lower one. Freshness is therefore not needed
and is not claimed.

What this does NOT do: it does not stop an operator with root from writing
whatever they like into witness.db. Nothing running on the same host can. It
converts a silent rollback into one that has to be carried out deliberately and
leaves published evidence that contradicts it.
"""
import base64
import json
import urllib.request
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

from proofbundle.checkpoint import verify_witnessed_checkpoint
from proofbundle import merkle

LEAF_TYPE = "https://markovianprotocol.com/claim/witness-marks/v1"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")


# ------------------------------- leaf format --------------------------------
def marks_body(witness_name, marks, issued_at=None):
    """marks: iterable of (origin, size, root_bytes). Sorted so the same state
    always canonicalizes to the same bytes and an unchanged hour publishes
    nothing."""
    return {
        "claim_type": LEAF_TYPE,
        "witness": witness_name,
        "issued_at": issued_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "marks": [{"origin": o, "size": int(s), "root": base64.b64encode(r).decode()}
                  for o, s, r in sorted(marks)],
    }


def canonical(body) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def state_key(body) -> str:
    """What the body says about state, ignoring when it said it. Two hours with
    identical state produce identical keys, so publish_marks appends nothing."""
    return json.dumps(body["marks"], sort_keys=True, separators=(",", ":"))


def sign_marks(body, signer) -> bytes:
    """Leaf bytes: the body plus a raw Ed25519 signature over its canonical
    encoding, under the witness's own signing key. Self-signed on purpose --
    these are our own prior statements read back to us, and the recovery rule
    only ever raises a mark, so a forged leaf buys an attacker a larger tree
    size we would then refuse to cosign anything below."""
    return canonical({"body": body,
                      "sig": base64.b64encode(signer.sign(canonical(body))).decode()})


def verify_marks_leaf(leaf: bytes, pubkey: Ed25519PublicKey):
    """Return the body dict if this leaf is a marks leaf signed by ``pubkey``,
    else None. Anything malformed is not a marks leaf."""
    try:
        outer = json.loads(leaf)
        body, sig = outer["body"], base64.b64decode(outer["sig"], validate=True)
        if body.get("claim_type") != LEAF_TYPE:
            return None
        pubkey.verify(sig, canonical(body))
    except (ValueError, KeyError, TypeError, InvalidSignature):
        return None
    return body


# ------------------------------ policy parsing ------------------------------
def parse_policy(text):
    """Minimal c2sp.org/tlog-policy reader: returns (log_vkey, witness_vkeys,
    threshold) for the single quorum group this log declares."""
    log_vkey, names, groups, quorum = None, {}, {}, None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if parts[0] == "log" and len(parts) == 2:
            log_vkey = parts[1]
        elif parts[0] == "witness" and len(parts) == 3:
            names[parts[1]] = parts[2]
        elif parts[0] == "group" and len(parts) >= 3:
            groups[parts[1]] = (int(parts[2]), parts[3:])
        elif parts[0] == "quorum" and len(parts) == 2:
            quorum = parts[1]
    if log_vkey is None or quorum is None or quorum not in groups:
        raise ValueError("policy is missing a log key or a usable quorum group")
    threshold, members = groups[quorum]
    return log_vkey, [names[m] for m in members], threshold


# ---------------------------- reading the marks -----------------------------
def _get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    return urllib.request.urlopen(req, timeout=timeout).read()


def fetch_published_marks(log_base, policy_text, pubkey, max_scan=4096, get=_get):
    """Newest published marks, or None if the log holds none yet.

    The checkpoint must carry the log's own signature AND the policy quorum of
    independent witness cosignatures before any leaf under it is read, so the
    tree these marks are proved against is one the log cannot have forked
    without those witnesses. The marks leaf is then proved into that exact tree
    by an RFC 9162 inclusion proof, and its signature checked against our key.

    Returns {"marks": {origin: (size, root_bytes)}, "leaf_index": i,
             "issued_at": str, "checkpoint_size": n}.
    """
    log_vkey, witness_vkeys, threshold = parse_policy(policy_text)
    note = get(f"{log_base}/checkpoint").decode()
    res = verify_witnessed_checkpoint(note, log_vkey, witness_vkeys, threshold=threshold)
    if not res["ok"]:
        raise ValueError("log checkpoint failed policy: log_ok=%s witnesses_ok=%s"
                         % (res["log_ok"], res["witnesses_ok"]))
    size, root = res["tree_size"], res["root"]

    # Scan backwards: the newest marks leaf is the one that counts, and at one
    # publish an hour it is a few tens of leaves from the tip, not thousands.
    found = None
    end = size
    while end > 0 and size - end < max_scan and found is None:
        start = max(0, end - 256)
        batch = json.loads(get(f"{log_base}/leaves?start={start}&end={end}"))
        leaves = [base64.b64decode(b) for b in batch["leaves"]]
        for off in range(len(leaves) - 1, -1, -1):
            body = verify_marks_leaf(leaves[off], pubkey)
            if body is not None:
                found = (start + off, leaves[off], body)
                break
        end = start
    if found is None:
        return None
    idx, leaf, body = found

    proof_text = get(f"{log_base}/inclusion?leaf={idx}&size={size}").decode()
    proof = [base64.b64decode(l) for l in proof_text.split("\n") if l.strip()]
    if not merkle.verify_inclusion(leaf, idx, size, proof, root):
        raise ValueError("marks leaf %d is not included in the checkpoint at size %d"
                         % (idx, size))

    marks = {m["origin"]: (int(m["size"]), base64.b64decode(m["root"]))
             for m in body["marks"]}
    return {"marks": marks, "leaf_index": idx, "issued_at": body["issued_at"],
            "checkpoint_size": size}


# ----------------------------- the recovery rule ----------------------------
def reconcile(stored, published):
    """Compare live rows against published marks. ``stored`` and ``published``
    are {origin: (size, root_bytes)}.

    Returns (raise_, conflict, ahead):
      raise_    origin -> (size, root) published above what we hold. Adopting is
                safe in one direction only: it can raise a mark, never lower it.
      conflict  origin -> (published, stored) at the SAME size with DIFFERENT
                roots. That is this witness contradicting itself, which no
                restore explains, so the origin is refused rather than repaired.
      ahead     origins where the live row is already at or above the mark --
                the ordinary case between publishes.
    """
    raise_, conflict, ahead = {}, {}, []
    for origin, (psize, proot) in published.items():
        if origin not in stored:
            raise_[origin] = (psize, proot)
            continue
        ssize, sroot = stored[origin]
        if psize == ssize and proot != sroot:
            conflict[origin] = ((psize, proot), (ssize, sroot))
        elif psize > ssize:
            raise_[origin] = (psize, proot)
        else:
            ahead.append(origin)
    return raise_, conflict, ahead
