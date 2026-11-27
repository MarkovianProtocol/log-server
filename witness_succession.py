#!/usr/bin/env python3
"""Signed succession statement for a witness name or key change.

Cosignatures carry a key hash derived from the witness NAME, so renaming or rotating
strands every cosignature already published: it verifies under no key anyone lists.
(kt-witness#1 is that case in the wild.) A succession statement is the link: the OLD
key says which key and name replace it, the NEW key countersigns, and both are
published next to the witness's about page.

Text:  markovianprotocol.com/witness/succession/v1
       old <vkey>
       new <vkey>
       effective <unix seconds>
Signed by both keys as plain Ed25519 note signatures (key type 0x01). A cosignature
signs "cosignature/v1\\ntime N\\n<checkpoint>", so the two message spaces cannot overlap.

Usage: witness_succession.py <old-seed> <new-seed> <old-name> <new-name> [effective]
       witness_succession.py --verify <file> [expected-old-vkey]
"""
import base64, hashlib, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

def load(path):
    """Read a seed the way witness_server.load_signer writes it: base64 text decoding to 32 bytes.
    27 Nov 2026: this used to take the first 32 raw bytes of the file, i.e. 32 characters of the
    base64 text, so it signed with the wrong key. Reported by Sepehr Ghanbari (Ario). A raw 32-byte
    file is still accepted."""
    data = open(path, 'rb').read()
    if len(data) == 32:
        return Ed25519PrivateKey.from_private_bytes(data)
    seed = base64.b64decode(data.strip(), validate=True)
    if len(seed) != 32:
        raise SystemExit(f"{path}: seed must be 32 raw bytes or base64 of 32 bytes, got {len(seed)}")
    return Ed25519PrivateKey.from_private_bytes(seed)
def pub(sk): return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
def keyhash(name, alg, p): return hashlib.sha256(name.encode() + b'\n' + bytes([alg]) + p).digest()[:4]
def vkey(name, alg, p): return f"{name}+{keyhash(name, alg, p).hex()}+{base64.b64encode(bytes([alg]) + p).decode()}"

def build(old_sk, new_sk, old_name, new_name, effective=None):
    effective = int(effective or time.time())
    text = (f"markovianprotocol.com/witness/succession/v1\n"
            f"old {vkey(old_name, 4, pub(old_sk))}\n"
            f"new {vkey(new_name, 4, pub(new_sk))}\n"
            f"effective {effective}\n")
    sigs = ''
    for sk, name in ((old_sk, old_name), (new_sk, new_name)):
        sigs += f"— {name} " + base64.b64encode(keyhash(name, 1, pub(sk)) + sk.sign(text.encode())).decode() + "\n"
    return text + "\n" + sigs

def verify(note, expected_old_vkey=None):
    """expected_old_vkey is the identity you already trusted. Without it this only checks
    that the statement is internally consistent, which any key can produce for itself."""
    text, _, sigs = note.partition('\n\n'); text += '\n'
    lines = text.split('\n')
    if lines[0] != 'markovianprotocol.com/witness/succession/v1': return False, 'wrong statement type'
    fields = dict(l.split(' ', 1) for l in lines[1:] if ' ' in l)
    if expected_old_vkey is not None and fields.get('old') != expected_old_vkey:
        return False, 'the old key in this statement is not the one you trusted'
    seen = []
    for which in ('old', 'new'):
        name, _, k = fields[which].split('+', 2)
        p = base64.b64decode(k)[1:]
        want = f"— {name} "
        # 27 Nov 2026: pick the signature line by name AND key hash. Matching on name alone took the
        # first line for both keys, so a same-name key rotation could never verify. Reported by
        # Sepehr Ghanbari (Ario).
        kh = keyhash(name, 1, p); line = blob = None
        for l in sigs.splitlines():
            if not l.startswith(want): continue
            try: b = base64.b64decode(l.split(' ', 2)[2])
            except Exception: continue
            if b[:4] == kh: line, blob = l, b; break
        if line is None: return False, f'no signature from the {which} key'
        try: Ed25519PublicKey.from_public_bytes(p).verify(blob[4:], text.encode())
        except Exception: return False, f'{which}: signature does not verify'
        seen.append(name)
    return True, f"signed by {seen[0]} (old) and {seen[1]} (new), effective {fields['effective']}"

if __name__ == '__main__':
    if sys.argv[1] == '--verify':
        ok, why = verify(open(sys.argv[2]).read(), sys.argv[3] if len(sys.argv) > 3 else None); print(('OK: ' if ok else 'FAIL: ') + why); sys.exit(0 if ok else 1)
    print(build(load(sys.argv[1]), load(sys.argv[2]), sys.argv[3], sys.argv[4], *sys.argv[5:6]), end='')
