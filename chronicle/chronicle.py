"""
chronicle.py — Tamper-evident, append-only, SHA-256 hash-chained ledger.

This is a real implementation of the "Immutable Memory" invariant: every entry
is cryptographically linked to the one before it. Altering, reordering, deleting,
or inserting any entry breaks the chain, and verify() detects it.

Contrast with a "visual-effect" hash: this uses SHA-256 over a canonical
serialization and ships a verifier. Tamper-evidence is the whole point, so it
is tested adversarially in test_chronicle.py.

Note on threat model: a hash chain is tamper-EVIDENT, not tamper-PROOF. An
attacker who can rewrite the entire file can recompute every hash forward from
the tampered entry. Defenses against that (external anchoring of the head hash,
append-only/WORM storage, signatures) are noted in the report — this module
gives you the detection primitive they all build on.

Format notes (chronicle-v2):
- Timestamps are integer nanoseconds since the Unix epoch (time.time_ns()).
  A float inside the hashed JSON makes the hash depend on how a language prints
  floats, so another implementation could fail to recompute it. Floats are
  refused for the timestamp; keep payloads free of floats for the same reason.
- The Merkle root follows RFC 6962 / RFC 9162 section 2.1: leaves are
  SHA-256(0x00 || entry_hash), interior nodes SHA-256(0x01 || left || right),
  and the tree splits at the largest power of two below n instead of
  duplicating the last leaf. Inclusion proofs follow the same RFC.

File access (POSIX): writers, and the repair of a torn last line, hold an
exclusive flock on the ledger file. Several processes may append to one ledger.
Opening a ledger takes a shared lock, so it never shows an entry still being written.
A writer still running an older chronicle.py takes no lock and must not share it.
Where fcntl is missing there is no lock, so keep to one process.
"""
from __future__ import annotations
import hashlib, json, math, os, time
from contextlib import contextmanager
from dataclasses import dataclass, asdict
from typing import Any
try:
    import fcntl
except ImportError:  # not POSIX
    fcntl = None

GENESIS_PREV = "0" * 64  # prev_hash of the first block
MERKLE_SCHEME = "rfc6962-sha256"
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


class LedgerCorrupt(ValueError):
    """The stored file is not something append() could have written."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)

def _canonical(obj: Any) -> bytes:
    # Deterministic serialization: sorted keys, no whitespace ambiguity.
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

def compute_hash(index: int, timestamp: int, payload: dict, prev_hash: str) -> str:
    h = hashlib.sha256()
    h.update(_canonical({"index": index, "timestamp": timestamp,
                         "payload": payload, "prev_hash": prev_hash}))
    return h.hexdigest()

def _require_string_keys(value: Any) -> None:
    # json.dumps turns the keys 2 and 10 into "2" and "10" but sorts them as numbers,
    # so the hash would change once the entry is read back.
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"payload keys must be strings, got {k!r}")
            _require_string_keys(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _require_string_keys(v)

def _unique_pairs(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate key")
    return d

def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"{text} is not a finite number")
    return value

def _loads(text: str) -> Any:
    # Python keeps the last of two equal keys, other parsers the first. Refuse both,
    # or the hash would not cover what another reader sees. NaN and Infinity are not
    # JSON, and 1e999 turns into Infinity once read.
    return json.loads(text, object_pairs_hook=_unique_pairs,
                      parse_float=_finite, parse_constant=_finite)

def _parse_line(line: bytes, where: str) -> "Entry":
    try:
        e = Entry(**_loads(line.decode("utf-8")))
        if not isinstance(e.payload, dict):
            raise ValueError("payload is not an object")
        return e
    except (TypeError, ValueError, RecursionError) as e:
        raise LedgerCorrupt(f"{where}: {e}") from e

def _fsync_dir(path: str) -> None:
    # A new file's name is durable only once its directory is synced.
    if fcntl is None:
        return
    fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def _write_all(fd: int, data: bytes) -> None:
    while data:
        data = data[os.write(fd, data):]

@dataclass
class Entry:
    index: int
    timestamp: int  # nanoseconds since the Unix epoch
    payload: dict
    prev_hash: str
    hash: str
    def to_dict(self): return asdict(self)

class Chronicle:
    def __init__(self, path: str | None = None):
        self.path = path
        self.entries: list[Entry] = []
        self._offset = 0        # bytes of the file already reflected in self.entries
        self._broken = ""       # set when a failed append could not be undone
        self._invalid = ""      # why the stored entries fail verify(), if they do
        if path and os.path.exists(path):
            self._load()

    @contextmanager
    def _locked(self):
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o666)
        try:
            if fcntl:
                fcntl.flock(fd, fcntl.LOCK_EX)   # released when fd is closed
            if os.fstat(fd).st_size == 0:        # no entry yet, whoever created the file
                _fsync_dir(self.path)
            yield fd
        finally:
            os.close(fd)

    def append(self, payload: dict, timestamp: int | None = None) -> Entry:
        ts = time.time_ns() if timestamp is None else timestamp
        if not _is_int(ts):
            raise TypeError("timestamp must be integer nanoseconds since the Unix epoch")
        if not isinstance(payload, dict):
            raise TypeError("payload must be a dict")
        _require_string_keys(payload)
        # Own copy, exactly as it will be read back. Two keys that become one are refused.
        payload = _loads(json.dumps(payload))
        if not self.path:
            return self._commit(self._next(ts, payload))
        with self._locked() as fd:
            if self._broken:
                raise RuntimeError(f"reopen the ledger: {self._broken}")
            self._catch_up(fd)
            if self._invalid:
                raise LedgerCorrupt(f"not extending a ledger that fails verify(): {self._invalid}")
            e = self._next(ts, payload)
            line = (json.dumps(e.to_dict()) + "\n").encode("utf-8")
            try:
                _write_all(fd, line)
                os.fsync(fd)                        # durability: survive crash
            except BaseException as err:
                # Not acknowledged, so take it back; a fragment left here would be
                # glued to the next entry and make both unreadable.
                try:
                    os.ftruncate(fd, self._offset); os.fsync(fd)
                except OSError:
                    self._broken = f"append failed and could not be undone ({err!r})"
                raise
            self._offset += len(line)
            return self._commit(e)

    def _next(self, ts: int, payload: dict) -> Entry:
        idx, prev = len(self.entries), self.head()
        return Entry(idx, ts, payload, prev, compute_hash(idx, ts, payload, prev))

    def _commit(self, e: Entry) -> Entry:
        self.entries.append(e)
        return e

    def _read(self, fd: int) -> int:
        """Load complete lines after self._offset. Returns the size of a torn tail."""
        size = os.fstat(fd).st_size
        if size < self._offset:
            raise LedgerCorrupt("file is shorter than what was already read from it")
        os.lseek(fd, self._offset, os.SEEK_SET)
        chunks = []
        while chunk := os.read(fd, 1 << 20):
            chunks.append(chunk)
        data = b"".join(chunks)
        cut = data.rfind(b"\n") + 1
        new = [_parse_line(line, f"unreadable line {n} after byte {self._offset}")
               for n, line in enumerate(data[:cut].split(b"\n"), 1) if line.strip()]
        self.entries.extend(new)
        self._offset += cut
        if not self._invalid:
            ok, msg = self._walk(len(self.entries) - len(new))   # only what is new
            self._invalid = "" if ok else msg
        return len(data) - cut

    def _catch_up(self, fd: int) -> None:
        """Lock held: take in entries from other writers, then set a torn tail aside.

        append() returns only after the whole line is written and fsynced, and holds
        the lock while it writes, so an unterminated tail seen here was never
        acknowledged. Keep its bytes aside, unparsed. verify() still judges the rest.
        """
        if not self._read(fd):
            return
        os.lseek(fd, self._offset, os.SEEK_SET)
        tail = b""
        while chunk := os.read(fd, 1 << 20):
            tail += chunk
        n = 0
        while os.path.exists(f"{self.path}.torn-{n}"):
            n += 1
        with open(f"{self.path}.torn-{n}", "wb") as t:
            t.write(tail); t.flush(); os.fsync(t.fileno())
        _fsync_dir(self.path)
        os.ftruncate(fd, self._offset); os.fsync(fd)

    def _load(self):
        with open(self.path, "rb") as f:
            if fcntl:
                # Wait for a writer: until its fsync succeeds it may still take its entry back.
                fcntl.flock(f.fileno(), fcntl.LOCK_SH)   # released when f is closed
            torn = self._read(f.fileno())
        if torn:
            # A crash, or a writer that is half-way through. Only the lock can tell.
            try:
                with self._locked() as fd:
                    self._catch_up(fd)
            except PermissionError:
                pass    # read-only access: the complete lines are loaded, repair is for a writer

    def verify(self) -> tuple[bool, str]:
        """Walk the chain. Returns (ok, message). Detects ANY tampering."""
        return self._walk(0)

    def _walk(self, start: int) -> tuple[bool, str]:
        prev = self.entries[start - 1].hash if start else GENESIS_PREV
        for i, e in enumerate(self.entries[start:], start):
            if not _is_int(e.index) or e.index != i:   # True == 1 == 1.0, but they are not the same JSON
                return False, f"index mismatch at position {i}: stored index={e.index}"
            if not _is_int(e.timestamp):
                return False, f"non-integer timestamp at index {i} (chronicle-v2 uses nanoseconds)"
            if e.prev_hash != prev:
                return False, f"broken link at index {i}: prev_hash does not match prior hash"
            recomputed = compute_hash(e.index, e.timestamp, e.payload, e.prev_hash)
            if recomputed != e.hash:
                return False, f"content tampered at index {i}: hash != recomputed hash"
            prev = e.hash
        return True, f"chain valid: {len(self.entries)} entries, head={prev[:16]}..."

    def head(self) -> str:
        return self.entries[-1].hash if self.entries else GENESIS_PREV

    def merkle_root(self) -> str:
        """RFC 6962 Merkle root over entry hashes."""
        return merkle_root_of([bytes.fromhex(e.hash) for e in self.entries])

    def inclusion_proof(self, index: int) -> list[str]:
        """RFC 6962 audit path proving entry `index` is in this chain's Merkle tree."""
        return inclusion_proof_of([bytes.fromhex(e.hash) for e in self.entries], index)


# --- RFC 6962 / RFC 9162 section 2.1 Merkle tree ---
def leaf_hash(entry_hash: bytes) -> bytes:
    return hashlib.sha256(_LEAF_PREFIX + entry_hash).digest()

def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()

def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k

def _mth(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hash(leaves[0])
    k = _split(n)
    return _node_hash(_mth(leaves[:k]), _mth(leaves[k:]))

def merkle_root_of(leaves: list[bytes]) -> str:
    """Merkle tree hash of a list of leaf data (here: raw 32-byte entry hashes)."""
    return _mth(leaves).hex()

def _path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = _split(n)
    if m < k:
        return _path(m, leaves[:k]) + [_mth(leaves[k:])]
    return _path(m - k, leaves[k:]) + [_mth(leaves[:k])]

def inclusion_proof_of(leaves: list[bytes], index: int) -> list[str]:
    if not _is_int(index) or not 0 <= index < len(leaves):
        raise IndexError(f"index {index} outside tree of size {len(leaves)}")
    return [h.hex() for h in _path(index, leaves)]

def verify_inclusion(entry_hash: str, index: int, size: int,
                     proof: list[str], root: str) -> bool:
    """RFC 9162 section 2.1.3.2: check an audit path against a Merkle root.

    The root does not commit to the tree size by itself, so take `size` and
    `root` from the same trusted anchor (make_anchor records both).
    """
    if not (_is_int(index) and _is_int(size)) or not 0 <= index < size:
        return False
    try:
        r = leaf_hash(bytes.fromhex(entry_hash))
        path = [bytes.fromhex(p) for p in proof]
        expected = bytes.fromhex(root)
    except (TypeError, ValueError):
        return False
    fn, sn = index, size - 1
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected


# --- Head anchoring: closes the truncation/rewrite gap when anchor is trusted ---
def make_anchor(chron: "Chronicle") -> dict:
    """Snapshot the chain head. Publish this to an EXTERNAL append-only store
    (or have witnesses co-sign it). Truncation/rewrite then becomes detectable."""
    ok, msg = chron.verify()
    if not ok:
        raise ValueError(f"not anchoring a chain that fails verify(): {msg}")
    return {"count": len(chron.entries), "head": chron.head(),
            "merkle_root": chron.merkle_root(), "merkle_scheme": MERKLE_SCHEME}

def verify_against_anchor(chron: "Chronicle", anchor: dict) -> tuple[bool, str]:
    ok, msg = chron.verify()
    if not ok:
        return False, msg
    if not isinstance(anchor, dict):
        return False, "anchor is not an object"
    if anchor.get("merkle_scheme") != MERKLE_SCHEME:
        return False, (f"anchor merkle_scheme {anchor.get('merkle_scheme')!r} != "
                       f"{MERKLE_SCHEME!r} (anchor from an older format)")
    if not _is_int(anchor.get("count")):
        return False, f"anchor count is not an integer: {anchor.get('count')!r}"
    if len(chron.entries) != anchor["count"]:
        return False, (f"entry count {len(chron.entries)} != anchored {anchor['count']} "
                       f"(truncation/insertion detected)")
    if chron.head() != anchor.get("head"):
        return False, "head hash != anchored head (rewrite detected)"
    if chron.merkle_root() != anchor.get("merkle_root"):
        return False, "merkle root != anchored root (content rewrite detected)"
    return True, f"verified against anchor: {anchor['count']} entries, head matches"

def verify_extends_anchor(chron: "Chronicle", anchor: dict) -> tuple[bool, str]:
    """Check that the anchored entries are still there, unchanged, as a prefix.

    verify_against_anchor() demands the exact anchored state, so it also refuses an
    honest ledger that has grown since. Entries after the prefix are only as good as
    verify(): anchor again to cover them.
    """
    n = anchor.get("count") if isinstance(anchor, dict) else None
    if not _is_int(n) or not 0 <= n <= len(chron.entries):
        return False, f"entry count {len(chron.entries)} < anchored {n} (truncation detected)"
    ok, msg = chron.verify()
    if not ok:
        return False, msg
    prefix = Chronicle(); prefix.entries = chron.entries[:n]
    ok, msg = verify_against_anchor(prefix, anchor)
    return ok, f"{msg}; {len(chron.entries) - n} later entries not covered" if ok else msg
