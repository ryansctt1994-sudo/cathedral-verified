"""chronicle_hardened.py: CANDIDATE hardening of chronicle/chronicle.py. NOT CANONICAL.

DERIVED from chronicle/chronicle.py @ 1c41817 (DREAMS S5). The canonical file is unchanged.
This file must not replace it without an explicit owner decision. Posture: R4 / E2-scoped /
W0 / O0 / HOLD.

What this module detects, stated exactly
-----------------------------------------
* ``Chronicle.verify()`` checks internal consistency only: index order, prev-hash links and
  per-entry hashes. It detects editing, reordering, insertion and deletion of entries
  *before the last one*. It does NOT detect removal of entries from the tail (truncation),
  a whole-chain forward recompute, or a divergent fork. Those need an expectation from
  outside the file: ``verify(expected_count=..., expected_head=...)``, or a signed anchor.
* ``verify_against_anchor()`` accepts a chain whose prefix matches a signed anchor
  (honest growth is accepted). It rejects truncation below the anchor and any rewrite of
  the anchored prefix.
* ``Witness`` holds the most recent anchor it has accepted, with a strictly increasing
  sequence number, and refuses anchors that go backwards or contradict the prefix it has
  seen. Rollback to an *older* anchor is then detected. Entries appended after the latest
  anchor remain unprotected until the next anchor; anchoring every append closes that
  window. All of this assumes the witness and its key are outside the attacker's control,
  which this module cannot ensure.

Encodings
---------
* Entry hashes keep the canonical v1 encoding (``json.dumps`` with sorted keys and compact
  separators) so existing ledgers keep verifying. That encoding is not RFC 8785 for float
  timestamps. Choosing one canonical profile (DREAMS PO-05) is an owner decision.
* Anchors are restricted to non-negative ints and fixed-alphabet strings. For that domain,
  sorted-key compact ASCII JSON is byte-identical to RFC 8785, and this is enforced.
* The anchor Merkle root is RFC 6962-style: leaf ``H(0x00 || entry_hash)``, node
  ``H(0x01 || left || right)``, split at the largest power of two below n, with no
  duplication of the last node. The v1 ``merkle_root`` (duplicate-last) is kept for
  compatibility but not used in anchors (COUNTEREXAMPLES C6).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import asdict, dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

GENESIS_PREV = "0" * 64
ANCHOR_VERSION = 2
ANCHOR_DOMAIN = b"cathedral.chronicle.anchor.v2\x00"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_KEY_ID = re.compile(r"[a-z0-9:_.-]{1,64}")
_ANCHOR_FIELDS = {"v", "count", "head", "merkle_root", "seq", "key_id"}


class ChronicleError(Exception):
    """Raised for malformed input. Verification results are returned, never asserted."""


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_hash(index: int, timestamp: float, payload: dict, prev_hash: str) -> str:
    return hashlib.sha256(_canonical({"index": index, "timestamp": timestamp,
                                      "payload": payload, "prev_hash": prev_hash})).hexdigest()


@dataclass
class Entry:
    index: int
    timestamp: float
    payload: dict
    prev_hash: str
    hash: str

    def to_dict(self) -> dict:
        return asdict(self)


class Chronicle:
    def __init__(self, path: str | None = None):
        self.path = path
        self.entries: list[Entry] = []
        if path and os.path.exists(path):
            self._load()

    def append(self, payload: dict, timestamp: float | None = None) -> Entry:
        ts = time.time() if timestamp is None else timestamp
        idx = len(self.entries)
        prev = self.entries[-1].hash if self.entries else GENESIS_PREV
        e = Entry(idx, ts, payload, prev, compute_hash(idx, ts, payload, prev))
        self.entries.append(e)
        if self.path:
            with open(self.path, "a") as f:
                f.write(json.dumps(e.to_dict()) + "\n")
                f.flush()
                os.fsync(f.fileno())
        return e

    def _load(self) -> None:
        if self.path is None:
            raise ChronicleError("no path to load from")
        with open(self.path) as f:
            for n, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue
                try:
                    self.entries.append(Entry(**json.loads(line)))
                except (ValueError, TypeError) as exc:
                    raise ChronicleError(f"unreadable entry on line {n + 1}: {exc}") from exc

    def verify(self, expected_count: int | None = None,
               expected_head: str | None = None) -> tuple[bool, str]:
        """Internal consistency, plus optional external expectations.

        Without ``expected_count`` / ``expected_head`` this does NOT detect tail truncation
        or a full forward recompute. See the module docstring.
        """
        prev = GENESIS_PREV
        for i, e in enumerate(self.entries):
            if e.index != i:
                return False, f"index mismatch at position {i}: stored index={e.index}"
            if e.prev_hash != prev:
                return False, f"broken link at index {i}: prev_hash does not match prior hash"
            if compute_hash(e.index, e.timestamp, e.payload, e.prev_hash) != e.hash:
                return False, f"content tampered at index {i}: hash != recomputed hash"
            prev = e.hash
        if expected_count is not None and len(self.entries) != expected_count:
            return False, f"entry count {len(self.entries)} != expected {expected_count}"
        if expected_head is not None and prev != expected_head:
            return False, "head != expected head"
        return True, f"chain internally consistent: {len(self.entries)} entries"

    def head(self) -> str:
        return self.entries[-1].hash if self.entries else GENESIS_PREV

    def merkle_root(self) -> str:
        """v1 root (duplicate-last). Kept for compatibility; ambiguous (C6). Not for anchors."""
        layer = [bytes.fromhex(e.hash) for e in self.entries]
        if not layer:
            return GENESIS_PREV
        while len(layer) > 1:
            if len(layer) % 2:
                layer.append(layer[-1])
            layer = [hashlib.sha256(layer[i] + layer[i + 1]).digest()
                     for i in range(0, len(layer), 2)]
        return layer[0].hex()


def merkle_root_v2(entry_hashes: list[str]) -> str:
    """RFC 6962-style Merkle tree hash over entry hashes. Empty tree = SHA-256("")."""
    def mth(leaves: list[bytes]) -> bytes:
        if not leaves:
            return hashlib.sha256(b"").digest()
        if len(leaves) == 1:
            return hashlib.sha256(b"\x00" + leaves[0]).digest()
        k = 1
        while k * 2 < len(leaves):
            k *= 2
        return hashlib.sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:])).digest()
    return mth([bytes.fromhex(h) for h in entry_hashes]).hex()


def _anchor_body(anchor: dict) -> dict:
    if not isinstance(anchor, dict):
        raise ChronicleError("anchor must be a JSON object")
    body = {k: v for k, v in anchor.items() if k != "sig"}
    if set(body) != _ANCHOR_FIELDS:
        raise ChronicleError(f"anchor fields {sorted(body)} != {sorted(_ANCHOR_FIELDS)}")
    for k in ("v", "count", "seq"):
        if type(body[k]) is not int or body[k] < 0:
            raise ChronicleError(f"anchor field {k} must be a non-negative int")
    for k in ("head", "merkle_root"):
        if not isinstance(body[k], str) or not _HEX64.fullmatch(body[k]):
            raise ChronicleError(f"anchor field {k} must be 64 lowercase hex chars")
    if not isinstance(body["key_id"], str) or not _KEY_ID.fullmatch(body["key_id"]):
        raise ChronicleError("anchor key_id has invalid characters")
    if body["v"] != ANCHOR_VERSION:
        raise ChronicleError(f"unsupported anchor version {body['v']}")
    return body


def anchor_signing_bytes(anchor: dict) -> bytes:
    """Domain-separated canonical bytes. Equal to RFC 8785 for the restricted domain."""
    return ANCHOR_DOMAIN + json.dumps(_anchor_body(anchor), sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=True).encode("ascii")


def make_anchor(chron: Chronicle, *, seq: int, key: Ed25519PrivateKey, key_id: str) -> dict:
    ok, msg = chron.verify()
    if not ok:
        raise ChronicleError(f"refusing to anchor an inconsistent chain: {msg}")
    anchor = {"v": ANCHOR_VERSION, "count": len(chron.entries), "head": chron.head(),
              "merkle_root": merkle_root_v2([e.hash for e in chron.entries]),
              "seq": seq, "key_id": key_id}
    anchor["sig"] = key.sign(anchor_signing_bytes(anchor)).hex()
    return anchor


def public_key_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def verify_anchor_signature(anchor: dict, pinned_keys: dict[str, bytes]) -> tuple[bool, str]:
    try:
        msg = anchor_signing_bytes(anchor)
    except ChronicleError as exc:
        return False, f"malformed anchor: {exc}"
    raw = pinned_keys.get(anchor["key_id"])
    if raw is None:
        return False, f"anchor key_id {anchor['key_id']!r} is not pinned"
    sig = anchor.get("sig")
    if not isinstance(sig, str) or not re.fullmatch(r"[0-9a-f]{128}", sig):
        return False, "anchor signature missing or malformed"
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(bytes.fromhex(sig), msg)
    except InvalidSignature:
        return False, "anchor signature invalid"
    return True, "anchor signature valid"


def verify_against_anchor(chron: Chronicle, anchor: dict,
                          pinned_keys: dict[str, bytes]) -> tuple[bool, str]:
    """Signature, internal consistency, then prefix consistency with the anchor."""
    ok, msg = verify_anchor_signature(anchor, pinned_keys)
    if not ok:
        return False, msg
    ok, msg = chron.verify()
    if not ok:
        return False, msg
    n = anchor["count"]
    if len(chron.entries) < n:
        return False, (f"entry count {len(chron.entries)} < anchored {n} "
                       f"(truncation detected)")
    prefix = chron.entries[:n]
    prefix_head = prefix[-1].hash if prefix else GENESIS_PREV
    if prefix_head != anchor["head"]:
        return False, "anchored prefix head mismatch (rewrite detected)"
    if merkle_root_v2([e.hash for e in prefix]) != anchor["merkle_root"]:
        return False, "anchored prefix merkle root mismatch (rewrite detected)"
    grown = len(chron.entries) - n
    return True, f"prefix-consistent with anchor seq={anchor['seq']} (+{grown} since)"


class Witness:
    """Holds the latest accepted anchor. Models an external party; it is only as good as
    its independence from the ledger operator."""

    def __init__(self, pinned_keys: dict[str, bytes]):
        self.pinned_keys = dict(pinned_keys)
        self.latest: dict | None = None

    def advance(self, chron: Chronicle, anchor: dict) -> tuple[bool, str]:
        """Accept ``anchor`` only if it is newer and ``chron`` matches both it and the
        previously accepted anchor."""
        ok, msg = verify_against_anchor(chron, anchor, self.pinned_keys)
        if not ok:
            return False, f"new anchor rejected: {msg}"
        if self.latest is not None:
            if anchor["seq"] <= self.latest["seq"]:
                return False, (f"anchor seq {anchor['seq']} not above accepted "
                               f"{self.latest['seq']} (replay or rollback)")
            if anchor["count"] < self.latest["count"]:
                return False, "anchor count went backwards (rollback)"
            ok, msg = verify_against_anchor(chron, self.latest, self.pinned_keys)
            if not ok:
                return False, f"chain contradicts previously accepted anchor: {msg}"
        self.latest = dict(anchor)
        return True, f"witness advanced to seq={anchor['seq']} count={anchor['count']}"

    def check_current(self, chron: Chronicle) -> tuple[bool, str]:
        if self.latest is None:
            return False, "witness holds no anchor (fail closed)"
        return verify_against_anchor(chron, self.latest, self.pinned_keys)
