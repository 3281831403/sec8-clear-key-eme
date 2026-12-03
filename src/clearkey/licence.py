"""ClearKey licence issuance: canonicalise, look up, gate, issue, ledger.

One request walks five ordered stages.  The session descriptor is folded and
parsed, every key id is reduced to lowercase hex and de-duplicated, the key
store is consulted for missing and revoked entries, the per-licence count and
the session ledger gate the issue, and only then is the licence recorded.  A
refused request writes nothing and a repeated session returns the same
licence without charging the ledger twice.
"""

from __future__ import annotations

import base64
import binascii

MAX_KIDS = 4
KID_BYTES = 16
KEY_HEX = 32
LICENCE_TTL = 300
ROTATION_MAX = 1000
REQUEST_PARAMS = ("kids",)

_HEX = frozenset("0123456789abcdef")
_B64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_SESSION_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def canonical_kid(value):
    """Reduce a key id written as hex or base64url to lowercase hex."""
    if not isinstance(value, str):
        raise ValueError("invalid kid")
    text = value.strip()
    if len(text) == KID_BYTES * 2 and all(ch.lower() in _HEX for ch in text):
        # Hex wire form, possibly uppercase: canonical output is lowercase.
        return text.lower()
    if len(text) == 22 and all(ch in _B64 for ch in text):
        # Unpadded base64url of exactly 16 bytes: restore the bytes (the
        # two "=" padding are implicit in the 22-char form) and emit the
        # canonical 32-char lowercase hex id.
        try:
            raw = base64.urlsafe_b64decode(text + "==")
        except (binascii.Error, ValueError):
            raise ValueError("invalid kid") from None
        if len(raw) != KID_BYTES:
            raise ValueError("invalid kid")
        return raw.hex()
    raise ValueError("invalid kid")


def _check_key(value):
    if not isinstance(value, str):
        raise ValueError("invalid key")
    text = value.strip().lower()
    if len(text) != KEY_HEX or any(ch not in _HEX for ch in text):
        raise ValueError("invalid key")
    if text == "0" * KEY_HEX:
        raise ValueError("invalid key")
    return text


def _fold_session(value):
    if not isinstance(value, str):
        raise ValueError("invalid session")
    # Session identity is case-insensitive and ignores whitespace entirely
    # ("Lic 7" and " lic-7 " must fold to the same ledger key).
    text = "".join(value.split()).lower()
    if not 2 <= len(text) <= 32 or any(ch not in _SESSION_CHARS for ch in text):
        raise ValueError("invalid session")
    if not text[0].isalpha():
        raise ValueError("invalid session")
    return text


def _as_key_id(value):
    if isinstance(value, str):
        return canonical_kid(value)
    raise ValueError("invalid kid")


def _dedupe_kids(kids):
    """Canonical ids already produced; drop repeats and sort ascending.

    Returns ``(unique_sorted, duplicate_seen)``.  Equality is on the
    canonical lowercase hex form, so an uppercase-hex id and a base64url
    id naming the same key collapse to one entry.
    """
    seen = set()
    unique = []
    duplicate = False
    for kid in kids:
        if kid in seen:
            duplicate = True
            continue
        seen.add(kid)
        unique.append(kid)
    return tuple(sorted(unique)), duplicate


def _check_kid_list(value):
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValueError("invalid kids")
    if not 1 <= len(value) <= 8:
        raise ValueError("invalid kids")
    kids = [_as_key_id(item) for item in value]
    out, _ = _dedupe_kids(kids)
    if not out:
        raise ValueError("invalid kids")
    return out


def parse_request(raw):
    """Parse ``<session>|kids=<kid>,<kid>``."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid request")
    parts = raw.split("|")
    if len(parts) < 2:
        raise ValueError("invalid request")
    session = _fold_session(parts[0])
    seen = {}
    warnings = []
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field:
            raise ValueError("invalid request")
        if field not in REQUEST_PARAMS:
            warnings.append("unknown:" + field)
            continue
        if field in seen:
            warnings.append("duplicate:" + field)
            continue
        seen[field] = value.strip()
    if "kids" not in seen:
        raise ValueError("invalid request")
    ordered = []
    for chunk in seen["kids"].split(","):
        token = chunk.strip()
        if not token:
            raise ValueError("invalid request")
        ordered.append(canonical_kid(token))
    if not ordered or len(ordered) > 8:
        raise ValueError("invalid request")
    kids, duplicate = _dedupe_kids(ordered)
    if duplicate:
        warnings.append("duplicate-kid")
    return {
        "session": session,
        "kids": kids,
        "warnings": sorted(set(warnings)),
    }


def key_set(raw):
    """Parse ``kid=key;kid=key`` into a key map with no duplicate ids."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid key set")
    out = {}
    for chunk in raw.split(";"):
        part = chunk.strip()
        if not part:
            continue
        left, sep, right = part.partition("=")
        if not sep:
            raise ValueError("invalid key set")
        kid = canonical_kid(left)
        if kid in out:
            # Same kid twice (including different wire encodings or case):
            # the later entry must not silently overwrite the earlier one.
            # Reject the entire key set instead of planting a rotation clash.
            raise ValueError("invalid key set")
        out[kid] = _check_key(right)
    if not out:
        raise ValueError("invalid key set")
    return out


def _check_store(store):
    if not isinstance(store, dict):
        raise ValueError("invalid store")
    for field in ("keys", "sessions"):
        if not isinstance(store.get(field), dict):
            raise ValueError("invalid store")
    for kid, row in store["keys"].items():
        if not isinstance(kid, str) or not isinstance(row, dict):
            raise ValueError("invalid store")
        if not isinstance(row.get("key"), str) or not isinstance(row.get("revoked"), bool):
            raise ValueError("invalid store")
        if not isinstance(row.get("rotations"), int) or isinstance(row.get("rotations"), bool):
            raise ValueError("invalid store")
    for sid, row in store["sessions"].items():
        if not isinstance(sid, str) or not isinstance(row, dict):
            raise ValueError("invalid store")
        if not isinstance(row.get("kids"), (list, tuple)):
            raise ValueError("invalid store")
        if not isinstance(row.get("licence"), (list, tuple)):
            raise ValueError("invalid store")
        if not isinstance(row.get("expires_at"), int) or isinstance(row.get("expires_at"), bool):
            raise ValueError("invalid store")


def _copy(store):
    return {
        "keys": {
            kid: {"key": row["key"], "revoked": row["revoked"], "rotations": row["rotations"]}
            for kid, row in store["keys"].items()
        },
        "sessions": {
            sid: {
                "kids": tuple(row["kids"]),
                "expires_at": row["expires_at"],
                "licence": tuple(tuple(pair) for pair in row["licence"]),
            }
            for sid, row in store["sessions"].items()
        },
    }


def _licence(store, kids):
    return tuple((kid, store["keys"][kid]["key"]) for kid in kids)


def _codes(store, kids):
    codes = []
    # The licence ceiling is four keys: exactly four pass, five are refused.
    if len(kids) > MAX_KIDS:
        codes.append("too-many-kids")
    if any(kid not in store["keys"] for kid in kids):
        codes.append("unknown-kid")
    # Existence in the store is not enough: a revoked key is its own code
    # and may be reported together with missing keys.
    if any(
        kid in store["keys"] and store["keys"][kid]["revoked"]
        for kid in kids
    ):
        codes.append("revoked-kid")
    return tuple(sorted(set(codes)))


def screen(store, request, now):
    """Return the verdict for one licence request against the store."""
    _check_store(store)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    rec = parse_request(request) if isinstance(request, str) else _check_request(request)
    row = store["sessions"].get(rec["session"])
    if row is not None:
        return {
            "ok": True,
            "codes": ("already-issued",),
            "kids": tuple(row["kids"]),
            "expires_at": row["expires_at"],
        }
    codes = _codes(store, rec["kids"])
    return {
        "ok": not codes,
        "codes": codes,
        "kids": rec["kids"],
        "expires_at": now + LICENCE_TTL,
    }


def _check_request(record):
    if not isinstance(record, dict):
        raise ValueError("invalid request")
    if "session" not in record or "kids" not in record:
        raise ValueError("invalid request")
    return {
        "session": _fold_session(record["session"]),
        "kids": _check_kid_list(record["kids"]),
    }


def issue(store, request, now):
    """Issue one licence and record the session, or refuse without a trace."""
    _check_store(store)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    rec = parse_request(request) if isinstance(request, str) else _check_request(request)
    # Copy-on-write: the caller's ledger is never mutated in place, and the
    # returned store is the new ledger state.
    snapshot = _copy(store)
    existing = snapshot["sessions"].get(rec["session"])
    if existing is not None:
        # Replay of a folded session: hand back the first-issued licence and
        # its original expiry; charge no new ledger entry and change nothing.
        return {
            "store": snapshot,
            "licence": existing["licence"],
            "kids": tuple(existing["kids"]),
            "codes": ("already-issued",),
        }
    codes = _codes(snapshot, rec["kids"])
    if codes:
        # Policy refusal: no session is recorded, nothing is written.
        return {"store": snapshot, "licence": None, "kids": rec["kids"], "codes": codes}
    licence = _licence(snapshot, rec["kids"])
    snapshot["sessions"][rec["session"]] = {
        "kids": rec["kids"],
        "expires_at": now + LICENCE_TTL,
        "licence": licence,
    }
    return {
        "store": snapshot,
        "licence": licence,
        "kids": rec["kids"],
        "codes": (),
    }


def rotate(store, kid, new_key):
    """Replace one active key; repeating the same key is inert."""
    _check_store(store)
    target = canonical_kid(kid)
    fresh = _check_key(new_key)
    row = store["keys"].get(target)
    if row is None:
        return {"store": _copy(store), "codes": ("unknown-kid",)}
    if row["revoked"]:
        return {"store": _copy(store), "codes": ("revoked-kid",)}
    if row["key"] == fresh:
        return {"store": _copy(store), "codes": ("already-rotated",)}
    if row["rotations"] >= ROTATION_MAX:
        return {"store": _copy(store), "codes": ("rotation-limit",)}
    snapshot = _copy(store)
    snapshot["keys"][target]["key"] = fresh
    snapshot["keys"][target]["rotations"] = row["rotations"] + 1
    return {"store": snapshot, "codes": ()}


def revoke(store, kid):
    """Mark one key revoked; repeating the call changes nothing."""
    _check_store(store)
    target = canonical_kid(kid)
    row = store["keys"].get(target)
    if row is None:
        return {"store": _copy(store), "codes": ("unknown-kid",)}
    if row["revoked"]:
        # Revocation is idempotent: a repeated revocation reports the state
        # without touching the ledger.
        return {"store": _copy(store), "codes": ("already-revoked",)}
    snapshot = _copy(store)
    snapshot["keys"][target]["revoked"] = True
    return {"store": snapshot, "codes": ()}


def summary(store):
    """Report the store without mutating it."""
    _check_store(store)
    rows = store["keys"]
    return {
        "keys": len(rows),
        "revoked": sum(1 for row in rows.values() if row["revoked"]),
        "sessions": len(store["sessions"]),
        "rotations": sum(row["rotations"] for row in rows.values()),
    }