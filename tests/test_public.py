"""Public smoke tests for the ClearKey licence service."""

from __future__ import annotations

import base64

import pytest

from clearkey import canonical_kid, issue, key_set, parse_request, revoke, rotate, screen, summary

KID_A = "00112233445566778899aabbccddeeff"
KID_B = "ffeeddccbbaa99887766554433221100"
KID_C = "0123456789abcdef0123456789abcdef"
KID_D = "fedcba9876543210fedcba9876543210"
KID_E = "aabbccddeeff00112233445566778899"

KEY_A = "aa" * 16
KEY_B = "bb" * 16


def _key(key=KEY_A, revoked=False, rotations=0):
    return {"key": key, "revoked": revoked, "rotations": rotations}


def _store(keys=None, sessions=None):
    return {"keys": dict(keys or {}), "sessions": dict(sessions or {})}


def test_kid_canonicalisation_and_session_folding() -> None:
    encoded = base64.urlsafe_b64encode(bytes.fromhex(KID_A)).decode().rstrip("=")
    assert len(encoded) == 22
    assert canonical_kid(KID_A.upper()) == KID_A
    assert canonical_kid(encoded) == KID_A
    assert canonical_kid(" " + encoded + " ") == KID_A
    with pytest.raises(ValueError):
        canonical_kid("not-a-kid")
    request = parse_request("  Lic-7 | kids=%s,%s " % (KID_A.upper(), encoded))
    assert request["session"] == "lic-7"
    assert request["kids"] == (KID_A,)
    assert request["warnings"] == ["duplicate-kid"]


def test_kid_count_and_duplicates() -> None:
    request = parse_request("lic-7|kids=" + ",".join([KID_A, KID_B, KID_A, KID_C]))
    assert request["kids"] == tuple(sorted([KID_A, KID_B, KID_C]))
    assert request["warnings"] == ["duplicate-kid"]
    store = _store({kid: _key() for kid in (KID_A, KID_B, KID_C, KID_D, KID_E)})
    four = issue(store, "lic-7|kids=" + ",".join([KID_A, KID_B, KID_C, KID_D]), 100)
    assert four["codes"] == ()
    assert four["kids"] == tuple(sorted([KID_A, KID_B, KID_C, KID_D]))
    five = issue(store, "lic-8|kids=" + ",".join([KID_A, KID_B, KID_C, KID_D, KID_E]), 100)
    assert five["codes"] == ("too-many-kids",)
    assert five["licence"] is None


def test_key_set_rejects_duplicates() -> None:
    parsed = key_set("%s=%s;%s=%s" % (KID_A, "11" * 16, KID_B, "22" * 16))
    assert parsed == {KID_A: "11" * 16, KID_B: "22" * 16}
    with pytest.raises(ValueError):
        key_set("%s=%s;%s=%s" % (KID_A, "11" * 16, KID_A, "33" * 16))
    with pytest.raises(ValueError):
        key_set("%s=%s;%s=%s" % (KID_A, "11" * 16, KID_A.upper(), "33" * 16))
    with pytest.raises(ValueError):
        key_set("%s=%s" % (KID_A, "0" * 32))


def test_revoked_and_unknown_keys_are_refused() -> None:
    store = _store({KID_A: _key(), KID_B: _key(revoked=True)})
    verdict = screen(store, "lic-7|kids=%s,%s" % (KID_A, KID_B), 100)
    assert verdict["ok"] is False
    assert verdict["codes"] == ("revoked-kid",)
    missing = screen(store, "lic-8|kids=%s" % KID_C, 100)
    assert missing["codes"] == ("unknown-kid",)
    both = screen(store, "lic-8|kids=%s,%s" % (KID_B, KID_C), 100)
    assert both["codes"] == ("revoked-kid", "unknown-kid")
    good = screen(store, "lic-9|kids=%s" % KID_A, 100)
    assert good["codes"] == ()
    assert good["expires_at"] == 400


def test_issue_is_idempotent_and_atomic() -> None:
    store = _store({KID_A: _key(), KID_B: _key(key=KEY_B)})
    request = "lic-7|kids=%s" % KID_A
    with pytest.raises(ValueError):
        issue(store, "lic-7|kids=zzzz", 100)
    assert store == _store({KID_A: _key(), KID_B: _key(key=KEY_B)})
    first = issue(store, request, 100)
    assert first["codes"] == ()
    assert first["licence"] == ((KID_A, KEY_A),)
    assert first["store"]["sessions"]["lic-7"]["expires_at"] == 400
    assert store["sessions"] == {}
    second = issue(first["store"], request, 200)
    assert second["codes"] == ("already-issued",)
    assert second["licence"] == first["licence"]
    assert second["store"]["sessions"]["lic-7"]["expires_at"] == 400
    assert second["store"] == first["store"]
    revoked = revoke(first["store"], KID_A)
    assert revoked["codes"] == ()
    again = revoke(revoked["store"], KID_A)
    assert again["codes"] == ("already-revoked",)
    assert again["store"] == revoked["store"]
    assert rotate(first["store"], KID_A, KEY_B)["codes"] == ()
    assert summary(first["store"])["sessions"] == 1