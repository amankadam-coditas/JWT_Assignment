import sys
from pathlib import Path
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.myauth.auth import (
    REFRESH_TOKEN_EXPIRE_DAYS,
    create_token,
    create_refresh_token,
    decode_token,
    hash_refresh_token,
    verify_refresh_token_hash,
)


def test_refresh_token_expire_days_constant():
    assert isinstance(REFRESH_TOKEN_EXPIRE_DAYS, int)
    assert REFRESH_TOKEN_EXPIRE_DAYS > 0


def test_create_refresh_token_has_family_and_long_expiry():
    token = create_refresh_token({"sub": "alice"})
    payload = decode_token(token)
    assert "family" in payload
    assert payload["family"]
    assert "jti" in payload
    for claim in ("iss", "sub", "aud", "exp", "nbf", "iat"):
        assert claim in payload
    lifetime = payload["exp"] - payload["iat"]
    expected_seconds = REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60
    assert expected_seconds - 5 <= lifetime <= expected_seconds + 5


def test_create_refresh_token_fresh_family_per_call():
    t1 = create_refresh_token({"sub": "alice"})
    t2 = create_refresh_token({"sub": "alice"})
    p1 = decode_token(t1)
    p2 = decode_token(t2)
    assert p1["family"] != p2["family"]
    assert p1["jti"] != p2["jti"]


def test_hash_refresh_token_is_sha256_hex():
    import hashlib
    import uuid

    token = uuid.uuid4().hex
    expected = hashlib.sha256(token.encode("utf-8")).hexdigest()
    assert hash_refresh_token(token) == expected
    assert len(hash_refresh_token(token)) == 64
    assert hash_refresh_token(token) != token


def test_verify_refresh_token_hash():
    token = create_refresh_token({"sub": "alice"})
    token_hash = hash_refresh_token(token)
    assert verify_refresh_token_hash(token, token_hash) is True
    assert verify_refresh_token_hash("wrong-token", token_hash) is False
    other = create_refresh_token({"sub": "alice"})
    assert verify_refresh_token_hash(other, token_hash) is False


def test_create_token_signature_unchanged():
    token = create_token({"sub": "bob"})
    payload = decode_token(token)
    assert payload["sub"] == "bob"
    lifetime = payload["exp"] - payload["iat"]
    assert 14 * 60 < lifetime < 16 * 60
