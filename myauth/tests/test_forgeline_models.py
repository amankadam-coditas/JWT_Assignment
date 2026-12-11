import sys
from pathlib import Path
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import IntegrityError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.myauth.database import Base
from src.myauth.models import User, RefreshToken, TokenBlocklist
from src.myauth.auth import create_token, decode_token


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()


def test_refresh_tokens_and_token_blocklist_tables_exist(db):
    tables = set(inspect(db.bind).get_table_names())
    assert "users" in tables
    assert "refresh_tokens" in tables
    assert "token_blocklist" in tables


def test_refresh_token_columns(db):
    cols = {c["name"] for c in inspect(db.bind).get_columns("refresh_tokens")}
    assert {"id", "username", "token_hash", "family_id", "jti",
            "expires_at", "revoked", "created_at"} <= cols


def test_token_blocklist_columns(db):
    cols = {c["name"] for c in inspect(db.bind).get_columns("token_blocklist")}
    assert {"id", "jti", "expires_at", "created_at"} <= cols


def test_refresh_token_persist_and_hash_unique(db):
    db.add(User(username="alice", hashed_password="x", email="alice@example.com"))
    db.commit()
    rt = RefreshToken(
        username="alice",
        token_hash="hash-one",
        family_id="fam-1",
        jti="jti-1",
        expires_at=datetime.utcnow() + timedelta(days=30),
        revoked=False,
    )
    db.add(rt)
    db.commit()
    assert rt.id is not None
    assert rt.created_at is not None
    assert rt.revoked is False

    dup = RefreshToken(
        username="alice",
        token_hash="hash-one",
        family_id="fam-1",
        jti="jti-2",
        expires_at=datetime.utcnow() + timedelta(days=30),
    )
    db.add(dup)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_token_blocklist_jti_unique(db):
    exp = datetime.utcnow() + timedelta(minutes=15)
    db.add(TokenBlocklist(jti="jti-x", expires_at=exp))
    db.commit()
    db.add(TokenBlocklist(jti="jti-x", expires_at=exp))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_create_token_unique_jti_per_token():
    t1 = create_token({"sub": "alice"})
    t2 = create_token({"sub": "alice"})
    p1 = decode_token(t1)
    p2 = decode_token(t2)
    assert p1["jti"] != p2["jti"]
    for claim in ("iss", "sub", "aud", "exp", "nbf", "iat", "jti"):
        assert claim in p1
