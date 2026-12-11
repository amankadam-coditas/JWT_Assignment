import sys
from pathlib import Path
from datetime import datetime, timedelta

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.myauth.database import Base
from src.myauth.main import (
    get_current_user,
    get_profile,
    login_user,
    logout_user,
    refresh_access_token,
    register_user,
)
from src.myauth.auth import create_token, decode_token, hash_refresh_token
from src.myauth.models import RefreshToken, TokenBlocklist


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


def register(db, username="alice", password="secret123", email="alice@example.com"):
    return register_user(username=username, password=password, email=email, db=db)


def login(db, username="alice", password="secret123"):
    return login_user(username=username, password=password, db=db)


def creds(token):
    return HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)


def test_login_returns_access_and_refresh_token_stored_hashed(db):
    register(db)
    result = login(db)
    assert result["msg"] == "login successful"
    assert result["access_token"]
    assert result["refresh_token"]
    rows = db.query(RefreshToken).all()
    assert len(rows) == 1
    assert rows[0].token_hash == hash_refresh_token(result["refresh_token"])
    assert rows[0].token_hash != result["refresh_token"]
    assert rows[0].revoked is False
    payload = decode_token(result["refresh_token"])
    assert rows[0].family_id == payload["family"]
    assert rows[0].jti == payload["jti"]


def test_refresh_rotates_tokens_and_revokes_old_row(db):
    register(db)
    tokens = login(db)
    old_refresh = tokens["refresh_token"]
    result = refresh_access_token(refresh_token=old_refresh, db=db)
    assert result["access_token"]
    assert result["refresh_token"]
    assert result["refresh_token"] != old_refresh
    old_row = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hash_refresh_token(old_refresh)
    ).first()
    assert old_row.revoked is True
    new_row = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hash_refresh_token(result["refresh_token"])
    ).first()
    assert new_row is not None
    assert new_row.revoked is False
    assert new_row.family_id == old_row.family_id
    new_access_payload = decode_token(result["access_token"])
    assert new_access_payload["sub"] == "alice"


def test_refresh_unknown_token_returns_401(db):
    with pytest.raises(HTTPException) as exc_info:
        refresh_access_token(refresh_token="not-a-real-token", db=db)
    assert exc_info.value.status_code == 401


def test_refresh_expired_token_returns_401(db):
    register(db)
    tokens = login(db)
    row = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hash_refresh_token(tokens["refresh_token"])
    ).first()
    row.expires_at = datetime.utcnow() - timedelta(seconds=1)
    db.commit()
    with pytest.raises(HTTPException) as exc_info:
        refresh_access_token(refresh_token=tokens["refresh_token"], db=db)
    assert exc_info.value.status_code == 401


def test_replayed_refresh_token_revokes_whole_family(db):
    register(db)
    tokens = login(db)
    old_refresh = tokens["refresh_token"]
    rotated = refresh_access_token(refresh_token=old_refresh, db=db)
    with pytest.raises(HTTPException) as exc_info:
        refresh_access_token(refresh_token=old_refresh, db=db)
    assert exc_info.value.status_code == 401
    family = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hash_refresh_token(old_refresh)
    ).first().family_id
    rows = db.query(RefreshToken).filter(RefreshToken.family_id == family).all()
    assert rows, "family rows must exist"
    assert all(r.revoked is True for r in rows)
    with pytest.raises(HTTPException) as exc_info:
        refresh_access_token(refresh_token=rotated["refresh_token"], db=db)
    assert exc_info.value.status_code == 401


def test_logout_revokes_refresh_and_blocklists_jti(db):
    register(db)
    tokens = login(db)
    access_payload = decode_token(tokens["access_token"])
    username = get_current_user(credentials=creds(tokens["access_token"]), db=db)
    result = logout_user(
        refresh_token=tokens["refresh_token"],
        username=username,
        credentials=creds(tokens["access_token"]),
        db=db,
    )
    assert result["msg"] == "logout successful"
    row = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hash_refresh_token(tokens["refresh_token"])
    ).first()
    assert row.revoked is True
    blocked = db.query(TokenBlocklist).filter(
        TokenBlocklist.jti == access_payload["jti"]
    ).first()
    assert blocked is not None
    with pytest.raises(HTTPException) as exc_info:
        get_current_user(credentials=creds(tokens["access_token"]), db=db)
    assert exc_info.value.status_code == 401
    with pytest.raises(HTTPException) as exc_info:
        get_profile(
            username=get_current_user(credentials=creds(tokens["access_token"]), db=db),
            db=db,
        )
    assert exc_info.value.status_code == 401


def test_profile_with_valid_non_blocklisted_token_still_works(db):
    register(db)
    token = create_token({"sub": "alice"})
    username = get_current_user(credentials=creds(token), db=db)
    assert username == "alice"
    profile = get_profile(username=username, db=db)
    assert profile.username == "alice"


def test_get_current_user_without_db_still_validates_token(db):
    token = create_token({"sub": "alice"})
    assert get_current_user(credentials=creds(token)) == "alice"
