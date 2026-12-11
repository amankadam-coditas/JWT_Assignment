import sys
from datetime import date
from pathlib import Path
from unittest import mock

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.myauth.database import Base
from src.myauth.main import (
    app,
    get_current_user,
    get_db,
    get_profile,
    get_status,
    login_user,
    register_user,
)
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


def register(db, username="alice", password="secret123", email="alice@example.com"):
    return register_user(username=username, password=password, email=email, db=db)


def test_get_db_closes_session_with_call():
    import src.myauth.main as main

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    calls = []
    original_close = session.close

    def spy_close():
        calls.append(True)
        return original_close()

    session.close = spy_close
    with mock.patch.object(main, "SessionLocal", return_value=session):
        gen = get_db()
        next(gen)
        with pytest.raises(StopIteration):
            next(gen)
    assert calls, "get_db finally block must call session.close()"


def test_status_endpoint_ok():
    result = get_status()
    assert result["msg"] == "OK"
    assert result["date"] == date.today().isoformat()


def test_register_happy_path(db):
    result = register(db)
    assert result == {"msg": "user registered successfully !!"}


def test_register_duplicate_username_returns_4xx(db):
    register(db)
    with pytest.raises(HTTPException) as exc_info:
        register(db)
    assert 400 <= exc_info.value.status_code < 500


def test_login_unknown_user_returns_401(db):
    with pytest.raises(HTTPException) as exc_info:
        login_user(username="ghost", password="whatever", db=db)
    assert exc_info.value.status_code == 401


def test_login_wrong_password_returns_401(db):
    register(db)
    with pytest.raises(HTTPException) as exc_info:
        login_user(username="alice", password="wrongpass", db=db)
    assert exc_info.value.status_code == 401


def test_login_happy_path_returns_access_token(db):
    register(db)
    result = login_user(username="alice", password="secret123", db=db)
    assert result["msg"] == "login successful"
    payload = decode_token(result["access_token"])
    assert payload["sub"] == "alice"


def test_profile_with_valid_token(db):
    register(db)
    token = create_token({"sub": "alice"})
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
    username = get_current_user(credentials=credentials)
    assert username == "alice"
    profile = get_profile(username=username, db=db)
    assert profile.username == "alice"
    assert profile.email == "alice@example.com"


def test_profile_with_invalid_token_returns_401(db):
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials="not-a-token")
    with pytest.raises(HTTPException) as exc_info:
        get_current_user(credentials=credentials)
    assert exc_info.value.status_code == 401
