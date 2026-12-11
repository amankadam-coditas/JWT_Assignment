import sys
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.myauth.database import Base
from src.myauth.main import app, get_db
from src.myauth.auth import hash_refresh_token
from src.myauth.models import RefreshToken


def auth_headers(access_token):
    return {"Authorization": f"Bearer {access_token}"}


def register(client, username="alice", password="secret123", email="alice@example.com"):
    return client.post(
        "/register",
        params={"username": username, "password": password, "email": email},
    )


def login(client, username="alice", password="secret123"):
    return client.post("/login", params={"username": username, "password": password})


def test_status_endpoint_ok(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {"msg": "OK"}


def test_register_happy_path_over_http(client):
    response = register(client)
    assert response.status_code == 200
    assert response.json() == {"msg": "user registered successfully !!"}


def test_register_duplicate_username_returns_4xx_over_http(client):
    register(client)
    response = register(client)
    assert 400 <= response.status_code < 500


def test_login_unknown_user_returns_401_over_http(client):
    response = login(client, username="ghost", password="whatever")
    assert response.status_code == 401


def test_login_wrong_password_returns_401_over_http(client):
    register(client)
    response = login(client, password="wrongpass")
    assert response.status_code == 401


def test_login_returns_access_and_refresh_tokens_over_http(client, db_engine):
    register(client)
    response = login(client)
    assert response.status_code == 200
    body = response.json()
    assert body["msg"] == "login successful"
    assert body["access_token"]
    assert body["refresh_token"]
    session = sessionmaker(bind=db_engine)()
    try:
        rows = session.query(RefreshToken).all()
        assert len(rows) == 1
        assert rows[0].token_hash == hash_refresh_token(body["refresh_token"])
        assert rows[0].token_hash != body["refresh_token"]
        assert rows[0].revoked is False
    finally:
        session.close()


def test_refresh_rotates_tokens_over_http(client):
    register(client)
    tokens = login(client).json()
    response = client.post("/refresh", params={"refresh_token": tokens["refresh_token"]})
    assert response.status_code == 200
    body = response.json()
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["refresh_token"] != tokens["refresh_token"]


def test_replayed_refresh_token_returns_401_over_http(client):
    register(client)
    tokens = login(client).json()
    rotated = client.post("/refresh", params={"refresh_token": tokens["refresh_token"]}).json()
    replay = client.post("/refresh", params={"refresh_token": tokens["refresh_token"]})
    assert replay.status_code == 401
    newest = client.post("/refresh", params={"refresh_token": rotated["refresh_token"]})
    assert newest.status_code == 401


def test_logout_then_profile_returns_401_over_http(client):
    register(client)
    tokens = login(client).json()
    headers = auth_headers(tokens["access_token"])
    profile = client.get("/profile", headers=headers)
    assert profile.status_code == 200
    assert profile.json()["username"] == "alice"
    response = client.post(
        "/logout",
        params={"refresh_token": tokens["refresh_token"]},
        headers=headers,
    )
    assert response.status_code == 200
    assert response.json() == {"msg": "logout successful"}
    after = client.get("/profile", headers=headers)
    assert after.status_code == 401


def test_profile_with_invalid_bearer_token_returns_401_over_http(client):
    response = client.get("/profile", headers=auth_headers("not-a-token"))
    assert response.status_code == 401


def test_get_db_override_is_cleared_after_test():
    assert get_db not in app.dependency_overrides
