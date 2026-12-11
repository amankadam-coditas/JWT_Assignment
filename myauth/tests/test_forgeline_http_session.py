import sys
from datetime import date
from pathlib import Path

from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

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


def test_01_status_endpoint_returns_200_over_http(client):
    response = client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["msg"] == "OK"
    assert body["date"] == date.today().isoformat()


def test_02_login_returns_both_tokens_and_stores_only_hash_over_http(client, db_engine):
    register_response = register(client)
    assert register_response.status_code == 200
    response = login(client)
    assert response.status_code == 200
    body = response.json()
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


def test_03_profile_with_bearer_access_token_returns_200_over_http(client):
    register(client)
    tokens = login(client).json()
    response = client.get("/profile", headers=auth_headers(tokens["access_token"]))
    assert response.status_code == 200
    assert response.json()["username"] == "alice"


def test_04_refresh_rotates_and_replay_revokes_whole_family_over_http(client):
    register(client)
    tokens = login(client).json()
    old_refresh = tokens["refresh_token"]
    rotated_response = client.post("/refresh", params={"refresh_token": old_refresh})
    assert rotated_response.status_code == 200
    rotated = rotated_response.json()
    assert rotated["access_token"]
    assert rotated["refresh_token"]
    assert rotated["refresh_token"] != old_refresh
    replay = client.post("/refresh", params={"refresh_token": old_refresh})
    assert replay.status_code == 401
    newest = client.post("/refresh", params={"refresh_token": rotated["refresh_token"]})
    assert newest.status_code == 401


def test_05_logout_then_profile_with_same_access_token_returns_401_over_http(client):
    register(client)
    tokens = login(client).json()
    headers = auth_headers(tokens["access_token"])
    response = client.post(
        "/logout",
        params={"refresh_token": tokens["refresh_token"]},
        headers=headers,
    )
    assert response.status_code == 200
    assert response.json() == {"msg": "logout successful"}
    after = client.get("/profile", headers=headers)
    assert after.status_code == 401


def test_06_login_unknown_username_returns_401_not_500_over_http(client):
    response = login(client, username="ghost", password="whatever")
    assert response.status_code == 401


def test_07_login_wrong_password_returns_401_over_http(client):
    register(client)
    response = login(client, password="wrongpass")
    assert response.status_code == 401


def test_08_register_twice_same_username_returns_4xx_over_http(client):
    first = register(client)
    assert first.status_code == 200
    second = register(client)
    assert 400 <= second.status_code < 500
    assert second.status_code == 409


def test_profile_with_invalid_bearer_token_returns_401_over_http(client):
    response = client.get("/profile", headers=auth_headers("not-a-token"))
    assert response.status_code == 401
