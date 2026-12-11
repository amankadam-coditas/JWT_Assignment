# JWT_Assignment

A small FastAPI service demonstrating JWT-based authentication: user registration, login (returns a signed access token) and a protected profile endpoint.

## Project info

- **Package:** `myauth` (in `myauth/`)
- **Stack:** Python 3.13+, FastAPI, Uvicorn, SQLAlchemy (SQLite), Alembic, python-jose (JWT, HS256), passlib/bcrypt
- **Port:** 1611

### Structure

```
myauth/
├── pyproject.toml
├── uv.lock
├── test.db              # SQLite database
├── src/myauth/
│   ├── main.py          # FastAPI app and routes
│   ├── auth.py          # password hashing, JWT create/decode
│   ├── database.py      # SQLAlchemy engine/session
│   ├── models.py        # User model
│   └── schema.py        # Pydantic schemas
└── tests/
```

### Endpoints

| Method | Path        | Auth   | Description                                  |
|--------|-------------|--------|----------------------------------------------|
| GET    | `/`         | No     | Health check, returns `{"msg": "OK"}`        |
| POST   | `/register` | No     | Create a user (`username`, `password`, `email` as query params) |
| POST   | `/login`    | No     | Returns `access_token` (`username`, `password` as query params) |
| GET    | `/profile`  | Bearer | Returns the current user's profile           |

Tokens carry `iss`, `sub`, `aud`, `exp`, `nbf`, `iat` and `jti` claims and expire after 15 minutes.

## How to run

Prerequisites: Python 3.13+ and [uv](https://docs.astral.sh/uv/).

```bash
cd myauth
uv sync                                   # create .venv and install dependencies
uv run uvicorn src.myauth.main:app --port 1611 --reload
```

Alternatively, with the existing virtual environment:

```bash
cd myauth
# Windows
.venv\Scripts\python -m uvicorn src.myauth.main:app --port 1611 --reload
# or via poe task
poe server
```

Then open:

- API: http://127.0.0.1:1611
- Swagger UI: http://127.0.0.1:1611/docs

### Try it

1. `POST /register?username=alice&password=secret&email=alice@example.com`
2. `POST /login?username=alice&password=secret` and copy the `access_token`
3. In Swagger UI click **Authorize** and paste the token, or call `GET /profile` with the header `Authorization: Bearer <token>`

> Note: the tables must exist in `test.db` (the `Base.metadata.create_all` call in `main.py` is commented out; manage the schema with Alembic or uncomment it on first run). The JWT secret is hardcoded in `auth.py` and should be moved to an environment variable for any real deployment.
