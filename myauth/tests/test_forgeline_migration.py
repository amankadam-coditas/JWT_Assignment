import sys
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.myauth.database import Base
import src.myauth.models  # noqa: F401

MYAUTH_DIR = Path(__file__).resolve().parents[1]
REVISION = "0001_add_refresh_tokens_and_blocklist"


def make_config(db_path):
    cfg = Config()
    cfg.set_main_option("script_location", str(MYAUTH_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path}")
    return cfg


@pytest.fixture()
def migrated_engine(tmp_path):
    db_path = tmp_path / "migrated.db"
    cfg = make_config(db_path)
    command.upgrade(cfg, "head")
    engine = create_engine(f"sqlite:///{db_path}")
    try:
        yield engine
    finally:
        engine.dispose()


def test_upgrade_head_creates_all_tables(migrated_engine):
    tables = set(inspect(migrated_engine).get_table_names())
    assert "users" in tables
    assert "refresh_tokens" in tables
    assert "token_blocklist" in tables


def test_upgrade_head_stamps_revision(migrated_engine):
    from sqlalchemy import text
    with migrated_engine.connect() as conn:
        rows = conn.execute(text("SELECT version_num FROM alembic_version")).fetchall()
    assert [r[0] for r in rows] == [REVISION]


def test_migrated_schema_matches_models(migrated_engine):
    insp = inspect(migrated_engine)
    for table_name, table in Base.metadata.tables.items():
        assert table_name in insp.get_table_names()
        db_cols = {c["name"] for c in insp.get_columns(table_name)}
        model_cols = {c.name for c in table.columns}
        assert model_cols <= db_cols


def test_refresh_tokens_columns(migrated_engine):
    cols = {c["name"] for c in inspect(migrated_engine).get_columns("refresh_tokens")}
    assert {"id", "username", "token_hash", "family_id", "jti",
            "expires_at", "revoked", "created_at"} <= cols


def test_token_blocklist_columns(migrated_engine):
    cols = {c["name"] for c in inspect(migrated_engine).get_columns("token_blocklist")}
    assert {"id", "jti", "expires_at", "created_at"} <= cols


def test_downgrade_base_drops_tables(tmp_path):
    db_path = tmp_path / "downgraded.db"
    cfg = make_config(db_path)
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    engine = create_engine(f"sqlite:///{db_path}")
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    assert "refresh_tokens" not in tables
    assert "token_blocklist" not in tables
