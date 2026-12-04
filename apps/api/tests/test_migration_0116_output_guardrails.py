"""Migration 0116_output_guardrails: a single standalone revision whose tables match the models."""

from __future__ import annotations

from importlib import import_module
from pathlib import Path

from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect

from app.core.test_settings import apply_test_settings

apply_test_settings()

from app.db.models.output_guardrails import OutputCheckResult, OutputGuardrailProfile  # noqa: E402

API_ROOT = Path(__file__).resolve().parents[1]


def test_revision_is_the_head_after_0114() -> None:
    config = Config(str(API_ROOT / "app/db/migrations/alembic.ini"))
    config.set_main_option("script_location", str(API_ROOT / "app/db/migrations"))
    script = ScriptDirectory.from_config(config)
    assert "0116_output_guardrails" in {r.revision for r in script.walk_revisions()}
    assert script.get_revision("0116_output_guardrails").down_revision == "0115_model_endpoints_app_keys"


def test_upgrade_creates_the_model_tables_and_downgrade_removes_them(tmp_path) -> None:
    migration = import_module("app.db.migrations.versions.0116_output_guardrails")
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'm.sqlite3'}")
    with engine.begin() as connection:
        context = MigrationContext.configure(connection)
        migration.op = Operations(context)  # type: ignore[attr-defined]
        migration.upgrade()
        inspector = inspect(connection)
        for model in (OutputGuardrailProfile, OutputCheckResult):
            columns = {column["name"] for column in inspector.get_columns(model.__tablename__)}
            assert columns == {column.name for column in model.__table__.columns}, model.__tablename__
        indexes = {index["name"] for index in inspector.get_indexes("output_check_results")}
        assert "idx_output_check_results_series" in indexes
        migration.downgrade()
        assert not {"output_guardrail_profiles", "output_check_results"} & set(inspect(connection).get_table_names())
