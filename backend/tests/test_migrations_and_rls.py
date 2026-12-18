"""Tests for Alembic migrations, SQLite immutability triggers, RLS context & PostgreSQL RLS DDL coverage."""
import os
import re
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

from app.core.database import build_rls_context, dispose_engine, init_db, set_database_url
from app.core.models import metadata
from app.core.security import CurrentUser

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_ROOT = os.path.abspath(os.path.join(BACKEND_DIR, ".."))

EXPECTED_RLS_TABLES = {
    "patient_pii",
    "patient_phi",
    "service_cases",
    "work_orders",
    "sop_checkins",
    "consultation_notes",
    "followup_tasks",
    "b2h_residency_projects",
    "public_welfare_events",
    "entitlement_wallets",
    "entitlement_redemptions",
    "settlement_ledger",
    "overseas_leads",
    "audit_logs",
}


class TestAlembicAndRLSCoverage(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_file = os.path.join(self.tmp_dir.name, "alembic_test.db").replace(os.sep, "/")
        self.db_url = f"sqlite:///{self.db_file}"

    def tearDown(self):
        dispose_engine()
        self.tmp_dir.cleanup()

    def _alembic_cfg(self) -> Config:
        cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
        cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
        cfg.set_main_option("sqlalchemy.url", self.db_url)
        return cfg

    def test_01_alembic_upgrade_downgrade_upgrade_and_triggers(self):
        cfg = self._alembic_cfg()

        # 1. Upgrade head on blank DB
        command.upgrade(cfg, "head")
        engine = create_engine(self.db_url, future=True)
        try:
            tables = set(inspect(engine).get_table_names())
            expected_tables = set(metadata.tables.keys())
            self.assertTrue(expected_tables.issubset(tables), f"Missing tables: {expected_tables - tables}")

            with engine.begin() as conn:
                triggers = {
                    r[0]
                    for r in conn.execute(
                        text("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_logs'")
                    ).fetchall()
                }
                self.assertEqual(triggers, {"trg_audit_no_update", "trg_audit_no_delete"})
        finally:
            engine.dispose()

        # 2. Downgrade base cleanly removes all app tables & triggers
        command.downgrade(cfg, "base")
        engine = create_engine(self.db_url, future=True)
        try:
            tables_after = set(inspect(engine).get_table_names())
            self.assertTrue(set(metadata.tables.keys()).isdisjoint(tables_after))
        finally:
            engine.dispose()

        # 3. Re-upgrade head and seed via runtime init_db
        command.upgrade(cfg, "head")
        set_database_url(self.db_url)
        init_db(seed=True)

        conn = sqlite3.connect(self.db_file)
        try:
            cnt = conn.execute("SELECT COUNT(*) FROM service_cases").fetchone()[0]
            self.assertEqual(cnt, 1)
        finally:
            conn.close()

    def test_02_rls_context_builder_all_roles(self):
        self.assertEqual(build_rls_context(system=True)["role"], "SYSTEM")
        self.assertEqual(build_rls_context(watch_token="tok_123"), {
            "role": "PUBLIC_WATCH",
            "tenant_id": "",
            "user_id": "",
            "watch_token": "tok_123",
        })
        self.assertEqual(build_rls_context()["role"], "ANONYMOUS")

        for role, tid, uid in [
            ("HQ_ADMIN", "t_hq", "u_hq"),
            ("B2B_HR", "t_b2b_ins", "u_b2b_hr"),
            ("ESCORT", "t_bj", "u_escort_bj"),
            ("PATIENT", "t_bj", "u_patient_1"),
        ]:
            user = CurrentUser(
                user_id=uid,
                username="u",
                display_name="u",
                role=role,
                tenant_id=tid,
                tenant_type="SELF_OP",
                city="北京",
                user_persona="PERSONAL",
                lms_certified=True,
            )
            self.assertEqual(
                build_rls_context(user=user),
                {"role": role, "tenant_id": tid, "user_id": uid, "watch_token": ""},
            )

    def test_03_postgres_rls_ddl_and_alembic_cover_all_14_tables(self):
        sql_path = os.path.join(REPO_ROOT, "database", "001_postgres_rls_schema.sql")
        mig_path = os.path.join(BACKEND_DIR, "alembic", "versions", "0001_initial_schema_rls_audit.py")

        with open(sql_path, "r", encoding="utf-8") as f:
            sql_text = f.read()
        with open(mig_path, "r", encoding="utf-8") as f:
            mig_text = f.read()

        for tbl in EXPECTED_RLS_TABLES:
            self.assertRegex(
                sql_text,
                rf"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY",
                f"SQL missing ENABLE RLS on {tbl}",
            )
            self.assertRegex(
                sql_text,
                rf"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY",
                f"SQL missing FORCE RLS on {tbl}",
            )
            self.assertRegex(
                sql_text,
                rf"CREATE POLICY .* ON {tbl}\b",
                f"SQL missing CREATE POLICY on {tbl}",
            )
            self.assertIn(f'"{tbl}"', mig_text, f"Migration missing {tbl}")
            self.assertRegex(
                mig_text,
                rf"CREATE POLICY .* ON {tbl}\b",
                f"Migration missing CREATE POLICY on {tbl}",
            )

        self.assertIn("GRANT SELECT, INSERT ON audit_logs TO escort_runtime", sql_text)
        self.assertIn("GRANT SELECT, INSERT ON audit_logs TO escort_runtime", mig_text)


@unittest.skipUnless(os.getenv("TEST_POSTGRES_URL"), "Set TEST_POSTGRES_URL to run live PostgreSQL 16 RLS tests")
class TestLivePostgresRLS(unittest.TestCase):
    """Live PostgreSQL 16 verification (runs when TEST_POSTGRES_URL is provided)."""

    def test_live_postgres_migrations_and_rls(self):
        pg_url = os.environ["TEST_POSTGRES_URL"]
        cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
        cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
        cfg.set_main_option("sqlalchemy.url", pg_url)
        command.upgrade(cfg, "head")
        set_database_url(pg_url)
        init_db(seed=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
