-- ============================================================================
-- Initialize least-privilege, non-superuser runtime role for PostgreSQL 16 RLS
-- Alembic migrations run as the table owner (escort_app); FastAPI connects as
-- escort_runtime (NOSUPERUSER NOBYPASSRLS) so FORCE ROW LEVEL SECURITY applies.
-- ============================================================================
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'escort_runtime') THEN
        CREATE ROLE escort_runtime
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOBYPASSRLS
            PASSWORD 'RuntimePwd_ChangeMe_2026!';
    END IF;
END $$;

GRANT CONNECT ON DATABASE escort_platform TO escort_runtime;
GRANT USAGE ON SCHEMA public TO escort_runtime;
