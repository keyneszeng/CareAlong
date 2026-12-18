"""Initial CareAlong schema, ISO9001 immutable audit triggers, and PostgreSQL 16 RLS policies.

Revision ID: 0001_initial_schema_rls_audit
Revises:
Create Date: 2026-12-18 00:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.core.models import ISODate, ISODateTime

revision: str = "0001_initial_schema_rls_audit"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RLS_TABLES = [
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
]

ALL_APP_TABLES = [
    "tenants",
    "users",
    "hospitals",
    *RLS_TABLES,
]

PG_RLS_STATEMENTS = [
    'CREATE EXTENSION IF NOT EXISTS "pgcrypto"',
    """
    CREATE OR REPLACE FUNCTION prevent_audit_modification()
    RETURNS TRIGGER AS $$
    BEGIN
        RAISE EXCEPTION 'ISO9001 Compliance Violation: audit_logs is append-only and immutable';
    END;
    $$ LANGUAGE plpgsql
    """,
    "DROP TRIGGER IF EXISTS trg_audit_immutable ON audit_logs",
    """
    CREATE TRIGGER trg_audit_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_modification()
    """,
    """
    CREATE OR REPLACE FUNCTION get_latest_audit_hash()
    RETURNS VARCHAR(64)
    LANGUAGE sql
    SECURITY DEFINER
    SET search_path = public
    AS $$
        SELECT COALESCE(
            (SELECT entry_hash FROM audit_logs ORDER BY seq_id DESC LIMIT 1),
            repeat('0', 64)
        );
    $$
    """,
    """
    CREATE OR REPLACE FUNCTION verify_audit_chain_pg()
    RETURNS TABLE(valid BOOLEAN, broken_at_seq_id BIGINT, total_entries BIGINT, latest_hash VARCHAR(64))
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = public
    AS $$
    DECLARE
        r RECORD;
        v_prev VARCHAR(64) := repeat('0', 64);
        v_cnt BIGINT := 0;
        v_ts TEXT;
        v_input TEXT;
        v_expected VARCHAR(64);
    BEGIN
        FOR r IN SELECT * FROM audit_logs ORDER BY seq_id ASC LOOP
            v_cnt := v_cnt + 1;
            IF r.prev_hash <> v_prev THEN
                RETURN QUERY SELECT FALSE, r.seq_id::BIGINT, (SELECT COUNT(*) FROM audit_logs)::BIGINT, v_prev;
                RETURN;
            END IF;
            v_ts := to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"');
            v_input := r.prev_hash || '|' || r.tenant_id || '|' || r.actor_user_id || '|' || r.action || '|' || r.resource_type || '|' || r.resource_id || '|' || r.payload_json || '|' || v_ts;
            v_expected := encode(digest(convert_to(v_input, 'UTF8'), 'sha256'), 'hex');
            IF v_expected <> r.entry_hash THEN
                RETURN QUERY SELECT FALSE, r.seq_id::BIGINT, (SELECT COUNT(*) FROM audit_logs)::BIGINT, v_prev;
                RETURN;
            END IF;
            v_prev := r.entry_hash;
        END LOOP;
        RETURN QUERY SELECT TRUE, NULL::BIGINT, v_cnt, v_prev;
    END;
    $$
    """,
    """
    CREATE OR REPLACE FUNCTION app_can_access_case(p_case_id VARCHAR)
    RETURNS BOOLEAN
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = public
    AS $$
        SELECT EXISTS (
            SELECT 1 FROM service_cases sc
            WHERE sc.id = p_case_id
              AND current_setting('app.current_role', true) <> 'B2B_HR'
              AND (
                current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
                OR (current_setting('app.current_role', true) = 'PUBLIC_WATCH'
                    AND sc.family_watch_token = current_setting('app.watch_token', true))
                OR (current_setting('app.current_role', true) = 'PATIENT'
                    AND sc.orderer_user_id = current_setting('app.current_user_id', true))
                OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
                    AND (sc.primary_owner_id = current_setting('app.current_user_id', true)
                         OR sc.tenant_id = current_setting('app.current_tenant_id', true)))
                OR (current_setting('app.current_role', true) = 'PARTNER_ADMIN'
                    AND sc.tenant_id = current_setting('app.current_tenant_id', true))
                OR (current_setting('app.current_role', true) = 'OVERSEAS_ADVISOR'
                    AND sc.orderer_user_id = current_setting('app.current_user_id', true))
                OR EXISTS (
                    SELECT 1 FROM work_orders wo
                    WHERE wo.case_id = sc.id
                      AND (
                        (current_setting('app.current_role', true) = 'ESCORT'
                         AND wo.local_executor_id = current_setting('app.current_user_id', true))
                        OR (current_setting('app.current_role', true) = 'PARTNER_ADMIN'
                            AND (wo.owner_tenant_id = current_setting('app.current_tenant_id', true)
                                 OR wo.executor_tenant_id = current_setting('app.current_tenant_id', true)))
                      )
                )
              )
        );
    $$
    """,
    """
    CREATE OR REPLACE FUNCTION app_can_access_work_order(p_wo_id VARCHAR)
    RETURNS BOOLEAN
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = public
    AS $$
        SELECT EXISTS (
            SELECT 1 FROM work_orders wo
            WHERE wo.id = p_wo_id
              AND current_setting('app.current_role', true) <> 'B2B_HR'
              AND (
                current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
                OR (current_setting('app.current_role', true) = 'ESCORT'
                    AND wo.local_executor_id = current_setting('app.current_user_id', true))
                OR (current_setting('app.current_role', true) IN ('PRIMARY_OWNER', 'PARTNER_ADMIN')
                    AND (wo.owner_tenant_id = current_setting('app.current_tenant_id', true)
                         OR wo.executor_tenant_id = current_setting('app.current_tenant_id', true)))
                OR app_can_access_case(wo.case_id)
              )
        );
    $$
    """,
    """
    CREATE OR REPLACE FUNCTION app_can_access_patient(p_patient_id VARCHAR)
    RETURNS BOOLEAN
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = public
    AS $$
        SELECT EXISTS (
            SELECT 1 FROM patient_pii p
            WHERE p.patient_id = p_patient_id
              AND current_setting('app.current_role', true) <> 'B2B_HR'
              AND (
                current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
                OR (current_setting('app.current_role', true) IN ('PATIENT', 'OVERSEAS_ADVISOR')
                    AND p.owner_user_id = current_setting('app.current_user_id', true))
                OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
                    AND (p.tenant_id = current_setting('app.current_tenant_id', true)
                         OR EXISTS (
                             SELECT 1 FROM service_cases sc
                             WHERE sc.patient_id = p.patient_id
                               AND sc.primary_owner_id = current_setting('app.current_user_id', true)
                         )))
                OR (current_setting('app.current_role', true) = 'PARTNER_ADMIN'
                    AND (p.tenant_id = current_setting('app.current_tenant_id', true)
                         OR EXISTS (
                             SELECT 1 FROM service_cases sc
                             JOIN work_orders wo ON wo.case_id = sc.id
                             WHERE sc.patient_id = p.patient_id
                               AND (wo.owner_tenant_id = current_setting('app.current_tenant_id', true)
                                    OR wo.executor_tenant_id = current_setting('app.current_tenant_id', true))
                         )))
                OR (current_setting('app.current_role', true) = 'ESCORT'
                    AND EXISTS (
                        SELECT 1 FROM service_cases sc
                        JOIN work_orders wo ON wo.case_id = sc.id
                        WHERE sc.patient_id = p.patient_id
                          AND wo.local_executor_id = current_setting('app.current_user_id', true)
                          AND wo.phi_access_active = TRUE
                          AND wo.status IN ('ACCEPTED', 'IN_PROGRESS')
                    ))
              )
        );
    $$
    """,
    """
    CREATE OR REPLACE FUNCTION app_can_access_wallet(p_wallet_id VARCHAR)
    RETURNS BOOLEAN
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = public
    AS $$
        SELECT EXISTS (
            SELECT 1 FROM entitlement_wallets w
            WHERE w.id = p_wallet_id
              AND (
                current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
                OR (current_setting('app.current_role', true) = 'B2B_HR'
                    AND w.org_tenant_id = current_setting('app.current_tenant_id', true))
                OR w.user_id = current_setting('app.current_user_id', true)
              )
        );
    $$
    """,
    # Enable & force RLS on all 14 tables
    *[stmt for tbl in RLS_TABLES for stmt in (
        f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY",
    )],
    # 1. patient_pii
    """
    CREATE POLICY rls_patient_pii_access ON patient_pii
    USING (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND (
            current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
            OR (current_setting('app.current_role', true) IN ('PATIENT', 'OVERSEAS_ADVISOR')
                AND owner_user_id = current_setting('app.current_user_id', true))
            OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
                AND tenant_id = current_setting('app.current_tenant_id', true))
            OR app_can_access_patient(patient_id)
        )
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) IN ('PATIENT', 'OVERSEAS_ADVISOR')
            AND owner_user_id = current_setting('app.current_user_id', true))
        OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
            AND tenant_id = current_setting('app.current_tenant_id', true))
    )
    """,
    # 2. patient_phi
    """
    CREATE POLICY rls_patient_phi_access ON patient_phi
    USING (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND app_can_access_patient(patient_id)
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR app_can_access_patient(patient_id)
    )
    """,
    # 3. service_cases
    """
    CREATE POLICY rls_service_cases_access ON service_cases
    USING (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND app_can_access_case(id)
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) IN ('PATIENT', 'OVERSEAS_ADVISOR')
            AND orderer_user_id = current_setting('app.current_user_id', true))
        OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
            AND tenant_id = current_setting('app.current_tenant_id', true))
    )
    """,
    # 4. work_orders
    """
    CREATE POLICY rls_work_orders_access ON work_orders
    USING (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND app_can_access_work_order(id)
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) = 'ESCORT'
            AND local_executor_id = current_setting('app.current_user_id', true))
        OR (current_setting('app.current_role', true) IN ('PRIMARY_OWNER', 'PARTNER_ADMIN')
            AND (owner_tenant_id = current_setting('app.current_tenant_id', true)
                 OR executor_tenant_id = current_setting('app.current_tenant_id', true)))
        OR app_can_access_case(case_id)
    )
    """,
    # 5. sop_checkins
    """
    CREATE POLICY rls_sop_checkins_access ON sop_checkins
    USING (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND app_can_access_work_order(work_order_id)
    )
    WITH CHECK (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND app_can_access_work_order(work_order_id)
    )
    """,
    # 6. consultation_notes
    """
    CREATE POLICY rls_consultation_notes_access ON consultation_notes
    USING (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND (app_can_access_case(case_id) OR app_can_access_work_order(work_order_id))
    )
    WITH CHECK (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND app_can_access_work_order(work_order_id)
    )
    """,
    # 7. followup_tasks
    """
    CREATE POLICY rls_followup_tasks_access ON followup_tasks
    USING (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND (
            current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
            OR primary_owner_id = current_setting('app.current_user_id', true)
            OR app_can_access_case(case_id)
        )
    )
    WITH CHECK (
        current_setting('app.current_role', true) <> 'B2B_HR'
        AND app_can_access_case(case_id)
    )
    """,
    # 8. b2h_residency_projects
    """
    CREATE POLICY rls_b2h_projects_access ON b2h_residency_projects
    USING (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM', 'PRIMARY_OWNER')
        OR (current_setting('app.current_role', true) = 'HOSPITAL_ADMIN'
            AND tenant_id = current_setting('app.current_tenant_id', true))
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) = 'HOSPITAL_ADMIN'
            AND tenant_id = current_setting('app.current_tenant_id', true))
    )
    """,
    # 9. public_welfare_events
    """
    CREATE POLICY rls_welfare_events_access ON public_welfare_events
    USING (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM', 'PRIMARY_OWNER')
        OR (current_setting('app.current_role', true) = 'HOSPITAL_ADMIN'
            AND tenant_id = current_setting('app.current_tenant_id', true))
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM', 'PRIMARY_OWNER')
        OR (current_setting('app.current_role', true) = 'HOSPITAL_ADMIN'
            AND tenant_id = current_setting('app.current_tenant_id', true))
    )
    """,
    # 10. entitlement_wallets
    """
    CREATE POLICY rls_entitlement_wallets_access ON entitlement_wallets
    USING (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) = 'B2B_HR'
            AND org_tenant_id = current_setting('app.current_tenant_id', true))
        OR user_id = current_setting('app.current_user_id', true)
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR user_id = current_setting('app.current_user_id', true)
    )
    """,
    # 11. entitlement_redemptions
    """
    CREATE POLICY rls_entitlement_redemptions_access ON entitlement_redemptions
    USING (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) = 'B2B_HR'
            AND org_tenant_id = current_setting('app.current_tenant_id', true))
        OR app_can_access_wallet(wallet_id)
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR app_can_access_wallet(wallet_id)
    )
    """,
    # 12. settlement_ledger
    """
    CREATE POLICY rls_settlement_ledger_access ON settlement_ledger
    USING (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) = 'PARTNER_ADMIN'
            AND partner_tenant_id = current_setting('app.current_tenant_id', true))
        OR (current_setting('app.current_role', true) = 'ESCORT'
            AND escort_user_id = current_setting('app.current_user_id', true))
        OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
            AND app_can_access_work_order(work_order_id))
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR app_can_access_work_order(work_order_id)
    )
    """,
    # 13. overseas_leads
    """
    CREATE POLICY rls_overseas_leads_access ON overseas_leads
    USING (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) = 'OVERSEAS_ADVISOR'
            AND advisor_id = current_setting('app.current_user_id', true))
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) = 'OVERSEAS_ADVISOR'
            AND advisor_id = current_setting('app.current_user_id', true))
    )
    """,
    # 14. audit_logs
    """
    CREATE POLICY rls_audit_logs_insert ON audit_logs
    FOR INSERT
    WITH CHECK (TRUE)
    """,
    """
    CREATE POLICY rls_audit_logs_select ON audit_logs
    FOR SELECT
    USING (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR tenant_id = current_setting('app.current_tenant_id', true)
    )
    """,
    # Grant least-privilege runtime permissions if escort_runtime role exists
    """
    DO $$
    BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'escort_runtime') THEN
            GRANT USAGE ON SCHEMA public TO escort_runtime;
            GRANT SELECT, INSERT, UPDATE, DELETE ON
                tenants, users, hospitals, patient_pii, patient_phi,
                service_cases, work_orders, sop_checkins, consultation_notes,
                followup_tasks, b2h_residency_projects, public_welfare_events,
                entitlement_wallets, entitlement_redemptions, settlement_ledger, overseas_leads
            TO escort_runtime;
            GRANT SELECT, INSERT ON audit_logs TO escort_runtime;
            GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO escort_runtime;
            GRANT EXECUTE ON FUNCTION
                get_latest_audit_hash(),
                verify_audit_chain_pg(),
                app_can_access_case(VARCHAR),
                app_can_access_work_order(VARCHAR),
                app_can_access_patient(VARCHAR),
                app_can_access_wallet(VARCHAR)
            TO escort_runtime;
        END IF;
    END $$;
    """,
]


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    op.create_table(
        "tenants",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("tenant_type", sa.String(32), nullable=False),
        sa.Column("city", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="ACTIVE"),
        sa.Column("created_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "users",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("username", sa.String(64), unique=True, nullable=False),
        sa.Column("password_hash", sa.String(256), nullable=False),
        sa.Column("display_name", sa.String(64), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("user_persona", sa.String(32), nullable=False, server_default="PERSONAL"),
        sa.Column("city", sa.String(64), nullable=False),
        sa.Column("lms_certified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("lms_cert_no", sa.String(64), nullable=True),
        sa.Column("created_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "hospitals",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("city", sa.String(64), nullable=False),
        sa.Column("tier", sa.String(32), nullable=False, server_default="公立三甲"),
        sa.Column("latitude", sa.Float(), nullable=False),
        sa.Column("longitude", sa.Float(), nullable=False),
        sa.Column("geofence_m", sa.Integer(), nullable=False, server_default="500"),
        sa.Column("residency_step", sa.String(32), nullable=False, server_default="OPERATING"),
        sa.Column("avg_wait_min", sa.Integer(), nullable=False, server_default="20"),
    )

    op.create_table(
        "patient_pii",
        sa.Column("patient_id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("owner_user_id", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("full_name_enc", sa.Text(), nullable=False),
        sa.Column("phone_enc", sa.Text(), nullable=False),
        sa.Column("id_card_enc", sa.Text(), nullable=False),
        sa.Column("phone_masked", sa.String(32), nullable=False),
        sa.Column("created_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "patient_phi",
        sa.Column("patient_id", sa.String(64), sa.ForeignKey("patient_pii.patient_id"), primary_key=True),
        sa.Column("tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("specialty_tag", sa.String(64), nullable=False, server_default="综合内科"),
        sa.Column("allergy_enc", sa.Text(), nullable=False),
        sa.Column("history_enc", sa.Text(), nullable=False),
        sa.Column("updated_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "service_cases",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("orderer_user_id", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("patient_id", sa.String(64), sa.ForeignKey("patient_pii.patient_id"), nullable=False),
        sa.Column("primary_owner_id", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("hospital_id", sa.String(64), sa.ForeignKey("hospitals.id"), nullable=False),
        sa.Column("department", sa.String(64), nullable=False),
        sa.Column("service_type", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="TRIAGED"),
        sa.Column("family_watch_token", sa.String(128), unique=True, nullable=False),
        sa.Column("watch_token_expires_at", ISODateTime(), nullable=False),
        sa.Column("entitlement_id", sa.String(64), nullable=True),
        sa.Column("created_at", ISODateTime(), nullable=False),
        sa.Column("updated_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "work_orders",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("case_id", sa.String(64), sa.ForeignKey("service_cases.id"), nullable=False),
        sa.Column("owner_tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("executor_tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("local_executor_id", sa.String(64), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("hospital_id", sa.String(64), sa.ForeignKey("hospitals.id"), nullable=False),
        sa.Column("scheduled_at", ISODateTime(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="PENDING_DISPATCH"),
        sa.Column("virtual_phone", sa.String(32), nullable=True),
        sa.Column("phi_access_active", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("wait_minutes", sa.Integer(), nullable=True),
        sa.Column("created_at", ISODateTime(), nullable=False),
        sa.Column("closed_at", ISODateTime(), nullable=True),
    )

    op.create_table(
        "sop_checkins",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("work_order_id", sa.String(64), sa.ForeignKey("work_orders.id"), nullable=False),
        sa.Column("node_code", sa.String(32), nullable=False),
        sa.Column("latitude", sa.Float(), nullable=False),
        sa.Column("longitude", sa.Float(), nullable=False),
        sa.Column("distance_m", sa.Float(), nullable=False),
        sa.Column("verified", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("checked_at", ISODateTime(), nullable=False),
        sa.UniqueConstraint("work_order_id", "node_code", name="uq_sop_checkins_wo_node"),
    )

    op.create_table(
        "consultation_notes",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("case_id", sa.String(64), sa.ForeignKey("service_cases.id"), nullable=False),
        sa.Column("work_order_id", sa.String(64), sa.ForeignKey("work_orders.id"), nullable=False),
        sa.Column("chief_complaint", sa.Text(), nullable=False),
        sa.Column("doctor_advice_enc", sa.Text(), nullable=False),
        sa.Column("medication_plan_enc", sa.Text(), nullable=False),
        sa.Column("next_visit_days", sa.Integer(), nullable=False, server_default="14"),
        sa.Column("created_by", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "followup_tasks",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("case_id", sa.String(64), sa.ForeignKey("service_cases.id"), nullable=False),
        sa.Column("primary_owner_id", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("due_date", ISODate(), nullable=False),
        sa.Column("channel", sa.String(32), nullable=False, server_default="MINI_PROGRAM"),
        sa.Column("status", sa.String(32), nullable=False, server_default="PENDING"),
        sa.Column("reminder_note", sa.Text(), nullable=False),
        sa.Column("created_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "b2h_residency_projects",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("hospital_id", sa.String(64), sa.ForeignKey("hospitals.id"), nullable=False),
        sa.Column("tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("stage", sa.String(32), nullable=False),
        sa.Column("lead_name", sa.String(64), nullable=False),
        sa.Column("monthly_cases", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("satisfaction", sa.Float(), nullable=False, server_default="99.2"),
        sa.Column("updated_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "public_welfare_events",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("hospital_id", sa.String(64), sa.ForeignKey("hospitals.id"), nullable=False),
        sa.Column("tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("title", sa.String(128), nullable=False),
        sa.Column("event_date", ISODate(), nullable=False),
        sa.Column("participants", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("leads_converted", sa.Integer(), nullable=False, server_default="0"),
    )

    op.create_table(
        "entitlement_wallets",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("user_id", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("program_name", sa.String(128), nullable=False),
        sa.Column("program_type", sa.String(32), nullable=False),
        sa.Column("total_quota", sa.Integer(), nullable=False),
        sa.Column("used_quota", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("expires_at", ISODate(), nullable=False),
    )

    op.create_table(
        "entitlement_redemptions",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("wallet_id", sa.String(64), sa.ForeignKey("entitlement_wallets.id"), nullable=False),
        sa.Column("org_tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("case_id", sa.String(64), sa.ForeignKey("service_cases.id"), nullable=False),
        sa.Column("service_city", sa.String(64), nullable=False),
        sa.Column("redeemed_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "settlement_ledger",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("work_order_id", sa.String(64), sa.ForeignKey("work_orders.id"), unique=True, nullable=False),
        sa.Column("partner_tenant_id", sa.String(64), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("escort_user_id", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("service_units", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("hq_ratio", sa.Float(), nullable=False, server_default="0.25"),
        sa.Column("partner_ratio", sa.Float(), nullable=False, server_default="0.25"),
        sa.Column("escort_ratio", sa.Float(), nullable=False, server_default="0.5"),
        sa.Column("status", sa.String(32), nullable=False, server_default="LOCKED_T_PLUS_3"),
        sa.Column("unlock_at", ISODateTime(), nullable=False),
        sa.Column("created_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "overseas_leads",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("advisor_id", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("source_channel", sa.String(64), nullable=False),
        sa.Column("locale", sa.String(16), nullable=False, server_default="en"),
        sa.Column("timezone", sa.String(64), nullable=False, server_default="UTC+8"),
        sa.Column("client_alias", sa.String(64), nullable=False),
        sa.Column("intent_summary", sa.Text(), nullable=False),
        sa.Column("consent_signed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("consent_hash", sa.String(128), nullable=True),
        sa.Column("consent_signed_at", ISODateTime(), nullable=True),
        sa.Column("domestic_case_id", sa.String(64), nullable=True),
        sa.Column("status", sa.String(32), nullable=False, server_default="NEW"),
        sa.Column("created_at", ISODateTime(), nullable=False),
    )

    op.create_table(
        "audit_logs",
        sa.Column("seq_id", sa.Integer().with_variant(sa.BigInteger(), "postgresql"), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.String(64), nullable=False),
        sa.Column("actor_user_id", sa.String(64), nullable=False),
        sa.Column("actor_role", sa.String(32), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.String(64), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("entry_hash", sa.String(64), nullable=False),
        sa.Column("created_at", ISODateTime(), nullable=False),
    )

    op.create_index("idx_service_cases_tenant", "service_cases", ["tenant_id"])
    op.create_index("idx_work_orders_exec_tenant", "work_orders", ["executor_tenant_id"])
    op.create_index("idx_work_orders_owner_tenant", "work_orders", ["owner_tenant_id"])
    op.create_index("idx_work_orders_case", "work_orders", ["case_id"])
    op.create_index("idx_audit_logs_tenant", "audit_logs", ["tenant_id"])

    if dialect == "sqlite":
        op.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
            BEFORE UPDATE ON audit_logs
            BEGIN
                SELECT RAISE(ABORT, 'ISO9001 Compliance Violation: audit_logs is immutable');
            END;
            """
        )
        op.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
            BEFORE DELETE ON audit_logs
            BEGIN
                SELECT RAISE(ABORT, 'ISO9001 Compliance Violation: audit_logs is immutable');
            END;
            """
        )
    elif dialect == "postgresql":
        for stmt in PG_RLS_STATEMENTS:
            op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_no_update")
        op.execute("DROP TRIGGER IF EXISTS trg_audit_no_delete")
    elif dialect == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_immutable ON audit_logs")

    op.drop_index("idx_audit_logs_tenant", table_name="audit_logs")
    op.drop_index("idx_work_orders_case", table_name="work_orders")
    op.drop_index("idx_work_orders_owner_tenant", table_name="work_orders")
    op.drop_index("idx_work_orders_exec_tenant", table_name="work_orders")
    op.drop_index("idx_service_cases_tenant", table_name="service_cases")

    for tbl in reversed(ALL_APP_TABLES):
        op.drop_table(tbl)

    if dialect == "postgresql":
        op.execute("DROP FUNCTION IF EXISTS prevent_audit_modification()")
        op.execute("DROP FUNCTION IF EXISTS verify_audit_chain_pg()")
        op.execute("DROP FUNCTION IF EXISTS get_latest_audit_hash()")
        op.execute("DROP FUNCTION IF EXISTS app_can_access_wallet(VARCHAR)")
        op.execute("DROP FUNCTION IF EXISTS app_can_access_patient(VARCHAR)")
        op.execute("DROP FUNCTION IF EXISTS app_can_access_work_order(VARCHAR)")
        op.execute("DROP FUNCTION IF EXISTS app_can_access_case(VARCHAR)")
