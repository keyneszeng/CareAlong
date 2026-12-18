"""SQLAlchemy 2.0 Core schema metadata shared by runtime and Alembic migrations (SQLite + PostgreSQL 16)."""
from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    false,
    true,
)
from sqlalchemy.types import TypeDecorator

from app.core.security import to_utc_date, to_utc_datetime


class ISODateTime(TypeDecorator):
    """Stores native TIMESTAMPTZ on PostgreSQL and UTC ISO-8601 strings on SQLite."""

    impl = String(64)
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(DateTime(timezone=True))
        return dialect.type_descriptor(String(64))

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        dt = to_utc_datetime(value)
        if dialect.name == "postgresql":
            return dt
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return to_utc_datetime(value).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


class ISODate(TypeDecorator):
    """Stores native DATE on PostgreSQL and YYYY-MM-DD strings on SQLite."""

    impl = String(32)
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(Date())
        return dialect.type_descriptor(String(32))

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        d = to_utc_date(value)
        if dialect.name == "postgresql":
            return d
        return d.isoformat()

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return to_utc_date(value).isoformat()


metadata = MetaData()

tenants = Table(
    "tenants",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(128), nullable=False),
    Column("tenant_type", String(32), nullable=False),
    Column("city", String(64), nullable=False),
    Column("status", String(16), nullable=False, server_default="ACTIVE"),
    Column("created_at", ISODateTime(), nullable=False),
)

users = Table(
    "users",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("username", String(64), unique=True, nullable=False),
    Column("password_hash", String(256), nullable=False),
    Column("display_name", String(64), nullable=False),
    Column("role", String(32), nullable=False),
    Column("user_persona", String(32), nullable=False, server_default="PERSONAL"),
    Column("city", String(64), nullable=False),
    Column("lms_certified", Boolean(), nullable=False, server_default=false()),
    Column("lms_cert_no", String(64), nullable=True),
    Column("created_at", ISODateTime(), nullable=False),
)

hospitals = Table(
    "hospitals",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(128), nullable=False),
    Column("city", String(64), nullable=False),
    Column("tier", String(32), nullable=False, server_default="公立三甲"),
    Column("latitude", Float(), nullable=False),
    Column("longitude", Float(), nullable=False),
    Column("geofence_m", Integer(), nullable=False, server_default="500"),
    Column("residency_step", String(32), nullable=False, server_default="OPERATING"),
    Column("avg_wait_min", Integer(), nullable=False, server_default="20"),
)

patient_pii = Table(
    "patient_pii",
    metadata,
    Column("patient_id", String(64), primary_key=True),
    Column("tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("owner_user_id", String(64), ForeignKey("users.id"), nullable=False),
    Column("full_name_enc", Text(), nullable=False),
    Column("phone_enc", Text(), nullable=False),
    Column("id_card_enc", Text(), nullable=False),
    Column("phone_masked", String(32), nullable=False),
    Column("created_at", ISODateTime(), nullable=False),
)

patient_phi = Table(
    "patient_phi",
    metadata,
    Column("patient_id", String(64), ForeignKey("patient_pii.patient_id"), primary_key=True),
    Column("tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("specialty_tag", String(64), nullable=False, server_default="综合内科"),
    Column("allergy_enc", Text(), nullable=False),
    Column("history_enc", Text(), nullable=False),
    Column("updated_at", ISODateTime(), nullable=False),
)

service_cases = Table(
    "service_cases",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("orderer_user_id", String(64), ForeignKey("users.id"), nullable=False),
    Column("patient_id", String(64), ForeignKey("patient_pii.patient_id"), nullable=False),
    Column("primary_owner_id", String(64), ForeignKey("users.id"), nullable=False),
    Column("hospital_id", String(64), ForeignKey("hospitals.id"), nullable=False),
    Column("department", String(64), nullable=False),
    Column("service_type", String(32), nullable=False),
    Column("status", String(32), nullable=False, server_default="TRIAGED"),
    Column("family_watch_token", String(128), unique=True, nullable=False),
    Column("watch_token_expires_at", ISODateTime(), nullable=False),
    Column("entitlement_id", String(64), nullable=True),
    Column("created_at", ISODateTime(), nullable=False),
    Column("updated_at", ISODateTime(), nullable=False),
)

work_orders = Table(
    "work_orders",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("case_id", String(64), ForeignKey("service_cases.id"), nullable=False),
    Column("owner_tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("executor_tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("local_executor_id", String(64), ForeignKey("users.id"), nullable=True),
    Column("hospital_id", String(64), ForeignKey("hospitals.id"), nullable=False),
    Column("scheduled_at", ISODateTime(), nullable=False),
    Column("status", String(32), nullable=False, server_default="PENDING_DISPATCH"),
    Column("virtual_phone", String(32), nullable=True),
    Column("phi_access_active", Boolean(), nullable=False, server_default=false()),
    Column("wait_minutes", Integer(), nullable=True),
    Column("created_at", ISODateTime(), nullable=False),
    Column("closed_at", ISODateTime(), nullable=True),
)

sop_checkins = Table(
    "sop_checkins",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("work_order_id", String(64), ForeignKey("work_orders.id"), nullable=False),
    Column("node_code", String(32), nullable=False),
    Column("latitude", Float(), nullable=False),
    Column("longitude", Float(), nullable=False),
    Column("distance_m", Float(), nullable=False),
    Column("verified", Boolean(), nullable=False, server_default=true()),
    Column("note", Text(), nullable=True),
    Column("checked_at", ISODateTime(), nullable=False),
    UniqueConstraint("work_order_id", "node_code", name="uq_sop_checkins_wo_node"),
)

consultation_notes = Table(
    "consultation_notes",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("case_id", String(64), ForeignKey("service_cases.id"), nullable=False),
    Column("work_order_id", String(64), ForeignKey("work_orders.id"), nullable=False),
    Column("chief_complaint", Text(), nullable=False),
    Column("doctor_advice_enc", Text(), nullable=False),
    Column("medication_plan_enc", Text(), nullable=False),
    Column("next_visit_days", Integer(), nullable=False, server_default="14"),
    Column("created_by", String(64), ForeignKey("users.id"), nullable=False),
    Column("created_at", ISODateTime(), nullable=False),
)

followup_tasks = Table(
    "followup_tasks",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("case_id", String(64), ForeignKey("service_cases.id"), nullable=False),
    Column("primary_owner_id", String(64), ForeignKey("users.id"), nullable=False),
    Column("due_date", ISODate(), nullable=False),
    Column("channel", String(32), nullable=False, server_default="MINI_PROGRAM"),
    Column("status", String(32), nullable=False, server_default="PENDING"),
    Column("reminder_note", Text(), nullable=False),
    Column("created_at", ISODateTime(), nullable=False),
)

b2h_residency_projects = Table(
    "b2h_residency_projects",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("hospital_id", String(64), ForeignKey("hospitals.id"), nullable=False),
    Column("tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("stage", String(32), nullable=False),
    Column("lead_name", String(64), nullable=False),
    Column("monthly_cases", Integer(), nullable=False, server_default="0"),
    Column("satisfaction", Float(), nullable=False, server_default="99.2"),
    Column("updated_at", ISODateTime(), nullable=False),
)

public_welfare_events = Table(
    "public_welfare_events",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("hospital_id", String(64), ForeignKey("hospitals.id"), nullable=False),
    Column("tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("event_type", String(32), nullable=False),
    Column("title", String(128), nullable=False),
    Column("event_date", ISODate(), nullable=False),
    Column("participants", Integer(), nullable=False, server_default="0"),
    Column("leads_converted", Integer(), nullable=False, server_default="0"),
)

entitlement_wallets = Table(
    "entitlement_wallets",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("org_tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("user_id", String(64), ForeignKey("users.id"), nullable=False),
    Column("program_name", String(128), nullable=False),
    Column("program_type", String(32), nullable=False),
    Column("total_quota", Integer(), nullable=False),
    Column("used_quota", Integer(), nullable=False, server_default="0"),
    Column("expires_at", ISODate(), nullable=False),
)

entitlement_redemptions = Table(
    "entitlement_redemptions",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("wallet_id", String(64), ForeignKey("entitlement_wallets.id"), nullable=False),
    Column("org_tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("case_id", String(64), ForeignKey("service_cases.id"), nullable=False),
    Column("service_city", String(64), nullable=False),
    Column("redeemed_at", ISODateTime(), nullable=False),
)

settlement_ledger = Table(
    "settlement_ledger",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("work_order_id", String(64), ForeignKey("work_orders.id"), unique=True, nullable=False),
    Column("partner_tenant_id", String(64), ForeignKey("tenants.id"), nullable=False),
    Column("escort_user_id", String(64), ForeignKey("users.id"), nullable=False),
    Column("service_units", Float(), nullable=False, server_default="1.0"),
    Column("hq_ratio", Float(), nullable=False, server_default="0.25"),
    Column("partner_ratio", Float(), nullable=False, server_default="0.25"),
    Column("escort_ratio", Float(), nullable=False, server_default="0.5"),
    Column("status", String(32), nullable=False, server_default="LOCKED_T_PLUS_3"),
    Column("unlock_at", ISODateTime(), nullable=False),
    Column("created_at", ISODateTime(), nullable=False),
)

overseas_leads = Table(
    "overseas_leads",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("advisor_id", String(64), ForeignKey("users.id"), nullable=False),
    Column("source_channel", String(64), nullable=False),
    Column("locale", String(16), nullable=False, server_default="en"),
    Column("timezone", String(64), nullable=False, server_default="UTC+8"),
    Column("client_alias", String(64), nullable=False),
    Column("intent_summary", Text(), nullable=False),
    Column("consent_signed", Boolean(), nullable=False, server_default=false()),
    Column("consent_hash", String(128), nullable=True),
    Column("consent_signed_at", ISODateTime(), nullable=True),
    Column("domestic_case_id", String(64), nullable=True),
    Column("status", String(32), nullable=False, server_default="NEW"),
    Column("created_at", ISODateTime(), nullable=False),
)

audit_logs = Table(
    "audit_logs",
    metadata,
    Column("seq_id", Integer().with_variant(BigInteger(), "postgresql"), primary_key=True, autoincrement=True),
    Column("tenant_id", String(64), nullable=False),
    Column("actor_user_id", String(64), nullable=False),
    Column("actor_role", String(32), nullable=False),
    Column("action", String(64), nullable=False),
    Column("resource_type", String(64), nullable=False),
    Column("resource_id", String(64), nullable=False),
    Column("payload_json", Text(), nullable=False),
    Column("prev_hash", String(64), nullable=False),
    Column("entry_hash", String(64), nullable=False),
    Column("created_at", ISODateTime(), nullable=False),
)

Index("idx_service_cases_tenant", service_cases.c.tenant_id)
Index("idx_work_orders_exec_tenant", work_orders.c.executor_tenant_id)
Index("idx_work_orders_owner_tenant", work_orders.c.owner_tenant_id)
Index("idx_work_orders_case", work_orders.c.case_id)
Index("idx_audit_logs_tenant", audit_logs.c.tenant_id)
