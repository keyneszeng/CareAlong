"""Dual-dialect (SQLite + PostgreSQL 16 RLS) database engine, session context & seed loader."""
import os
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Connection, Engine

from app.core.audit import record_audit_event
from app.core.config import normalize_database_url, settings
from app.core.models import metadata
from app.core.security import CurrentUser, encrypt_field, hash_password, mask_phone

SQLITE_AUDIT_TRIGGERS = [
    """
    CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
    BEFORE UPDATE ON audit_logs
    BEGIN
        SELECT RAISE(ABORT, 'ISO9001 Compliance Violation: audit_logs is immutable');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
    BEFORE DELETE ON audit_logs
    BEGIN
        SELECT RAISE(ABORT, 'ISO9001 Compliance Violation: audit_logs is immutable');
    END;
    """,
]

_db_url_override: Optional[str] = None
_engine: Optional[Engine] = None
_engine_url: Optional[str] = None


def dispose_engine() -> None:
    """Dispose cached SQLAlchemy engine and release file handles (important on Windows)."""
    global _engine, _engine_url
    if _engine is not None:
        _engine.dispose()
        _engine = None
    _engine_url = None


def set_database_url(url: str) -> None:
    global _db_url_override
    dispose_engine()
    _db_url_override = normalize_database_url(url)


def set_database_path(path: str) -> None:
    abs_path = os.path.abspath(path).replace(os.sep, "/")
    set_database_url(f"sqlite:///{abs_path}")


def get_database_url() -> str:
    return _db_url_override or settings.resolved_database_url


def get_engine() -> Engine:
    global _engine, _engine_url
    url = get_database_url()
    if _engine is not None and _engine_url == url:
        return _engine

    dispose_engine()
    if url.startswith("sqlite"):
        db_file = url.replace("sqlite:///", "", 1)
        if db_file and db_file != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(db_file)), exist_ok=True)
        engine = create_engine(
            url,
            connect_args={"timeout": 30.0, "check_same_thread": False},
            future=True,
        )

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn, _conn_record):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys = ON;")
            cur.execute("PRAGMA busy_timeout = 30000;")
            cur.execute("PRAGMA journal_mode = WAL;")
            cur.execute("PRAGMA synchronous = NORMAL;")
            cur.close()

        _engine = engine
        _engine_url = url
    else:
        _engine = create_engine(
            url,
            pool_pre_ping=True,
            pool_size=10,
            max_overflow=20,
            future=True,
        )
        _engine_url = url
    return _engine


class ResultWrapper:
    """Uniform dict-based result wrapper over SQLAlchemy Result."""

    def __init__(self, sa_result: Any):
        self._res = sa_result

    def fetchone(self) -> Optional[Dict[str, Any]]:
        row = self._res.mappings().first()
        return dict(row) if row is not None else None

    def fetchall(self) -> List[Dict[str, Any]]:
        return [dict(r) for r in self._res.mappings().all()]

    def scalar(self) -> Any:
        return self._res.scalar()

    @property
    def rowcount(self) -> int:
        return self._res.rowcount


class DBSession:
    """Thin dual-dialect database wrapper carrying PostgreSQL RLS session metadata."""

    def __init__(self, sa_conn: Connection, dialect: str, rls_context: Dict[str, str]):
        self.sa_conn = sa_conn
        self.dialect = dialect
        self.rls_context = rls_context

    def execute(self, sql: str, params: Optional[Dict[str, Any]] = None) -> ResultWrapper:
        return ResultWrapper(self.sa_conn.execute(text(sql), params or {}))

    def scalar(self, sql: str, params: Optional[Dict[str, Any]] = None) -> Any:
        return self.sa_conn.execute(text(sql), params or {}).scalar()


def build_rls_context(
    user: Optional[CurrentUser] = None,
    *,
    system: bool = False,
    watch_token: Optional[str] = None,
) -> Dict[str, str]:
    if system:
        return {"role": "SYSTEM", "tenant_id": "", "user_id": "", "watch_token": ""}
    if watch_token:
        return {"role": "PUBLIC_WATCH", "tenant_id": "", "user_id": "", "watch_token": watch_token}
    if user is not None:
        return {"role": user.role, "tenant_id": user.tenant_id, "user_id": user.user_id, "watch_token": ""}
    return {"role": "ANONYMOUS", "tenant_id": "", "user_id": "", "watch_token": ""}


@contextmanager
def get_conn(
    user: Optional[CurrentUser] = None,
    *,
    system: bool = False,
    watch_token: Optional[str] = None,
) -> Iterator[DBSession]:
    """Open a transactional connection with PostgreSQL transaction-local RLS GUCs applied."""
    engine = get_engine()
    dialect = engine.dialect.name
    rls_ctx = build_rls_context(user=user, system=system, watch_token=watch_token)

    with engine.begin() as sa_conn:
        if dialect == "postgresql":
            sa_conn.execute(
                text(
                    """
                    SELECT
                        set_config('app.current_role', :role, true),
                        set_config('app.current_tenant_id', :tenant_id, true),
                        set_config('app.current_user_id', :user_id, true),
                        set_config('app.watch_token', :watch_token, true)
                    """
                ),
                rls_ctx,
            )
        yield DBSession(sa_conn, dialect, rls_ctx)


def install_sqlite_triggers(engine: Engine) -> None:
    if engine.dialect.name != "sqlite":
        return
    with engine.begin() as conn:
        for stmt in SQLITE_AUDIT_TRIGGERS:
            conn.execute(text(stmt))


def init_db(seed: bool = True, run_migrations: bool = False) -> None:
    """Initialize schema (via Alembic or metadata.create_all) and optionally seed demo records."""
    engine = get_engine()
    if run_migrations:
        from alembic import command
        from alembic.config import Config

        backend_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        alembic_cfg = Config(os.path.join(backend_dir, "alembic.ini"))
        alembic_cfg.set_main_option("script_location", os.path.join(backend_dir, "alembic"))
        alembic_cfg.set_main_option("sqlalchemy.url", get_database_url())
        command.upgrade(alembic_cfg, "head")
    elif engine.dialect.name == "sqlite":
        metadata.create_all(engine)
        install_sqlite_triggers(engine)
    else:
        # On PostgreSQL, Alembic owns schema + RLS; only create tables if DB is completely uninitialized
        if not inspect(engine).has_table("tenants"):
            metadata.create_all(engine)

    if seed:
        with get_conn(system=True) as conn:
            cnt = conn.scalar("SELECT COUNT(*) FROM tenants")
            if cnt == 0:
                _seed_initial_data(conn)


def _seed_initial_data(conn: DBSession) -> None:
    now_dt = datetime.now(timezone.utc)
    now = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    watch_exp = (now_dt + timedelta(hours=settings.watch_token_expire_hours)).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    pwd = hash_password("Demo@2026")

    tenants = [
        {"id": "t_hq", "name": "平台总部总控中心", "tenant_type": "HQ", "city": "北京", "created_at": now},
        {"id": "t_bj", "name": "北京自营医疗服务中心", "tenant_type": "SELF_OP", "city": "北京", "created_at": now},
        {"id": "t_sh", "name": "上海自营医疗服务中心", "tenant_type": "SELF_OP", "city": "上海", "created_at": now},
        {"id": "t_gz", "name": "广州自营医疗服务中心", "tenant_type": "SELF_OP", "city": "广州", "created_at": now},
        {"id": "t_cd", "name": "成都自营医疗服务中心", "tenant_type": "SELF_OP", "city": "成都", "created_at": now},
        {"id": "t_partner_hz", "name": "杭州城市合伙人中心", "tenant_type": "PARTNER", "city": "杭州", "created_at": now},
        {"id": "t_partner_nj", "name": "南京城市合伙人中心", "tenant_type": "PARTNER", "city": "南京", "created_at": now},
        {"id": "t_b2b_ins", "name": "鼎盛人寿高端健康权益部", "tenant_type": "B2B_ORG", "city": "上海", "created_at": now},
        {"id": "t_hosp_pumch", "name": "北京协和医院驻点合作部", "tenant_type": "HOSPITAL", "city": "北京", "created_at": now},
    ]
    for t in tenants:
        conn.execute(
            "INSERT INTO tenants (id, name, tenant_type, city, created_at) VALUES (:id, :name, :tenant_type, :city, :created_at)",
            t,
        )

    users_seed = [
        ("u_hq", "t_hq", "hq_admin", "总部总控管理员", "HQ_ADMIN", "PERSONAL", "北京", True, "HQ-ISO-001"),
        ("u_owner_bj", "t_bj", "owner_bj", "林婉清（主责健康管家）", "PRIMARY_OWNER", "PERSONAL", "北京", True, "CM-BJ-2026-01"),
        ("u_escort_bj", "t_bj", "escort_bj", "陈思远（三甲驻点陪诊师）", "ESCORT", "PERSONAL", "北京", True, "LMS-BJ-2026-88"),
        ("u_escort_hz", "t_partner_hz", "escort_hz", "周明哲（杭州持证陪诊师）", "ESCORT", "PERSONAL", "杭州", True, "LMS-HZ-2026-19"),
        ("u_escort_uncert", "t_partner_hz", "escort_uncert", "赵实习（未持证陪诊员）", "ESCORT", "PERSONAL", "杭州", False, None),
        ("u_partner_hz", "t_partner_hz", "partner_hz", "杭州合伙人负责人", "PARTNER_ADMIN", "PERSONAL", "杭州", True, "PT-HZ-01"),
        ("u_partner_nj", "t_partner_nj", "partner_nj", "南京合伙人负责人", "PARTNER_ADMIN", "PERSONAL", "南京", True, "PT-NJ-01"),
        ("u_b2b_hr", "t_b2b_ins", "b2b_ins", "鼎盛人寿权益运营官", "B2B_HR", "B2B_VIP", "上海", False, None),
        ("u_hosp_admin", "t_hosp_pumch", "hosp_pumch", "三甲院方科教联络员", "HOSPITAL_ADMIN", "SPECIALTY_MEMBER", "北京", False, None),
        ("u_overseas_adv", "t_hq", "overseas_adv", "Sophia Chen（海外咨询顾问）", "OVERSEAS_ADVISOR", "OVERSEAS", "新加坡", True, "INTL-007"),
        ("u_patient_1", "t_bj", "patient_family", "张先生（子女代下单）", "PATIENT", "PERSONAL", "北京", False, None),
        ("u_patient_vip", "t_b2b_ins", "patient_vip", "王女士（险企高客）", "PATIENT", "B2B_VIP", "上海", False, None),
    ]
    for uid, tid, uname, dname, role, persona, city, cert, cert_no in users_seed:
        conn.execute(
            """
            INSERT INTO users
                (id, tenant_id, username, password_hash, display_name, role, user_persona, city, lms_certified, lms_cert_no, created_at)
            VALUES
                (:id, :tenant_id, :username, :password_hash, :display_name, :role, :user_persona, :city, :lms_certified, :lms_cert_no, :created_at)
            """,
            {
                "id": uid,
                "tenant_id": tid,
                "username": uname,
                "password_hash": pwd,
                "display_name": dname,
                "role": role,
                "user_persona": persona,
                "city": city,
                "lms_certified": cert,
                "lms_cert_no": cert_no,
                "created_at": now,
            },
        )

    hospitals_seed = [
        ("h_pumch", "北京协和医院（东单院区）", "北京", "公立三甲", 39.9125, 116.4167, 500, "OPERATING", 20),
        ("h_zhongshan", "复旦大学附属中山医院", "上海", "公立三甲", 31.1973, 121.4565, 500, "OPERATING", 18),
        ("h_zju1", "浙江大学医学院附属第一医院", "杭州", "公立三甲", 30.2591, 120.1751, 500, "STATIONED", 22),
        ("h_hx", "四川大学华西医院", "成都", "公立三甲", 30.6416, 104.0609, 500, "DESIGN", 21),
    ]
    for hid, name, city, tier, lat, lng, gm, step, wait_min in hospitals_seed:
        conn.execute(
            """
            INSERT INTO hospitals (id, name, city, tier, latitude, longitude, geofence_m, residency_step, avg_wait_min)
            VALUES (:id, :name, :city, :tier, :latitude, :longitude, :geofence_m, :residency_step, :avg_wait_min)
            """,
            {
                "id": hid,
                "name": name,
                "city": city,
                "tier": tier,
                "latitude": lat,
                "longitude": lng,
                "geofence_m": gm,
                "residency_step": step,
                "avg_wait_min": wait_min,
            },
        )

    conn.execute(
        """
        INSERT INTO patient_pii (patient_id, tenant_id, owner_user_id, full_name_enc, phone_enc, id_card_enc, phone_masked, created_at)
        VALUES (:patient_id, :tenant_id, :owner_user_id, :full_name_enc, :phone_enc, :id_card_enc, :phone_masked, :created_at)
        """,
        {
            "patient_id": "pat_001",
            "tenant_id": "t_bj",
            "owner_user_id": "u_patient_1",
            "full_name_enc": encrypt_field("张建国"),
            "phone_enc": encrypt_field("13811223344"),
            "id_card_enc": encrypt_field("110101195508121234"),
            "phone_masked": mask_phone("13811223344"),
            "created_at": now,
        },
    )
    conn.execute(
        """
        INSERT INTO patient_phi (patient_id, tenant_id, specialty_tag, allergy_enc, history_enc, updated_at)
        VALUES (:patient_id, :tenant_id, :specialty_tag, :allergy_enc, :history_enc, :updated_at)
        """,
        {
            "patient_id": "pat_001",
            "tenant_id": "t_bj",
            "specialty_tag": "心内科专病管理",
            "allergy_enc": encrypt_field("青霉素过敏"),
            "history_enc": encrypt_field("高血压3年，规律服药，近期偶发胸闷需复查冠脉CTA"),
            "updated_at": now,
        },
    )

    conn.execute(
        """
        INSERT INTO service_cases
            (id, tenant_id, orderer_user_id, patient_id, primary_owner_id, hospital_id, department, service_type, status, family_watch_token, watch_token_expires_at, created_at, updated_at)
        VALUES
            (:id, :tenant_id, :orderer_user_id, :patient_id, :primary_owner_id, :hospital_id, :department, :service_type, :status, :family_watch_token, :watch_token_expires_at, :created_at, :updated_at)
        """,
        {
            "id": "case_001",
            "tenant_id": "t_bj",
            "orderer_user_id": "u_patient_1",
            "patient_id": "pat_001",
            "primary_owner_id": "u_owner_bj",
            "hospital_id": "h_pumch",
            "department": "心内科",
            "service_type": "SPECIALTY_FULL",
            "status": "IN_SERVICE",
            "family_watch_token": "watch_demo_2026_001",
            "watch_token_expires_at": watch_exp,
            "created_at": now,
            "updated_at": now,
        },
    )
    conn.execute(
        """
        INSERT INTO work_orders
            (id, case_id, owner_tenant_id, executor_tenant_id, local_executor_id, hospital_id, scheduled_at, status, virtual_phone, phi_access_active, wait_minutes, created_at)
        VALUES
            (:id, :case_id, :owner_tenant_id, :executor_tenant_id, :local_executor_id, :hospital_id, :scheduled_at, :status, :virtual_phone, :phi_access_active, :wait_minutes, :created_at)
        """,
        {
            "id": "wo_001",
            "case_id": "case_001",
            "owner_tenant_id": "t_bj",
            "executor_tenant_id": "t_bj",
            "local_executor_id": "u_escort_bj",
            "hospital_id": "h_pumch",
            "scheduled_at": now,
            "status": "IN_PROGRESS",
            "virtual_phone": "95013-8821-4092",
            "phi_access_active": True,
            "wait_minutes": 19,
            "created_at": now,
        },
    )
    conn.execute(
        """
        INSERT INTO sop_checkins (id, work_order_id, node_code, latitude, longitude, distance_m, verified, note, checked_at)
        VALUES (:id, :work_order_id, :node_code, :latitude, :longitude, :distance_m, :verified, :note, :checked_at)
        """,
        {
            "id": "chk_001",
            "work_order_id": "wo_001",
            "node_code": "ARRIVED",
            "latitude": 39.9126,
            "longitude": 116.4168,
            "distance_m": 14.2,
            "verified": True,
            "note": "已抵达门诊楼一层驻点服务台与就诊人会合",
            "checked_at": now,
        },
    )

    conn.execute(
        """
        INSERT INTO b2h_residency_projects (id, hospital_id, tenant_id, stage, lead_name, monthly_cases, satisfaction, updated_at)
        VALUES (:id, :hospital_id, :tenant_id, :stage, :lead_name, :monthly_cases, :satisfaction, :updated_at)
        """,
        {
            "id": "b2h_001",
            "hospital_id": "h_pumch",
            "tenant_id": "t_hosp_pumch",
            "stage": "OPERATING",
            "lead_name": "李主任（驻点运营负责人）",
            "monthly_cases": 186,
            "satisfaction": 99.4,
            "updated_at": now,
        },
    )
    conn.execute(
        """
        INSERT INTO public_welfare_events (id, hospital_id, tenant_id, event_type, title, event_date, participants, leads_converted)
        VALUES (:id, :hospital_id, :tenant_id, :event_type, :title, :event_date, :participants, :leads_converted)
        """,
        {
            "id": "evt_001",
            "hospital_id": "h_pumch",
            "tenant_id": "t_hosp_pumch",
            "event_type": "TCM_NIGHT_MARKET",
            "title": "冬季中医药养生文化夜市暨三甲专家义诊",
            "event_date": "2026-12-12",
            "participants": 420,
            "leads_converted": 38,
        },
    )

    exp = (now_dt + timedelta(days=365)).date().isoformat()
    for wid, org_tid, uid, pname, ptype, total_q, used_q in [
        ("wal_vip_001", "t_b2b_ins", "u_patient_vip", "鼎盛人寿私行VIP全年三甲绿通与陪诊权益", "INSURANCE_VIP", 6, 1),
        ("wal_spec_001", "t_bj", "u_patient_1", "心内科专病全年全程管理会员", "SPECIALTY_VIP", 12, 2),
    ]:
        conn.execute(
            """
            INSERT INTO entitlement_wallets (id, org_tenant_id, user_id, program_name, program_type, total_quota, used_quota, expires_at)
            VALUES (:id, :org_tenant_id, :user_id, :program_name, :program_type, :total_quota, :used_quota, :expires_at)
            """,
            {
                "id": wid,
                "org_tenant_id": org_tid,
                "user_id": uid,
                "program_name": pname,
                "program_type": ptype,
                "total_quota": total_q,
                "used_quota": used_q,
                "expires_at": exp,
            },
        )

    conn.execute(
        """
        INSERT INTO overseas_leads (id, advisor_id, source_channel, locale, timezone, client_alias, intent_summary, consent_signed, status, created_at)
        VALUES (:id, :advisor_id, :source_channel, :locale, :timezone, :client_alias, :intent_summary, :consent_signed, :status, :created_at)
        """,
        {
            "id": "lead_intl_001",
            "advisor_id": "u_overseas_adv",
            "source_channel": "YOUTUBE",
            "locale": "en",
            "timezone": "Asia/Singapore",
            "client_alias": "Mr. David Tan",
            "intent_summary": "Seeking Tier-3A oncology second opinion & bilingual escort in Shanghai",
            "consent_signed": False,
            "status": "QUALIFIED",
            "created_at": now,
        },
    )

    record_audit_event(
        conn,
        tenant_id="t_hq",
        actor_user_id="u_hq",
        actor_role="HQ_ADMIN",
        action="SYSTEM_GENESIS",
        resource_type="PLATFORM",
        resource_id="v1.0.0",
        payload={"iso9001": True, "multi_tenant_rls": True},
    )
