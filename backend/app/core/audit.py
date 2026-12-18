"""ISO9001 append-only hash-chained audit logging (SQLite + PostgreSQL dual-dialect)."""
import hashlib
import json
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List

from app.core.security import to_utc_datetime

_sqlite_audit_lock = threading.Lock()


def canonical_ts(val: Any) -> str:
    """Format datetime or ISO string deterministically in UTC with 6-digit microseconds."""
    return to_utc_datetime(val).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def canonical_json(val: Any) -> str:
    """Format dict or JSON string deterministically for SHA-256 hashing."""
    if isinstance(val, str):
        try:
            obj = json.loads(val)
        except Exception:
            return val
    else:
        obj = val
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _compute_entry_hash(
    *,
    prev_hash: str,
    tenant_id: str,
    actor_user_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    payload_str: str,
    created_at: str,
) -> str:
    digest_input = (
        f"{prev_hash}|{tenant_id}|{actor_user_id}|{action}|"
        f"{resource_type}|{resource_id}|{payload_str}|{created_at}"
    )
    return hashlib.sha256(digest_input.encode("utf-8")).hexdigest()


def _insert_audit_row(
    conn: Any,
    *,
    tenant_id: str,
    actor_user_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    payload_str: str,
) -> Dict[str, Any]:
    if conn.dialect == "postgresql":
        conn.execute("SELECT pg_advisory_xact_lock(9001001)")
        prev_hash = conn.scalar("SELECT get_latest_audit_hash()") or ("0" * 64)
    else:
        row = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY seq_id DESC LIMIT 1").fetchone()
        prev_hash = row["entry_hash"] if row else ("0" * 64)

    created_at_dt = datetime.now(timezone.utc)
    created_at = canonical_ts(created_at_dt)
    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        payload_str=payload_str,
        created_at=created_at,
    )

    res = conn.execute(
        """
        INSERT INTO audit_logs
            (tenant_id, actor_user_id, actor_role, action, resource_type, resource_id, payload_json, prev_hash, entry_hash, created_at)
        VALUES (:tenant_id, :actor_user_id, :actor_role, :action, :resource_type, :resource_id, :payload_json, :prev_hash, :entry_hash, :created_at)
        RETURNING seq_id
        """,
        {
            "tenant_id": tenant_id,
            "actor_user_id": actor_user_id,
            "actor_role": actor_role,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "payload_json": payload_str,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "created_at": created_at_dt if conn.dialect == "postgresql" else created_at,
        },
    )
    seq_id = res.scalar()
    return {
        "seq_id": seq_id,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "entry_hash": entry_hash,
        "created_at": created_at,
    }


def record_audit_event(
    conn: Any,
    *,
    tenant_id: str,
    actor_user_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    payload: Dict[str, Any],
) -> Dict[str, Any]:
    """Append an immutable SHA-256 hash-chained audit log entry safely under concurrency."""
    payload_str = canonical_json(payload)
    if conn.dialect == "sqlite":
        with _sqlite_audit_lock:
            return _insert_audit_row(
                conn,
                tenant_id=tenant_id,
                actor_user_id=actor_user_id,
                actor_role=actor_role,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                payload_str=payload_str,
            )
    return _insert_audit_row(
        conn,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        payload_str=payload_str,
    )


def verify_audit_chain(conn: Any) -> Dict[str, Any]:
    """Verify cryptographic integrity of the entire ISO9001 audit log chain."""
    if conn.dialect == "postgresql" and conn.rls_context.get("role") not in ("HQ_ADMIN", "SYSTEM"):
        row = conn.execute(
            "SELECT valid, broken_at_seq_id, total_entries, latest_hash FROM verify_audit_chain_pg()"
        ).fetchone()
        return {
            "valid": bool(row["valid"]),
            "broken_at_seq_id": row["broken_at_seq_id"],
            "total_entries": int(row["total_entries"]),
            "latest_hash": row["latest_hash"] or ("0" * 64),
        }

    rows: List[Dict[str, Any]] = conn.execute("SELECT * FROM audit_logs ORDER BY seq_id ASC").fetchall()
    prev = "0" * 64
    for r in rows:
        if r["prev_hash"] != prev:
            return {"valid": False, "broken_at_seq_id": r["seq_id"], "total_entries": len(rows)}
        expected = _compute_entry_hash(
            prev_hash=r["prev_hash"],
            tenant_id=r["tenant_id"],
            actor_user_id=r["actor_user_id"],
            action=r["action"],
            resource_type=r["resource_type"],
            resource_id=r["resource_id"],
            payload_str=canonical_json(r["payload_json"]),
            created_at=canonical_ts(r["created_at"]),
        )
        if expected != r["entry_hash"]:
            return {"valid": False, "broken_at_seq_id": r["seq_id"], "total_entries": len(rows)}
        prev = r["entry_hash"]
    return {"valid": True, "total_entries": len(rows), "latest_hash": prev}
