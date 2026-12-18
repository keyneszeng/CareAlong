"""ISO9001 append-only hash-chained audit logging."""
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List


def record_audit_event(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    actor_user_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    payload: Dict[str, Any],
) -> Dict[str, Any]:
    """Append an immutable SHA-256 hash-chained audit log entry."""
    cur = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY seq_id DESC LIMIT 1")
    row = cur.fetchone()
    prev_hash = row["entry_hash"] if row else "0" * 64

    created_at = datetime.now(timezone.utc).isoformat()
    payload_str = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    digest_input = f"{prev_hash}|{tenant_id}|{actor_user_id}|{action}|{resource_type}|{resource_id}|{payload_str}|{created_at}"
    entry_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()

    cur = conn.execute(
        """
        INSERT INTO audit_logs
            (tenant_id, actor_user_id, actor_role, action, resource_type, resource_id, payload_json, prev_hash, entry_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (tenant_id, actor_user_id, actor_role, action, resource_type, resource_id, payload_str, prev_hash, entry_hash, created_at),
    )
    return {
        "seq_id": cur.lastrowid,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "entry_hash": entry_hash,
        "created_at": created_at,
    }


def verify_audit_chain(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Verify cryptographic integrity of the entire ISO9001 audit log chain."""
    rows: List[sqlite3.Row] = conn.execute("SELECT * FROM audit_logs ORDER BY seq_id ASC").fetchall()
    prev = "0" * 64
    for r in rows:
        if r["prev_hash"] != prev:
            return {"valid": False, "broken_at_seq_id": r["seq_id"], "total_entries": len(rows)}
        digest_input = (
            f"{r['prev_hash']}|{r['tenant_id']}|{r['actor_user_id']}|{r['action']}|"
            f"{r['resource_type']}|{r['resource_id']}|{r['payload_json']}|{r['created_at']}"
        )
        expected = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
        if expected != r["entry_hash"]:
            return {"valid": False, "broken_at_seq_id": r["seq_id"], "total_entries": len(rows)}
        prev = r["entry_hash"]
    return {"valid": True, "total_entries": len(rows), "latest_hash": prev}
