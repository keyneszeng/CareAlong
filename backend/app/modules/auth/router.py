"""Authentication, RBAC profile, demo persona list, and Tier-3A hospital directory."""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.core.audit import record_audit_event
from app.core.config import settings
from app.core.database import get_conn
from app.core.security import CurrentUser, create_access_token, get_current_user, verify_password

router = APIRouter(prefix="/api/auth", tags=["Auth & Identity"])


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/login")
def login(req: LoginRequest):
    with get_conn(system=True) as conn:
        row = conn.execute(
            """
            SELECT u.*, t.tenant_type, t.name AS tenant_name
            FROM users u
            JOIN tenants t ON u.tenant_id = t.id
            WHERE u.username = :username
            """,
            {"username": req.username},
        ).fetchone()
        if not row or not verify_password(req.password, row["password_hash"]):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户名或密码错误")

        token = create_access_token(
            {
                "sub": row["id"],
                "username": row["username"],
                "display_name": row["display_name"],
                "role": row["role"],
                "tenant_id": row["tenant_id"],
                "tenant_type": row["tenant_type"],
                "city": row["city"],
                "user_persona": row["user_persona"],
                "lms_certified": bool(row["lms_certified"]),
            }
        )
        record_audit_event(
            conn,
            tenant_id=row["tenant_id"],
            actor_user_id=row["id"],
            actor_role=row["role"],
            action="USER_LOGIN",
            resource_type="USER",
            resource_id=row["id"],
            payload={"username": row["username"], "tenant_type": row["tenant_type"]},
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": row["id"],
                "username": row["username"],
                "display_name": row["display_name"],
                "role": row["role"],
                "tenant_id": row["tenant_id"],
                "tenant_name": row["tenant_name"],
                "tenant_type": row["tenant_type"],
                "city": row["city"],
                "user_persona": row["user_persona"],
                "lms_certified": bool(row["lms_certified"]),
                "lms_cert_no": row["lms_cert_no"],
            },
        }


@router.get("/me")
def me(user: CurrentUser = Depends(get_current_user)):
    return {
        "id": user.user_id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "tenant_id": user.tenant_id,
        "tenant_type": user.tenant_type,
        "city": user.city,
        "user_persona": user.user_persona,
        "lms_certified": user.lms_certified,
    }


@router.get("/demo-accounts")
def list_demo_accounts():
    """Return non-sensitive demo account directory for 6-terminal testing (disabled in production)."""
    if not settings.enable_demo_endpoints:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    with get_conn(system=True) as conn:
        rows = conn.execute(
            """
            SELECT u.username, u.display_name, u.role, u.city, u.user_persona, u.lms_certified, t.name AS tenant_name
            FROM users u
            JOIN tenants t ON u.tenant_id = t.id
            ORDER BY u.id
            """
        ).fetchall()
        return {"default_password": "Demo@2026", "accounts": rows}


@router.get("/hospitals")
def list_hospitals():
    with get_conn(system=True) as conn:
        rows = conn.execute("SELECT * FROM hospitals ORDER BY city, name").fetchall()
        return {"items": rows}
