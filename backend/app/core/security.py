"""Security primitives: AES-256-GCM PII/PHI vault, HS256 JWT, RBAC, Multi-Tenant Context & Dynamic ABAC."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Iterable, Optional, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, Header, HTTPException, status

from app.core.config import settings


# ---------------------------------------------------------------------------
# 1. AES-256-GCM Field Encryption for PII & PHI Separation
# ---------------------------------------------------------------------------

def encrypt_field(plaintext: str) -> str:
    """Encrypt sensitive PII/PHI text using AES-256-GCM with a random 96-bit nonce."""
    aesgcm = AESGCM(settings.aes_key_bytes)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_field(token: str) -> str:
    """Decrypt an AES-256-GCM encrypted PII/PHI field."""
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    nonce, ciphertext = raw[:12], raw[12:]
    aesgcm = AESGCM(settings.aes_key_bytes)
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


def mask_phone(phone: str) -> str:
    digits = phone.strip()
    if len(digits) < 7:
        return "***"
    return f"{digits[:3]}****{digits[-4:]}"


def mask_id_card(id_card: str) -> str:
    raw = id_card.strip()
    if len(raw) < 8:
        return "****"
    return f"{raw[:4]}**********{raw[-4:]}"


def generate_virtual_phone() -> str:
    """Generate a temporary privacy intermediate number (95013-XXXX-XXXX) to prevent off-platform bypass."""
    part1 = secrets.randbelow(9000) + 1000
    part2 = secrets.randbelow(9000) + 1000
    return f"95013-{part1}-{part2}"


# ---------------------------------------------------------------------------
# 2. Password Hashing (PBKDF2-HMAC-SHA256)
# ---------------------------------------------------------------------------

def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${salt_val}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, salt_val, expected_hex = stored_hash.split("$", 2)
        if algo != "pbkdf2_sha256":
            return False
        actual = hash_password(password, salt_val).split("$", 2)[2]
        return hmac.compare_digest(actual, expected_hex)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# 3. Zero-Dependency HS256 JWT Implementation
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def create_access_token(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    body = {**payload, "iat": now, "exp": now + settings.jwt_expire_seconds}
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(body, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Malformed token")
        h_b64, p_b64, s_b64 = parts
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("typ") != "JWT":
            raise ValueError("Unsupported token header")
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        actual_sig = _b64url_decode(s_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            raise ValueError("Invalid signature")
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or exp < int(time.time()):
            raise ValueError("Token expired")
        return payload
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"无效或过期的访问令牌: {exc}",
        ) from exc


def to_utc_datetime(val: Union[str, datetime]) -> datetime:
    """Normalize an ISO-8601 string or datetime object to a timezone-aware UTC datetime."""
    if isinstance(val, datetime):
        dt = val
    elif isinstance(val, str):
        raw = val.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
    else:
        raise TypeError(f"Unsupported datetime value: {type(val)}")
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_utc_date(val: Union[str, date, datetime]) -> date:
    """Normalize a date string (YYYY-MM-DD), date, or datetime to a date."""
    if isinstance(val, datetime):
        return to_utc_datetime(val).date()
    if isinstance(val, date):
        return val
    if isinstance(val, str):
        raw = val.strip()
        if len(raw) >= 10 and raw[4] == "-" and raw[7] == "-":
            return date.fromisoformat(raw[:10])
        return to_utc_datetime(raw).date()
    raise TypeError(f"Unsupported date value: {type(val)}")


# ---------------------------------------------------------------------------
# 4. Server-Enforced Tenant Context & RBAC Guards
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CurrentUser:
    user_id: str
    username: str
    display_name: str
    role: str
    tenant_id: str
    tenant_type: str
    city: str
    user_persona: str
    lms_certified: bool

    @property
    def is_hq(self) -> bool:
        return self.role == "HQ_ADMIN"


def get_current_user(authorization: Optional[str] = Header(default=None)) -> CurrentUser:
    """Strictly derive tenant_id and role from verified JWT claims (ignores any client-supplied tenant_id)."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="缺少 Bearer 身份令牌")
    token = authorization.split(" ", 1)[1].strip()
    claims = decode_access_token(token)
    return CurrentUser(
        user_id=claims["sub"],
        username=claims["username"],
        display_name=claims["display_name"],
        role=claims["role"],
        tenant_id=claims["tenant_id"],
        tenant_type=claims["tenant_type"],
        city=claims["city"],
        user_persona=claims.get("user_persona", "PERSONAL"),
        lms_certified=bool(claims.get("lms_certified", False)),
    )


def require_roles(*allowed_roles: str):
    """Dependency factory enforcing RBAC role checks."""
    allowed_set = set(allowed_roles)

    def _checker(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if user.role not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"权限不足：角色 {user.role} 无权执行此操作",
            )
        return user

    return _checker


def enforce_tenant_access(user: CurrentUser, allowed_tenant_ids: Iterable[str]) -> None:
    """Deny-by-default multi-tenant isolation wall."""
    if user.is_hq:
        return
    if user.tenant_id not in set(allowed_tenant_ids):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="多租户安全隔离拦截：无权访问跨租户资源",
        )
