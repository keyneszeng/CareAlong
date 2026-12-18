"""Platform core configuration."""
import base64
import os
from dataclasses import dataclass, field
from typing import List


DEFAULT_DEV_JWT_SECRET = "dev-secret-change-me-in-production-2026"
DEFAULT_DEV_AES_KEY_B64 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")


def normalize_database_url(url: str) -> str:
    """Normalize PostgreSQL URLs to use psycopg v3 driver when no explicit driver is set."""
    cleaned = (url or "").strip()
    if cleaned.startswith("postgres://"):
        return "postgresql+psycopg://" + cleaned[len("postgres://"):]
    if cleaned.startswith("postgresql://"):
        return "postgresql+psycopg://" + cleaned[len("postgresql://"):]
    return cleaned


def _default_enable_demo() -> bool:
    env_val = os.getenv("ENABLE_DEMO_ENDPOINTS")
    if env_val is not None:
        return env_val.strip().lower() in ("1", "true", "yes")
    return os.getenv("APP_ENV", "development").strip().lower() != "production"


@dataclass
class Settings:
    app_name: str = "陪诊服务平台全栈自研系统"
    app_version: str = "1.0.0"
    app_env: str = field(default_factory=lambda: os.getenv("APP_ENV", "development"))
    database_path: str = field(
        default_factory=lambda: os.getenv(
            "DATABASE_PATH",
            os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "escort_platform.db"),
        )
    )
    database_url: str = field(default_factory=lambda: os.getenv("DATABASE_URL", ""))
    migration_database_url: str = field(default_factory=lambda: os.getenv("MIGRATION_DATABASE_URL", ""))
    jwt_secret: str = field(default_factory=lambda: os.getenv("JWT_SECRET", DEFAULT_DEV_JWT_SECRET))
    jwt_expire_seconds: int = field(default_factory=lambda: int(os.getenv("JWT_EXPIRE_SECONDS", "86400")))
    aes_master_key_b64: str = field(default_factory=lambda: os.getenv("AES_MASTER_KEY_B64", DEFAULT_DEV_AES_KEY_B64))
    geofence_max_meters: float = field(default_factory=lambda: float(os.getenv("GEOFENCE_MAX_METERS", "500")))
    settlement_lock_days: int = field(default_factory=lambda: int(os.getenv("SETTLEMENT_LOCK_DAYS", "3")))
    cors_allow_origins: str = field(
        default_factory=lambda: os.getenv("CORS_ALLOW_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000")
    )
    watch_token_expire_hours: int = field(default_factory=lambda: int(os.getenv("WATCH_TOKEN_EXPIRE_HOURS", "168")))
    enable_demo_endpoints: bool = field(default_factory=_default_enable_demo)

    @property
    def aes_key_bytes(self) -> bytes:
        raw = base64.b64decode(self.aes_master_key_b64)
        if len(raw) != 32:
            raise ValueError("AES_MASTER_KEY_B64 must decode to exactly 32 bytes (AES-256)")
        return raw

    @property
    def resolved_database_url(self) -> str:
        if self.database_url.strip():
            return normalize_database_url(self.database_url)
        abs_path = os.path.abspath(self.database_path).replace(os.sep, "/")
        return f"sqlite:///{abs_path}"

    @property
    def resolved_migration_url(self) -> str:
        if self.migration_database_url.strip():
            return normalize_database_url(self.migration_database_url)
        return self.resolved_database_url

    @property
    def cors_origins_list(self) -> List[str]:
        return [item.strip() for item in self.cors_allow_origins.split(",") if item.strip()]

    def validate_production_security(self) -> None:
        if self.app_env.strip().lower() != "production":
            return
        if self.jwt_secret == DEFAULT_DEV_JWT_SECRET or len(self.jwt_secret) < 32:
            raise RuntimeError("Production security violation: JWT_SECRET must be changed and at least 32 characters")
        if self.aes_master_key_b64 == DEFAULT_DEV_AES_KEY_B64:
            raise RuntimeError("Production security violation: AES_MASTER_KEY_B64 must not use the default dev key")
        try:
            _ = self.aes_key_bytes
        except Exception as exc:
            raise RuntimeError(f"Production security violation: invalid AES_MASTER_KEY_B64: {exc}") from exc
        if "*" in self.cors_origins_list:
            raise RuntimeError("Production security violation: CORS_ALLOW_ORIGINS must not contain '*'")


settings = Settings()
