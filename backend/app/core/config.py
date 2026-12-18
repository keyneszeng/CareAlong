"""Platform core configuration."""
import base64
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    app_name: str = "陪诊服务平台全栈自研系统"
    app_version: str = "1.0.0"
    app_env: str = os.getenv("APP_ENV", "development")
    database_path: str = os.getenv(
        "DATABASE_PATH",
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "escort_platform.db"),
    )
    jwt_secret: str = os.getenv("JWT_SECRET", "dev-secret-change-me-in-production-2026")
    jwt_expire_seconds: int = int(os.getenv("JWT_EXPIRE_SECONDS", "86400"))
    aes_master_key_b64: str = os.getenv(
        "AES_MASTER_KEY_B64",
        base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii"),
    )
    geofence_max_meters: float = float(os.getenv("GEOFENCE_MAX_METERS", "500"))
    settlement_lock_days: int = int(os.getenv("SETTLEMENT_LOCK_DAYS", "3"))

    @property
    def aes_key_bytes(self) -> bytes:
        raw = base64.b64decode(self.aes_master_key_b64)
        if len(raw) != 32:
            raise ValueError("AES_MASTER_KEY_B64 must decode to exactly 32 bytes (AES-256)")
        return raw


settings = Settings()
