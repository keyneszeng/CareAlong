"""Container bootstrap: run Alembic migrations (with MIGRATION_DATABASE_URL) then start Uvicorn."""
import os
import sys

from alembic import command
from alembic.config import Config
import uvicorn

from app.core.config import settings


def main() -> None:
    settings.validate_production_security()
    backend_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    alembic_cfg = Config(os.path.join(backend_dir, "alembic.ini"))
    alembic_cfg.set_main_option("script_location", os.path.join(backend_dir, "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", settings.resolved_migration_url)
    command.upgrade(alembic_cfg, "head")

    host = os.getenv("UVICORN_HOST", "0.0.0.0")
    port = int(os.getenv("UVICORN_PORT", "8000"))
    uvicorn.run("app.main:app", host=host, port=port)


if __name__ == "__main__":
    sys.exit(main())
