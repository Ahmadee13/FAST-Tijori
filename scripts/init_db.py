from __future__ import annotations

from app.config import get_settings
from app.database import Base, engine
from app import models  # noqa: F401  registers tables with the metadata


def main() -> None:
    settings = get_settings()
    settings.storage_dir.mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(bind=engine)
    print("Database schema and storage folder are ready.")


if __name__ == "__main__":
    main()
