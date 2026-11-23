from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_sdms.db")

from app import models  # noqa: E402,F401
from app.database import Base, engine  # noqa: E402

Base.metadata.create_all(bind=engine)
