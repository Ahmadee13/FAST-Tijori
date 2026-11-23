from __future__ import annotations

import sys

from app.database import SessionLocal
from app.security.audit import verify_chain


def main() -> int:
    db = SessionLocal()
    try:
        ok, broken_id, reason = verify_chain(db)
    finally:
        db.close()

    if ok:
        print("Audit chain OK.")
        return 0
    print(f"AUDIT CHAIN FAILED at entry {broken_id}: {reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
