from __future__ import annotations

import argparse
import sys

from sqlalchemy import select

from app.database import SessionLocal
from app.models import User


def promote(username: str) -> bool:
    db = SessionLocal()
    try:
        user = db.execute(
            select(User).where(User.username == username.strip())
        ).scalar_one_or_none()
        if user is None:
            return False
        user.global_role = "admin"
        db.commit()
        return True
    finally:
        db.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Grant the admin role to an existing user."
    )
    parser.add_argument("username", help="exact username to promote")
    args = parser.parse_args()

    if not promote(args.username):
        print(f"Unknown username: {args.username}", file=sys.stderr)
        return 1
    print(f"{args.username.strip()} is now an admin.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
