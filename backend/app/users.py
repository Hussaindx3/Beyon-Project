"""Create user accounts from the command line.

The password is typed in hidden (never on the command line, where it would be
saved in the terminal history), checked against the password policy and stored
only as an Argon2id hash.

A generated password is meant to be handed to someone else, so it is
temporary (threat model F-09): the user must replace it at first sign-in, within
TEMP_PASSWORD_HOURS (24 by default).

Usage inside the API container:
    python -m app.users create --username eng1 --role "RAN Engineer"
    python -m app.users create --username audit1 --role Auditor --generate
"""
import argparse
import getpass
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import insert, select

from app.config import settings
from app.schema import ROLES, users
from app.security import hash_password, password_problems


# Same rule as the API (app/admin.py). It also means no account can be named like the
# scheduled jobs ("system:jobs"), so the audit log can always tell system actions apart.
USERNAME_RULE = re.compile(r"[A-Za-z0-9_.-]{3,50}")


def temporary_password_expiry() -> datetime:
    """When a temporary password issued now stops working."""
    return datetime.now(timezone.utc) + timedelta(hours=settings.temp_password_hours)


def create_user(conn, username: str, role: str, password: str, temporary: bool = False) -> int:
    """Create an account. temporary=True: the password must be changed at first sign-in."""
    if not USERNAME_RULE.fullmatch(username or ""):
        raise ValueError("Username must be 3-50 characters: letters, digits, '.', '_' or '-'")
    if role not in ROLES:
        raise ValueError(f"Unknown role '{role}'. Choose one of: {', '.join(ROLES)}")
    problems = password_problems(password, username)
    if problems:
        raise ValueError("Password " + "; ".join(problems))
    if conn.execute(select(users.c.user_id).where(users.c.username == username)).first():
        raise ValueError(f"User '{username}' already exists")
    user_id = conn.execute(
        insert(users).values(username=username, role=role, password_hash=hash_password(password),
                             is_active=True, failed_attempts=0, must_change_password=temporary,
                             temp_password_expires_at=temporary_password_expiry() if temporary else None)
        .returning(users.c.user_id)).scalar_one()
    conn.commit()
    return user_id


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage user accounts.")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="create a user")
    create.add_argument("--username", required=True)
    create.add_argument("--role", required=True, choices=ROLES)
    create.add_argument("--generate", action="store_true",
                        help="generate a strong random password and show it once")
    args = parser.parse_args()

    if args.generate:
        password = secrets.token_urlsafe(18)   # 24 random characters
    else:
        password = getpass.getpass("Password (15+ characters, hidden): ")
        if password != getpass.getpass("Repeat password: "):
            raise SystemExit("Passwords do not match")

    from app.db import engine
    with engine.connect() as conn:
        try:
            user_id = create_user(conn, args.username, args.role, password, temporary=args.generate)
        except ValueError as error:
            raise SystemExit(f"User not created: {error}")
    print(f"Created user '{args.username}' (id {user_id}) with role '{args.role}'.")
    if args.generate:
        print(f"Generated password (shown only once, store it safely): {password}")
        print(f"It is temporary: the user must change it at first sign-in, "
              f"within {settings.temp_password_hours} hours.")


if __name__ == "__main__":
    main()
