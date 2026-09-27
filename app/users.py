"""Create user accounts from the command line.

The password is typed in hidden (never on the command line, where it would be
saved in the terminal history), checked against the password policy and stored
only as an Argon2id hash.

Usage inside the API container:
    python -m app.users create --username eng1 --role "RAN Engineer"
    python -m app.users create --username audit1 --role Auditor --generate
"""
import argparse
import getpass
import secrets

from sqlalchemy import insert, select

from app.schema import ROLES, users
from app.security import hash_password, password_problems


def create_user(conn, username: str, role: str, password: str) -> int:
    if role not in ROLES:
        raise ValueError(f"Unknown role '{role}'. Choose one of: {', '.join(ROLES)}")
    problems = password_problems(password, username)
    if problems:
        raise ValueError("Password " + "; ".join(problems))
    if conn.execute(select(users.c.user_id).where(users.c.username == username)).first():
        raise ValueError(f"User '{username}' already exists")
    user_id = conn.execute(
        insert(users).values(username=username, role=role, password_hash=hash_password(password),
                             is_active=True, failed_attempts=0)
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
            user_id = create_user(conn, args.username, args.role, password)
        except ValueError as error:
            raise SystemExit(f"User not created: {error}")
    print(f"Created user '{args.username}' (id {user_id}) with role '{args.role}'.")
    if args.generate:
        print(f"Generated password (shown only once, store it safely): {password}")


if __name__ == "__main__":
    main()
