"""Create user accounts from the command line.

The password is typed in hidden (never on the command line, where it would be
saved in the terminal history), checked against the password policy and stored
only as an Argon2id hash.

A generated password is meant to be handed to someone else, so it is
temporary (threat model F-09): the user must replace it at first sign-in, within
TEMP_PASSWORD_HOURS (24 by default).

A password for someone else is typed in hidden (paste it from the clipboard, where a generator put it) and
made temporary, so it is never on the screen and the admin never knows a password still in use. Both
commands are written to the audit chain as admin actions (who: "cli"), like the same actions in the API.

Usage inside the API container:
    python -m app.users create --username eng1 --role "RAN Engineer" --temporary
    python -m app.users reset --username eng1           a new temporary password; unlocks, ends sessions
    python -m app.users create --username audit1 --role Auditor --generate     (shows the password once)
"""
import argparse
import getpass
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import insert, select, update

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
    existing = conn.execute(select(users.c.deleted_at).where(users.c.username == username)).first()
    if existing:
        raise ValueError(f"User '{username}' already exists" if existing.deleted_at is None else
                         f"The name '{username}' belonged to a deleted account: it is never given to anyone else")
    user_id = conn.execute(
        insert(users).values(username=username, role=role, password_hash=hash_password(password),
                             is_active=True, failed_attempts=0, must_change_password=temporary,
                             temp_password_expires_at=temporary_password_expiry() if temporary else None)
        .returning(users.c.user_id)).scalar_one()
    conn.commit()
    return user_id


def reset_password(conn, username: str, password: str) -> None:
    """A new temporary password for an account: it must be changed at first sign-in; the account is unlocked
    and every session it had ends at once (as POST /admin/users/{id}/reset-password)."""
    row = conn.execute(select(users.c.user_id, users.c.deleted_at).where(users.c.username == username)).first()
    if row is None:
        raise ValueError(f"User '{username}' does not exist")
    if row.deleted_at is not None:
        raise ValueError(f"User '{username}' is deleted (DC-63): the account can never be used again")
    problems = password_problems(password, username)
    if problems:
        raise ValueError("Password " + "; ".join(problems))
    conn.execute(update(users).where(users.c.username == username).values(
        password_hash=hash_password(password), failed_attempts=0, locked_until=None,
        tokens_valid_after=datetime.now(timezone.utc).replace(microsecond=0),     # every session ends
        must_change_password=True, temp_password_expires_at=temporary_password_expiry()))
    conn.commit()


def typed_password() -> str:
    password = getpass.getpass("Password (15+ characters, hidden; paste it with a right-click): ")
    if password != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords do not match")
    return password


def audited(message: str) -> None:
    """An admin action from the command line goes into the audit chain, like the API's (actor "cli")."""
    from app import audit
    from app.db import engine
    audit.append_event(engine, "WARNING", message)


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage user accounts.")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="create a user")
    create.add_argument("--username", required=True)
    create.add_argument("--role", required=True, choices=ROLES)
    create.add_argument("--temporary", action="store_true",
                        help="the typed password is temporary: the user must change it at first sign-in")
    create.add_argument("--generate", action="store_true",
                        help="generate a strong random password and show it once (temporary)")
    reset = sub.add_parser("reset", help="give an account a new temporary password (typed in hidden)")
    reset.add_argument("--username", required=True)
    args = parser.parse_args()

    from app.db import engine
    if args.command == "reset":
        password = typed_password()
        with engine.connect() as conn:
            try:
                reset_password(conn, args.username, password)
            except ValueError as error:
                raise SystemExit(f"Password not changed: {error}")
        audited(f"admin_action action=reset_password actor=cli target={args.username}")
        print(f"New temporary password set for '{args.username}': it must be changed at first sign-in, within "
              f"{settings.temp_password_hours} hours. The account is unlocked and its sessions have ended.")
        return

    temporary = args.generate or args.temporary
    password = secrets.token_urlsafe(18) if args.generate else typed_password()   # 24 random characters
    with engine.connect() as conn:
        try:
            user_id = create_user(conn, args.username, args.role, password, temporary=temporary)
        except ValueError as error:
            raise SystemExit(f"User not created: {error}")
    audited(f"admin_action action=create_user actor=cli target={args.username} "
            f"role={args.role.replace(' ', '_')}")
    print(f"Created user '{args.username}' (id {user_id}) with role '{args.role}'.")
    if args.generate:
        print(f"Generated password (shown only once, store it safely): {password}")
    if temporary:
        print(f"It is temporary: the user must change it at first sign-in, "
              f"within {settings.temp_password_hours} hours.")


if __name__ == "__main__":
    main()
