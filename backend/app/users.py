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
from app.schema import ROLES, password_reset_outcome, password_reset_request, users
from app.security import hash_password, password_problems


# Same rule as the API (app/admin.py). It also means no account can be named like the
# scheduled jobs ("system:jobs"), so the audit log can always tell system actions apart.
USERNAME_RULE = re.compile(r"[A-Za-z0-9_.-]{3,50}")


def temporary_password_expiry() -> datetime:
    """When a temporary password issued now stops working."""
    return datetime.now(timezone.utc) + timedelta(hours=settings.temp_password_hours)


def live_account(conn, username: str):
    """The account with this name that is not deleted, if any: a deleted account's name may be given to a new
    account, with its own ID (DC-66), so a name alone never picks a deleted one."""
    return conn.execute(select(users).where(users.c.username == username, users.c.deleted_at.is_(None))
                        ).mappings().first()


def deleted_ids(conn, username: str) -> list:
    """The IDs of the deleted accounts that had this name, oldest first."""
    return conn.execute(select(users.c.user_id).where(users.c.username == username, users.c.deleted_at.is_not(None))
                        .order_by(users.c.user_id)).scalars().all()


def create_user(conn, username: str, role: str, password: str, temporary: bool = False) -> int:
    """Create an account. temporary=True: the password must be changed at first sign-in. A name already used by a
    deleted account may be given again: the new account has its own ID (DC-66)."""
    if not USERNAME_RULE.fullmatch(username or ""):
        raise ValueError("Username must be 3-50 characters: letters, digits, '.', '_' or '-'")
    if role not in ROLES:
        raise ValueError(f"Unknown role '{role}'. Choose one of: {', '.join(ROLES)}")
    problems = password_problems(password, username)
    if problems:
        raise ValueError("Password " + "; ".join(problems))
    if live_account(conn, username):
        raise ValueError(f"User '{username}' already exists")
    user_id = conn.execute(
        insert(users).values(username=username, role=role, password_hash=hash_password(password),
                             is_active=True, failed_attempts=0, must_change_password=temporary,
                             temp_password_expires_at=temporary_password_expiry() if temporary else None)
        .returning(users.c.user_id)).scalar_one()
    conn.commit()
    return user_id


def waiting_resets(conn, user_id: int) -> list:
    """The IDs of this account's "Forgot your password?" requests that are still waiting (DC-68)."""
    closed = select(password_reset_outcome.c.request_id)
    return conn.execute(select(password_reset_request.c.request_id)
                        .where(password_reset_request.c.user_id == user_id,
                               password_reset_request.c.request_id.not_in(closed))).scalars().all()


def close_resets(conn, user_id: int, by: str, outcome: str = "reset") -> list:
    """End this account's waiting requests (DC-68): a temporary password was given (reset) or an Admin dismissed
    them. Insert-only: the end is a new row. The caller commits."""
    waiting = waiting_resets(conn, user_id)
    for request_id in waiting:
        conn.execute(insert(password_reset_outcome).values(request_id=request_id, outcome=outcome, decided_by=by))
    return waiting


def reset_password(conn, username: str, password: str, by: str = "cli") -> list:
    """A new temporary password for an account: it must be changed at first sign-in; the account is unlocked
    and every session it had ends at once (as POST /admin/users/{id}/reset-password). A waiting "Forgot your
    password?" request of the account is closed (DC-68)."""
    row = live_account(conn, username)
    if row is None:
        raise ValueError(f"User '{username}' is deleted (DC-63): the account can never be used again"
                         if deleted_ids(conn, username) else f"User '{username}' does not exist")
    problems = password_problems(password, username)
    if problems:
        raise ValueError("Password " + "; ".join(problems))
    conn.execute(update(users).where(users.c.user_id == row["user_id"]).values(      # never a deleted one
        password_hash=hash_password(password), failed_attempts=0, locked_until=None,
        tokens_valid_after=datetime.now(timezone.utc).replace(microsecond=0),     # every session ends
        must_change_password=True, temp_password_expires_at=temporary_password_expiry()))
    closed = close_resets(conn, row["user_id"], by)
    conn.commit()
    return closed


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
                closed = reset_password(conn, args.username, password)
            except ValueError as error:
                raise SystemExit(f"Password not changed: {error}")
        extra = f" reset_requests_closed={len(closed)}" if closed else ""
        audited(f"admin_action action=reset_password actor=cli target={args.username}{extra}")
        print(f"New temporary password set for '{args.username}': it must be changed at first sign-in, within "
              f"{settings.temp_password_hours} hours. The account is unlocked and its sessions have ended.")
        if closed:
            print("Their \"Forgot your password?\" request is closed. Give the password in person.")
        return

    temporary = args.generate or args.temporary
    password = secrets.token_urlsafe(18) if args.generate else typed_password()   # 24 random characters
    with engine.connect() as conn:
        try:
            user_id = create_user(conn, args.username, args.role, password, temporary=temporary)
        except ValueError as error:
            raise SystemExit(f"User not created: {error}")
    with engine.connect() as conn:
        before = [i for i in deleted_ids(conn, args.username) if i != user_id]
    reused = f" reuses_name_of={','.join(map(str, before))}" if before else ""
    audited(f"admin_action action=create_user actor=cli target={args.username} "
            f"role={args.role.replace(' ', '_')} user_id={user_id}{reused}")
    print(f"Created user '{args.username}' (id {user_id}) with role '{args.role}'.")
    if before:
        print(f"The name belonged to deleted account(s) {', '.join(map(str, before))}: this is a new account with its "
              f"own ID, and the history before shows the old one.")
    if args.generate:
        print(f"Generated password (shown only once, store it safely): {password}")
    if temporary:
        print(f"It is temporary: the user must change it at first sign-in, "
              f"within {settings.temp_password_hours} hours.")


if __name__ == "__main__":
    main()
