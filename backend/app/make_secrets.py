"""Create the Docker secret files from your .env (run once, on your laptop).

Usage (in the project folder):
    python -m app.make_secrets                     # 1. writes secrets/<name>, keeps .env as it is
    python -m app.make_secrets --remove-from-env   # 2. after "docker compose up" works: removes the
                                                   #    secret lines from .env (no second copy)
    python -m app.make_secrets --add-key data_encryption_key
                                                   # adds ONE new random key file to an existing
                                                   # secrets folder (the value is never shown)

Each secret becomes one file in the "secrets" folder (ignored by Git and by the
Docker image) with no trailing newline. Values are never printed. Existing files
are not overwritten unless --force is given, and the data encryption key is never
replaced by a different one: every encrypted value would become unreadable.
"""
import argparse
import os
import secrets
import stat
import sys
from pathlib import Path

# .env variable -> secret file name (the same name the application setting has).
# File names, not passwords (Bandit B105 reviewed 5 Oct).
SECRETS = {
    "POSTGRES_PASSWORD": "postgres_password",  # nosec B105
    "APP_DB_PASSWORD": "app_db_password",  # nosec B105
    "JWT_SECRET": "jwt_secret",  # nosec B105
    "RECORD_HMAC_KEY": "record_hmac_key",
    "AUDIT_CHAIN_KEY": "audit_chain_key",
    "DATA_ENCRYPTION_KEY": "data_encryption_key",
}
# Keys: 32+ characters, all different (the database passwords are not keys)
KEYS = ("JWT_SECRET", "RECORD_HMAC_KEY", "AUDIT_CHAIN_KEY", "DATA_ENCRYPTION_KEY")
KEY_FILES = {SECRETS[name]: name for name in KEYS}
NEVER_REPLACE = {"data_encryption_key"}       # replacing it would make every encrypted value unreadable


def read_env(path: Path) -> dict:
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def problems(values: dict) -> list:
    found = []
    for name in SECRETS:
        value = values.get(name, "")
        if not value:
            found.append(f"{name} is missing in .env")
        elif value.upper().startswith("CHANGE_ME"):
            found.append(f"{name} still has the example value")
    for name in KEYS:
        if values.get(name) and len(values[name]) < 32:
            found.append(f"{name} must be at least 32 characters")
    present = [values[k] for k in KEYS if values.get(k)]
    if len(present) != len(set(present)):
        found.append("JWT_SECRET, RECORD_HMAC_KEY, AUDIT_CHAIN_KEY and DATA_ENCRYPTION_KEY must all be different")
    return found


def write_secrets(values: dict, folder: Path, force: bool) -> list:
    folder.mkdir(exist_ok=True)
    if os.name == "posix":
        folder.chmod(stat.S_IRWXU)                            # only you can open the folder on the host
    written = []
    for name, file_name in SECRETS.items():
        target = folder / file_name
        if target.exists() and not force:
            raise SystemExit(f"{target} already exists; use --force to replace it")
        if target.exists() and file_name in NEVER_REPLACE and target.read_text(encoding="utf-8") != values[name]:
            raise SystemExit(f"{target} holds a different key: replacing it would make every encrypted value "
                             "unreadable. Put the existing key in .env, or rotate keys with a migration")
        target.write_text(values[name], encoding="utf-8", newline="")     # no trailing newline
        if os.name == "posix":
            target.chmod(0o644)                               # readable by the container's own user
        written.append(file_name)
    return written


def add_key(folder: Path, file_name: str) -> Path:
    """Create one new random key file (for example after an upgrade adds a key). Never overwrites."""
    target = folder / file_name
    if not folder.is_dir():
        raise SystemExit(f"{folder} not found: create the secret files first (python -m app.make_secrets)")
    if target.exists():
        raise SystemExit(f"{target} already exists; it was not changed")
    others = {(folder / other).read_text(encoding="utf-8") for other in KEY_FILES
              if other != file_name and (folder / other).exists()}
    value = secrets.token_urlsafe(48)                         # 64 characters, 384 random bits
    while value in others:                                    # practically impossible, but checked anyway
        value = secrets.token_urlsafe(48)
    target.write_text(value, encoding="utf-8", newline="")
    if os.name == "posix":
        target.chmod(0o644)
    return target


def remove_from_env(path: Path) -> list:
    kept, removed = [], []
    for line in path.read_text(encoding="utf-8").splitlines():
        key = line.strip().split("=", 1)[0].strip()
        if "=" in line and not line.strip().startswith("#") and key in SECRETS:
            removed.append(key)
        else:
            kept.append(line)
    path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    return removed


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Create Docker secret files from .env.")
    parser.add_argument("--env", default=".env", help="path of the .env file (default .env)")
    parser.add_argument("--folder", default="secrets", help="where to write the secret files (default secrets)")
    parser.add_argument("--force", action="store_true", help="replace secret files that already exist")
    parser.add_argument("--remove-from-env", action="store_true",
                        help="remove the secret lines from .env (do this after docker compose up works)")
    parser.add_argument("--add-key", choices=sorted(KEY_FILES), metavar="NAME",
                        help="create one new random key file, for example data_encryption_key (never shown)")
    args = parser.parse_args(argv)
    env_path, folder = Path(args.env), Path(args.folder)

    if args.add_key:
        target = add_key(folder, args.add_key)
        print(f"Created {target} (random, 64 characters, value not shown)")
        print("Back up the secrets folder offline (USB drive): without this key the encrypted data cannot be read.")
        return

    if args.remove_from_env:
        missing = [f for f in SECRETS.values() if not (folder / f).exists()]
        if missing:
            raise SystemExit(f"Create the secret files first (missing: {', '.join(missing)})")
        removed = remove_from_env(env_path)
        print(f"Removed {len(removed)} secret line(s) from {env_path}: {', '.join(removed) or 'none'}")
        return

    if not env_path.exists():
        raise SystemExit(f"{env_path} not found (run this in the project folder)")
    values = read_env(env_path)
    found = problems(values)
    if found:
        raise SystemExit("Secrets not created:\n  - " + "\n  - ".join(found))
    written = write_secrets(values, folder, args.force)
    print(f"Created {len(written)} secret files in {folder}{os.sep}: {', '.join(written)} (values not shown)")
    print("Next: docker compose up --build -d   then, if it works:   python -m app.make_secrets --remove-from-env")


if __name__ == "__main__":
    main(sys.argv[1:])
