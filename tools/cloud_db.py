"""The cloud databases' maintenance, run from the laptop only (HOSTING_OPTIONS.md, sections 4.5 and 8).

The free cloud host never holds the database administrator's password (threat model F-01, as the lab's
"migrate" container): migrations, and the checks that compare the cloud copy with the lab, run here, inside the
lab's own API image, with only the secrets each command needs.

    .venv\\Scripts\\python -m tools.cloud_db migrate                              build/upgrade the schema on Neon
    .venv\\Scripts\\python -m tools.cloud_db db-checks                            the API account's privileges (47 checks)
    .venv\\Scripts\\python -m tools.cloud_db restore-check < chain_anchors.jsonl  chain, seals and decryption with the keys
    .venv\\Scripts\\python -m tools.cloud_db anchors-count                        how many anchors the anchor store holds
    .venv\\Scripts\\python -m tools.cloud_db anchors-import < chain_anchors.jsonl copy the lab's anchors in (once)

Files it reads (the "secrets" folder, outside Git):
    secrets\\cloud\\settings.env       hosts, names and TLS settings only (no password: such a line is refused)
    secrets\\cloud\\postgres_password  Neon's owner account (migrate only)
    secrets\\cloud\\app_db_password    Neon's ran_app account (its own, not the lab's)
    secrets\\cloud\\anchor_db_password the anchor store's ran_anchor account
    secrets\\data_encryption_key, secrets\\record_hmac_key, secrets\\audit_chain_key   the lab's own keys: the data
                                     was written with them, so the cloud copy needs the same ones
"""
import re
# Fixed docker command lines only, never a shell (Bandit B404 reviewed 7 Nov)
import subprocess  # nosec B404
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLOUD = ROOT / "secrets" / "cloud"
SETTINGS_FILE = CLOUD / "settings.env"
IMAGE = "beyon-project--api"                          # the lab's API image (docker compose build api)

# The settings file may hold these names only, and never a password or key
ALLOWED = {"POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_USER", "APP_DB_USER", "POSTGRES_SSLMODE",
           "POSTGRES_SSLROOTCERT", "ANCHOR_DB_HOST", "ANCHOR_DB_PORT", "ANCHOR_DB_NAME", "ANCHOR_DB_USER",
           "ANCHOR_DB_SSLMODE", "ANCHOR_DB_SSLROOTCERT", "RECORD_HMAC_KEY_ID", "DATA_ENCRYPTION_KEY_ID"}
VALUE = re.compile(r"^[A-Za-z0-9._/:-]{0,253}$")

# Each command: what runs in the image, and the only secrets it is given (file -> setting name)
COMMANDS = {
    "migrate": (["alembic", "upgrade", "head"],
                {CLOUD / "postgres_password": "postgres_password", CLOUD / "app_db_password": "app_db_password",
                 ROOT / "secrets" / "data_encryption_key": "data_encryption_key"}),
    "db-checks": (["python", "-m", "app.db_checks"],
                  {CLOUD / "app_db_password": "app_db_password"}),
    "restore-check": (["python", "-m", "app.restore_check"],
                      {CLOUD / "app_db_password": "app_db_password",
                       ROOT / "secrets" / "record_hmac_key": "record_hmac_key",
                       ROOT / "secrets" / "audit_chain_key": "audit_chain_key",
                       ROOT / "secrets" / "data_encryption_key": "data_encryption_key"}),
    "anchors-count": (["python", "-m", "app.anchor_store", "count"],
                      {CLOUD / "app_db_password": "app_db_password",
                       CLOUD / "anchor_db_password": "anchor_db_password"}),
    "anchors-import": (["python", "-m", "app.anchor_store", "import"],
                       {CLOUD / "app_db_password": "app_db_password",
                        CLOUD / "anchor_db_password": "anchor_db_password"}),
}


def read_settings(path: Path) -> dict:
    """The settings file, checked: known names, plain values, TLS with a verified certificate."""
    if not path.is_file():
        raise ValueError(f"{path.relative_to(ROOT)} is missing (HOSTING_OPTIONS.md, phase 3)")
    found = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, _, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if name not in ALLOWED:
            raise ValueError(f"line {number}: {name or '?'} does not belong in settings.env "
                             "(passwords and keys go in their own files)")
        if not VALUE.fullmatch(value):
            raise ValueError(f"line {number}: the value of {name} has characters that are not allowed")
        found[name] = value
    for name in ("POSTGRES_HOST", "POSTGRES_DB", "POSTGRES_USER"):
        if not found.get(name):
            raise ValueError(f"{name} is missing from settings.env")
    if found.get("POSTGRES_SSLMODE") != "verify-full":
        raise ValueError("POSTGRES_SSLMODE must be verify-full: the cloud database is on the internet")
    if found.get("ANCHOR_DB_HOST") and found.get("ANCHOR_DB_SSLMODE") != "verify-full":
        raise ValueError("ANCHOR_DB_SSLMODE must be verify-full")
    if found["POSTGRES_HOST"] in ("db", "localhost", "127.0.0.1"):
        raise ValueError("POSTGRES_HOST is the lab's own database: this tool is for the cloud copy only")
    return found


def docker_command(command: str, settings: dict, image: str = IMAGE) -> list[str]:
    """The docker run command line: a throw-away, read-only container on Docker's default network (it needs the
    internet), the settings as variables and each secret as a read-only file. No secret value is on the line."""
    argv, secrets = COMMANDS[command]
    missing = [str(path.relative_to(ROOT)) for path in secrets if not path.is_file()]
    if missing:
        raise ValueError("missing: " + ", ".join(missing))
    # The container's own small in-memory /tmp (its files are read-only), not a folder of the laptop
    # (Bandit B108 reviewed 7 Nov)
    scratch = "/tmp:size=16m"  # nosec B108
    line = ["docker", "run", "--rm", "-i", "--read-only", "--tmpfs", scratch, "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--network", "bridge", "-e", "SECRETS_DIR=/run/secrets"]
    for name, value in sorted(settings.items()):
        line += ["-e", f"{name}={value}"]
    for path, name in secrets.items():
        line += ["-v", f"{path}:/run/secrets/{name}:ro"]
    return line + [image, *argv]


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in COMMANDS:
        print(__doc__)
        return 2
    try:
        line = docker_command(argv[0], read_settings(SETTINGS_FILE))
    except ValueError as problem:
        print(f"cloud_db: {problem}")
        return 1
    # A fixed docker command line built above; standard input passes through (anchor files) (Bandit B603 reviewed 7 Nov)
    return subprocess.run(line, check=False).returncode  # nosec B603


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
