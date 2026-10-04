"""Creating the Docker secret files from .env (threat model F-06)."""
import os

import pytest

from app.make_secrets import SECRETS, main

GOOD = {"POSTGRES_PASSWORD": "admin-password-0001", "APP_DB_PASSWORD": "app-password-0002",
        "JWT_SECRET": "j" * 40, "RECORD_HMAC_KEY": "r" * 40, "AUDIT_CHAIN_KEY": "a" * 40}


def write_env(tmp_path, values=None, extra="") -> str:
    values = {**GOOD, **(values or {})}
    lines = ["# lab settings", "POSTGRES_DB=randb", "POSTGRES_USER=ran_admin", "ENABLE_DOCS=true"]
    lines += [f"  {key}={value}" for key, value in values.items()]          # leading spaces as in a real .env
    path = tmp_path / ".env"
    path.write_text("\n".join(lines) + extra + "\n", encoding="utf-8")
    return str(path)


def run(tmp_path, *args):
    main(["--env", str(tmp_path / ".env"), "--folder", str(tmp_path / "secrets"), *args])


def test_secret_files_are_written_exactly_and_values_are_never_printed(tmp_path, capsys):
    write_env(tmp_path)
    run(tmp_path)
    for variable, file_name in SECRETS.items():
        assert (tmp_path / "secrets" / file_name).read_bytes() == GOOD[variable].encode()   # no newline
    output = capsys.readouterr().out
    assert "Created 5 secret files" in output and not any(value in output for value in GOOD.values())
    if os.name == "posix":
        assert oct((tmp_path / "secrets").stat().st_mode & 0o777) == "0o700"


def test_existing_files_are_not_overwritten_without_force(tmp_path):
    write_env(tmp_path)
    run(tmp_path)
    with pytest.raises(SystemExit, match="already exists"):
        run(tmp_path)
    run(tmp_path, "--force")


@pytest.mark.parametrize("change, message", [
    ({"JWT_SECRET": ""}, "JWT_SECRET is missing"),
    ({"APP_DB_PASSWORD": "CHANGE_ME_TOO"}, "still has the example value"),
    ({"AUDIT_CHAIN_KEY": "short"}, "at least 32 characters"),
    ({"AUDIT_CHAIN_KEY": "r" * 40}, "must all be different"),
])
def test_unsafe_values_are_refused(tmp_path, change, message):
    write_env(tmp_path, change)
    with pytest.raises(SystemExit, match=message):
        run(tmp_path)
    assert not (tmp_path / "secrets").exists()


def test_secret_lines_can_then_be_removed_from_env(tmp_path, capsys):
    env = write_env(tmp_path)
    with pytest.raises(SystemExit, match="Create the secret files first"):
        run(tmp_path, "--remove-from-env")
    run(tmp_path)
    run(tmp_path, "--remove-from-env")
    remaining = open(env, encoding="utf-8").read()
    assert not any(value in remaining for value in GOOD.values())
    assert "POSTGRES_DB=randb" in remaining and "# lab settings" in remaining
    assert "Removed 5 secret line(s)" in capsys.readouterr().out
