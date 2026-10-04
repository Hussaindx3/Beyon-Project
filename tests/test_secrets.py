"""Creating the Docker secret files from .env (threat model F-06)."""
import os

import pytest

from app.make_secrets import KEY_FILES, SECRETS, main

GOOD = {"POSTGRES_PASSWORD": "admin-password-0001", "APP_DB_PASSWORD": "app-password-0002",
        "JWT_SECRET": "j" * 40, "RECORD_HMAC_KEY": "r" * 40, "AUDIT_CHAIN_KEY": "a" * 40,
        "DATA_ENCRYPTION_KEY": "d" * 40}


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
    assert "Created 6 secret files" in output and not any(value in output for value in GOOD.values())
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
    ({"DATA_ENCRYPTION_KEY": "j" * 40}, "must all be different"),
    ({"DATA_ENCRYPTION_KEY": ""}, "DATA_ENCRYPTION_KEY is missing"),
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
    assert "Removed 6 secret line(s)" in capsys.readouterr().out


def test_a_new_key_can_be_added_without_env_and_is_never_shown(tmp_path, capsys):
    """Upgrading a lab whose .env no longer holds secrets: only the new key file is created."""
    write_env(tmp_path)
    run(tmp_path)
    (tmp_path / "secrets" / "data_encryption_key").unlink()                  # as before this key existed
    (tmp_path / ".env").write_text("POSTGRES_DB=randb\n", encoding="utf-8")   # secrets already removed
    run(tmp_path, "--add-key", "data_encryption_key")
    value = (tmp_path / "secrets" / "data_encryption_key").read_text(encoding="utf-8")
    others = {(tmp_path / "secrets" / name).read_text(encoding="utf-8") for name in KEY_FILES
              if name != "data_encryption_key"}
    assert len(value) == 64 and value not in others and "\n" not in value
    output = capsys.readouterr().out
    assert value not in output and "value not shown" in output and "Back up" in output
    with pytest.raises(SystemExit, match="already exists"):                  # a key is never replaced this way
        run(tmp_path, "--add-key", "data_encryption_key")
    assert (tmp_path / "secrets" / "data_encryption_key").read_text(encoding="utf-8") == value
    with pytest.raises(SystemExit):
        run(tmp_path, "--add-key", "postgres_password")                     # only keys, never database passwords


def test_the_data_key_is_never_replaced_by_a_different_one(tmp_path):
    """Replacing it would make every encrypted serial number unreadable."""
    write_env(tmp_path)
    run(tmp_path)
    write_env(tmp_path, {"DATA_ENCRYPTION_KEY": "e" * 40})
    with pytest.raises(SystemExit, match="make every encrypted value unreadable"):
        run(tmp_path, "--force")
    assert (tmp_path / "secrets" / "data_encryption_key").read_text(encoding="utf-8") == "d" * 40
    write_env(tmp_path)
    run(tmp_path, "--force")                                                 # the same key again is fine
