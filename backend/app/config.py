"""Application settings.

Configuration never lives in the code, so no password reaches Git.

* Passwords and keys come from Docker secrets: one file per secret in
  /run/secrets, named after the setting (for example /run/secrets/jwt_secret).
  Unlike environment variables, they do not show up in `docker inspect` and are
  not handed down to every process in the container (threat model F-06).
* Everything else (database name, user names, switches) comes from environment
  variables or the local .env file. Environment variables still work for secrets
  too, which is how the tests and a local run without Docker supply them.

Key separation (threat model F-01): each container receives only the secrets it
needs. The API gets the application database password and its four keys; only
the one-off "migrate" container gets the database administrator password (and,
of the keys, only the data encryption key, to encrypt rows stored before
encryption existed).
"""
import os

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Docker secrets on the laptop; the free cloud host (HOSTING_OPTIONS.md) mounts its secret files at /etc/secrets
SECRETS_DIR = os.environ.get("SECRETS_DIR", "/run/secrets")
SSL_MODES = r"^(disable|allow|prefer|require|verify-ca|verify-full)$"
HOST = r"^[A-Za-z0-9._-]{0,253}$"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore",
                                      secrets_dir=SECRETS_DIR if os.path.isdir(SECRETS_DIR) else None)

    postgres_db: str
    postgres_host: str = "db"
    postgres_port: int = 5432
    # TLS to the database. The lab's database is on Docker's internal network (libpq's default, "prefer"); a cloud
    # database is on the internet, so it is "verify-full" there: encrypted, and only to a server whose certificate
    # is valid for postgres_host ("system" = the operating system's trusted authorities, libpq 16 and later).
    postgres_sslmode: str = Field("prefer", pattern=SSL_MODES)
    postgres_sslrootcert: str = Field("", pattern=r"^[A-Za-z0-9_./-]{0,200}$")
    # Keep idle connections open (the lab) or close each one after use (a cloud database that stops when idle,
    # Neon: an open connection would keep it running and use up its free compute hours)
    db_pooling: bool = True

    # Administrator account: given ONLY to the migrate container (creating tables and roles)
    postgres_user: str | None = None
    postgres_password: SecretStr | None = None  # SecretStr hides the value if settings are printed

    # Application account: used by the API at runtime, with limited permissions
    app_db_user: str = "ran_app"
    app_db_password: SecretStr

    enable_docs: bool = False  # interactive /docs page is off unless explicitly enabled

    # Cloudflare Access, checked by the app itself on the free cloud host (app/access_gate.py): the team's domain
    # (<team>.cloudflareaccess.com) and the "Application Audience (AUD) tag" of each Access application that may
    # reach the lab, comma-separated. Empty: no check (the lab, where only cloudflared reaches the tunnel's door).
    cf_access_team_domain: str = Field("", pattern=r"^([a-z0-9-]{1,63}\.cloudflareaccess\.com)?$")
    cf_access_audiences: str = Field("", pattern=r"^([0-9a-f]{64}(,[0-9a-f]{64}){0,4})?$")

    # Login and tokens (only the API needs the signing key)
    jwt_secret: SecretStr | None = None  # signing key for access tokens (at least 32 characters)
    # One hour (DC-44): a sign-in lasts a meeting or a demonstration (NIST SP 800-63B allows up to 12 hours at
    # AAL2). A stolen token still dies within the hour, and Sign out, a password change or a disabled account
    # end it at once (revocation by jti). It was 15 minutes until 28 Oct.
    jwt_expire_minutes: int = Field(60, ge=5, le=480)
    lockout_threshold: int = 5           # failed logins before the account is locked
    lockout_minutes: int = 15            # how long the lock lasts
    login_rate_limit: str = "10/minute"  # login attempts allowed per client address (then HTTP 429)
    temp_password_hours: int = 24        # a temporary password must be replaced within this time
    upload_max_mb: int = 100             # largest dataset upload (all six files together)

    # The antivirus of "Check a file" (ClamAV, its own container, app/antivirus.py, DC-53). Empty: none is used, and
    # the answer says so (antivirus=false), as in the tests and on a computer without the lab.
    antivirus_host: str = Field("", pattern=r"^[A-Za-z0-9._-]{0,100}$")
    antivirus_port: int = Field(3310, ge=1, le=65535)
    antivirus_timeout_seconds: int = Field(60, ge=5, le=300)

    # Integrity seals (HMAC-SHA256) on trusted records. Only the API holds this key; the
    # database stores the seals but never the key, so nobody with database access alone
    # can change a record and make a matching seal (threat model T-08, SR-06).
    record_hmac_key: SecretStr | None = None
    record_hmac_key_id: str = Field("k1", pattern=r"^[A-Za-z0-9_-]{1,20}$")   # recorded with each seal (rotation)

    # Tamper-evident audit log: every security event is chained to the previous one with
    # HMAC-SHA256 under this key (only the API holds it), and the chain head is copied
    # ("anchored") to a file on a separate volume that the database cannot reach.
    audit_chain_key: SecretStr | None = None
    audit_chain_key_id: str = Field("a1", pattern=r"^[A-Za-z0-9_-]{1,20}$")
    audit_anchor_file: str = "/anchors/chain_anchors.jsonl"
    # On the free cloud host there is no disk that survives a restart, so there the anchors go to a small second
    # database at another provider instead of the file (app/anchor_store.py, HOSTING_OPTIONS.md). Empty host: the
    # file above, as in the lab. The account may only add and read anchors.
    anchor_db_host: str = Field("", pattern=HOST)
    anchor_db_port: int = Field(5432, ge=1, le=65535)
    anchor_db_name: str = Field("postgres", pattern=r"^[A-Za-z0-9_-]{1,63}$")
    anchor_db_user: str = Field("ran_anchor", pattern=r"^[A-Za-z0-9_.-]{1,100}$")
    anchor_db_password: SecretStr | None = None
    anchor_db_sslmode: str = Field("verify-full", pattern=SSL_MODES)
    anchor_db_sslrootcert: str = Field("system", pattern=r"^[A-Za-z0-9_./-]{0,200}$")

    # Encryption at rest of sensitive fields (serial numbers): AES-256-GCM in the API, so the
    # database only ever stores ciphertext (threat model T-20, SR-09). Never given to the database.
    data_encryption_key: SecretStr | None = None
    data_encryption_key_id: str = Field("e1", pattern=r"^[A-Za-z0-9_-]{1,20}$")   # stored in every value

    # Scheduled jobs (app/jobs.py, the "jobs" container): how often each one runs, in minutes
    integrity_check_minutes: int = Field(60, ge=1, le=1440)    # seal check of every trusted record
    audit_anchor_minutes: int = Field(60, ge=1, le=1440)       # verify the audit chain and anchor its head
    token_cleanup_minutes: int = Field(60, ge=1, le=1440)      # forget revocations of expired tokens (F-08)
    behaviour_analysis_minutes: int = Field(60, ge=1, le=1440)  # look for suspicious patterns in the audit log
    jobs_heartbeat_file: str = "/run/ran/jobs_heartbeat"       # touched every loop; Docker health check reads it

    @field_validator("jwt_secret")
    @classmethod
    def jwt_secret_must_be_long(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters long")
        return value

    @field_validator("record_hmac_key", "audit_chain_key", "data_encryption_key")
    @classmethod
    def keys_must_be_long(cls, value: SecretStr | None, info) -> SecretStr | None:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError(f"{info.field_name.upper()} must be at least 32 characters long")
        return value

    @model_validator(mode="after")
    def keys_must_differ(self):
        """Key separation: one key, one purpose. A leaked token key must not also forge seals or the log."""
        keys = {name: value.get_secret_value() for name, value in (
            ("JWT_SECRET", self.jwt_secret), ("RECORD_HMAC_KEY", self.record_hmac_key),
            ("AUDIT_CHAIN_KEY", self.audit_chain_key), ("DATA_ENCRYPTION_KEY", self.data_encryption_key))
            if value is not None}
        names = list(keys)
        for i, first in enumerate(names):
            for second in names[i + 1:]:
                if keys[first] == keys[second]:
                    raise ValueError(f"{second} must be different from {first}")
        return self

    def data_encryption_secret(self) -> bytes:
        """Secret from which the field encryption key is derived. Fails clearly if this container has none."""
        if self.data_encryption_key is None:
            raise RuntimeError("DATA_ENCRYPTION_KEY is not set for this container")
        return self.data_encryption_key.get_secret_value().encode()

    def audit_signing_key(self) -> bytes:
        """The audit chain key. Fails clearly if this container was not given one."""
        if self.audit_chain_key is None:
            raise RuntimeError("AUDIT_CHAIN_KEY is not set for this container")
        return self.audit_chain_key.get_secret_value().encode()

    def record_signing_key(self) -> bytes:
        """The integrity seal key. Fails clearly if this container was not given one."""
        if self.record_hmac_key is None:
            raise RuntimeError("RECORD_HMAC_KEY is not set for this container")
        return self.record_hmac_key.get_secret_value().encode()

    def jwt_signing_key(self) -> str:
        """The token signing key. Fails clearly if this container was not given one."""
        if self.jwt_secret is None:
            raise RuntimeError("JWT_SECRET is not set for this container")
        return self.jwt_secret.get_secret_value()

    def admin_credentials(self) -> tuple[str, str]:
        """Database administrator login. Only the migrate container has it."""
        if not self.postgres_user or self.postgres_password is None:
            raise RuntimeError("Database administrator credentials are not available in this "
                               "container. Run migrations with: docker compose run --rm migrate")
        return self.postgres_user, self.postgres_password.get_secret_value()


settings = Settings()
