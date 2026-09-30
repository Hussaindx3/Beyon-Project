"""Application settings.

All configuration comes from environment variables (or the local .env file),
never from values written in the code. This keeps passwords out of Git.

Key separation (threat model F-01): each container receives only the secrets it
needs. The API gets the application database password and the token signing key;
only the one-off "migrate" container gets the database administrator password.
"""
from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    postgres_db: str
    postgres_host: str = "db"
    postgres_port: int = 5432

    # Administrator account: given ONLY to the migrate container (creating tables and roles)
    postgres_user: str | None = None
    postgres_password: SecretStr | None = None  # SecretStr hides the value if settings are printed

    # Application account: used by the API at runtime, with limited permissions
    app_db_user: str = "ran_app"
    app_db_password: SecretStr

    enable_docs: bool = False  # interactive /docs page is off unless explicitly enabled

    # Login and tokens (only the API needs the signing key)
    jwt_secret: SecretStr | None = None  # signing key for access tokens (at least 32 characters)
    jwt_expire_minutes: int = 15         # short-lived tokens limit the damage if one is stolen
    lockout_threshold: int = 5           # failed logins before the account is locked
    lockout_minutes: int = 15            # how long the lock lasts
    login_rate_limit: str = "10/minute"  # login attempts allowed per client address (then HTTP 429)
    temp_password_hours: int = 24        # a temporary password must be replaced within this time
    upload_max_mb: int = 100             # largest dataset upload (all six files together)

    @field_validator("jwt_secret")
    @classmethod
    def jwt_secret_must_be_long(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters long")
        return value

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
