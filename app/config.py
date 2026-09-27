"""Application settings.

All configuration comes from environment variables (or the local .env file),
never from values written in the code. This keeps passwords out of Git.
"""
from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    postgres_db: str
    postgres_host: str = "db"
    postgres_port: int = 5432

    # Administrator account: used ONLY for migrations (creating tables and roles)
    postgres_user: str
    postgres_password: SecretStr  # SecretStr hides the value if settings are printed or logged

    # Application account: used by the API at runtime, with limited permissions
    app_db_user: str = "ran_app"
    app_db_password: SecretStr

    enable_docs: bool = False  # interactive /docs page is off unless explicitly enabled

    # Login and tokens
    jwt_secret: SecretStr               # signing key for access tokens (at least 32 characters)
    jwt_expire_minutes: int = 15        # short-lived tokens limit the damage if one is stolen
    lockout_threshold: int = 5          # failed logins before the account is locked
    lockout_minutes: int = 15           # how long the lock lasts

    @field_validator("jwt_secret")
    @classmethod
    def jwt_secret_must_be_long(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters long")
        return value


settings = Settings()
