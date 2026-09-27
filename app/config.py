"""Application settings.

All configuration comes from environment variables (or the local .env file),
never from values written in the code. This keeps passwords out of Git.
"""
from pydantic import SecretStr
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


settings = Settings()
