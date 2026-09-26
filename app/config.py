"""Application settings.

All configuration comes from environment variables (or the local .env file),
never from values written in the code. This keeps passwords out of Git.
"""
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    postgres_db: str
    postgres_user: str
    postgres_password: SecretStr  # SecretStr hides the value if settings are printed or logged
    postgres_host: str = "db"
    postgres_port: int = 5432

    enable_docs: bool = False  # interactive /docs page is off unless explicitly enabled


settings = Settings()
