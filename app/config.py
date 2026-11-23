from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    UPSTREAM_BASE_URL: str = "https://api.openai.com/v1"
    UPSTREAM_API_KEY: str | None = None
    REQUEST_TIMEOUT: float = 30.0
    # Additional allowed upstream domains (comma-separated)
    ADDITIONAL_ALLOWED_DOMAINS: str = ""
    # Allowed client API keys (comma-separated)
    ALLOWED_API_KEYS: str = ""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()