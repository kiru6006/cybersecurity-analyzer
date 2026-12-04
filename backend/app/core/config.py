from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "CyberSentinel AI API"
    api_prefix: str = "/api/v1"
    # shortcut: SQLite default for zero-infra local/CI boot; set PostgreSQL URL in Compose/K8s for DB-engine RLS
    database_url: str = "sqlite:///./cybersentinel.db"
    jwt_secret: str = "dev-only-change-in-production-32bytes-minimum-secret!"
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "cybersentinel-auth"
    jwt_ttl_minutes: int = 480
    residency_region: str = "ap-south-1"
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    model_config = SettingsConfigDict(env_prefix="CS_", env_file=".env", extra="ignore")


settings = Settings()
