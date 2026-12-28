from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "postgresql://infrawatch:infrawatch_dev@localhost:5432/infrawatch"
    jwt_secret: str = "change-me-in-prod"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60 * 12
    admin_email: str = "admin@infrawatch.local"
    admin_password: str = "changeme123"
    cors_origins: str = "*"  # comma-separated list, or "*" for local dev
    # The interactive API docs and the OpenAPI schema are a full map of every
    # route. Off unless asked for, so a production deploy never publishes it.
    enable_docs: bool = False

    # Alert email notifications — entirely optional. Leaving smtp_host empty
    # disables sending outright (see app/notifications.py), same "degrades
    # gracefully" pattern as the agent's optional websocket-client dep.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    frontend_url: str = ""  # used to build a link back into the app in alert emails

    # AI log-diagnosis assistant — entirely optional, same "degrades
    # gracefully" pattern as SMTP above. With no key set for the active
    # provider the Diagnose button stays hidden. Keys entered in the UI are
    # stored encrypted in app_settings (see ai_store.py) and win over these
    # env values; these remain as a deploy-time fallback.
    ai_provider: str = "claude"        # "claude" | "gemini"
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    ai_model_claude: str = "claude-opus-5-5"
    ai_model_gemini: str = "gemini-3.6-flash"

    class Config:
        env_file = ".env"


settings = Settings()
