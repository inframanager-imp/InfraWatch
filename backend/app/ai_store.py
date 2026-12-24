"""AI assistant configuration, stored in app_settings with an env fallback.

Mirrors settings_store.py, with one difference that matters: the provider API
keys are secrets, so they are sealed with secretbox before they ever hit the
database and are only opened on the server when a diagnosis call is made. A key
never travels back out to a client -- the UI learns only whether one is set,
exactly like the SMTP password.

Resolution order for every value: a row in app_settings wins; if unset, the
value from the environment (.env via config.py). An empty UI field is treated
as "keep the stored value" for keys (so an unrelated save never wipes a key)
and as the chosen value for the non-secret fields (provider, model).
"""
from sqlalchemy.orm import Session

from .config import settings
from .models import AppSetting
from .secretbox import open_secret, seal
from .settings_store import save_values

PROVIDERS = ("claude", "gemini")

# Keys written to app_settings. The *_enc rows hold sealed ciphertext.
_PROVIDER_KEY_ROW = {"claude": "ai_key_claude_enc", "gemini": "ai_key_gemini_enc"}
_ENV_KEY = {"claude": "anthropic_api_key", "gemini": "gemini_api_key"}
_MODEL_ROW = {"claude": "ai_model_claude", "gemini": "ai_model_gemini"}
_ALL_ROWS = (
    "ai_provider",
    "ai_model_claude",
    "ai_model_gemini",
    "ai_key_claude_enc",
    "ai_key_gemini_enc",
)


def _rows(db: Session) -> dict:
    return {r.key: r.value for r in db.query(AppSetting).filter(AppSetting.key.in_(_ALL_ROWS)).all()}


def _key_is_set(rows: dict, provider: str) -> bool:
    return bool(rows.get(_PROVIDER_KEY_ROW[provider]) or getattr(settings, _ENV_KEY[provider], ""))


def ai_config(db: Session) -> dict:
    """Full config for the admin settings form. Never includes a key value."""
    rows = _rows(db)
    provider = rows.get("ai_provider") or settings.ai_provider or "claude"
    if provider not in PROVIDERS:
        provider = "claude"
    return {
        "provider": provider,
        "model_claude": rows.get("ai_model_claude") or settings.ai_model_claude,
        "model_gemini": rows.get("ai_model_gemini") or settings.ai_model_gemini,
        "claude_key_set": _key_is_set(rows, "claude"),
        "gemini_key_set": _key_is_set(rows, "gemini"),
    }


def ai_status(db: Session) -> dict:
    """Lightweight status for any signed-in user: is the active provider ready?"""
    cfg = ai_config(db)
    enabled = cfg["claude_key_set"] if cfg["provider"] == "claude" else cfg["gemini_key_set"]
    return {"enabled": enabled, "provider": cfg["provider"]}


def active_model(db: Session) -> str:
    cfg = ai_config(db)
    return cfg["model_claude"] if cfg["provider"] == "claude" else cfg["model_gemini"]


def get_key(db: Session, provider: str) -> str | None:
    """Decrypted key for a server-side call. app_settings wins, else env."""
    row = db.query(AppSetting).filter(AppSetting.key == _PROVIDER_KEY_ROW[provider]).first()
    if row and row.value:
        return open_secret(row.value)
    return getattr(settings, _ENV_KEY[provider], "") or None


def save_ai_config(
    db: Session,
    *,
    provider: str,
    model_claude: str,
    model_gemini: str,
    claude_key: str | None = None,
    gemini_key: str | None = None,
) -> None:
    if provider not in PROVIDERS:
        provider = "claude"
    values = {
        "ai_provider": provider,
        "ai_model_claude": (model_claude or "").strip(),
        "ai_model_gemini": (model_gemini or "").strip(),
    }
    # A blank key field means "keep the stored key" -- only overwrite when a
    # non-empty value is supplied, so saving the provider/model never wipes it.
    if claude_key:
        values["ai_key_claude_enc"] = seal(claude_key.strip())
    if gemini_key:
        values["ai_key_gemini_enc"] = seal(gemini_key.strip())
    save_values(db, values)


def clear_key(db: Session, provider: str) -> None:
    """Remove a stored key (the UI's explicit 'forget' action)."""
    row = db.query(AppSetting).filter(AppSetting.key == _PROVIDER_KEY_ROW[provider]).first()
    if row:
        row.value = ""
        db.commit()
