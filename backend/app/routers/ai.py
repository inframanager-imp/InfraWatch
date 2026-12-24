"""AI log-diagnosis assistant.

Two surfaces:
  * Admin configures the provider + keys (/ai/config). Keys are sealed at rest
    (see ai_store.py) and never returned.
  * Any signed-in user checks whether it is enabled (/ai/status) and runs a
    diagnosis on a block of log lines (/ai/diagnose).

The model call itself is not wired yet -- /ai/diagnose scrubs the lines (proving
the safety path end to end) and returns a clearly-marked stub. When keys are
added and the call is implemented, only `_run_model()` changes; the scrub, the
auth, and the response shape stay exactly as they are now.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import ai_store, schemas
from ..audit import log_action
from ..database import get_db
from ..logscrub import scrub_lines
from ..models import User
from ..security import get_current_user, require_admin

router = APIRouter(prefix="/ai", tags=["ai"])


def _config_out(db: Session) -> schemas.AiConfigOut:
    cfg = ai_store.ai_config(db)
    return schemas.AiConfigOut(**cfg)


@router.get("/config", response_model=schemas.AiConfigOut)
def read_config(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    return _config_out(db)


@router.put("/config", response_model=schemas.AiConfigOut)
def update_config(
    payload: schemas.AiConfigIn,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if payload.provider not in ai_store.PROVIDERS:
        raise HTTPException(status_code=400, detail="provider must be 'claude' or 'gemini'")
    ai_store.save_ai_config(
        db,
        provider=payload.provider,
        model_claude=payload.model_claude,
        model_gemini=payload.model_gemini,
        claude_key=payload.claude_key,
        gemini_key=payload.gemini_key,
    )
    log_action(
        db, admin.email, "ai_config_update", target=payload.provider,
        detail=(
            f"claude_key_changed={bool(payload.claude_key)} "
            f"gemini_key_changed={bool(payload.gemini_key)}"
        ),
    )
    return _config_out(db)


@router.delete("/config/keys/{provider}", response_model=schemas.AiConfigOut)
def forget_key(provider: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    if provider not in ai_store.PROVIDERS:
        raise HTTPException(status_code=400, detail="unknown provider")
    ai_store.clear_key(db, provider)
    log_action(db, admin.email, "ai_key_forget", target=provider)
    return _config_out(db)


@router.get("/status", response_model=schemas.AiStatusOut)
def status(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return schemas.AiStatusOut(**ai_store.ai_status(db))


def _run_model(provider: str, model: str, context: dict, lines: list[str]) -> schemas.DiagnosisOut:
    """Placeholder for the provider call.

    Returns a stub so the full UI flow is testable before any key is added.
    When wiring the real call, build the prompt from `context` + `lines`,
    request a structured object matching DiagnosisOut, and drop `stub`.
    """
    return schemas.DiagnosisOut(
        summary=f"Captured {len(lines)} scrubbed log lines, ready for analysis.",
        root_cause="The AI model call is not wired up yet — this is a preview of the result card.",
        severity="unknown",
        suggested_fix=[
            "Add an API key in Settings → AI Assistant (Claude or Gemini).",
            "The next update enables the live model diagnosis using these scrubbed lines.",
        ],
        confidence="low",
        evidence_lines=[],
        provider=provider,
        model=model,
        stub=True,
        note="Secrets were scrubbed from the lines before processing.",
    )


@router.post("/diagnose", response_model=schemas.DiagnosisOut)
def diagnose(
    payload: schemas.DiagnoseRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    cfg = ai_store.ai_config(db)
    provider = cfg["provider"]
    key_set = cfg["claude_key_set"] if provider == "claude" else cfg["gemini_key_set"]
    if not key_set:
        raise HTTPException(
            status_code=409,
            detail=f"No API key configured for {provider}. Add one in Settings → AI Assistant.",
        )
    if not payload.lines:
        raise HTTPException(status_code=400, detail="No log lines to diagnose.")

    # Safety gate: scrub every line before it could ever reach a provider.
    safe_lines = scrub_lines(payload.lines)
    model = ai_store.active_model(db)
    return _run_model(provider, model, payload.context or {}, safe_lines)
