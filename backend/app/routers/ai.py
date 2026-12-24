"""AI log-diagnosis assistant.

Two surfaces:
  * Admin configures the provider + keys (/ai/config). Keys are sealed at rest
    (see ai_store.py) and never returned.
  * Any signed-in user checks whether it is enabled (/ai/status) and runs a
    diagnosis on a block of log lines (/ai/diagnose).

/ai/diagnose scrubs every line first (the safety gate), then sends the scrubbed
tail to the active provider. Gemini is called over its REST endpoint with the
Python stdlib (no extra dependency); Claude is called through the official
Anthropic SDK, imported lazily so a missing dependency can never break boot.
Both are asked for a structured object matching DiagnosisOut.
"""
import json
import socket
import time
import urllib.error
import urllib.request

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


_SYSTEM = (
    "You are a site-reliability assistant that diagnoses application and "
    "infrastructure log excerpts. Secrets have already been removed from the "
    "lines. Identify the single most likely problem, its root cause, a severity, "
    "and concrete, specific fixes. If the logs look healthy, say so with severity "
    "'info' and confidence 'high'. Base everything only on the provided lines — "
    "do not invent hostnames, errors, or details that are not present."
)

# The scrubber already caps the buffer (1500 lines). Cap again for the model so
# a huge INFO-heavy stream does not blow up latency/cost — the tail usually
# holds the relevant errors.
_MODEL_MAX_LINES = 200
_MODEL_MAX_CHARS = 24000

_SEVERITIES = {"info", "warning", "critical", "unknown"}
_CONFIDENCES = {"low", "medium", "high"}

# OpenAPI-subset schema Gemini validates its JSON output against.
_GEMINI_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "root_cause": {"type": "string"},
        "severity": {"type": "string", "enum": ["info", "warning", "critical", "unknown"]},
        "suggested_fix": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "evidence_lines": {"type": "array", "items": {"type": "integer"}},
    },
    "required": ["summary", "root_cause", "severity", "suggested_fix", "confidence"],
    "propertyOrdering": [
        "summary", "root_cause", "severity", "suggested_fix", "confidence", "evidence_lines",
    ],
}


def _prompt(context: dict, lines: list[str]) -> str:
    tail = lines[-_MODEL_MAX_LINES:]
    body, total = [], 0
    for i, ln in enumerate(tail, 1):
        total += len(ln)
        if total > _MODEL_MAX_CHARS:
            break
        body.append(f"{i}: {ln}")
    ctx = ", ".join(f"{k}={v}" for k, v in (context or {}).items() if v) or "n/a"
    return (
        f"Context: {ctx}\n\n"
        "Log lines (numbered; any evidence_lines you return must reference these "
        "line numbers):\n" + "\n".join(body)
    )


# Transient provider conditions that are worth retrying with backoff.
_RETRY_CODES = {429, 500, 503}
_RETRY_BACKOFF = (2, 5)  # seconds before attempt 2 and 3
_HTTP_TIMEOUT = 90       # gemini-3.8-flash can be slow on a cold/first call


def _post_json(url: str, headers: dict, body: dict) -> dict:
    """POST JSON with a short retry on transient (429/5xx/timeout) failures."""
    data = json.dumps(body).encode()
    last_exc: Exception | None = None
    for attempt in range(3):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            if exc.code in _RETRY_CODES and attempt < 2:
                last_exc = exc
                time.sleep(_RETRY_BACKOFF[attempt])
                continue
            raise
        except (TimeoutError, socket.timeout) as exc:
            if attempt < 2:
                last_exc = exc
                time.sleep(_RETRY_BACKOFF[attempt])
                continue
            raise RuntimeError("The provider did not respond in time (timed out after retries).") from exc
    if last_exc:
        raise last_exc
    raise RuntimeError("The provider call failed without a response.")


def _call_gemini(key: str, model: str, prompt: str) -> dict:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = {
        "systemInstruction": {"parts": [{"text": _SYSTEM}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "responseSchema": _GEMINI_SCHEMA,
            "temperature": 0.2,
            "maxOutputTokens": 2048,
        },
    }
    data = _post_json(
        url,
        {"Content-Type": "application/json", "x-goog-api-key": key},
        body,
    )
    cand = (data.get("candidates") or [{}])[0]
    parts = (cand.get("content") or {}).get("parts") or []
    text = "".join(p.get("text", "") for p in parts).strip()
    if not text:
        raise RuntimeError("Gemini returned an empty response.")
    return json.loads(text)


def _call_claude(key: str, model: str, prompt: str) -> dict:
    try:
        import anthropic
    except ImportError as exc:  # SDK not in the image yet
        raise RuntimeError(
            "Anthropic SDK is not installed on the server — add 'anthropic' to "
            "requirements and rebuild the backend to use Claude."
        ) from exc
    client = anthropic.Anthropic(api_key=key)
    msg = client.messages.create(
        model=model,
        max_tokens=2048,
        system=_SYSTEM + (
            " Respond with ONLY a JSON object (no prose, no code fences) with keys: "
            "summary (string), root_cause (string), severity (one of info|warning|"
            "critical|unknown), suggested_fix (array of strings), confidence (one of "
            "low|medium|high), evidence_lines (array of integers)."
        ),
        messages=[{"role": "user", "content": prompt}],
    )
    text = "".join(
        b.text for b in msg.content if getattr(b, "type", "") == "text"
    ).strip()
    if text.startswith("```"):  # strip an accidental ```json fence
        text = text.strip("`")
        text = text[4:].strip() if text.lower().startswith("json") else text.strip()
    return json.loads(text)


def _fail(provider: str, model: str, summary: str, detail: str) -> schemas.DiagnosisOut:
    return schemas.DiagnosisOut(
        summary=summary,
        root_cause=detail,
        severity="unknown",
        suggested_fix=[
            "Check the API key and model name in Settings → AI Assistant.",
            "Confirm the server can reach the provider's API endpoint.",
        ],
        confidence="low",
        evidence_lines=[],
        provider=provider,
        model=model,
        stub=False,
        note="The diagnosis call failed; no analysis was produced.",
    )


def _run_model(
    provider: str, model: str, context: dict, lines: list[str], db: Session
) -> schemas.DiagnosisOut:
    key = ai_store.get_key(db, provider)
    if not key:
        return _fail(provider, model, "No API key available for this provider.", "")
    prompt = _prompt(context, lines)
    try:
        raw = _call_gemini(key, model, prompt) if provider == "gemini" else _call_claude(key, model, prompt)
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read().decode()[:400]
        except Exception:
            detail = str(exc)
        return _fail(provider, model, f"{provider.title()} API error ({exc.code}).", detail)
    except json.JSONDecodeError as exc:
        return _fail(provider, model, f"{provider.title()} returned a non-JSON response.", str(exc)[:300])
    except Exception as exc:  # network, SDK-missing, timeout, etc.
        return _fail(provider, model, f"Could not complete the {provider} call.", str(exc)[:300])

    severity = raw.get("severity")
    confidence = raw.get("confidence")
    return schemas.DiagnosisOut(
        summary=str(raw.get("summary") or "(no summary returned)"),
        root_cause=str(raw.get("root_cause") or ""),
        severity=severity if severity in _SEVERITIES else "unknown",
        suggested_fix=[str(s) for s in (raw.get("suggested_fix") or [])],
        confidence=confidence if confidence in _CONFIDENCES else "medium",
        evidence_lines=[i for i in (raw.get("evidence_lines") or []) if isinstance(i, int)],
        provider=provider,
        model=model,
        stub=False,
        note="Secrets were scrubbed from the lines before sending.",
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
    result = _run_model(provider, model, payload.context or {}, safe_lines, db)
    log_action(
        db, user.email, "ai_diagnose", target=payload.source,
        detail=f"provider={provider} model={model} lines={len(safe_lines)} ok={not result.stub}",
    )
    return result
