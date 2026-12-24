"""Redact secrets out of log lines before they can leave the backend.

The AI diagnosis feature sends log text to an external provider (Claude or
Gemini). Logs routinely carry live credentials -- bearer tokens, the AKS
ServiceAccount JWT, AWS keys, DB connection strings, passwords in URLs. None of
that may cross the wire. Every line is run through `scrub_lines()` first; each
match is replaced with a typed marker like «redacted:jwt» so the model still
sees the *shape* of the line (a token was here) without the value.

This is intentionally conservative: it over-redacts rather than risk a leak. It
also caps and de-duplicates, so a crash-looping pod that emits the same stack
trace 10,000 times becomes one block with a repeat count -- both to keep the
request small and because repetition adds no signal for diagnosis.

Build the patterns so that nothing that looks remotely like a credential
survives; the unit test asserts exactly that.
"""
import re

MAX_LINES = 1500          # hard cap on lines forwarded
MAX_LINE_LEN = 2000       # truncate pathologically long lines

# Order matters: more specific patterns first so a JWT isn't half-eaten by the
# generic base64 rule. Each entry is (compiled regex, marker).
_PATTERNS: list[tuple[re.Pattern, str]] = [
    # JSON Web Tokens / Kubernetes SA tokens: three base64url segments.
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"), "«redacted:jwt»"),
    # AWS access key ids.
    (re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"), "«redacted:aws-key-id»"),
    # Private key blocks.
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----",
                re.DOTALL), "«redacted:private-key»"),
    # Credentials embedded in a URL:  scheme://user:pass@host
    (re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:@/]+):([^\s:@/]+)@"), r"\1:«redacted:url-cred»@"),
    # "Bearer <token>" / "Basic <token>" -- grab the whole credential (two tokens).
    (re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"), "«redacted:bearer»"),
    # Authorization / api-key headers:  key: value  or  key=value  or  "key": "value"
    (re.compile(r"(?i)\b(authorization|x-api-key|api[_-]?key|apikey)\b[\"']?\s*[:=]\s*[\"']?[^\s\"',}]+"),
     r"«redacted:auth»"),
    # key=value / "key": "value" where the key name screams secret.
    (re.compile(r"(?i)\b(password|passwd|secret|token|client[_-]?secret|private[_-]?key|access[_-]?key|sas[_-]?token|connection[_-]?string|conn[_-]?str)\b"
                r"[\"']?\s*[:=]\s*[\"']?([^\s\"',}&]+)"), r"\1=«redacted:secret»"),
    # AWS secret access keys and other 40-char base64-ish blobs that follow a
    # secret-ish context are caught above; this catches long standalone
    # high-entropy base64 tokens (40+ chars) that nothing else matched.
    (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"), "«redacted:token»"),
    # Hex secrets (api tokens, 32+ hex chars).
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "«redacted:hex»"),
    # Email addresses -> keep the domain shape, drop the local part (PII).
    (re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"), r"«redacted:email»@\1"),
]


def scrub_line(line: str) -> str:
    """Redact every secret-looking token in a single line."""
    if len(line) > MAX_LINE_LEN:
        line = line[:MAX_LINE_LEN] + " …(truncated)"
    for pat, repl in _PATTERNS:
        line = pat.sub(repl, line)
    return line


def _dedup(lines: list[str]) -> list[str]:
    """Collapse runs of identical lines into one with a repeat count."""
    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        j = i + 1
        while j < n and lines[j] == lines[i]:
            j += 1
        count = j - i
        out.append(lines[i] if count == 1 else f"{lines[i]}  (×{count} repeated)")
        i = j
    return out


def scrub_lines(lines: list[str]) -> list[str]:
    """Scrub, de-duplicate, and cap a block of log lines for safe forwarding.

    The cap keeps the most recent lines (tail), which is where an error and its
    stack trace live.
    """
    cleaned = [scrub_line(ln) for ln in lines if ln and ln.strip()]
    cleaned = _dedup(cleaned)
    if len(cleaned) > MAX_LINES:
        dropped = len(cleaned) - MAX_LINES
        cleaned = [f"…({dropped} earlier lines omitted)…"] + cleaned[-MAX_LINES:]
    return cleaned
