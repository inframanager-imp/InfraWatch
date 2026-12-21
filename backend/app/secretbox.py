"""Symmetric encryption for the few secrets InfraWatch must keep at rest.

Until the Kubernetes feature, nothing in the database was a recoverable secret:
passwords and agent tokens are *hashed* (one-way), and every cloud integration
is role/token-minting based (AWS AssumeRole, Azure AD) so no long-lived key is
stored. A ServiceAccount bearer token for a non-AAD cluster is different -- it
must be replayed verbatim to the API server, so it cannot be hashed. We encrypt
it with Fernet (AES-128-CBC + HMAC) so a database dump alone never exposes it.

The key is derived from `settings.jwt_secret` via SHA-256, so there is no new
secret to provision: an operator who can already forge sessions (knows the JWT
secret) is the same trust boundary. Rotating `jwt_secret` makes stored tokens
undecryptable -- they simply have to be re-entered, and the code degrades to a
clear "re-enter the token" rather than a crash.
"""
import base64
import hashlib

from .config import settings


def _fernet():
    try:
        from cryptography.fernet import Fernet
    except ImportError:  # pragma: no cover - cryptography is a hard dep
        raise RuntimeError("The cryptography package is not installed on the server.")
    # Fernet needs a 32-byte urlsafe-base64 key; SHA-256 of the JWT secret gives
    # exactly 32 bytes deterministically, so the same secret always derives the
    # same key without storing one.
    digest = hashlib.sha256(settings.jwt_secret.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def seal(plaintext: str) -> str:
    """Encrypt a secret for storage. Returns an opaque urlsafe token string."""
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def open_secret(ciphertext: str | None) -> str | None:
    """Decrypt a sealed secret. Returns None if absent or undecryptable.

    Undecryptable (e.g. the JWT secret was rotated) is treated as "no usable
    secret" rather than an error, so the caller surfaces a re-enter hint.
    """
    if not ciphertext:
        return None
    try:
        from cryptography.fernet import InvalidToken
    except ImportError:  # pragma: no cover
        return None
    try:
        return _fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return None
