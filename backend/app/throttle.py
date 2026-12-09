"""A sliding-window limiter on failed logins, to blunt an online brute force.

Kept in memory on purpose. The backend is a single process (the same
assumption streams.py makes), so a module-level dict is the whole mechanism
-- no Redis, matching every other piece of shared state here. A restart
clears it, which is fine: the job is to slow a live guessing attack, not to
keep a permanent ledger.

Keyed by the submitted email, not by client IP. Behind the reverse proxy
every request arrives from the same address unless the proxy is configured
to pass the real one through, and an IP key that collapses to one value
would throttle everybody's login together the moment any attack started --
a denial of service built into the defence. Per-account is both safer here
and the protection that matters: each account is limited on its own, and a
wrong guess against one never touches anyone else's sign-in.

The tradeoff this does accept is that someone who knows an account's email
can keep that one account in cooldown by failing its login on purpose. That
is a far smaller harm than an unthrottled password-guessing endpoint, it
lasts only the window, and it never spreads past the single targeted
account.
"""
import threading
import time

# Eight wrong passwords inside five minutes pauses that account's login for
# the rest of the window. Loose enough that ordinary fat-fingering never
# trips it, tight enough that -- with bcrypt already making each attempt
# slow -- a guessing attack gets nowhere.
WINDOW_SECONDS = 300
MAX_FAILURES = 8

_lock = threading.Lock()
_failures: dict[str, list[float]] = {}


def _key(email: str) -> str:
    return (email or "").strip().lower()


def _prune(stamps: list[float], now: float) -> list[float]:
    cutoff = now - WINDOW_SECONDS
    return [t for t in stamps if t >= cutoff]


def retry_after(email: str) -> int:
    """Seconds the caller must wait before trying this account again, or 0.

    Checked before the password is verified, so a blocked account does no
    bcrypt work and a correct guess cannot slip through mid-cooldown.
    """
    now = time.monotonic()
    key = _key(email)
    with _lock:
        stamps = _prune(_failures.get(key, []), now)
        if stamps:
            _failures[key] = stamps
        else:
            _failures.pop(key, None)
        if len(stamps) < MAX_FAILURES:
            return 0
        # Blocked until the oldest failure still inside the window ages out,
        # which is what lets a patient, legitimate user back in.
        return max(1, int(WINDOW_SECONDS - (now - stamps[0])) + 1)


def record_failure(email: str) -> None:
    now = time.monotonic()
    key = _key(email)
    with _lock:
        stamps = _prune(_failures.get(key, []), now)
        stamps.append(now)
        _failures[key] = stamps


def clear(email: str) -> None:
    """A correct sign-in wipes the slate, so a user who mistyped a few times
    and then got it right is not left carrying those failures."""
    with _lock:
        _failures.pop(_key(email), None)
