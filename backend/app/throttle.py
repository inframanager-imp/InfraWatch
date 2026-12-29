"""A sliding-window limiter on failed logins, to blunt an online brute force.

Kept in memory on purpose. The backend is a single process (the same
assumption streams.py makes), so a module-level dict is the whole mechanism
-- no Redis, matching every other piece of shared state here. A restart
clears it, which is fine: the job is to slow a live guessing attack, not to
keep a permanent ledger.

Three windows are counted, each answering a different attack:

  account + address   Eight wrong passwords for one account from one address
                      pause that pair. Someone failing an admin's login on
                      purpose locks out only their own address -- the admin,
                      signing in from elsewhere, is not affected.
  address             Twenty failures from one address across any accounts
                      pause that address. This is what stops one password
                      being tried against every account in turn.
  account             Forty failures against one account from anywhere pause
                      the account. Only a guessing attack spread over many
                      addresses reaches this, and then the pause is the point.

The address is only used when it can be told apart. Behind a reverse proxy
that does not pass the caller's address through, every request arrives from
the proxy; counting by that would throttle everybody together the moment
any attack began. In that case (address is None) the old behaviour applies:
eight failures pause the account.
"""
import ipaddress
import threading
import time

WINDOW_SECONDS = 300
MAX_FAILURES = 8            # per account + address (or per account, no address)
MAX_ADDRESS_FAILURES = 20   # per address, across all accounts
MAX_ACCOUNT_FAILURES = 40   # per account, across all addresses
MAX_AGENT_FAILURES = 10     # per VM name + address

_lock = threading.Lock()
_failures: dict[str, list[float]] = {}


def client_address(request) -> str | None:
    """The caller's own address, or None when it cannot be told apart.

    The proxy appends the address it saw to X-Forwarded-For, so the last
    entry is the one the proxy vouches for; anything earlier is whatever the
    caller chose to send. With no such header the socket's peer is used, but
    only when it is a public address -- a private one is the proxy or the
    container network, shared by every caller.
    """
    forwarded = request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip")
    candidate = forwarded.split(",")[-1].strip() if forwarded else None
    if not candidate:
        peer = request.client.host if request.client else None
        try:
            if peer and ipaddress.ip_address(peer).is_global:
                candidate = peer
        except ValueError:
            candidate = None
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _email(email: str) -> str:
    return (email or "").strip().lower()


def _buckets(email: str, address: str | None) -> list[tuple[str, int]]:
    email = _email(email)
    if not address:
        return [("e:" + email, MAX_FAILURES)]
    return [
        ("p:" + email + "|" + address, MAX_FAILURES),
        ("a:" + address, MAX_ADDRESS_FAILURES),
        ("e:" + email, MAX_ACCOUNT_FAILURES),
    ]


def _prune(stamps: list[float], now: float) -> list[float]:
    cutoff = now - WINDOW_SECONDS
    return [t for t in stamps if t >= cutoff]


def _wait(buckets: list[tuple[str, int]]) -> int:
    now = time.monotonic()
    wait = 0
    with _lock:
        for key, limit in buckets:
            stamps = _prune(_failures.get(key, []), now)
            if stamps:
                _failures[key] = stamps
            else:
                _failures.pop(key, None)
            if len(stamps) >= limit:
                # Blocked until enough of the oldest failures age out, which
                # is what lets a patient, legitimate user back in.
                oldest = stamps[len(stamps) - limit]
                wait = max(wait, max(1, int(WINDOW_SECONDS - (now - oldest)) + 1))
    return wait


def _record(buckets: list[tuple[str, int]]) -> None:
    now = time.monotonic()
    with _lock:
        for key, _ in buckets:
            stamps = _prune(_failures.get(key, []), now)
            stamps.append(now)
            _failures[key] = stamps
        # Guessed names are free to invent, so stale keys are swept rather
        # than left to pile up.
        if len(_failures) > 20000:
            for key in [k for k, v in _failures.items() if not _prune(v, now)]:
                _failures.pop(key, None)


def retry_after(email: str, address: str | None = None) -> int:
    """Seconds the caller must wait before trying again, or 0.

    Checked before the password is verified, so a blocked caller does no
    bcrypt work and a correct guess cannot slip through mid-cooldown.
    """
    return _wait(_buckets(email, address))


def record_failure(email: str, address: str | None = None) -> None:
    _record(_buckets(email, address))


# Agents. Their tokens are random and cannot be guessed; what a flood of wrong
# ones costs is the bcrypt check each forces. Counted per VM name and address,
# never per address alone: VMs behind one NAT share an address, and one with a
# stale token must not silence its neighbours.
def _agent_buckets(name: str, address: str | None) -> list[tuple[str, int]]:
    return [("g:" + (name or "")[:200] + "|" + (address or ""), MAX_AGENT_FAILURES)]


def agent_retry_after(name: str, address: str | None) -> int:
    return _wait(_agent_buckets(name, address))


def record_agent_failure(name: str, address: str | None) -> None:
    _record(_agent_buckets(name, address))


def clear(email: str, address: str | None = None) -> None:
    """A correct sign-in wipes this caller's slate for the account, so a user
    who mistyped a few times and then got it right is not left carrying those
    failures. The address-wide and account-wide counts are left alone: a
    correct password for one account says nothing about the other guesses."""
    with _lock:
        if address:
            _failures.pop("p:" + _email(email) + "|" + address, None)
        else:
            _failures.pop("e:" + _email(email), None)
