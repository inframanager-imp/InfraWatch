"""Which VM, if any, a URL actually points at.

A hostname is resolved and the answers are matched against the addresses
the fleet is registered under. Deliberately conservative: an answer that
could be two VMs is treated as no answer, because attaching a monitor to
the wrong VM routes its alerts to the wrong people, and that is worse than
leaving it unattached where it merely mails the admins.
"""
import socket
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from .models import VM


def resolve(hostname: str) -> set[str]:
    """Every address a hostname answers with, or nothing if it does not.

    Failure is silence rather than an error: a name that does not resolve
    from here is a perfectly ordinary thing for a monitor to watch, and the
    check itself will report it soon enough.
    """
    if not hostname:
        return set()
    try:
        answers = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, UnicodeError, OSError):
        return set()
    return {entry[4][0] for entry in answers if entry[4]}


def match_vm(db: Session, url: str) -> VM | None:
    """The one VM this URL resolves to, or None.

    Matched two ways, because a fleet is registered by hand and one of the
    two fields is often the more accurate: the resolved addresses against
    VM.ip_address, and the hostname itself against VM.hostname.

    None covers both "nothing matched" and "several did". A URL behind a
    load balancer resolves to the balancer and matches nothing, which is
    the right answer -- the VM is not what is being watched.
    """
    hostname = (urlparse(url).hostname or "").strip().lower()
    if not hostname:
        return None
    addresses = resolve(hostname)

    matches = []
    for vm in db.query(VM).all():
        ip = (vm.ip_address or "").strip()
        name = (vm.hostname or "").strip().lower()
        if (ip and ip in addresses) or (name and name == hostname):
            matches.append(vm)

    return matches[0] if len(matches) == 1 else None
