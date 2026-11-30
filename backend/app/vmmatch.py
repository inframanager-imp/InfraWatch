"""Which VM, if any, a URL actually points at.

A hostname is resolved and the answers are matched against the addresses
the fleet is registered under. Deliberately conservative: an answer that
could be two VMs is treated as no answer, because attaching a monitor to
the wrong VM routes its alerts to the wrong people, and that is worse than
leaving it unattached where it merely mails the admins.
"""
import socket
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from .models import VM

# A sweep resolves every distinct hostname it was given. These are almost
# entirely latency, so they overlap; kept modest because this runs inside a
# request and a resolver has its own opinion about being hammered.
_RESOLVE_WORKERS = 8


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


def hostname_of(url: str) -> str:
    return (urlparse(url).hostname or "").strip().lower()


def _match(vms, hostname: str, addresses: set[str]) -> tuple[VM | None, str]:
    """The one VM this hostname is, and how it was decided.

    Matched two ways, because a fleet is registered by hand and either
    field may be the more accurate: the resolved addresses against
    VM.ip_address, and the hostname itself against VM.hostname.

    No match and several matches both come back as None. A URL behind a
    load balancer resolves to the balancer and matches nothing, which is
    the right answer -- the VM is not what is being watched. Several is
    the dangerous one, because picking from them would route a monitor's
    alerts to whichever VM happened to sort first.
    """
    if not hostname:
        return None, ""
    found = []
    for vm in vms:
        ip = (vm.ip_address or "").strip()
        name = (vm.hostname or "").strip().lower()
        if name and name == hostname:
            found.append((vm, "hostname"))
        elif ip and ip in addresses:
            found.append((vm, "address " + ip))
    return found[0] if len(found) == 1 else (None, "")


def match_vm(db: Session, url: str) -> VM | None:
    """The one VM this URL resolves to, or None."""
    hostname = hostname_of(url)
    if not hostname:
        return None
    vm, _ = _match(db.query(VM).all(), hostname, resolve(hostname))
    return vm


def resolve_many(hostnames) -> dict[str, set[str]]:
    """Every hostname's addresses, looked up in parallel.

    One lookup per distinct name, however many monitors share it.
    """
    names = sorted({h for h in hostnames if h})
    if not names:
        return {}
    with ThreadPoolExecutor(max_workers=_RESOLVE_WORKERS) as pool:
        return dict(zip(names, pool.map(resolve, names)))


def propose_matches(db: Session, monitors) -> list[dict]:
    """What a sweep would attach, without attaching anything.

    One VM query and one lookup per distinct hostname, rather than both per
    monitor -- a fleet page with thirty monitors would otherwise be thirty
    resolutions and thirty queries.
    """
    vms = db.query(VM).all()
    hostnames = {hostname_of(m.url) for m in monitors}
    resolved = resolve_many(hostnames)

    proposals = []
    for monitor in monitors:
        hostname = hostname_of(monitor.url)
        vm, reason = _match(vms, hostname, resolved.get(hostname, set()))
        if vm is None:
            continue
        proposals.append({
            "monitor_id": monitor.id,
            "monitor_name": monitor.name,
            "url": monitor.url,
            "vm_id": vm.id,
            "vm_name": vm.name,
            "matched_by": reason,
        })
    return proposals
