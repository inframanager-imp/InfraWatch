"""Running one URL check, and the certificate inspection that goes with it.

The HTTP side is stdlib-only (urllib + ssl): the backend has no HTTP client
dependency and this does not justify adding one. Reading a certificate the
chain of which was not verified does need one -- see read_certificate.

Nothing here touches the database. A check takes a plain dict of settings and
returns a plain dict of results, so it can run in a worker thread while the
event loop carries on -- see the checker loop in main.py.
"""
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime
from urllib.parse import urlparse

from cryptography import x509
from cryptography.x509.oid import NameOID

DEFAULT_TIMEOUT = 10
MAX_BODY_BYTES = 64 * 1024  # enough to match against; we are not storing pages

# A monitor URL is operator-supplied and the check runs on the backend, so
# without this gate a monitor is a request-forgery primitive: file:///... to
# read the backend's own files (its env holds the JWT secret and SMTP
# password), http://169.254.169.254/ for cloud credentials, or any
# internal-only address on the host's network. The product's whole premise is
# that the server never dials arbitrary hosts; this keeps that true.
ALLOWED_SCHEMES = {"http", "https"}


def _address_is_internal(ip_text: str) -> bool:
    """Any address a monitor has no business reaching from the server."""
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return True  # unparseable means we cannot clear it, so we do not
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def guard_target(url: str) -> str | None:
    """None if this URL is safe for the server to fetch, else why it is not.

    Two gates. The scheme must be http or https, which alone rules out
    file://, ftp:// and data:. Then the host must not resolve to an internal
    address -- checked across every address it maps to, because which one the
    connection picks is not ours to choose, and a name that maps to even one
    internal address is refused.

    A name that will not resolve at all is let through: the check itself will
    report it as down, which is the honest result, and blocking it here would
    turn a dead DNS entry into a different and more alarming error. The
    residual this does not close is DNS rebinding between this lookup and the
    socket's own -- closing that means pinning the resolved address into the
    connection, a larger change than the operator-only exposure here justifies
    today.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        return ("only http and https can be monitored, not %r"
                % (parsed.scheme or "a URL with no scheme"))
    host = parsed.hostname
    if not host:
        return "the URL has no host"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return None  # cannot resolve -> let the check report it as down
    for info in infos:
        if _address_is_internal(info[4][0]):
            return "%s resolves to an internal address (%s)" % (host, info[4][0])
    return None


class _GuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """A redirect is a fetch of a new URL, so it passes the same gate.

    Without this, a public URL that 302s to file:/// or to an internal
    address would walk straight past guard_target, which only saw the first
    hop.
    """
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        blocked = guard_target(newurl)
        if blocked:
            raise urllib.error.HTTPError(
                newurl, code, "refused redirect: " + blocked, headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _guarded_opener(context: ssl.SSLContext) -> urllib.request.OpenerDirector:
    """An opener carrying only the handlers a URL check needs.

    Built from a bare OpenerDirector rather than build_opener() so that
    FileHandler, FTPHandler and DataHandler are never installed at all --
    scheme-gating already makes them unreachable, but an opener that simply
    does not have them cannot be the thing a later change gets wrong.
    """
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=context))
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(_GuardedRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def parse_expected(expected: str | None) -> list[tuple[int, int]]:
    """"200-399, 401" -> [(200, 399), (401, 401)]. A blank or unparseable
    value falls back to "any success-ish code", which is what someone who
    never touched the field meant."""
    ranges: list[tuple[int, int]] = []
    for part in (expected or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                lo, hi = part.split("-", 1)
                ranges.append((int(lo), int(hi)))
            else:
                ranges.append((int(part), int(part)))
        except ValueError:
            continue
    return ranges or [(200, 399)]


def status_allowed(code: int, expected: str | None) -> bool:
    return any(lo <= code <= hi for lo, hi in parse_expected(expected))


def parse_headers(raw: str | None) -> dict:
    """Accepts JSON, or the "Name: value" per line form people actually type."""
    raw = (raw or "").strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            return {str(k): str(v) for k, v in json.loads(raw).items()}
        except Exception:
            return {}
    out = {}
    for line in raw.splitlines():
        if ":" in line:
            name, _, value = line.partition(":")
            if name.strip():
                out[name.strip()] = value.strip()
    return out


def inspect_certificate(url: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Expiry and validity for an https URL, checked on its own TLS handshake.

    Separate from the HTTP request on purpose: a site can fail its request for
    unrelated reasons and still have a certificate worth reporting on, and an
    expiring certificate is worth knowing about on a site that is perfectly up.
    """
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return {"cert_checked": False}

    host = parsed.hostname or ""
    port = parsed.port or 443
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
        expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        issuer = dict(x[0] for x in cert.get("issuer", ()) if x).get("organizationName", "")
        return {
            "cert_checked": True,
            "cert_valid": True,
            "cert_expires_at": expires,
            "cert_issuer": issuer or None,
            "cert_error": None,
        }
    except ssl.SSLCertVerificationError as e:
        # The common real-world cases: expired, self-signed, hostname mismatch,
        # and a chain missing its intermediate -- which browsers often paper
        # over and other clients do not.
        return {"cert_checked": True, "cert_valid": False, "cert_expires_at": None,
                "cert_issuer": None, "cert_error": e.verify_message or str(e)}
    except (socket.timeout, TimeoutError, socket.gaierror, ConnectionError, OSError) as e:
        # Never reached the host, so nothing was learned about its certificate.
        # Reporting "invalid" here would blame the certificate for a firewall,
        # a DNS answer we cannot route to, or a host that is simply down -- and
        # would raise a certificate alert for a network fault.
        return {"cert_checked": False, "cert_unreachable": f"{type(e).__name__}: {e}"}
    except Exception as e:
        return {"cert_checked": True, "cert_valid": False, "cert_expires_at": None,
                "cert_issuer": None, "cert_error": f"{type(e).__name__}: {e}"}


def read_certificate(url: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Expiry and issuer, without judging the chain.

    For a host this server cannot verify -- a self-signed certificate, or an
    intermediate the server never sends -- the operator has already said not
    to fail the check over it. When that certificate dies is a different
    question from whether it is trusted, and still worth answering.

    Python returns an empty certificate when it has not validated one, which
    is why the DER has to be asked for and parsed rather than read from
    getpeercert() the way inspect_certificate does.
    """
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return {"cert_checked": False}

    host = parsed.hostname or ""
    port = parsed.port or 443
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        if not der:
            return {"cert_checked": False}
        cert = x509.load_der_x509_certificate(der)
        # not_valid_after_utc is the current spelling and is timezone-aware;
        # everything stored here is naive UTC, so the offset comes off.
        expires = getattr(cert, "not_valid_after_utc", None)
        expires = expires.replace(tzinfo=None) if expires else cert.not_valid_after
        issuer = next(
            (a.value for a in cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)),
            "",
        )
        return {
            "cert_checked": True,
            # Deliberately unknown rather than False: nobody checked.
            "cert_valid": None,
            "cert_expires_at": expires,
            "cert_issuer": issuer or None,
            "cert_error": None,
        }
    except (socket.timeout, TimeoutError, socket.gaierror, ConnectionError, OSError) as e:
        return {"cert_checked": False, "cert_unreachable": f"{type(e).__name__}: {e}"}
    except Exception as e:
        # A certificate this cannot parse is not a reason to fail the check,
        # which is the whole point of having verification switched off.
        return {"cert_checked": False, "cert_unreachable": f"{type(e).__name__}: {e}"}


def run_check(cfg: dict) -> dict:
    """Perform one check. Never raises -- a failed check is a result, not an error."""
    url = cfg["url"]
    timeout = int(cfg.get("timeout_seconds") or DEFAULT_TIMEOUT)
    method = (cfg.get("method") or "GET").upper()
    verify_tls = cfg.get("verify_tls", True)

    result = {
        "checked_at": datetime.utcnow(),
        "ok": False, "status_code": None, "response_ms": None, "error": None,
        "cert_checked": False, "cert_valid": None, "cert_expires_at": None,
        "cert_issuer": None, "cert_error": None,
    }

    # Before anything opens a socket -- the certificate inspection below
    # connects too, so the gate has to come first or the very step meant to
    # be protected would be the one that bypasses it.
    blocked = guard_target(url)
    if blocked:
        result["error"] = "Refused: " + blocked
        return result

    if verify_tls:
        result.update(inspect_certificate(url, timeout))
    else:
        # Looked at, just not judged. Expiry still reported; an untrusted
        # chain is not an error here, because that is what was asked for.
        result.update(read_certificate(url, timeout))

    context = ssl.create_default_context()
    if not verify_tls:
        # Explicitly asked for by the operator, for internal hosts with
        # self-signed certificates. Certificate checks are skipped entirely
        # rather than reported as failures.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    request = urllib.request.Request(url, method=method)
    for name, value in parse_headers(cfg.get("headers")).items():
        request.add_header(name, value)
    request.add_header("User-Agent", "InfraWatch/1.0 (+url-monitor)")

    opener = _guarded_opener(context)
    started = time.monotonic()
    body = ""
    try:
        with opener.open(request, timeout=timeout) as resp:
            code = resp.status
            if cfg.get("body_contains"):
                body = resp.read(MAX_BODY_BYTES).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        # A 4xx/5xx is a real answer: the expected-status setting decides
        # whether it counts as a failure, not urllib.
        code = e.code
        if cfg.get("body_contains"):
            try:
                body = e.read(MAX_BODY_BYTES).decode("utf-8", "replace")
            except Exception:
                body = ""
    except Exception as e:
        result["response_ms"] = int((time.monotonic() - started) * 1000)
        result["error"] = f"{type(e).__name__}: {e}"
        return result

    result["response_ms"] = int((time.monotonic() - started) * 1000)
    result["status_code"] = code

    if not status_allowed(code, cfg.get("expected_status")):
        result["error"] = f"Unexpected status {code}"
        return result

    needle = (cfg.get("body_contains") or "").strip()
    if needle and needle not in body:
        # A 200 that renders an error page is the failure this catches.
        result["error"] = f"Response did not contain {needle!r}"
        return result

    result["ok"] = True
    return result
