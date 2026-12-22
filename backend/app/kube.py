"""Reading pod logs from AKS clusters.

Mirrors cloudwatch.py in spirit: nothing here holds a long-lived secret in the
database. InfraWatch authenticates to Azure with a service principal supplied
through environment variables, mints a short-lived Azure AD token for the AKS
AAD server app, and talks to the cluster's API server directly with that token
as a bearer credential. The token expires within the hour, so built clients are
cached per cluster and retired early, exactly like the AWS assumed-role sessions.

No kubeconfig is stored and no global `kubectl config use-context` is ever run:
each request builds its own client targeting one cluster, so concurrent users on
different clusters never clash.

Service-principal credentials come from the environment, not the DB:
    AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET
A cluster may name an `azure_credential_ref` (e.g. "PROD") to use a distinct
principal from the suffixed variables AZURE_TENANT_ID_PROD, etc. -- so several
Azure accounts can be read without putting any secret in the database.

The service principal needs read access on each cluster: either the Azure role
"Azure Kubernetes Service RBAC Reader" scoped to the cluster, or a Kubernetes
RBAC binding granting get/list on pods, pods/log and namespaces.
"""
import os
import re
import tempfile
import threading
import time

from . import secretbox

# AKS AAD-integrated clusters accept tokens issued for this well-known server
# application. The ".default" scope asks for whatever that app grants the SP.
_AKS_AAD_SCOPE = "6dae42f8-4368-4678-94ff-3960e28e3630/.default"

# AAD tokens last ~60-75 min; rebuild well before expiry so none is used close
# to the edge. The whole client (which embeds the token) is cached, not just
# the token, since rebuilding it is cheap and keeps the TTL logic in one place.
_CLIENT_TTL = 45 * 60
_clients: dict[str, tuple[float, object, str]] = {}  # key -> (expiry, CoreV1Api, ca_path)
_lock = threading.Lock()


class KubeError(Exception):
    """Anything Azure or the cluster refused, phrased for an operator."""


def auth_mode_of(cluster) -> str:
    """Resolve a cluster's auth method, defaulting a null column by cloud.

    Rows predating the auth_mode column have it null; an azure cluster then
    means the original Azure AD path, an aws cluster the EKS path.
    """
    if cluster.auth_mode:
        return cluster.auth_mode
    return "aws" if cluster.cloud == "aws" else "aad"


def _env(name: str, ref: str | None) -> str | None:
    """Read an env var, suffixed by the cluster's credential ref when set."""
    if ref:
        suffix = re.sub(r"[^A-Za-z0-9]", "_", ref).upper()
        val = os.getenv(f"{name}_{suffix}")
        if val:
            return val
    return os.getenv(name)


def _credential(cluster):
    """Build a ClientSecretCredential for this cluster from the environment.

    Raises KubeError with a setup hint when the SDK is absent or the variables
    are not set -- a missing credential is an operator problem, not a 500.
    """
    try:
        from azure.identity import ClientSecretCredential
    except ImportError:
        raise KubeError("The azure-identity package is not installed on the server.")

    ref = cluster.azure_credential_ref
    tenant = _env("AZURE_TENANT_ID", ref)
    client_id = _env("AZURE_CLIENT_ID", ref)
    secret = _env("AZURE_CLIENT_SECRET", ref)
    missing = [n for n, v in (("AZURE_TENANT_ID", tenant), ("AZURE_CLIENT_ID", client_id),
                              ("AZURE_CLIENT_SECRET", secret)) if not v]
    if missing:
        hint = f" (ref '{ref}')" if ref else ""
        raise KubeError(f"Azure credentials are not configured{hint}: set {', '.join(missing)} "
                        f"in the backend environment.")
    return ClientSecretCredential(tenant_id=tenant, client_id=client_id, client_secret=secret)


def _bearer_token(cluster) -> str:
    """The bearer token to present to the cluster API server, by auth mode.

      token -- the stored ServiceAccount token, decrypted in memory. Works on
               any cluster, including a plain AKS cluster with no Azure AD.
      aad   -- a freshly minted Azure AD token for the service principal.
      aws   -- EKS token minting is not built yet.
    """
    mode = auth_mode_of(cluster)
    if mode == "token":
        tok = secretbox.open_secret(cluster.sa_token_enc)
        if not tok:
            raise KubeError(
                "No ServiceAccount token is stored for this cluster (or it could not be "
                "decrypted -- re-enter it). Edit the cluster and paste the token.")
        return tok.strip()
    if mode == "aws":
        raise KubeError("EKS clusters are not supported yet -- only AKS and "
                        "ServiceAccount-token clusters can be read.")
    # aad: mint a short-lived Azure AD token from the service principal.
    cred = _credential(cluster)
    try:
        return cred.get_token(_AKS_AAD_SCOPE).token
    except Exception as e:  # noqa: BLE001 -- surfaced to the operator verbatim
        if isinstance(e, KubeError):
            raise
        raise KubeError(f"Azure AD token request failed: {_friendly(e)}")


def _build_client(cluster):
    """A CoreV1Api bound to one cluster, authenticated with a bearer token.

    Returns (CoreV1Api, ca_cert_temp_path). The CA cert is written to a temp
    file because the kubernetes client wants a path, not bytes. The token is
    either a stored ServiceAccount token or a freshly minted Azure AD token,
    depending on the cluster's auth mode.
    """
    try:
        from kubernetes import client as k8s
    except ImportError:
        raise KubeError("The kubernetes package is not installed on the server.")

    if not cluster.api_server:
        raise KubeError("This cluster has no API server URL set.")
    if not cluster.ca_cert:
        raise KubeError("This cluster has no CA certificate set -- paste the cluster CA "
                        "so the API server's TLS can be verified.")

    token = _bearer_token(cluster)

    ca_fd, ca_path = tempfile.mkstemp(prefix="iw-kube-ca-", suffix=".pem")
    try:
        with os.fdopen(ca_fd, "w") as fh:
            fh.write(cluster.ca_cert)
    except Exception:
        os.unlink(ca_path)
        raise

    cfg = k8s.Configuration()
    cfg.host = cluster.api_server.rstrip("/")
    cfg.ssl_ca_cert = ca_path
    cfg.api_key = {"authorization": "Bearer " + token}
    api = k8s.CoreV1Api(k8s.ApiClient(cfg))
    return api, ca_path


def client_for(cluster):
    """A cached CoreV1Api for one cluster, rebuilt before its token expires."""
    key = f"{cluster.id}:{cluster.api_server}:{auth_mode_of(cluster)}:{cluster.azure_credential_ref or ''}"
    now = time.monotonic()
    with _lock:
        cached = _clients.get(key)
        if cached and cached[0] > now:
            return cached[1]
    api, ca_path = _build_client(cluster)
    with _lock:
        old = _clients.get(key)
        _clients[key] = (now + _CLIENT_TTL, api, ca_path)
    if old:
        _cleanup(old[2])
    return api


def forget(cluster_id: str) -> None:
    """Drop any cached client for a cluster -- after an edit or a failed check."""
    with _lock:
        for key in [k for k in _clients if k.startswith(f"{cluster_id}:")]:
            _, _, ca_path = _clients.pop(key)
            _cleanup(ca_path)


def _cleanup(ca_path: str) -> None:
    try:
        os.unlink(ca_path)
    except OSError:
        pass


def _friendly(e: Exception) -> str:
    """Turn a kubernetes/azure exception into one line an operator can act on."""
    try:
        from kubernetes.client.exceptions import ApiException
    except ImportError:
        ApiException = ()  # type: ignore
    if ApiException and isinstance(e, ApiException):
        if e.status == 401:
            return ("Unauthorized (401) -- the cluster rejected the token. For a "
                    "ServiceAccount token, check it was pasted whole and has not expired; "
                    "for Azure AD, that the service principal is valid.")
        if e.status == 403:
            return ("Forbidden (403) -- the credential can reach the cluster but lacks "
                    "RBAC for this action. Grant it read on pods, pods/log and namespaces.")
        if e.status == 404:
            return "Not found (404) -- the namespace or pod may have been deleted."
        reason = getattr(e, "reason", "") or ""
        return f"Cluster API error {e.status}: {reason}".strip()
    # Connection-level failures (wrong API server URL, DNS, unreachable host,
    # TLS verify failure) arrive as urllib3 errors with noisy messages -- give
    # the operator the likely cause instead of the stack-trace text.
    name = type(e).__name__
    text = str(e)
    if "CERTIFICATE_VERIFY_FAILED" in text or name == "SSLError":
        return ("TLS verification failed -- the CA certificate does not match the API "
                "server. Re-copy the cluster CA (certificate-authority-data).")
    if name in ("MaxRetryError", "NewConnectionError", "ConnectTimeoutError") \
            or "Failed to resolve" in text or "Max retries exceeded" in text:
        return ("Could not reach the cluster API server -- check the API server URL is "
                "correct and reachable from the backend.")
    return f"{name}: {e}"


def check_connection(cluster) -> dict:
    """Prove the whole path works: mint a token, reach the API, list namespaces.

    Returns {"ok": bool, "detail": str} -- never raises, so the check endpoint
    can record the result rather than 500.
    """
    try:
        api = client_for(cluster)
        ns = api.list_namespace(limit=1, _request_timeout=15)
        count = len(ns.items)
        return {"ok": True, "detail": f"Connected -- {count or 'no'} namespace(s) visible."}
    except KubeError as e:
        return {"ok": False, "detail": str(e)}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "detail": _friendly(e)}


def list_namespaces(cluster) -> list[dict]:
    try:
        api = client_for(cluster)
        res = api.list_namespace(_request_timeout=20)
        return [{"name": n.metadata.name} for n in res.items]
    except KubeError as e:
        raise
    except Exception as e:  # noqa: BLE001
        raise KubeError(_friendly(e))


def list_pods(cluster, namespace: str) -> list[dict]:
    try:
        api = client_for(cluster)
        res = api.list_namespaced_pod(namespace, _request_timeout=20)
    except KubeError:
        raise
    except Exception as e:  # noqa: BLE001
        raise KubeError(_friendly(e))
    pods = []
    for p in res.items:
        containers = [c.name for c in (p.spec.containers or [])] if p.spec else []
        pods.append({
            "name": p.metadata.name,
            "namespace": namespace,
            "phase": p.status.phase if p.status else None,
            "node": p.spec.node_name if p.spec else None,
            "containers": containers,
        })
    return pods


def list_containers(cluster, namespace: str, pod: str) -> list[dict]:
    try:
        api = client_for(cluster)
        p = api.read_namespaced_pod(pod, namespace, _request_timeout=20)
    except KubeError:
        raise
    except Exception as e:  # noqa: BLE001
        raise KubeError(_friendly(e))
    statuses = {s.name: s for s in (p.status.container_statuses or [])} if p.status else {}
    out = []
    for c in (p.spec.containers or []) if p.spec else []:
        st = statuses.get(c.name)
        out.append({
            "name": c.name,
            "pod": pod,
            "namespace": namespace,
            "ready": st.ready if st else None,
            "restart_count": st.restart_count if st else None,
        })
    return out


def fetch_backlog(cluster, namespace: str, pod: str, container: str | None = None,
                  limit: int = 3000) -> list[str]:
    """The last `limit` lines already in the pod log, oldest first."""
    try:
        api = client_for(cluster)
        text = api.read_namespaced_pod_log(
            name=pod, namespace=namespace, container=container,
            tail_lines=limit, timestamps=True, _request_timeout=30,
        )
    except KubeError:
        raise
    except Exception as e:  # noqa: BLE001
        raise KubeError(_friendly(e))
    return [ln for ln in (text or "").splitlines() if ln]


def tail(cluster, namespace: str, pod: str, container: str | None,
         stop: threading.Event, on_line, since_seconds: int = 1) -> None:
    """Follow the pod log, calling on_line(str) per line, until stop is set.

    Runs in a worker thread (like cloudwatch.tail). `since_seconds` keeps the
    follow stream from re-sending the backlog the caller already fetched.
    """
    try:
        api = client_for(cluster)
        resp = api.read_namespaced_pod_log(
            name=pod, namespace=namespace, container=container,
            follow=True, since_seconds=since_seconds, timestamps=True,
            _preload_content=False, _request_timeout=(10, None),
        )
    except KubeError as e:
        on_line(f"[InfraWatch] {e}")
        return
    except Exception as e:  # noqa: BLE001
        on_line(f"[InfraWatch] {_friendly(e)}")
        return

    try:
        for raw in resp.stream():
            if stop.is_set():
                break
            chunk = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
            for line in chunk.splitlines():
                if line:
                    on_line(line)
    except Exception:  # noqa: BLE001 -- disconnects and timeouts end the tail quietly
        pass
    finally:
        try:
            resp.release_conn()
        except Exception:  # noqa: BLE001
            pass


# --- Namespace-wide ("all pods") streaming ------------------------------------
# Follow every pod in a namespace at once, each line tagged with the pod it came
# from. Capped so a big namespace (kube-system has ~60 pods) can't open hundreds
# of follow connections; the viewer is told when the cap trims the set.
ALL_PODS = "__all__"
MAX_NS_STREAMS = 40


def _ns_targets(cluster, namespace: str, only: set[str] | None = None):
    """[(pod, container_or_None, label)], and the pod count, for a namespace.

    A pod with one container streams with container=None and is labelled by pod
    name; a multi-container pod yields one target per container, labelled
    "pod/container" so the merged view stays unambiguous. `only`, when given,
    keeps just those pod names (the multi-select subset).
    """
    pods = list_pods(cluster, namespace)
    if only:
        pods = [p for p in pods if p.get("name") in only]
    targets = []
    for p in pods:
        name = p.get("name")
        conts = p.get("containers") or []
        if len(conts) <= 1:
            targets.append((name, (conts[0] if conts else None), name))
        else:
            for c in conts:
                targets.append((name, c, f"{name}/{c}"))
    return targets, len(pods)


def fetch_backlog_ns(cluster, namespace: str, limit: int = 3000,
                     only: set[str] | None = None) -> list[str]:
    """Recent lines from every pod in the namespace, each tagged `[pod]`.

    Lines are grouped by pod (not globally time-sorted); the live tail that
    follows interleaves by arrival. Per-pod failures are skipped, not fatal.
    `only` limits it to a chosen subset of pods.
    """
    targets, total = _ns_targets(cluster, namespace, only)
    out: list[str] = []
    if len(targets) > MAX_NS_STREAMS:
        out.append(f"[InfraWatch] {namespace}: showing the first {MAX_NS_STREAMS} "
                   f"of {len(targets)} pod/containers (narrow to one pod to see all)")
        targets = targets[:MAX_NS_STREAMS]
    if not targets:
        return [f"[InfraWatch] no pods in {namespace}"]
    per = max(50, limit // max(1, len(targets)))
    api = client_for(cluster)
    for pod, container, label in targets:
        try:
            text = api.read_namespaced_pod_log(
                name=pod, namespace=namespace, container=container,
                tail_lines=per, timestamps=True, _request_timeout=30,
            )
        except Exception:  # noqa: BLE001 -- one bad pod shouldn't sink the view
            continue
        for ln in (text or "").splitlines():
            if ln:
                out.append(f"[{label}] {ln}")
    return out


def tail_ns(cluster, namespace: str, stop: threading.Event, on_line,
            since_seconds: int = 1, only: set[str] | None = None) -> None:
    """Follow every pod in the namespace at once, each line tagged `[pod]`.

    One worker thread per pod/container, all funnelling into on_line; returns
    once stop is set or every follow stream has ended. `only` limits it to a
    chosen subset of pods.
    """
    try:
        targets, total = _ns_targets(cluster, namespace, only)
    except KubeError as e:
        on_line(f"[InfraWatch] {e}")
        return
    if len(targets) > MAX_NS_STREAMS:
        on_line(f"[InfraWatch] {namespace}: live-tailing the first {MAX_NS_STREAMS} "
                f"of {len(targets)} pod/containers")
        targets = targets[:MAX_NS_STREAMS]

    threads = []
    for pod, container, label in targets:
        def run(pod=pod, container=container, label=label):
            tail(cluster, namespace, pod, container, stop,
                 lambda line: on_line(f"[{label}] {line}"), since_seconds)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        while t.is_alive() and not stop.is_set():
            t.join(timeout=0.5)
