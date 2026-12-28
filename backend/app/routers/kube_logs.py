"""Kubernetes pod logs -- cluster registry + (stubbed) drill-down.

The cluster registry (CRUD + per-user access) is real and mirrors aws_logs.py
one-for-one, so the permission model is the same one you already know. The
live endpoints -- namespaces, pods, containers and the log stream -- are
stubbed: they 501 until the per-cloud client plumbing (EKS token minting /
AKS AAD exchange, then an in-memory kubernetes client targeting one cluster)
is built. No global `kubectl config use-context`: each request builds its own
client, so concurrent users on different clusters never clash.
"""
import asyncio
import threading

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from .. import kube, schemas, secretbox
from ..audit import log_action
from ..database import SessionLocal, get_db
from ..kube import KubeError
from ..models import AwsLogAccount, KubeCluster, User
from ..security import get_current_user, get_user_from_token, require_admin, websocket_token

router = APIRouter(tags=["kube-logs"])

BACKLOG_LINES = 3000


def _get_cluster(db: Session, cluster_id: str) -> KubeCluster:
    cluster = db.query(KubeCluster).filter(KubeCluster.id == cluster_id).first()
    if not cluster:
        raise HTTPException(status_code=404, detail="Cluster not found")
    return cluster


def _apply(db: Session, cluster: KubeCluster, payload: schemas.KubeClusterIn) -> None:
    name = payload.name.strip()
    cloud = (payload.cloud or "").strip().lower()
    api_server = payload.api_server.strip()
    if not name:
        raise HTTPException(status_code=400, detail="A name is required")
    if cloud not in ("aws", "azure"):
        raise HTTPException(status_code=400, detail="cloud must be 'aws' or 'azure'")
    if not api_server.startswith("https://"):
        raise HTTPException(status_code=400, detail="api_server should be an https:// URL")

    # Resolve the auth method. A null/blank auth_mode defaults by cloud, keeping
    # old clients that never sent it working (azure -> aad, aws -> aws).
    mode = (payload.auth_mode or "").strip().lower() or ("aws" if cloud == "aws" else "aad")
    if mode not in ("aws", "aad", "token"):
        raise HTTPException(status_code=400, detail="auth_mode must be 'aws', 'aad' or 'token'")

    if mode == "token":
        if not (payload.ca_cert or "").strip():
            raise HTTPException(status_code=400, detail="A cluster CA certificate is required for token auth")
        token_given = bool((payload.sa_token or "").strip())
        if not token_given and not cluster.sa_token_enc:
            raise HTTPException(status_code=400, detail="A ServiceAccount token is required")
    elif mode == "aws":
        if not payload.aws_account_id:
            raise HTTPException(status_code=400, detail="An AWS account is required for an EKS cluster")
        acct = db.query(AwsLogAccount).filter(AwsLogAccount.id == payload.aws_account_id).first()
        if not acct:
            raise HTTPException(status_code=400, detail="That AWS account does not exist")
        if not (payload.eks_cluster_name or "").strip():
            raise HTTPException(status_code=400, detail="An EKS cluster name is required")
        if not (payload.region or "").strip():
            raise HTTPException(status_code=400, detail="A region is required for an EKS cluster")
    else:  # aad
        for field, label in (
            (payload.azure_subscription_id, "subscription id"),
            (payload.azure_resource_group, "resource group"),
            (payload.aks_cluster_name, "AKS cluster name"),
        ):
            if not (field or "").strip():
                raise HTTPException(status_code=400, detail=f"An Azure {label} is required")

    cluster.name = name
    cluster.cloud = cloud
    cluster.auth_mode = mode
    cluster.api_server = api_server
    cluster.ca_cert = (payload.ca_cert or "").strip() or None
    cluster.region = (payload.region or "").strip() or None
    cluster.aws_account_id = payload.aws_account_id if mode == "aws" else None
    cluster.eks_cluster_name = (payload.eks_cluster_name or "").strip() or None if mode == "aws" else None
    # Azure identifiers are kept as optional metadata whenever supplied, even in
    # token mode, but are only required (above) for the aad path.
    cluster.azure_subscription_id = (payload.azure_subscription_id or "").strip() or None if cloud == "azure" else None
    cluster.azure_resource_group = (payload.azure_resource_group or "").strip() or None if cloud == "azure" else None
    cluster.aks_cluster_name = (payload.aks_cluster_name or "").strip() or None if cloud == "azure" else None
    cluster.azure_credential_ref = (payload.azure_credential_ref or "").strip() or None if mode == "aad" else None

    # The ServiceAccount token: encrypt a freshly supplied one; on edit, an
    # omitted token leaves the stored one untouched; any non-token mode clears it.
    if mode == "token":
        new_token = (payload.sa_token or "").strip()
        if new_token:
            cluster.sa_token_enc = secretbox.seal(new_token)
    else:
        cluster.sa_token_enc = None

    cluster.enabled = payload.enabled


def _readable_clusters(db: Session, user: User):
    """Admins see every cluster; everyone else sees only what they were granted.

    Default-deny, same as _readable_accounts in aws_logs.py.
    """
    query = db.query(KubeCluster)
    if user.role != "admin":
        allowed = {a.cluster_id for a in user.kube_access}
        if not allowed:
            return []
        query = query.filter(KubeCluster.id.in_(allowed))
    return query.order_by(KubeCluster.name).all()


def _readable_cluster_or_403(db: Session, user: User, cluster_id: str) -> KubeCluster:
    cluster = _get_cluster(db, cluster_id)
    if user.role != "admin" and cluster.id not in {a.cluster_id for a in user.kube_access}:
        raise HTTPException(status_code=403, detail="Not authorized for this cluster")
    return cluster


# --- cluster registry (real) -------------------------------------------------

@router.get("/kube-clusters", response_model=list[schemas.KubeClusterOut])
def list_clusters(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return _readable_clusters(db, user)


@router.post("/kube-clusters", response_model=schemas.KubeClusterOut)
def create_cluster(payload: schemas.KubeClusterIn, db: Session = Depends(get_db),
                   admin: User = Depends(require_admin)):
    if db.query(KubeCluster).filter(KubeCluster.name == payload.name.strip()).first():
        raise HTTPException(status_code=400, detail="A cluster with this name already exists")
    cluster = KubeCluster()
    _apply(db, cluster, payload)
    db.add(cluster)
    db.commit()
    db.refresh(cluster)
    log_action(db, admin.email, "kube_cluster.create", target=cluster.name, detail=cluster.cloud)
    return cluster


@router.patch("/kube-clusters/{cluster_id}", response_model=schemas.KubeClusterOut)
def update_cluster(cluster_id: str, payload: schemas.KubeClusterIn,
                   db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    cluster = _get_cluster(db, cluster_id)
    clash = (
        db.query(KubeCluster)
        .filter(KubeCluster.name == payload.name.strip(), KubeCluster.id != cluster.id)
        .first()
    )
    if clash:
        raise HTTPException(status_code=400, detail="A cluster with this name already exists")
    _apply(db, cluster, payload)
    db.commit()
    db.refresh(cluster)
    # Endpoint, CA or credential ref may have changed, so any cached client is stale.
    kube.forget(cluster.id)
    log_action(db, admin.email, "kube_cluster.update", target=cluster.name, detail=cluster.cloud)
    return cluster


@router.delete("/kube-clusters/{cluster_id}", status_code=204)
def delete_cluster(cluster_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    cluster = _get_cluster(db, cluster_id)
    name = cluster.name
    db.delete(cluster)
    db.commit()
    kube.forget(cluster_id)
    log_action(db, admin.email, "kube_cluster.delete", target=name)


@router.post("/kube-clusters/{cluster_id}/check", response_model=schemas.KubeClusterOut)
async def check_cluster(cluster_id: str, db: Session = Depends(get_db),
                        admin: User = Depends(require_admin)):
    """Mint a token, build a client and list namespaces -- proves the token
    path and RBAC in one call, and says which half failed."""
    from datetime import datetime
    cluster = _get_cluster(db, cluster_id)
    kube.forget(cluster.id)
    result = await asyncio.to_thread(kube.check_connection, cluster)
    cluster.last_checked_at = datetime.utcnow()
    cluster.last_check_ok = result["ok"]
    cluster.last_check_detail = result["detail"]
    db.commit()
    db.refresh(cluster)
    return cluster


# --- live drill-down ---------------------------------------------------------

def _run(fn, *args):
    """Call a blocking kube.* function, turning KubeError into a clean 502."""
    try:
        return fn(*args)
    except KubeError as e:
        raise HTTPException(status_code=502, detail=str(e))


@router.get("/kube-clusters/{cluster_id}/namespaces", response_model=list[schemas.KubeNamespaceOut])
async def list_namespaces(cluster_id: str, db: Session = Depends(get_db),
                          user: User = Depends(get_current_user)):
    cluster = _readable_cluster_or_403(db, user, cluster_id)
    detached = schemas.KubeClusterOut.model_validate(cluster)
    return await asyncio.to_thread(_run, kube.list_namespaces, detached)


@router.get("/kube-clusters/{cluster_id}/namespaces/{namespace}/pods",
            response_model=list[schemas.KubePodOut])
async def list_pods(cluster_id: str, namespace: str, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    cluster = _readable_cluster_or_403(db, user, cluster_id)
    detached = schemas.KubeClusterOut.model_validate(cluster)
    return await asyncio.to_thread(_run, kube.list_pods, detached, namespace)


@router.get("/kube-clusters/{cluster_id}/namespaces/{namespace}/pods/{pod}/containers",
            response_model=list[schemas.KubeContainerOut])
async def list_containers(cluster_id: str, namespace: str, pod: str, db: Session = Depends(get_db),
                          user: User = Depends(get_current_user)):
    cluster = _readable_cluster_or_403(db, user, cluster_id)
    detached = schemas.KubeClusterOut.model_validate(cluster)
    return await asyncio.to_thread(_run, kube.list_containers, detached, namespace, pod)


def _pods_subset(pods: str | None) -> set[str] | None:
    """Parse the optional `pods=a,b,c` query into a set, or None for all."""
    if not pods:
        return None
    names = {p.strip() for p in pods.split(",") if p.strip()}
    return names or None


@router.get("/kube-clusters/{cluster_id}/namespaces/{namespace}/pods/{pod}/log")
async def pod_log_snapshot(cluster_id: str, namespace: str, pod: str,
                           container: str | None = Query(None), tail: int = Query(1000),
                           pods: str | None = Query(None),
                           db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    cluster = _readable_cluster_or_403(db, user, cluster_id)
    detached = schemas.KubeClusterOut.model_validate(cluster)
    if pod == kube.ALL_PODS:
        lines = await asyncio.to_thread(_run, kube.fetch_backlog_ns, detached, namespace, tail,
                                        _pods_subset(pods))
    else:
        lines = await asyncio.to_thread(_run, kube.fetch_backlog, detached, namespace, pod, container, tail)
    return {"lines": lines}


@router.websocket("/kube-clusters/{cluster_id}/namespaces/{namespace}/pods/{pod}/logs/ws")
async def pod_log_stream(websocket: WebSocket, cluster_id: str, namespace: str, pod: str,
                         token: str | None = None, container: str | None = None,
                         pods: str | None = None):
    """Backlog then live follow, over the same socket shape the AWS and agent
    log viewers use, so the browser side is the same component."""
    token, proto = websocket_token(websocket, token)
    await websocket.accept(subprotocol=proto)
    subset = _pods_subset(pods)

    db = SessionLocal()
    try:
        user = get_user_from_token(token, db) if token else None
        if not user:
            await websocket.close(code=4401)
            return
        cluster = db.query(KubeCluster).filter(KubeCluster.id == cluster_id).first()
        if not cluster:
            await websocket.close(code=4404)
            return
        if user.role != "admin" and cluster.id not in {a.cluster_id for a in user.kube_access}:
            await websocket.close(code=4403)
            return
        detached = schemas.KubeClusterOut.model_validate(cluster)
    finally:
        db.close()

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[str] = asyncio.Queue(maxsize=5000)
    stop = threading.Event()

    def emit(line: str) -> None:
        loop.call_soon_threadsafe(lambda: queue.put_nowait(line) if not queue.full() else None)

    all_pods = pod == kube.ALL_PODS

    def worker() -> None:
        try:
            if all_pods:
                for line in kube.fetch_backlog_ns(detached, namespace, limit=BACKLOG_LINES, only=subset):
                    emit(line)
            else:
                for line in kube.fetch_backlog(detached, namespace, pod, container, limit=BACKLOG_LINES):
                    emit(line)
        except KubeError as e:
            emit(f"[InfraWatch] {e}")
            return
        if all_pods:
            kube.tail_ns(detached, namespace, stop, emit, only=subset)
        else:
            kube.tail(detached, namespace, pod, container, stop, emit)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    async def pump() -> None:
        while True:
            line = await queue.get()
            await websocket.send_text(line)

    pumping = asyncio.create_task(pump())
    try:
        while True:
            await websocket.receive_text()  # the browser sends nothing; this waits for disconnect
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        stop.set()
        pumping.cancel()
