"""Kubernetes pod logs -- cluster registry + (stubbed) drill-down.

The cluster registry (CRUD + per-user access) is real and mirrors aws_logs.py
one-for-one, so the permission model is the same one you already know. The
live endpoints -- namespaces, pods, containers and the log stream -- are
stubbed: they 501 until the per-cloud client plumbing (EKS token minting /
AKS AAD exchange, then an in-memory kubernetes client targeting one cluster)
is built. No global `kubectl config use-context`: each request builds its own
client, so concurrent users on different clusters never clash.
"""
from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket
from sqlalchemy.orm import Session

from .. import schemas
from ..audit import log_action
from ..database import get_db
from ..models import AwsLogAccount, KubeCluster, User
from ..security import get_current_user, require_admin

router = APIRouter(tags=["kube-logs"])

_NOT_READY = "Kubernetes log streaming is not implemented yet -- cluster registry only."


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

    if cloud == "aws":
        if not payload.aws_account_id:
            raise HTTPException(status_code=400, detail="An AWS account is required for an EKS cluster")
        acct = db.query(AwsLogAccount).filter(AwsLogAccount.id == payload.aws_account_id).first()
        if not acct:
            raise HTTPException(status_code=400, detail="That AWS account does not exist")
        if not (payload.eks_cluster_name or "").strip():
            raise HTTPException(status_code=400, detail="An EKS cluster name is required")
        if not (payload.region or "").strip():
            raise HTTPException(status_code=400, detail="A region is required for an EKS cluster")
    else:  # azure
        for field, label in (
            (payload.azure_subscription_id, "subscription id"),
            (payload.azure_resource_group, "resource group"),
            (payload.aks_cluster_name, "AKS cluster name"),
        ):
            if not (field or "").strip():
                raise HTTPException(status_code=400, detail=f"An Azure {label} is required")

    cluster.name = name
    cluster.cloud = cloud
    cluster.api_server = api_server
    cluster.ca_cert = (payload.ca_cert or "").strip() or None
    cluster.region = (payload.region or "").strip() or None
    cluster.aws_account_id = payload.aws_account_id if cloud == "aws" else None
    cluster.eks_cluster_name = (payload.eks_cluster_name or "").strip() or None if cloud == "aws" else None
    cluster.azure_subscription_id = (payload.azure_subscription_id or "").strip() or None if cloud == "azure" else None
    cluster.azure_resource_group = (payload.azure_resource_group or "").strip() or None if cloud == "azure" else None
    cluster.aks_cluster_name = (payload.aks_cluster_name or "").strip() or None if cloud == "azure" else None
    cluster.azure_credential_ref = (payload.azure_credential_ref or "").strip() or None if cloud == "azure" else None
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
    log_action(db, admin.email, "kube_cluster.update", target=cluster.name, detail=cluster.cloud)
    return cluster


@router.delete("/kube-clusters/{cluster_id}", status_code=204)
def delete_cluster(cluster_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    cluster = _get_cluster(db, cluster_id)
    name = cluster.name
    db.delete(cluster)
    db.commit()
    log_action(db, admin.email, "kube_cluster.delete", target=name)


@router.post("/kube-clusters/{cluster_id}/check", response_model=schemas.KubeClusterOut)
def check_cluster(cluster_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """Connectivity test -- STUB.

    Will mint a token for the cluster's cloud, build an in-memory client, and
    list namespaces to prove both the token path and RBAC work. Until then it
    records that the check is not yet wired rather than silently passing.
    """
    from datetime import datetime
    cluster = _get_cluster(db, cluster_id)
    cluster.last_checked_at = datetime.utcnow()
    cluster.last_check_ok = None
    cluster.last_check_detail = _NOT_READY
    db.commit()
    db.refresh(cluster)
    return cluster


# --- live drill-down (stubbed: 501 until the k8s client is wired) ------------

@router.get("/kube-clusters/{cluster_id}/namespaces", response_model=list[schemas.KubeNamespaceOut])
def list_namespaces(cluster_id: str, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    _readable_cluster_or_403(db, user, cluster_id)
    raise HTTPException(status_code=501, detail=_NOT_READY)


@router.get("/kube-clusters/{cluster_id}/namespaces/{namespace}/pods",
            response_model=list[schemas.KubePodOut])
def list_pods(cluster_id: str, namespace: str, db: Session = Depends(get_db),
              user: User = Depends(get_current_user)):
    _readable_cluster_or_403(db, user, cluster_id)
    raise HTTPException(status_code=501, detail=_NOT_READY)


@router.get("/kube-clusters/{cluster_id}/namespaces/{namespace}/pods/{pod}/containers",
            response_model=list[schemas.KubeContainerOut])
def list_containers(cluster_id: str, namespace: str, pod: str, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    _readable_cluster_or_403(db, user, cluster_id)
    raise HTTPException(status_code=501, detail=_NOT_READY)


@router.get("/kube-clusters/{cluster_id}/namespaces/{namespace}/pods/{pod}/log")
def pod_log_snapshot(cluster_id: str, namespace: str, pod: str,
                     container: str | None = Query(None), tail: int = Query(1000),
                     db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _readable_cluster_or_403(db, user, cluster_id)
    raise HTTPException(status_code=501, detail=_NOT_READY)


@router.websocket("/kube-clusters/{cluster_id}/namespaces/{namespace}/pods/{pod}/logs/ws")
async def pod_log_stream(websocket: WebSocket, cluster_id: str, namespace: str, pod: str):
    """Live tail -- STUB. Closes immediately with a 'not implemented' reason.

    Will target GET .../pods/{pod}/log?container=&follow=true on the cluster's
    API and pipe lines into the same viewer the AWS/ECS logs already use.
    """
    await websocket.accept()
    await websocket.close(code=1011, reason=_NOT_READY)
