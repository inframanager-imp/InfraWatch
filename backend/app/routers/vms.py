import asyncio
import secrets
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session, selectinload

from .. import schemas
from ..audit import log_action
from ..database import SessionLocal, get_db
from ..logfolders import ScanUnavailable, apply_scan, is_pattern, scan_folder
from ..models import (AlertGroup, Container, Environment, LogSource, Pm2App, Pod, Process,
                      ResourceSetting,
                      Service, User, VM, VMAlertGroup)
from ..security import get_current_user, get_user_from_token, hash_password, require_admin, get_download_user, websocket_token
from ..streams import (
    KEEPALIVE_SECONDS, STREAM_PING, agent_sockets, browser_sockets, export_queues,
    stream_vms,
)

router = APIRouter(prefix="/vms", tags=["vms"])

OFFLINE_AFTER_SECONDS = 90  # 3 missed heartbeats at the agent's default 30s interval


def _effective_status(vm: VM) -> str:
    if vm.last_heartbeat is None:
        return "pending"
    if datetime.utcnow() - vm.last_heartbeat > timedelta(seconds=OFFLINE_AFTER_SECONDS):
        return "offline"
    return "online"


def _serialize_vm(vm: VM) -> schemas.VMOut:
    out = schemas.VMOut.model_validate(vm)
    out.status = _effective_status(vm)
    out.alert_group_ids = sorted(link.group_id for link in vm.alert_groups)
    return out


def _set_alert_groups(db: Session, vm: VM, group_ids: list[str]) -> None:
    wanted = set(group_ids)
    if wanted:
        found = {g.id for g in db.query(AlertGroup.id).filter(AlertGroup.id.in_(wanted)).all()}
        missing = wanted - found
        if missing:
            raise HTTPException(status_code=400, detail=f"Unknown alert group: {sorted(missing)[0]}")
    current = {link.group_id: link for link in vm.alert_groups}
    for group_id in wanted - set(current):
        db.add(VMAlertGroup(vm_id=vm.id, group_id=group_id))
    for group_id in set(current) - wanted:
        db.delete(current[group_id])


def _get_accessible_vm(db: Session, user: User, vm_id: str) -> VM:
    vm = db.query(VM).filter(VM.id == vm_id).first()
    if not vm:
        raise HTTPException(status_code=404, detail="VM not found")
    if user.role != "admin":
        allowed_ids = {a.vm_id for a in user.vm_access}
        if vm.id not in allowed_ids:
            raise HTTPException(status_code=403, detail="Not authorized for this VM")
    return vm


def _pod_namespaces(user: User, vm_id: str) -> set[str] | None:
    """The namespaces this user may read on a VM; None means all of them.

    The VM's own kubectl may see the whole cluster, so access to the VM is
    not on its own access to every pod it reports.
    """
    if user.role == "admin":
        return None
    return {n for a in user.vm_access if a.vm_id == vm_id
            for n in a.pod_namespaces.split(",") if n}


@router.get("", response_model=list[schemas.VMOut])
def list_vms(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    # selectinload because _serialize_vm reads vm.alert_groups: without it
    # that is one more query per VM, on the request the whole page waits for.
    query = db.query(VM).options(selectinload(VM.alert_groups))
    if user.role == "admin":
        vms = query.order_by(VM.name).all()
    else:
        allowed_ids = [a.vm_id for a in user.vm_access]
        vms = query.filter(VM.id.in_(allowed_ids)).order_by(VM.name).all()
    return [_serialize_vm(vm) for vm in vms]


def _known_environment(db: Session, environment_id: str) -> None:
    """A VM must point at an environment that exists.

    Left to the database this surfaced as a foreign key violation, which is
    a 500 -- a server fault reported for a request that was simply wrong.
    """
    if not db.query(Environment.id).filter(Environment.id == environment_id).first():
        raise HTTPException(status_code=400, detail="That environment does not exist")


@router.post("", response_model=schemas.VMCreated)
def create_vm(payload: schemas.VMCreate, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    # Stripped and required, the same as renaming one: a VM with a blank
    # name cannot be installed against, because the agent authenticates by
    # exactly this string.
    name = (payload.name or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="A name is required")
    payload.name = name
    _known_environment(db, payload.environment_id)
    if db.query(VM).filter(VM.name == payload.name).first():
        raise HTTPException(status_code=400, detail="A VM with this name already exists")

    # Shown once at creation time, only the bcrypt hash is persisted — mirrors the
    # one-time install-command flow (agent authenticates with this token going forward).
    agent_token = "tok_" + secrets.token_hex(16)
    vm = VM(
        name=payload.name,
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        environment_id=payload.environment_id,
        agent_token_hash=hash_password(agent_token),
    )
    db.add(vm)
    db.commit()
    db.refresh(vm)
    log_action(db, admin.email, "vm.create", target=vm.name)

    out = _serialize_vm(vm)
    return schemas.VMCreated(**out.model_dump(), agent_token=agent_token)


@router.patch("/{vm_id}", response_model=schemas.VMOut)
def update_vm(vm_id: str, payload: schemas.VMUpdate, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    vm = db.query(VM).filter(VM.id == vm_id).first()
    if not vm:
        raise HTTPException(status_code=404, detail="VM not found")

    if payload.name is not None:
        payload.name = payload.name.strip()
        if not payload.name:
            raise HTTPException(status_code=400, detail="A name is required")
    if payload.environment_id is not None:
        _known_environment(db, payload.environment_id)
    if payload.name is not None and payload.name != vm.name:
        if db.query(VM).filter(VM.name == payload.name, VM.id != vm.id).first():
            raise HTTPException(status_code=400, detail="A VM with this name already exists")
        # The agent authenticates its heartbeat by this exact name (see
        # /agent/heartbeat) — renaming here does NOT touch the already-
        # running agent, so it'll start failing to report until reinstalled
        # with --name matching the new value. The caller is responsible for
        # surfacing that; this endpoint just performs the rename.
        vm.name = payload.name
    if payload.hostname is not None:
        vm.hostname = payload.hostname
    if payload.ip_address is not None:
        vm.ip_address = payload.ip_address
    if payload.environment_id is not None:
        vm.environment_id = payload.environment_id
    if payload.alert_group_ids is not None:
        _set_alert_groups(db, vm, payload.alert_group_ids)

    db.commit()
    db.refresh(vm)
    log_action(db, admin.email, "vm.update", target=vm.name)
    return _serialize_vm(vm)


def _settings_map(db: Session, vm_id: str, resource_type: str) -> dict[str, ResourceSetting]:
    rows = db.query(ResourceSetting).filter(
        ResourceSetting.vm_id == vm_id, ResourceSetting.resource_type == resource_type
    ).all()
    return {row.name: row for row in rows}


@router.get("/{vm_id}/containers", response_model=list[schemas.ContainerOut])
def list_containers(vm_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    vm = _get_accessible_vm(db, user, vm_id)
    containers = db.query(Container).filter(Container.vm_id == vm.id).order_by(Container.name).all()
    settings = _settings_map(db, vm.id, "container")
    out = []
    for c in containers:
        item = schemas.ContainerOut.model_validate(c)
        s = settings.get(c.name)
        if s:
            item.monitor_enabled = s.monitor_enabled
            item.logs_enabled = s.logs_enabled
        out.append(item)
    return out


@router.get("/{vm_id}/services", response_model=list[schemas.ServiceOut])
def list_services(vm_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    vm = _get_accessible_vm(db, user, vm_id)
    services = db.query(Service).filter(Service.vm_id == vm.id).order_by(Service.name).all()
    settings = _settings_map(db, vm.id, "service")
    out = []
    for s_row in services:
        item = schemas.ServiceOut.model_validate(s_row)
        s = settings.get(s_row.name)
        if s:
            item.monitor_enabled = s.monitor_enabled
            item.logs_enabled = s.logs_enabled
        out.append(item)
    return out


@router.get("/{vm_id}/pm2", response_model=list[schemas.Pm2AppOut])
def list_pm2(vm_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    vm = _get_accessible_vm(db, user, vm_id)
    return db.query(Pm2App).filter(Pm2App.vm_id == vm.id).order_by(
        Pm2App.user, Pm2App.name, Pm2App.pm_id).all()


@router.get("/{vm_id}/processes", response_model=list[schemas.ProcessOut])
def list_processes(vm_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    vm = _get_accessible_vm(db, user, vm_id)
    return db.query(Process).filter(Process.vm_id == vm.id).order_by(
        Process.cpu_percent.desc().nullslast(), Process.rss_bytes.desc().nullslast()).all()


@router.get("/pod-namespaces", response_model=dict[str, list[str]])
def list_pod_namespaces(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """What each VM is reporting, for choosing what a user may read."""
    out: dict[str, list[str]] = {}
    for vm_id, namespace in db.query(Pod.vm_id, Pod.namespace).distinct().order_by(Pod.namespace):
        out.setdefault(vm_id, []).append(namespace)
    return out


@router.get("/{vm_id}/pods", response_model=list[schemas.PodOut])
def list_pods(vm_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    vm = _get_accessible_vm(db, user, vm_id)
    query = db.query(Pod).filter(Pod.vm_id == vm.id)
    allowed = _pod_namespaces(user, vm.id)
    if allowed is not None:
        query = query.filter(Pod.namespace.in_(allowed))
    return query.order_by(Pod.namespace, Pod.name).all()


@router.put("/{vm_id}/resource-settings", response_model=schemas.ResourceSettingOut)
def update_resource_setting(vm_id: str, payload: schemas.ResourceSettingUpdate, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    vm = db.query(VM).filter(VM.id == vm_id).first()
    if not vm:
        raise HTTPException(status_code=404, detail="VM not found")
    if payload.resource_type not in ("container", "service"):
        raise HTTPException(status_code=400, detail="resource_type must be 'container' or 'service'")

    setting = db.query(ResourceSetting).filter(
        ResourceSetting.vm_id == vm.id,
        ResourceSetting.resource_type == payload.resource_type,
        ResourceSetting.name == payload.name,
    ).first()
    if not setting:
        setting = ResourceSetting(vm_id=vm.id, resource_type=payload.resource_type, name=payload.name)
        db.add(setting)
    if payload.monitor_enabled is not None:
        setting.monitor_enabled = payload.monitor_enabled
    if payload.logs_enabled is not None:
        setting.logs_enabled = payload.logs_enabled
    db.commit()
    db.refresh(setting)
    log_action(db, admin.email, "resource_setting.update", target=f"{vm.name}:{payload.resource_type}:{payload.name}")
    return setting


@router.put("/{vm_id}/resource-settings/bulk", status_code=204)
def bulk_update_resource_settings(vm_id: str, payload: schemas.ResourceSettingBulkUpdate, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """Sets one field (monitor_enabled/logs_enabled) to the same value for every
    currently-known container/service on this VM in a single transaction —
    some VMs report hundreds of systemd services, so this must not be a loop
    of one HTTP request per resource from the frontend."""
    vm = db.query(VM).filter(VM.id == vm_id).first()
    if not vm:
        raise HTTPException(status_code=404, detail="VM not found")
    if payload.resource_type not in ("container", "service"):
        raise HTTPException(status_code=400, detail="resource_type must be 'container' or 'service'")
    if payload.field not in ("monitor_enabled", "logs_enabled"):
        raise HTTPException(status_code=400, detail="field must be 'monitor_enabled' or 'logs_enabled'")

    model = Container if payload.resource_type == "container" else Service
    names = [row[0] for row in db.query(model.name).filter(model.vm_id == vm.id).all()]

    existing = {
        row.name: row for row in db.query(ResourceSetting).filter(
            ResourceSetting.vm_id == vm.id, ResourceSetting.resource_type == payload.resource_type
        ).all()
    }
    for name in names:
        setting = existing.get(name)
        if not setting:
            setting = ResourceSetting(vm_id=vm.id, resource_type=payload.resource_type, name=name)
            db.add(setting)
        setattr(setting, payload.field, payload.value)

    db.commit()
    log_action(db, admin.email, "resource_setting.bulk_update", target=f"{vm.name}:{payload.resource_type}:{payload.field}={payload.value}")


@router.get("/{vm_id}/log-sources", response_model=list[schemas.LogSourceOut])
def list_log_sources(vm_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    vm = _get_accessible_vm(db, user, vm_id)
    return db.query(LogSource).filter(LogSource.vm_id == vm.id).order_by(LogSource.name).all()


@router.post("/{vm_id}/log-sources", response_model=schemas.LogSourceOut)
def create_log_source(vm_id: str, payload: schemas.LogSourceCreate, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    vm = db.query(VM).filter(VM.id == vm_id).first()
    if not vm:
        raise HTTPException(status_code=404, detail="VM not found")
    # The same requirement editing one already had: a source with no path
    # is a row nothing can ever read.
    if not (payload.name or "").strip() or not (payload.path or "").strip():
        raise HTTPException(status_code=400, detail="A name and a path are both required")
    source = LogSource(vm_id=vm.id, name=payload.name.strip(), path=payload.path.strip(),
                       container=(payload.container or "").strip() or None)
    db.add(source)
    db.commit()
    db.refresh(source)
    log_action(db, admin.email, "log_source.create", target=f"{vm.name}:{payload.path}")
    return source


@router.patch("/{vm_id}/log-sources/{source_id}", response_model=schemas.LogSourceOut)
def update_log_source(vm_id: str, source_id: str, payload: schemas.LogSourceCreate,
                      db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    source = db.query(LogSource).filter(LogSource.id == source_id, LogSource.vm_id == vm_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="Log source not found")
    if not payload.name.strip() or not payload.path.strip():
        raise HTTPException(status_code=400, detail="A name and a path are both required")

    source.name = payload.name.strip()
    source.path = payload.path.strip()
    # Cleared back to null means the path is on the VM again.
    source.container = (payload.container or "").strip() or None
    db.commit()
    db.refresh(source)
    log_action(db, admin.email, "log_source.update", target=f"{vm_id}:{source.path}")
    return source


@router.post("/{vm_id}/log-sources/{source_id}/sync", response_model=schemas.LogSourceSyncOut)
async def sync_log_source(vm_id: str, source_id: str, db: Session = Depends(get_db),
                          admin: User = Depends(require_admin)):
    """Ask the VM what files are in this folder, and register each one.

    The whole point is that nobody types a path again. An app that rolls its
    log over every day leaves a new file every morning, and that new file is
    invariably the one somebody wants.
    """
    source = db.query(LogSource).filter(LogSource.id == source_id,
                                        LogSource.vm_id == vm_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="Log source not found")
    if source.parent_id:
        raise HTTPException(status_code=400,
                            detail="That is a file inside a folder, not a folder")
    if not is_pattern(source.path):
        raise HTTPException(
            status_code=400,
            detail="Only a folder can be synced. Give the path a wildcard, "
                   "e.g. /var/log/app/archived/*.log",
        )

    vm = db.query(VM).filter(VM.id == vm_id).first()
    if not vm:
        raise HTTPException(status_code=404, detail="VM not found")
    agent_ws = agent_sockets.get(vm.name)
    if agent_ws is None:
        raise HTTPException(status_code=409, detail="The agent on this VM is not connected")

    try:
        files = await scan_folder(agent_ws, source.path, source.container)
    except ScanUnavailable as e:
        # 504 rather than 502: the request reached the agent's VM, and the
        # likeliest cause is an agent that has not self-updated yet, which
        # fixes itself.
        raise HTTPException(status_code=504, detail=str(e))

    added, removed, total, truncated = apply_scan(db, source, files)
    if added or removed:
        log_action(db, admin.email, "log_source.sync",
                   target=f"{vm.name}:{source.path}:+{added}/-{removed}")

    rows = db.query(LogSource).filter(LogSource.vm_id == vm_id).order_by(LogSource.name).all()
    return {"added": added, "removed": removed, "total": total,
            "truncated": truncated, "sources": rows}


@router.delete("/{vm_id}/log-sources/{source_id}", status_code=204)
def delete_log_source(vm_id: str, source_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    source = db.query(LogSource).filter(LogSource.id == source_id, LogSource.vm_id == vm_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="Log source not found")
    db.delete(source)
    db.commit()
    log_action(db, admin.email, "log_source.delete", target=f"{vm_id}:{source.path}")


def _resolve_log_target(db: Session, user: User, vm: VM, target_type: str, name: str,
                        container: str | None) -> tuple[str, str | None]:
    """What the agent should be asked for, from the row rather than the caller.

    The agent does as it is told and runs as root, so whatever reaches it is
    read with no further check. That makes this function the whole boundary:
    a path arrives as a claim about what to read, and leaves only if a row
    says it is something this VM has registered.

    Returns (name, container) taken from the stored row, so a caller cannot
    smuggle a different path past a matching name.
    """
    if target_type == "file":
        query = db.query(LogSource).filter(LogSource.vm_id == vm.id, LogSource.path == name)
        # Two sources may watch the same path in different containers, so the
        # container is part of the identity rather than a hint.
        query = query.filter(LogSource.container == ((container or "").strip() or None))
        source = query.first()
        if source is None:
            raise HTTPException(
                status_code=404,
                detail="That path is not a registered log source on this VM",
            )
        return source.path, source.container

    if target_type == "pod":
        # `name` is namespace/pod. Both halves, and the container if one was
        # asked for, must be what this VM itself reported.
        namespace, _, pod_name = name.partition("/")
        pod = db.query(Pod).filter(Pod.vm_id == vm.id, Pod.namespace == namespace,
                                   Pod.name == pod_name).first()
        # Refused in the same words as a pod that is not there, so the answer
        # does not confirm what runs in a namespace they were not given.
        allowed = _pod_namespaces(user, vm.id)
        if pod is None or (allowed is not None and pod.namespace not in allowed):
            raise HTTPException(
                status_code=404,
                detail=f"This VM is not reporting a pod called {name!r}",
            )
        wanted = (container or "").strip() or None
        if wanted and wanted not in (pod.containers or "").split(","):
            raise HTTPException(status_code=404,
                                detail=f"That pod has no container called {wanted!r}")
        return f"{pod.namespace}/{pod.name}", wanted

    if target_type == "pm2":
        # `name` is account/app. The agent finds the log files itself from
        # PM2, so all that has to hold here is that the app is one this VM
        # reported.
        account, _, app_name = name.partition("/")
        app = db.query(Pm2App).filter(Pm2App.vm_id == vm.id, Pm2App.user == account,
                                      Pm2App.name == app_name).first()
        if app is None:
            raise HTTPException(
                status_code=404,
                detail=f"This VM is not reporting a PM2 app called {name!r}",
            )
        return f"{app.user}/{app.name}", None

    if target_type == "container":
        row = db.query(Container).filter(Container.vm_id == vm.id,
                                         Container.name == name).first()
    elif target_type == "service":
        row = db.query(Service).filter(Service.vm_id == vm.id,
                                       Service.name == name).first()
    else:
        raise HTTPException(status_code=400,
                            detail="type must be container, service, pod, pm2 or file")
    if row is None:
        raise HTTPException(
            status_code=404,
            detail=f"This VM is not reporting a {target_type} called {name!r}",
        )

    # The Logs toggle was only ever applied when building the dropdown, which
    # means it decided what was offered and not what was allowed.
    setting = db.query(ResourceSetting).filter(
        ResourceSetting.vm_id == vm.id,
        ResourceSetting.resource_type == target_type,
        ResourceSetting.name == name,
    ).first()
    if setting is not None and not setting.logs_enabled:
        raise HTTPException(status_code=403,
                            detail=f"Logs are switched off for this {target_type}")

    # A container is named by `name`; only a file is read from inside one.
    return name, None


# A tenth of the CloudWatch ceiling, deliberately. The agent sends one
# WebSocket message per line over the same socket that carries its
# heartbeats and every live log viewer on this VM, so an oversized export
# here degrades the VM for everyone else -- a blast radius the CloudWatch
# path does not have, because that one talks to AWS directly. Batching
# lines into frames is what would let these two limits match.
AGENT_EXPORT_MAX_LINES = 5_000_000
EXPORT_IDLE_TIMEOUT = 120  # seconds of silence from the agent before giving up


@router.get("/{vm_id}/logs/export")
async def export_logs(
    vm_id: str,
    type: str = Query(...),
    name: str = Query(...),
    container: str | None = Query(None),
    since: str | None = Query(None),
    until: str | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_download_user),
):
    """Download a date range of one log source as a file.

    Deliberately not rendered: a week of a busy service is millions of lines,
    which no browser will draw. The agent dumps the range, the server relays
    it straight to a download, and nothing is held in memory on either side
    beyond the line in flight.
    """
    vm = _get_accessible_vm(db, user, vm_id)
    # Resolved before the agent is even looked for: an unregistered path is
    # refused whether or not anything is listening.
    name, container = _resolve_log_target(db, user, vm, type, name, container)
    agent_ws = agent_sockets.get(vm.name)
    if agent_ws is None:
        raise HTTPException(status_code=409, detail="The agent on this VM is not connected")

    stream_id = str(uuid.uuid4())
    # Counted in batches now, not lines. Ten thousand batches would be five
    # million lines held in memory if the browser stopped reading, which is
    # the thing this whole path exists to avoid.
    queue: asyncio.Queue = asyncio.Queue(maxsize=256)
    export_queues[stream_id] = queue
    try:
        await agent_ws.send_json({
            "action": "export_logs", "stream_id": stream_id,
            "type": type, "name": name, "container": container,
            "since": since, "until": until,
            "max_lines": AGENT_EXPORT_MAX_LINES,
        })
    except Exception:
        export_queues.pop(stream_id, None)
        raise HTTPException(status_code=502, detail="Could not reach the agent on this VM")

    async def body():
        header = f"# InfraWatch export — {vm.name} — {type}:{name}\n"
        if since or until:
            header += f"# range: {since or 'beginning'} to {until or 'now'}\n"
        if type == "file":
            if any(c in name for c in "*?["):
                # Whole files, chosen by when each was last written: one that
                # stopped growing before the range began cannot hold a line
                # inside it.
                header += ("# note: every matching file that overlaps the range,"
                           " oldest first\n")
            else:
                # cat cannot select by time, and rotated files are gone.
                header += "# note: file sources export whole, the date range does not apply\n"
        yield header + "#\n"
        try:
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=EXPORT_IDLE_TIMEOUT)
                except asyncio.TimeoutError:
                    yield "\n# export stopped: no response from the agent\n"
                    return
                if item.get("done"):
                    if item.get("truncated"):
                        yield f"\n# truncated at {AGENT_EXPORT_MAX_LINES} lines — narrow the range for the rest\n"
                    return
                if "batch" in item:
                    # Joined rather than sent line by line: the batch is the
                    # whole point, and re-splitting it here would undo it.
                    if item["batch"]:
                        yield "\n".join(item["batch"]) + "\n"
                else:
                    yield item["line"] + "\n"
        finally:
            export_queues.pop(stream_id, None)

    stamp = datetime.utcnow().strftime("%Y%m%d-%H%M")
    safe = "".join(c if c.isalnum() or c in "-._" else "_" for c in name)[:60]
    return StreamingResponse(
        body(),
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="{vm.name}-{safe}-{stamp}.log"'},
    )


@router.websocket("/{vm_id}/logs/ws")
async def logs_ws(websocket: WebSocket, vm_id: str, type: str, name: str,
                  token: str | None = None, container: str | None = None):
    token, proto = websocket_token(websocket, token)
    await websocket.accept(subprotocol=proto)

    db = SessionLocal()
    try:
        user = get_user_from_token(token, db) if token else None
        if not user:
            await websocket.close(code=4401)
            return
        vm = db.query(VM).filter(VM.id == vm_id).first()
        if not vm:
            await websocket.close(code=4404)
            return
        if user.role != "admin":
            allowed_ids = {a.vm_id for a in user.vm_access}
            if vm.id not in allowed_ids:
                await websocket.close(code=4403)
                return
        vm_name = vm.name
        # Same boundary as the export. A socket cannot carry a status code,
        # so the reason is sent as a line before it closes -- the viewer
        # prints it like any other.
        try:
            name, container = _resolve_log_target(db, user, vm, type, name, container)
        except HTTPException as refusal:
            await websocket.send_text("[infrawatch] " + str(refusal.detail))
            await websocket.close(code=4403)
            return
    finally:
        db.close()

    agent_ws = agent_sockets.get(vm_name)
    if agent_ws is None:
        await websocket.send_text("[agent not connected]")
        await websocket.close()
        return

    stream_id = str(uuid.uuid4())
    browser_sockets[stream_id] = websocket
    stream_vms[stream_id] = vm_name
    try:
        await agent_ws.send_json({"action": "start_stream", "stream_id": stream_id, "type": type, "name": name, "container": container})
    except Exception:
        browser_sockets.pop(stream_id, None)
        stream_vms.pop(stream_id, None)
        await websocket.close()
        return

    # A quiet log would otherwise let a proxy time the socket out mid-stream.
    stop = asyncio.Event()

    async def keepalive():
        while True:
            try:
                await asyncio.wait_for(stop.wait(), timeout=KEEPALIVE_SECONDS)
                return  # asked to stop
            except asyncio.TimeoutError:
                try:
                    await websocket.send_text(STREAM_PING)
                except Exception:
                    return

    pinger = asyncio.create_task(keepalive())
    try:
        while True:
            await websocket.receive_text()  # browser sends nothing meaningful; just blocks until disconnect
    except WebSocketDisconnect:
        pass
    finally:
        stop.set()
        pinger.cancel()
        browser_sockets.pop(stream_id, None)
        stream_vms.pop(stream_id, None)
        try:
            await agent_ws.send_json({"action": "stop_stream", "stream_id": stream_id})
        except Exception:
            pass


@router.delete("/{vm_id}", status_code=204)
def delete_vm(vm_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    vm = db.query(VM).filter(VM.id == vm_id).first()
    if not vm:
        raise HTTPException(status_code=404, detail="VM not found")
    db.delete(vm)
    db.commit()
    log_action(db, admin.email, "vm.delete", target=vm.name)
