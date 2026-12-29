import hashlib
import hmac
import os
import sys
from datetime import datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from .. import schemas, throttle
from ..alerts import evaluate_heartbeat_alerts
from ..database import SessionLocal, get_db
from ..models import (Container, DiskSample, MetricSample, Pm2App, Pod, Process,
                      ResourceSetting, Service, VM)
from ..notifications import alert_summary, send_alert_notification
from ..recipients import recipients_for_vm
from ..security import verify_password
from ..settings_store import smtp_config
from ..streams import agent_sockets, browser_sockets, export_queues, scan_queues, stream_vms

router = APIRouter(tags=["agent"])

STATIC_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static")


# VM id -> (stored bcrypt hash, digest of the token that matched it). A token
# already proven against the current hash needs no second bcrypt, and skips
# the throttle -- so wrong guesses at a VM's name cannot stop the real agent
# from reporting. A changed hash makes the entry worthless by itself.
_verified: dict[str, tuple[str, bytes]] = {}


def _agent_allowed(db: Session, connection, name: str, token: str) -> int:
    """0 if this agent may proceed, else the HTTP status to refuse it with."""
    # Columns, not the VM: loading the row here would leave the heartbeat
    # working from a copy read before it took its lock.
    row = db.query(VM.id, VM.agent_token_hash).filter(VM.name == name).first()
    digest = hashlib.sha256(token.encode()).digest()
    if row:
        known = _verified.get(row.id)
        if known and known[0] == row.agent_token_hash and hmac.compare_digest(known[1], digest):
            return 0
    address = throttle.client_address(connection)
    if throttle.agent_retry_after(name, address):
        return status.HTTP_429_TOO_MANY_REQUESTS
    if not row or not verify_password(token, row.agent_token_hash):
        throttle.record_agent_failure(name, address)
        return status.HTTP_401_UNAUTHORIZED
    _verified[row.id] = (row.agent_token_hash, digest)
    return 0


@router.get("/install-agent.sh", response_class=PlainTextResponse)
def install_script():
    with open(os.path.join(STATIC_DIR, "install-agent.sh")) as f:
        return f.read()


@router.post("/agent/heartbeat")
def heartbeat(request: Request, payload: schemas.HeartbeatIn, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    # Before the lock below, so a wrong token never holds up the real agent.
    refused = _agent_allowed(db, request, payload.name, payload.token)
    if refused:
        raise HTTPException(status_code=refused, detail="Invalid VM name or token"
                            if refused == status.HTTP_401_UNAUTHORIZED
                            else "Too many failed attempts. Try again later.")

    # Locked for the length of this heartbeat, so two arriving together are
    # applied one after the other rather than on top of each other. They do
    # arrive together: an agent retrying after a timeout, or -- the common
    # one -- a VM cloned from an image, leaving two agents reporting under
    # the same name. Without this, both delete the inventory and both
    # re-insert it (the VM shows every container twice), and both try to
    # write the same first-sight ResourceSetting, which fails the unique
    # constraint and loses the heartbeat to a 500.
    #
    # Only heartbeats for this one VM wait; every other VM is untouched.
    vm = db.query(VM).filter(VM.name == payload.name).with_for_update().first()
    if not vm:  # deleted since the check above
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid VM name or token")

    now = datetime.utcnow()
    vm.last_heartbeat = now
    vm.status = "online"
    vm.cpu_percent = payload.cpu_percent
    vm.mem_percent = payload.mem_percent
    vm.disk_percent = payload.disk_percent

    # Feeds the resource-history charts. One row per heartbeat, same
    # replace-nothing append-only shape as Alert's audit trail -- pruned
    # separately (see main.py) rather than capped here.
    db.add(MetricSample(
        vm_id=vm.id, recorded_at=now,
        cpu_percent=payload.cpu_percent, mem_percent=payload.mem_percent, disk_percent=payload.disk_percent,
        swap_percent=payload.swap_percent, load_avg_1=payload.load_avg_1,
        net_in_bps=payload.net_in_bps, net_out_bps=payload.net_out_bps,
        uptime_seconds=payload.uptime_seconds,
    ))

    # Appended, not replaced: unlike containers and services, these are a
    # time series rather than an inventory. An agent that reports no disks
    # writes no rows and leaves the ones it wrote before alone, so a
    # temporary read failure on the VM leaves a gap rather than erasing
    # history. Stamped with the same `now` as the scalar sample so the two
    # land in the same rollup bucket.
    for d in payload.disks:
        db.add(DiskSample(
            vm_id=vm.id, mount=d.mount, recorded_at=now,
            usage_percent=d.usage_percent, total_bytes=d.total_bytes,
            free_bytes=d.free_bytes, read_bps=d.read_bps, write_bps=d.write_bps,
        ))

    # Full replace each heartbeat — simplest correct approach at this scale;
    # revisit with a diff/upsert if container/service counts grow large.
    db.query(Container).filter(Container.vm_id == vm.id).delete()
    db.query(Service).filter(Service.vm_id == vm.id).delete()
    for c in payload.containers:
        db.add(Container(
            vm_id=vm.id, name=c.name, image=c.image, status=c.status, logs=c.logs,
            cpu_percent=c.cpu_percent, mem_usage=c.mem_usage, restart_count=c.restart_count, ports=c.ports,
            started_at=c.started_at,
        ))
    for s in payload.services:
        db.add(Service(vm_id=vm.id, name=s.name, status=s.status, sub_state=s.sub_state,
                       is_custom=s.custom, started_at=s.started_at, mem_bytes=s.mem_bytes))

    # Replaced only when the agent sent a list. An agent whose kubectl did
    # not answer this tick sends nothing, and the last list it did send is
    # more use than an empty tab.
    if payload.pods is not None:
        db.query(Pod).filter(Pod.vm_id == vm.id).delete()
        for p in payload.pods:
            db.add(Pod(
                vm_id=vm.id, namespace=p.namespace, name=p.name, ready=p.ready,
                status=p.status, restarts=p.restarts, started_at=p.started_at,
                containers=",".join(p.containers) or None, node=p.node,
            ))

    if payload.pm2 is not None:
        db.query(Pm2App).filter(Pm2App.vm_id == vm.id).delete()
        for a in payload.pm2:
            db.add(Pm2App(
                vm_id=vm.id, user=a.user, name=a.name, pm_id=a.pm_id, pid=a.pid,
                status=a.status, cpu_percent=a.cpu_percent, mem_bytes=a.mem_bytes,
                restarts=a.restarts, started_at=a.started_at, interpreter=a.interpreter,
            ))
    if payload.processes is not None:
        db.query(Process).filter(Process.vm_id == vm.id).delete()
        for p in payload.processes:
            db.add(Process(
                vm_id=vm.id, pid=p.pid, user=p.user, name=p.name, cmdline=p.cmdline,
                cpu_percent=p.cpu_percent, mem_percent=p.mem_percent,
                rss_bytes=p.rss_bytes, started_at=p.started_at,
            ))

    # First-sight default: a service the agent flags as a hand-written unit
    # (not shipped by an OS package) starts Monitor+Logs on; anything else
    # starts both off, so a fresh VM with hundreds of OS services doesn't
    # need a manual cleanup pass. This only ever runs the first time a given
    # service name is seen for this VM — once a ResourceSetting row exists,
    # a user's own toggle always wins.
    known_names = {
        row.name for row in db.query(ResourceSetting.name).filter(
            ResourceSetting.vm_id == vm.id, ResourceSetting.resource_type == "service"
        ).all()
    }
    for s in payload.services:
        if s.custom is not None and s.name not in known_names:
            db.add(ResourceSetting(
                vm_id=vm.id, resource_type="service", name=s.name,
                monitor_enabled=s.custom, logs_enabled=s.custom,
            ))
            known_names.add(s.name)

    db.flush()  # so alert evaluation's own queries see the ResourceSetting rows just added above
    try:
        # In a savepoint: a fault in one rule rolls back the alert writes and
        # leaves the inventory and the metric sample to commit. Losing those
        # blinds the fleet for this VM, which is a worse failure by far than
        # an alert that did not advance this tick -- and it is the failure
        # that happens, because evaluation runs before the commit.
        with db.begin_nested():
            opened, resolved = evaluate_heartbeat_alerts(
                db, vm, payload.containers, payload.services, payload.pm2)
    except Exception as e:
        print(f"alert evaluation failed for {vm.name}: {type(e).__name__}: {e}",
              file=sys.stderr)
        opened, resolved = [], []

    db.commit()

    if opened or resolved:
        # Everything the background task needs is read now, while the
        # request's session is still open -- it runs after that closes.
        background_tasks.add_task(
            send_alert_notification, vm.name,
            [alert_summary(a) for a in opened],
            recipients_for_vm(db, vm), smtp_config(db),
            [alert_summary(a) for a in resolved],
        )

    return {"status": "ok"}


@router.websocket("/agent/ws")
async def agent_ws(websocket: WebSocket, name: str, token: str):
    """Persistent, agent-initiated connection used only for on-demand live
    log streaming — separate from the regular heartbeat POST. The agent
    holds this open; the server pushes start/stop-stream commands down it
    and relays log lines the agent sends back up to whichever browser
    requested them. The agent still only ever dials out to the server."""
    await websocket.accept()

    db = SessionLocal()
    try:
        valid = not _agent_allowed(db, websocket, name, token)
    finally:
        db.close()

    if not valid:
        await websocket.close(code=4401)
        return

    agent_sockets[name] = websocket
    try:
        while True:
            data = await websocket.receive_json()
            stream_id = data.get("stream_id")

            # A folder scan is a single reply to a single question, so it
            # is answered and done with before anything else is considered.
            scan = scan_queues.get(stream_id)
            if scan is not None:
                await scan.put(data.get("files") or [])
                continue

            # An export is being collected into a file rather than shown live,
            # so its lines go to a queue and its end is explicit.
            queue = export_queues.get(stream_id)
            if queue is not None:
                if data.get("done"):
                    await queue.put({"done": True, "lines": data.get("lines"),
                                     "truncated": bool(data.get("truncated"))})
                elif "batch" in data:
                    await queue.put({"batch": data.get("batch") or []})
                else:
                    # An agent that has not picked up the new build yet still
                    # sends one line at a time, and both kinds are connected
                    # at once for as long as the rollout takes.
                    await queue.put({"line": data.get("line", "")})
                continue

            browser_ws = browser_sockets.get(stream_id)
            if browser_ws:
                try:
                    await browser_ws.send_text(data.get("line", ""))
                except Exception:
                    pass
    except WebSocketDisconnect:
        pass
    finally:
        if agent_sockets.get(name) is websocket:
            del agent_sockets[name]
            # Streams this agent was serving can never produce another line:
            # its worker threads hold the socket that just died. Close the
            # browser side too, so the viewer reports the break and
            # reconnects, instead of sitting on a live-looking socket that
            # will never receive anything again.
            for sid in [s for s, owner in stream_vms.items() if owner == name]:
                stream_vms.pop(sid, None)
                browser = browser_sockets.pop(sid, None)
                if browser is not None:
                    try:
                        await browser.close(code=4410)
                    except Exception:
                        pass
