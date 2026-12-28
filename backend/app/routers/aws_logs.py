import asyncio
import threading
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from .. import schemas
from ..audit import log_action
from ..cloudwatch import (
    EXPORT_MAX_LINES, CloudWatchError, check_connection, describe_cloudfront,
    describe_cloudfront_invalidations, describe_ecs_all_tasks, describe_ecs_services,
    describe_ecs_tasks, discover_ecs_services, export_range, fetch_backlog, forget,
    list_log_groups, tail,
)
from ..s3 import forget as forget_s3
from ..database import SessionLocal, get_db
from ..models import AwsLogAccount, AwsLogLabel, User
from ..security import get_current_user, get_user_from_token, require_admin, get_download_user, websocket_token

router = APIRouter(tags=["aws-logs"])

BACKLOG_LINES = 3000


def _epoch_ms(value: str) -> int:
    """ISO with a trailing Z into the epoch milliseconds CloudWatch wants."""
    return int(datetime.strptime(value.strip().replace("Z", ""), "%Y-%m-%dT%H:%M:%S")
               .replace(tzinfo=timezone.utc).timestamp() * 1000)


def _get_account(db: Session, account_id: str) -> AwsLogAccount:
    account = db.query(AwsLogAccount).filter(AwsLogAccount.id == account_id).first()
    if not account:
        raise HTTPException(status_code=404, detail="AWS account not found")
    return account


def _apply(account: AwsLogAccount, payload: schemas.AwsLogAccountIn) -> None:
    name = payload.name.strip()
    role_arn = payload.role_arn.strip()
    if not name:
        raise HTTPException(status_code=400, detail="A name is required")
    if not role_arn.startswith("arn:aws:iam::"):
        raise HTTPException(status_code=400, detail="Role ARN should look like arn:aws:iam::<account>:role/<name>")
    if not payload.region.strip():
        raise HTTPException(status_code=400, detail="A region is required")
    account.name = name
    account.role_arn = role_arn
    account.external_id = (payload.external_id or "").strip() or None
    account.region = payload.region.strip()
    account.enabled = payload.enabled


def _readable_accounts(db: Session, user: User):
    """Admins see every account; everyone else sees only what they were given.

    Default-deny: a read-only user with no grants sees nothing. Logs routinely
    carry more than metrics do, so the quiet default has to be nothing.
    """
    query = db.query(AwsLogAccount)
    if user.role != "admin":
        allowed = {a.account_id for a in user.aws_log_access}
        if not allowed:
            return []
        query = query.filter(AwsLogAccount.id.in_(allowed))
    return query.order_by(AwsLogAccount.name).all()


def _readable_account_or_403(db: Session, user: User, account_id: str) -> AwsLogAccount:
    account = _get_account(db, account_id)
    if user.role != "admin" and account.id not in {a.account_id for a in user.aws_log_access}:
        raise HTTPException(status_code=403, detail="Not authorized for this AWS account")
    return account


@router.get("/aws-log-accounts", response_model=list[schemas.AwsLogAccountOut])
def list_accounts(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return _readable_accounts(db, user)


@router.post("/aws-log-accounts", response_model=schemas.AwsLogAccountOut)
def create_account(payload: schemas.AwsLogAccountIn, db: Session = Depends(get_db),
                   admin: User = Depends(require_admin)):
    if db.query(AwsLogAccount).filter(AwsLogAccount.name == payload.name.strip()).first():
        raise HTTPException(status_code=400, detail="An account with this name already exists")
    account = AwsLogAccount()
    _apply(account, payload)
    db.add(account)
    db.commit()
    db.refresh(account)
    log_action(db, admin.email, "aws_log_account.create", target=account.name, detail=account.role_arn)
    return account


@router.patch("/aws-log-accounts/{account_id}", response_model=schemas.AwsLogAccountOut)
def update_account(account_id: str, payload: schemas.AwsLogAccountIn,
                   db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    account = _get_account(db, account_id)
    clash = (
        db.query(AwsLogAccount)
        .filter(AwsLogAccount.name == payload.name.strip(), AwsLogAccount.id != account.id)
        .first()
    )
    if clash:
        raise HTTPException(status_code=400, detail="An account with this name already exists")
    _apply(account, payload)
    db.commit()
    db.refresh(account)
    # Role or region may have changed, so any cached credentials are now wrong.
    forget(account.id)
    forget_s3(account.id)
    log_action(db, admin.email, "aws_log_account.update", target=account.name, detail=account.role_arn)
    return account


@router.delete("/aws-log-accounts/{account_id}", status_code=204)
def delete_account(account_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    account = _get_account(db, account_id)
    name = account.name
    db.delete(account)
    db.commit()
    forget(account_id)
    forget_s3(account_id)
    log_action(db, admin.email, "aws_log_account.delete", target=name)


@router.post("/aws-log-accounts/{account_id}/check", response_model=schemas.AwsLogAccountOut)
async def check_account(account_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """Assume the role and read a page of log groups. Both halves of the IAM
    setup fail differently, and the message says which."""
    account = _get_account(db, account_id)
    forget(account.id)
    forget_s3(account.id)
    result = await asyncio.to_thread(check_connection, account)
    from datetime import datetime
    account.last_checked_at = datetime.utcnow()
    account.last_check_ok = result["ok"]
    account.last_check_detail = result["detail"]
    db.commit()
    db.refresh(account)
    return account


@router.get("/aws-log-accounts/{account_id}/logs/export")
def export_account_logs(
    account_id: str,
    group: str = Query(...),
    since: str = Query(...),
    until: str = Query(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_download_user),
):
    """Download a date range of one log group as a file.

    Not rendered, for the same reason the VM-side export is not: a week of a
    busy service is millions of lines and no browser will draw them.
    """
    account = _readable_account_or_403(db, user, account_id)
    try:
        start = _epoch_ms(since)
        end = _epoch_ms(until)
    except ValueError:
        raise HTTPException(status_code=400, detail="since and until must be ISO timestamps")
    if start >= end:
        raise HTTPException(status_code=400, detail="The start has to come before the end")

    def body():
        yield f"# InfraWatch export \u2014 {account.name} \u2014 {group}\n"
        yield f"# range: {since} to {until}\n"
        # Said up front because the reader will notice and wonder.
        yield "# lines are ordered within each page; CloudWatch interleaves streams\n#\n"
        sent = 0
        try:
            for line in export_range(account, group, start, end):
                sent += 1
                yield line + "\n"
        except CloudWatchError as e:
            yield f"\n# export stopped: {e}\n"
            return
        if sent >= EXPORT_MAX_LINES:
            yield f"\n# truncated at {EXPORT_MAX_LINES} lines \u2014 narrow the range for the rest\n"

    stamp = datetime.utcnow().strftime("%Y%m%d-%H%M")
    safe = "".join(c if c.isalnum() or c in "-._" else "_" for c in group.strip("/"))[:60]
    return StreamingResponse(
        body(),
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="{safe}-{stamp}.log"'},
    )


@router.get("/aws-log-accounts/{account_id}/log-groups", response_model=list[schemas.LogGroupOut])
async def account_log_groups(account_id: str, prefix: str | None = Query(None),
                             db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    account = _readable_account_or_403(db, user, account_id)
    try:
        groups = await asyncio.to_thread(list_log_groups, account, prefix)
    except CloudWatchError as e:
        raise HTTPException(status_code=400, detail=str(e))

    # Returns [] if the role lacks ecs:*, which leaves the raw names showing
    # rather than failing the whole listing.
    services = await asyncio.to_thread(discover_ecs_services, account)
    by_group: dict[str, list[dict]] = {}
    for item in services:
        if item.get("log_group"):
            by_group.setdefault(item["log_group"], []).append(item)

    labels = {
        row.log_group: row.label
        for row in db.query(AwsLogLabel).filter(AwsLogLabel.account_id == account.id).all()
    }

    out = []
    for group in groups:
        matches = by_group.get(group["name"], [])
        out.append(schemas.LogGroupOut(
            name=group["name"],
            stored_bytes=group.get("stored_bytes"),
            retention_days=group.get("retention_days"),
            label=labels.get(group["name"]),
            services=sorted({m["service"] for m in matches if m.get("service")}),
            cluster=next((m["cluster"] for m in matches if m.get("cluster")), None),
        ))
    return out


@router.get("/aws-log-accounts/{account_id}/ecs-services", response_model=list[schemas.EcsServiceOut])
async def account_ecs_services(account_id: str, fresh: bool = Query(False),
                               db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Task health, running image and last deploy for every ECS service in the
    account -- the Services tab. Uses the same assumed role as the log reader.
    fresh=1 bypasses the 30s cache (the Refresh button)."""
    account = _readable_account_or_403(db, user, account_id)
    try:
        return await asyncio.to_thread(describe_ecs_services, account, fresh)
    except CloudWatchError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/aws-log-accounts/{account_id}/ecs-tasks", response_model=list[schemas.EcsTaskOut])
async def account_ecs_all_tasks(account_id: str, fresh: bool = Query(False),
                                db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Every task across every service in the account -- the single-page task
    table. fresh=1 bypasses the 30s cache (the Refresh button)."""
    account = _readable_account_or_403(db, user, account_id)
    try:
        return await asyncio.to_thread(describe_ecs_all_tasks, account, fresh)
    except CloudWatchError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/aws-log-accounts/{account_id}/cloudfront", response_model=list[schemas.CloudFrontOut])
async def account_cloudfront(account_id: str, fresh: bool = Query(False),
                             db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Every CloudFront distribution in the account -- the CloudFront tab.
    CloudFront is global, so this reads us-east-1 regardless of the account's
    region. Needs cloudfront:ListDistributions on the role. fresh=1 bypasses
    the 60s cache (the Refresh button)."""
    account = _readable_account_or_403(db, user, account_id)
    try:
        return await asyncio.to_thread(describe_cloudfront, account, fresh)
    except CloudWatchError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/aws-log-accounts/{account_id}/cloudfront/{dist_id}/invalidations",
            response_model=list[schemas.CloudFrontInvalidationOut])
async def account_cloudfront_invalidations(account_id: str, dist_id: str, fresh: bool = Query(False),
                                           db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Invalidations for one distribution -- the CloudFront drill-down. Needs
    cloudfront:ListInvalidations on the role. fresh=1 bypasses the 60s cache."""
    account = _readable_account_or_403(db, user, account_id)
    try:
        return await asyncio.to_thread(describe_cloudfront_invalidations, account, dist_id, fresh)
    except CloudWatchError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/aws-log-accounts/{account_id}/ecs-services/tasks", response_model=list[schemas.EcsTaskOut])
async def account_ecs_tasks(account_id: str, cluster: str = Query(...), service: str = Query(...),
                            db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Per-task rows for one service -- the drill-down table. Same assumed role."""
    account = _readable_account_or_403(db, user, account_id)
    try:
        return await asyncio.to_thread(describe_ecs_tasks, account, cluster, service)
    except CloudWatchError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.put("/aws-log-accounts/{account_id}/log-groups/label", response_model=schemas.LogGroupOut)
def set_log_group_label(account_id: str, payload: schemas.LogGroupLabelIn,
                        db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """Name a log group something a human recognises. A blank label removes the
    override, so the ECS service name (or the raw name) shows again."""
    account = _get_account(db, account_id)
    label = payload.label.strip()
    row = (
        db.query(AwsLogLabel)
        .filter(AwsLogLabel.account_id == account.id, AwsLogLabel.log_group == payload.log_group)
        .first()
    )
    if not label:
        if row:
            db.delete(row)
            db.commit()
        return schemas.LogGroupOut(name=payload.log_group)

    if row:
        row.label = label
    else:
        db.add(AwsLogLabel(account_id=account.id, log_group=payload.log_group, label=label))
    db.commit()
    log_action(db, admin.email, "aws_log_label.set", target=payload.log_group, detail=label)
    return schemas.LogGroupOut(name=payload.log_group, label=label)


@router.websocket("/aws-log-accounts/{account_id}/logs/ws")
async def aws_logs_ws(websocket: WebSocket, account_id: str, log_group: str,
                      token: str | None = None):
    """Backlog then live tail, over the same socket shape the agent log viewer
    uses, so the browser side is the same component."""
    token, proto = websocket_token(websocket, token)
    await websocket.accept(subprotocol=proto)

    db = SessionLocal()
    try:
        user = get_user_from_token(token, db) if token else None
        if not user:
            await websocket.close(code=4401)
            return
        account = db.query(AwsLogAccount).filter(AwsLogAccount.id == account_id).first()
        if not account:
            await websocket.close(code=4404)
            return
        if user.role != "admin" and account.id not in {a.account_id for a in user.aws_log_access}:
            await websocket.close(code=4403)
            return
        # Detached copy: the polling thread outlives this session.
        connection = schemas.AwsLogAccountOut.model_validate(account)
    finally:
        db.close()

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[str] = asyncio.Queue(maxsize=5000)
    stop = threading.Event()

    def emit(line: str) -> None:
        # Called from the polling thread; hop back to the loop to enqueue.
        loop.call_soon_threadsafe(lambda: queue.put_nowait(line) if not queue.full() else None)

    def worker() -> None:
        try:
            for line in fetch_backlog(connection, log_group, limit=BACKLOG_LINES):
                emit(line)
        except CloudWatchError as e:
            emit(f"[InfraWatch] {e}")
            return
        tail(connection, log_group, stop, emit)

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
