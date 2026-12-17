"""S3 inventory for the AWS accounts already registered for logs.

Hangs off the same account records and the same per-user grants as the log
viewer, because it is the same account and the same assumed role -- giving
S3 its own account list would mean registering every account twice and
keeping two sets of permissions in step.
"""
import asyncio

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
# CloudWatchError, not just S3Error: assuming the role happens in the
# shared cloudwatch module and raises the parent, so catching only the
# subclass turned an expired credential into a 500.
from ..cloudwatch import CloudWatchError
from ..s3 import list_buckets, list_objects, search_objects
from ..security import get_current_user
# Imported rather than re-implemented: one definition of who may see an
# account, so a change to the grant rules cannot miss this page.
from .aws_logs import _readable_account_or_403, _readable_accounts

router = APIRouter(tags=["s3"])


@router.get("/s3/accounts")
def s3_accounts(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """The accounts this user may inspect — the same list the log viewer uses."""
    return [{"id": a.id, "name": a.name, "region": a.region} for a in _readable_accounts(db, user)]


@router.get("/s3/accounts/{account_id}/buckets")
async def s3_buckets(
    account_id: str,
    refresh: bool = Query(False),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    account = _readable_account_or_403(db, user, account_id)
    try:
        # Several AWS round trips per bucket; off the event loop so one slow
        # account cannot stall every other request on the server.
        buckets = await asyncio.to_thread(list_buckets, account, refresh)
    except CloudWatchError as e:
        raise HTTPException(status_code=502, detail=str(e))

    return {
        "buckets": buckets,
        "total_bytes": sum(b["size_bytes"] or 0 for b in buckets),
        "total_objects": sum(b["object_count"] or 0 for b in buckets),
        "flagged": sum(1 for b in buckets if b["issues"]),
    }


@router.get("/s3/accounts/{account_id}/buckets/{bucket}/objects")
async def s3_objects(
    account_id: str,
    bucket: str,
    prefix: str = Query(""),
    token: str | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """One level of the bucket, for the prefix browser."""
    account = _readable_account_or_403(db, user, account_id)
    try:
        return await asyncio.to_thread(list_objects, account, bucket, prefix, token)
    except CloudWatchError as e:
        raise HTTPException(status_code=502, detail=str(e))


@router.get("/s3/accounts/{account_id}/buckets/{bucket}/objects/search")
async def s3_object_search(
    account_id: str,
    bucket: str,
    q: str = Query("", min_length=0),
    prefix: str = Query(""),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Substring search over object keys under a prefix (bounded scan)."""
    if not q.strip():
        raise HTTPException(status_code=400, detail="A search term is required.")
    account = _readable_account_or_403(db, user, account_id)
    try:
        # Paginates several AWS calls; off the event loop like the rest.
        return await asyncio.to_thread(search_objects, account, bucket, prefix, q)
    except CloudWatchError as e:
        raise HTTPException(status_code=502, detail=str(e))
