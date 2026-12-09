"""Resource-history storage: downsampling for the chart endpoint, and the
retention prune that keeps metric_samples from growing unbounded.

Write path lives in routers/agent.py (one MetricSample row per heartbeat) --
this module only reads and prunes.
"""
from datetime import datetime, timedelta

from sqlalchemy import DateTime, func, literal
from sqlalchemy.orm import Session

from .models import DiskSample, MetricSample

METRIC_RETENTION_DAYS = 8  # a bit more than the longest UI range (7d), so
                           # that range's oldest edge is never half-empty

RANGE_SPECS = {
    "1h": (timedelta(hours=1), 12),    # 5-min buckets
    "24h": (timedelta(hours=24), 24),  # 1-hour buckets
    "7d": (timedelta(days=7), 28),     # 6-hour buckets
}


def prune_old_metric_samples(db: Session) -> int:
    """Drop raw samples past retention -- both kinds.

    disk_samples is pruned on the same cutoff as metric_samples because it
    is written by the same heartbeat and read by the same charts, and a
    table that only ever grows is the one way this feature could quietly
    fill a disk. It is the larger of the two by however many filesystems a
    VM has mounted, so it is the one that matters.
    """
    cutoff = datetime.utcnow() - timedelta(days=METRIC_RETENTION_DAYS)
    deleted = db.query(MetricSample).filter(MetricSample.recorded_at < cutoff).delete(synchronize_session=False)
    deleted += db.query(DiskSample).filter(DiskSample.recorded_at < cutoff).delete(synchronize_session=False)
    db.commit()
    return deleted


def bucketed_history(db: Session, vm_id: str, range_key: str):
    """Downsamples raw per-heartbeat samples into evenly-spaced buckets for
    charting -- averages whatever samples land in each bucket. A bucket with
    no samples is simply omitted (a freshly added VM has fewer points on the
    wider ranges, not zero-filled ones -- the frontend handles a short or
    empty series rather than this pretending data exists).

    Averaged by the database rather than by loading the samples. A VM
    heartbeating every thirty seconds has twenty thousand rows inside the
    seven-day window, and all of them were being read, instantiated as ORM
    objects and then collapsed into twenty-eight numbers. The work the
    caller actually wants is twenty-eight averages, so that is what the
    query returns -- the same fix the URL-monitor uptime counts needed, and
    the reason the composite index on (vm_id, recorded_at) exists.

    The bucket index is integer division on elapsed seconds rather than
    date_trunc, because these buckets are arbitrary widths -- five minutes,
    six hours -- that line up with no calendar unit. Timestamps subtract to
    an interval in SQL, which keeps the arithmetic in the database and out
    of reach of the naive-datetime timezone trap on the Python side.
    """
    window, bucket_count = RANGE_SPECS[range_key]
    since = datetime.utcnow() - window
    bucket_seconds = window.total_seconds() / bucket_count

    elapsed = func.extract("epoch", MetricSample.recorded_at - literal(since, DateTime))
    # The clamp matches the Python it replaces: a sample landing exactly on
    # the far edge belongs to the last bucket, not to one past the end.
    bucket = func.least(func.floor(elapsed / bucket_seconds), bucket_count - 1)

    rows = (
        db.query(
            bucket.label("bucket"),
            func.avg(MetricSample.cpu_percent).label("cpu_percent"),
            func.avg(MetricSample.mem_percent).label("mem_percent"),
            func.avg(MetricSample.disk_percent).label("disk_percent"),
        )
        .filter(MetricSample.vm_id == vm_id, MetricSample.recorded_at >= since)
        .group_by(bucket)
        .order_by(bucket)
        .all()
    )

    # avg() ignores NULLs and is itself NULL when every sample in the bucket
    # was NULL, which is the same "no reading" the old code expressed by
    # returning None from an empty list.
    def rounded(value):
        return round(float(value), 1) if value is not None else None

    return [
        {
            "t": since + timedelta(seconds=(int(idx) + 0.5) * bucket_seconds),
            "cpu_percent": rounded(cpu),
            "mem_percent": rounded(mem),
            "disk_percent": rounded(disk),
        }
        for idx, cpu, mem, disk in rows
    ]
