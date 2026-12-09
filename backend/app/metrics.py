"""Resource-history storage: downsampling for the chart endpoint, and the
retention prune that keeps the raw tables from growing unbounded.

Write path lives in routers/agent.py (one MetricSample row, and one
DiskSample per mounted filesystem, per heartbeat) -- this module only
reads and prunes.

Ranges up to a week read the raw samples, because raw retention is eight
days and reading them is already a single aggregate query. Longer ranges
read the rollup tiers, which is the only reason those tiers exist: not to
make the short ranges faster, but to answer questions that reach back
past the point where raw samples are deleted. That split is also why raw
retention stays at eight days rather than dropping to forty-eight hours
as first sketched -- there is nothing to gain by shortening it and a
week's detail to lose.
"""
from datetime import datetime, timedelta

from sqlalchemy import DateTime, func, literal
from sqlalchemy.orm import Session

from .models import DiskRollup, DiskSample, MetricRollup, MetricSample

METRIC_RETENTION_DAYS = 8  # a bit more than the longest raw-backed UI range
                           # (7d), so that range's oldest edge is never
                           # half-empty

# range -> (window, how many points the chart wants, which table to read).
# A source of None means the raw samples; anything else names a rollup tier
# from rollups.py. The bucket counts are what a chart a few hundred pixels
# wide can actually show -- more points would be invisible detail paid for
# in bytes over the wire.
RANGE_SPECS = {
    # The short end is bounded by the agent, not by us: it pushes every
    # thirty seconds, so a bucket narrower than that is an empty bucket.
    # 5m is the shortest range where every bucket holds a sample, which is
    # why there is no 1m -- two points is a line segment, not a chart.
    "5m": (timedelta(minutes=5), 10, None),  # 30-sec buckets, 1 sample each
    "10m": (timedelta(minutes=10), 20, None),  # 30-sec buckets
    "30m": (timedelta(minutes=30), 30, None),  # 1-min buckets
    "1h": (timedelta(hours=1), 12, None),    # 5-min buckets
    "24h": (timedelta(hours=24), 24, None),  # 1-hour buckets
    "7d": (timedelta(days=7), 28, None),     # 6-hour buckets
    "30d": (timedelta(days=30), 30, "1h"),   # 1-day buckets
    "90d": (timedelta(days=90), 30, "6h"),   # 3-day buckets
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


def _bucket_expr(column, since, bucket_seconds, bucket_count):
    """Which chart bucket a row falls in, counted from the window start.

    Integer division on elapsed seconds rather than date_trunc, because
    these buckets are arbitrary widths -- five minutes, three days -- that
    line up with no calendar unit. Timestamps subtract to an interval in
    SQL, which keeps the arithmetic in the database and out of reach of
    the naive-datetime timezone trap on the Python side.

    The clamp puts a row landing exactly on the far edge in the last
    bucket rather than one past the end.
    """
    elapsed = func.extract("epoch", column - literal(since, DateTime))
    return func.least(func.floor(elapsed / bucket_seconds), bucket_count - 1)


def _weighted(value_column, weight_column):
    """Mean of means, weighted by how many samples each one stands for.

    The weight is counted per column rather than per row: a column that
    was null for a whole rollup bucket contributed nothing to this average
    and must not be weighted as though it had.
    """
    return (func.sum(value_column * weight_column)
            / func.nullif(func.sum(weight_column).filter(value_column.isnot(None)), 0))


def _rounded(value, places=1):
    return round(float(value), places) if value is not None else None


def bucketed_history(db: Session, vm_id: str, range_key: str):
    """Evenly-spaced points for the resource-history charts.

    A bucket with no data is omitted rather than zero-filled: a freshly
    added VM has fewer points on the wider ranges, not a flat line along
    the bottom claiming it read zero percent. The frontend handles a short
    or empty series; this will not pretend data exists.

    Averaged by the database rather than by loading the rows. A VM
    heartbeating every thirty seconds has twenty thousand rows inside the
    seven-day window, and all of them were once read, instantiated as ORM
    objects and collapsed into twenty-eight numbers. The work the caller
    wants is twenty-eight averages, so that is what the query returns.
    """
    window, bucket_count, source = RANGE_SPECS[range_key]
    since = datetime.utcnow() - window
    bucket_seconds = window.total_seconds() / bucket_count

    if source is None:
        bucket = _bucket_expr(MetricSample.recorded_at, since, bucket_seconds, bucket_count)
        rows = (
            db.query(
                bucket.label("bucket"),
                func.avg(MetricSample.cpu_percent), func.max(MetricSample.cpu_percent),
                func.avg(MetricSample.mem_percent), func.max(MetricSample.mem_percent),
                func.avg(MetricSample.disk_percent), func.max(MetricSample.disk_percent),
                func.avg(MetricSample.swap_percent),
                func.avg(MetricSample.load_avg_1),
                func.avg(MetricSample.net_in_bps),
                func.avg(MetricSample.net_out_bps),
                func.max(MetricSample.uptime_seconds),
            )
            .filter(MetricSample.vm_id == vm_id, MetricSample.recorded_at >= since)
            .group_by(bucket).order_by(bucket).all()
        )
    else:
        n = MetricRollup.sample_count
        bucket = _bucket_expr(MetricRollup.bucket_start, since, bucket_seconds, bucket_count)
        rows = (
            db.query(
                bucket.label("bucket"),
                _weighted(MetricRollup.cpu_avg, n), func.max(MetricRollup.cpu_max),
                _weighted(MetricRollup.mem_avg, n), func.max(MetricRollup.mem_max),
                _weighted(MetricRollup.disk_avg, n), func.max(MetricRollup.disk_max),
                _weighted(MetricRollup.swap_avg, n),
                _weighted(MetricRollup.load_avg_1_avg, n),
                _weighted(MetricRollup.net_in_avg, n),
                _weighted(MetricRollup.net_out_avg, n),
                func.max(MetricRollup.uptime_max),
            )
            .filter(MetricRollup.vm_id == vm_id, MetricRollup.tier == source,
                    MetricRollup.bucket_start >= since)
            .group_by(bucket).order_by(bucket).all()
        )

    points = []
    for (idx, cpu, cpu_max, mem, mem_max, disk, disk_max, swap, load,
         net_in, net_out, uptime) in rows:
        points.append({
            "t": since + timedelta(seconds=(int(idx) + 0.5) * bucket_seconds),
            "cpu_percent": _rounded(cpu),
            "mem_percent": _rounded(mem),
            "disk_percent": _rounded(disk),
            # Maxima matter more the wider the range: a day averaged into
            # one number hides the spike that is the reason anyone opened a
            # ninety-day chart.
            "cpu_max": _rounded(cpu_max),
            "mem_max": _rounded(mem_max),
            "disk_max": _rounded(disk_max),
            "swap_percent": _rounded(swap),
            "load_avg_1": _rounded(load, 2),
            "net_in_bps": _rounded(net_in),
            "net_out_bps": _rounded(net_out),
            "uptime_seconds": int(uptime) if uptime is not None else None,
        })
    return points


def disk_history(db: Session, vm_id: str, range_key: str):
    """The same buckets, one series per mounted filesystem.

    Returned grouped by mount rather than as one flat list, because that
    is how it is drawn -- one chart per disk -- and flattening it here
    would only mean the frontend regrouping it.

    A mount that has stopped being reported keeps the history it has and
    simply stops; a mount that appears mid-window starts when it appeared.
    Neither is padded, for the same reason the scalar series is not.
    """
    window, bucket_count, source = RANGE_SPECS[range_key]
    since = datetime.utcnow() - window
    bucket_seconds = window.total_seconds() / bucket_count

    if source is None:
        bucket = _bucket_expr(DiskSample.recorded_at, since, bucket_seconds, bucket_count)
        rows = (
            db.query(
                DiskSample.mount, bucket.label("bucket"),
                func.avg(DiskSample.usage_percent), func.max(DiskSample.usage_percent),
                func.min(DiskSample.free_bytes), func.max(DiskSample.total_bytes),
                func.avg(DiskSample.read_bps), func.avg(DiskSample.write_bps),
            )
            .filter(DiskSample.vm_id == vm_id, DiskSample.recorded_at >= since)
            .group_by(DiskSample.mount, bucket)
            .order_by(DiskSample.mount, bucket).all()
        )
    else:
        n = DiskRollup.sample_count
        bucket = _bucket_expr(DiskRollup.bucket_start, since, bucket_seconds, bucket_count)
        rows = (
            db.query(
                DiskRollup.mount, bucket.label("bucket"),
                _weighted(DiskRollup.usage_avg, n), func.max(DiskRollup.usage_max),
                func.min(DiskRollup.free_bytes_min), literal(None),
                _weighted(DiskRollup.read_avg, n), _weighted(DiskRollup.write_avg, n),
            )
            .filter(DiskRollup.vm_id == vm_id, DiskRollup.tier == source,
                    DiskRollup.bucket_start >= since)
            .group_by(DiskRollup.mount, bucket)
            .order_by(DiskRollup.mount, bucket).all()
        )

    by_mount = {}
    for mount, idx, usage, usage_max, free, total, read, write in rows:
        by_mount.setdefault(mount, []).append({
            "t": since + timedelta(seconds=(int(idx) + 0.5) * bucket_seconds),
            "usage_percent": _rounded(usage),
            "usage_max": _rounded(usage_max),
            "free_bytes": int(free) if free is not None else None,
            "total_bytes": int(total) if total is not None else None,
            "read_bps": _rounded(read),
            "write_bps": _rounded(write),
        })

    # Fullest first: the disk about to run out is the one worth seeing
    # without scrolling, and "/" is rarely the one in trouble.
    def fullness(entry):
        latest = entry[1][-1]["usage_percent"]
        return -(latest if latest is not None else -1)

    return [{"mount": mount, "points": points}
            for mount, points in sorted(by_mount.items(), key=fullness)]


def latest_disks(db: Session, vm_id: str):
    """Each mounted filesystem as it was last reported.

    A separate query from the history because the summary row above a
    chart should say what is true now, not the average of the last bucket
    -- those differ most exactly when something is going wrong.
    """
    newest = (
        db.query(DiskSample.mount, func.max(DiskSample.recorded_at).label("at"))
        .filter(DiskSample.vm_id == vm_id)
        .group_by(DiskSample.mount).subquery()
    )
    rows = (
        db.query(DiskSample)
        .join(newest, (DiskSample.mount == newest.c.mount)
              & (DiskSample.recorded_at == newest.c.at))
        .filter(DiskSample.vm_id == vm_id).all()
    )
    out = [{
        "mount": d.mount,
        "usage_percent": d.usage_percent,
        "total_bytes": d.total_bytes,
        "free_bytes": d.free_bytes,
        "read_bps": d.read_bps,
        "write_bps": d.write_bps,
        "recorded_at": d.recorded_at,
    } for d in rows]
    return sorted(out, key=lambda d: -(d["usage_percent"] if d["usage_percent"] is not None else -1))
