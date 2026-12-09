"""Rollup tiers: the thing that makes a hundred and twenty days affordable.

A VM heartbeating every thirty seconds writes 2,880 rows a day. Keeping
that raw for 90 days is 260,000 rows per VM, times every mounted disk --
tens of millions on a modest fleet, to draw charts a few hundred pixels
wide. So raw samples are summarised into progressively coarser tiers and
then deleted, and each chart range reads the coarsest tier that still has
more points than the chart has pixels.

    tier   width    kept      a 90-day chart reads this one
    raw    30s      48h *
    10m    10 min   14 days
    1h     1 hour   60 days
    6h     6 hours  90 days  <--

Ninety rather than the hundred and twenty first discussed: the user chose
it, and nothing here depends on the number -- a tier's retention is one
field, so changing it later costs a line and a deploy.

    * not yet: raw retention is still eight days and stays there until the
      charts read these tiers. See METRIC_RETENTION_DAYS in metrics.py.

Each tier is built from the one above it, not from raw, so the expensive
scan happens once. Averaging an average is only honest if it is weighted,
which is what sample_count is for; maxima need no weighting and stay exact,
which is the point of keeping them -- a day averaged to a single number
hides the spike that is the only reason anyone opens a 90-day chart.

Written as INSERT ... SELECT so the rows never travel into Python, and as
ON CONFLICT DO NOTHING so that re-running over a window already rolled up
is free rather than an error. That is what lets each pass re-cover a few
buckets of overlap, which is how a restart, a slow agent or a brief outage
heals itself with no catch-up logic to get wrong.
"""
from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.orm import Session

ROLLUP_INTERVAL_SECONDS = 300


class Tier:
    def __init__(self, name, width, source, retention, overlap):
        self.name = name
        self.width = width
        self.source = source      # None means build from the raw tables
        self.retention = retention
        # How many already-complete buckets each pass re-covers. Cheap
        # because of ON CONFLICT, and it is the whole recovery story: a
        # process that was down for less than this catches up on its own.
        self.overlap = overlap


TIERS = [
    Tier("10m", timedelta(minutes=10), None, timedelta(days=14), 6),
    Tier("1h", timedelta(hours=1), "10m", timedelta(days=60), 3),
    Tier("6h", timedelta(hours=6), "1h", timedelta(days=90), 2),
]

# Bucket starts align to multiples of the width since the epoch rather than
# to each other or to "now", so the same wall-clock instant always lands in
# the same bucket no matter when the job happens to run. All three widths
# divide a day evenly, so buckets also line up with days.
_BUCKET = ("(to_timestamp(floor(extract(epoch from {col}) / :width) * :width)"
           " AT TIME ZONE 'UTC')")

_SCALARS_FROM_RAW = """
WITH src AS (
    SELECT vm_id, {bucket} AS bucket_start,
           cpu_percent, mem_percent, disk_percent, swap_percent,
           load_avg_1, net_in_bps, net_out_bps, uptime_seconds
    FROM metric_samples
    WHERE recorded_at >= :since AND recorded_at < :until
)
INSERT INTO metric_rollups
    (id, vm_id, tier, bucket_start, sample_count, cpu_avg, cpu_max, mem_avg,
     mem_max, disk_avg, disk_max, swap_avg, load_avg_1_avg, net_in_avg,
     net_out_avg, uptime_max)
SELECT gen_random_uuid(), vm_id, :tier, bucket_start, count(*),
       avg(cpu_percent), max(cpu_percent), avg(mem_percent), max(mem_percent),
       avg(disk_percent), max(disk_percent), avg(swap_percent), avg(load_avg_1),
       avg(net_in_bps), avg(net_out_bps), max(uptime_seconds)
FROM src GROUP BY vm_id, bucket_start
ON CONFLICT ON CONSTRAINT uq_metric_rollup DO NOTHING
""".format(bucket=_BUCKET.format(col="recorded_at"))

# Weighted, because the rows being combined each summarise a different
# number of samples. The weight is counted per column -- sample_count is
# the bucket's row count, but a column that was null for a whole bucket
# contributed nothing to this average and must not be weighted as if it
# had. nullif guards the all-null case into NULL rather than a zero divide.
def _weighted(col):
    return ("sum({c} * sample_count) / nullif(sum(sample_count) "
            "FILTER (WHERE {c} IS NOT NULL), 0)").format(c=col)


_SCALARS_FROM_TIER = """
WITH src AS (
    SELECT vm_id, {bucket} AS bucket_start, sample_count, cpu_avg, cpu_max,
           mem_avg, mem_max, disk_avg, disk_max, swap_avg, load_avg_1_avg,
           net_in_avg, net_out_avg, uptime_max
    FROM metric_rollups
    WHERE tier = :source AND bucket_start >= :since AND bucket_start < :until
)
INSERT INTO metric_rollups
    (id, vm_id, tier, bucket_start, sample_count, cpu_avg, cpu_max, mem_avg,
     mem_max, disk_avg, disk_max, swap_avg, load_avg_1_avg, net_in_avg,
     net_out_avg, uptime_max)
SELECT gen_random_uuid(), vm_id, :tier, bucket_start, sum(sample_count),
       {cpu}, max(cpu_max), {mem}, max(mem_max), {disk}, max(disk_max),
       {swap}, {load}, {nin}, {nout}, max(uptime_max)
FROM src GROUP BY vm_id, bucket_start
ON CONFLICT ON CONSTRAINT uq_metric_rollup DO NOTHING
""".format(bucket=_BUCKET.format(col="bucket_start"),
           cpu=_weighted("cpu_avg"), mem=_weighted("mem_avg"),
           disk=_weighted("disk_avg"), swap=_weighted("swap_avg"),
           load=_weighted("load_avg_1_avg"), nin=_weighted("net_in_avg"),
           nout=_weighted("net_out_avg"))

_DISKS_FROM_RAW = """
WITH src AS (
    SELECT vm_id, mount, {bucket} AS bucket_start,
           usage_percent, free_bytes, read_bps, write_bps
    FROM disk_samples
    WHERE recorded_at >= :since AND recorded_at < :until
)
INSERT INTO disk_rollups
    (id, vm_id, mount, tier, bucket_start, sample_count, usage_avg,
     usage_max, free_bytes_min, read_avg, write_avg)
SELECT gen_random_uuid(), vm_id, mount, :tier, bucket_start, count(*),
       avg(usage_percent), max(usage_percent), min(free_bytes),
       avg(read_bps), avg(write_bps)
FROM src GROUP BY vm_id, mount, bucket_start
ON CONFLICT ON CONSTRAINT uq_disk_rollup DO NOTHING
""".format(bucket=_BUCKET.format(col="recorded_at"))

_DISKS_FROM_TIER = """
WITH src AS (
    SELECT vm_id, mount, {bucket} AS bucket_start, sample_count, usage_avg,
           usage_max, free_bytes_min, read_avg, write_avg
    FROM disk_rollups
    WHERE tier = :source AND bucket_start >= :since AND bucket_start < :until
)
INSERT INTO disk_rollups
    (id, vm_id, mount, tier, bucket_start, sample_count, usage_avg,
     usage_max, free_bytes_min, read_avg, write_avg)
SELECT gen_random_uuid(), vm_id, mount, :tier, bucket_start, sum(sample_count),
       {usage}, max(usage_max), min(free_bytes_min), {read}, {write}
FROM src GROUP BY vm_id, mount, bucket_start
ON CONFLICT ON CONSTRAINT uq_disk_rollup DO NOTHING
""".format(bucket=_BUCKET.format(col="bucket_start"),
           usage=_weighted("usage_avg"), read=_weighted("read_avg"),
           write=_weighted("write_avg"))


def build_rollups(db: Session, now: datetime = None, overlap_override: int = None) -> dict:
    """Bring every tier up to the last bucket that has finished.

    Only complete buckets are written. A bucket still being filled would be
    rolled up from half its samples and then, because of ON CONFLICT, never
    corrected -- a quietly wrong number is worse than a missing one.
    """
    now = now or datetime.utcnow()
    written = {}
    for tier in TIERS:
        overlap = tier.overlap if overlap_override is None else overlap_override
        # utcfromtimestamp/timestamp() round-trip through the host's offset
        # and cancel out, but only if both ends use the same clock; floor on
        # the epoch seconds directly instead.
        epoch = (now - datetime(1970, 1, 1)).total_seconds()
        width = tier.width.total_seconds()
        until = datetime(1970, 1, 1) + timedelta(seconds=(epoch // width) * width)
        since = until - timedelta(seconds=width * overlap)
        params = {"tier": tier.name, "width": width, "since": since,
                  "until": until, "source": tier.source}
        scalars = _SCALARS_FROM_RAW if tier.source is None else _SCALARS_FROM_TIER
        disks = _DISKS_FROM_RAW if tier.source is None else _DISKS_FROM_TIER
        n = db.execute(text(scalars), params).rowcount
        m = db.execute(text(disks), params).rowcount
        db.commit()
        written[tier.name] = (n, m)
    return written


def prune_rollups(db: Session, now: datetime = None) -> dict:
    """Drop tier rows past their own retention.

    Each tier keeps only as far back as the chart that reads it needs. The
    raw tables are pruned elsewhere and are not touched here.
    """
    now = now or datetime.utcnow()
    removed = {}
    for tier in TIERS:
        cutoff = now - tier.retention
        n = db.execute(text("DELETE FROM metric_rollups WHERE tier = :t AND bucket_start < :c"),
                       {"t": tier.name, "c": cutoff}).rowcount
        m = db.execute(text("DELETE FROM disk_rollups WHERE tier = :t AND bucket_start < :c"),
                       {"t": tier.name, "c": cutoff}).rowcount
        db.commit()
        removed[tier.name] = (n, m)
    return removed
