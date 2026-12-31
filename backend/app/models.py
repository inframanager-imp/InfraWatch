import uuid
from datetime import datetime

from sqlalchemy import (BigInteger, Boolean, Column, DateTime, Float, ForeignKey,
                        Index, Integer, String, Text, UniqueConstraint, text)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from .database import Base


def gen_uuid():
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    email = Column(String, unique=True, nullable=False, index=True)
    name = Column(String, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String, nullable=False, default="readonly")  # "admin" | "readonly"
    created_at = Column(DateTime, default=datetime.utcnow)
    # Null until the account signs in for the first time -- distinct from
    # "logged in long ago", which a created_at default would have hidden.
    last_login_at = Column(DateTime, nullable=True)

    vm_access = relationship("UserVMAccess", back_populates="user", cascade="all, delete-orphan")
    aws_log_access = relationship("UserAwsLogAccess", back_populates="user", cascade="all, delete-orphan")
    kube_access = relationship("UserKubeAccess", back_populates="user", cascade="all, delete-orphan")


class Environment(Base):
    __tablename__ = "environments"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    name = Column(String, unique=True, nullable=False)

    vms = relationship("VM", back_populates="environment")


class VM(Base):
    __tablename__ = "vms"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    name = Column(String, unique=True, nullable=False)
    hostname = Column(String, nullable=True)
    ip_address = Column(String, nullable=True)
    environment_id = Column(UUID(as_uuid=False), ForeignKey("environments.id"), nullable=False)
    status = Column(String, nullable=False, default="pending")  # "pending" | "online" | "offline"
    agent_token_hash = Column(String, nullable=False)
    last_heartbeat = Column(DateTime, nullable=True)
    cpu_percent = Column(Float, nullable=True)
    mem_percent = Column(Float, nullable=True)
    disk_percent = Column(Float, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    environment = relationship("Environment", back_populates="vms")
    access = relationship("UserVMAccess", back_populates="vm", cascade="all, delete-orphan")
    containers = relationship("Container", back_populates="vm", cascade="all, delete-orphan")
    services = relationship("Service", back_populates="vm", cascade="all, delete-orphan")
    pods = relationship("Pod", back_populates="vm", cascade="all, delete-orphan")
    pm2_apps = relationship("Pm2App", back_populates="vm", cascade="all, delete-orphan")
    processes = relationship("Process", back_populates="vm", cascade="all, delete-orphan")
    log_sources = relationship("LogSource", back_populates="vm", cascade="all, delete-orphan")
    resource_settings = relationship("ResourceSetting", back_populates="vm", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="vm", cascade="all, delete-orphan")
    metric_samples = relationship("MetricSample", back_populates="vm", cascade="all, delete-orphan")
    disk_samples = relationship("DiskSample", back_populates="vm", cascade="all, delete-orphan")
    metric_rollups = relationship("MetricRollup", back_populates="vm", cascade="all, delete-orphan")
    disk_rollups = relationship("DiskRollup", back_populates="vm", cascade="all, delete-orphan")
    alert_groups = relationship("VMAlertGroup", back_populates="vm", cascade="all, delete-orphan")
    url_monitors = relationship("UrlMonitor", back_populates="vm", cascade="all, delete-orphan")


class Container(Base):
    __tablename__ = "containers"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False, index=True)
    name = Column(String, nullable=False)
    image = Column(String, nullable=True)
    status = Column(String, nullable=False)  # docker's own status text, e.g. "Up 2 hours"
    logs = Column(Text, nullable=True)  # last ~50 lines, snapshot as of last heartbeat
    cpu_percent = Column(Float, nullable=True)
    mem_usage = Column(String, nullable=True)  # kept as docker's own text, e.g. "45.2MiB / 512MiB"
    restart_count = Column(Integer, nullable=True)
    ports = Column(String, nullable=True)
    # When the container last started, as docker reports it. Null means the
    # agent predates this field or the container has never run.
    started_at = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, default=datetime.utcnow)

    vm = relationship("VM", back_populates="containers")


class Service(Base):
    __tablename__ = "services"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False, index=True)
    name = Column(String, nullable=False)
    status = Column(String, nullable=False)  # systemd "active" column: active | inactive | failed
    sub_state = Column(String, nullable=True)  # systemd "sub" column: running | dead | exited ...
    is_custom = Column(Boolean, nullable=True)  # unit file under /etc/systemd/system vs an OS package;
    # None means an older agent that hasn't reported this yet.
    # When the unit last entered active state. Null for a unit that has never
    # been active, or an agent that predates this field.
    started_at = Column(DateTime, nullable=True)
    # Memory systemd accounts to the unit's cgroup. Null when the unit is
    # stopped, the host has memory accounting off, or the agent is older.
    mem_bytes = Column(BigInteger, nullable=True)
    last_seen = Column(DateTime, default=datetime.utcnow)

    vm = relationship("VM", back_populates="services")


class Pod(Base):
    """A Kubernetes pod as seen by the kubectl on one VM.

    Belongs to the VM that reported it rather than to a registered cluster:
    the VM is the only thing that can reach the cluster, so it is the only
    thing that can be asked for the logs.
    """
    __tablename__ = "pods"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False, index=True)
    namespace = Column(String, nullable=False)
    name = Column(String, nullable=False)
    ready = Column(String, nullable=True)      # kubectl's own "1/1"
    status = Column(String, nullable=False)    # Running | CrashLoopBackOff | Error | Completed ...
    restarts = Column(Integer, nullable=True)
    started_at = Column(DateTime, nullable=True)  # when the pod was created
    containers = Column(String, nullable=True)  # comma-separated container names
    node = Column(String, nullable=True)
    last_seen = Column(DateTime, default=datetime.utcnow)

    vm = relationship("VM", back_populates="pods")


class Pm2App(Base):
    """One app instance under a PM2 daemon on a VM. PM2 keeps a daemon per
    account, so the account is part of what identifies an app."""
    __tablename__ = "pm2_apps"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False, index=True)
    user = Column(String, nullable=False)
    name = Column(String, nullable=False)
    pm_id = Column(Integer, nullable=True)
    pid = Column(Integer, nullable=True)
    status = Column(String, nullable=False)  # online | stopped | errored | launching ...
    cpu_percent = Column(Float, nullable=True)
    mem_bytes = Column(BigInteger, nullable=True)
    restarts = Column(Integer, nullable=True)
    started_at = Column(DateTime, nullable=True)
    interpreter = Column(String, nullable=True)
    last_seen = Column(DateTime, default=datetime.utcnow)

    vm = relationship("VM", back_populates="pm2_apps")


class Process(Base):
    """One of the heaviest processes on a VM as of its last heartbeat. A
    snapshot of the top of the list, not an inventory of everything running."""
    __tablename__ = "processes"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False, index=True)
    pid = Column(Integer, nullable=False)
    user = Column(String, nullable=True)
    name = Column(String, nullable=False)
    cmdline = Column(String, nullable=True)
    cpu_percent = Column(Float, nullable=True)
    mem_percent = Column(Float, nullable=True)
    rss_bytes = Column(BigInteger, nullable=True)
    started_at = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, default=datetime.utcnow)

    vm = relationship("VM", back_populates="processes")


class LogSource(Base):
    """An admin-registered file path to tail, for apps that write their own
    log file instead of stdout (docker logs) or the journal (systemd) --
    e.g. a logback/log4j2 file appender.

    On the VM by default. With a container named, the path is read inside
    that container instead, which is the only way to reach a file an app
    writes to its own filesystem rather than to a mounted volume."""
    __tablename__ = "log_sources"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False, index=True)
    name = Column(String, nullable=False)
    path = Column(String, nullable=False)
    # Null means the path is on the VM itself.
    container = Column(String, nullable=True)
    # A folder entry -- a path with a wildcard in it -- owns the file rows a
    # sync discovered under it. Null is a path someone typed in by hand,
    # which is every row that existed before folders did.
    parent_id = Column(UUID(as_uuid=False), ForeignKey("log_sources.id"), nullable=True, index=True)
    # When this folder was last scanned. Null on a file row, and on a folder
    # nobody has synced yet.
    synced_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    vm = relationship("VM", back_populates="log_sources")
    # Deleting the folder takes its files with it: on their own they are
    # rows nothing maintains and nothing would ever remove.
    children = relationship("LogSource", back_populates="parent",
                            cascade="all, delete-orphan")
    parent = relationship("LogSource", back_populates="children", remote_side=[id])


class ResourceSetting(Base):
    """Per-container/service monitor+logs toggle. Kept in its own table,
    keyed by name rather than a column on Container/Service, because those
    rows are fully replaced on every heartbeat (see agent.py) and would
    lose any setting stored directly on them."""
    __tablename__ = "resource_settings"
    __table_args__ = (UniqueConstraint("vm_id", "resource_type", "name", name="uq_resource_setting"),)

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False)
    resource_type = Column(String, nullable=False)  # "container" | "service"
    name = Column(String, nullable=False)
    monitor_enabled = Column(Boolean, nullable=False, default=True)
    logs_enabled = Column(Boolean, nullable=False, default=True)

    vm = relationship("VM", back_populates="resource_settings")


class Alert(Base):
    """One row per ongoing incident, not one row per heartbeat — evaluation
    upserts by (vm_id, resource_type, resource_name, rule): extends
    last_seen while the condition holds, opens a new row only the first
    time it's seen, and marks resolved once the condition clears. See
    app/alerts.py for the rules and evaluation logic."""
    __tablename__ = "alerts"
    # The unique constraint does not cover rows with no VM: SQL treats
    # NULLs as distinct, so identity for those is enforced separately.
    __table_args__ = (
        UniqueConstraint("vm_id", "resource_type", "resource_name", "rule", name="uq_alert_identity"),
        Index("uq_alert_identity_global", "resource_type", "resource_name", "rule",
              unique=True, postgresql_where=text("vm_id IS NULL"),
              sqlite_where=text("vm_id IS NULL")),
    )

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    # Null for an alert about something not tied to a VM -- today that
    # means a URL monitored on its own.
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=True)
    resource_type = Column(String, nullable=False)  # "vm" | "container" | "service"
    resource_name = Column(String, nullable=False)  # the VM's own name for resource_type == "vm"
    rule = Column(String, nullable=False)  # e.g. "vm_offline", "service_failed"
    severity = Column(String, nullable=False)  # "warning" | "critical"
    message = Column(String, nullable=False)
    status = Column(String, nullable=False, default="active")  # "active" | "resolved"
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    resolved_at = Column(DateTime, nullable=True)
    acknowledged_at = Column(DateTime, nullable=True)
    acknowledged_by = Column(String, nullable=True)  # acknowledging user's email
    snoozed_until = Column(DateTime, nullable=True)  # notifications + "needs attention" surfacing suppressed until this passes

    vm = relationship("VM", back_populates="alerts")


class MetricSample(Base):
    """One row per heartbeat's resource snapshot -- feeds the VM detail
    page's resource-history charts. Pruned after METRIC_RETENTION_DAYS
    (see main.py's background loop) so this doesn't grow unbounded; the
    prune window is deliberately a bit larger than the longest range the
    UI offers (7d) so that range's oldest edge is never half-empty."""
    __tablename__ = "metric_samples"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False, index=True)
    recorded_at = Column(DateTime, default=datetime.utcnow, index=True)
    cpu_percent = Column(Float, nullable=True)
    mem_percent = Column(Float, nullable=True)
    disk_percent = Column(Float, nullable=True)
    # Added for the fuller metric set. Nullable because an agent that has
    # not self-updated yet sends none of them, and its charts must keep
    # working rather than start reporting zero.
    swap_percent = Column(Float, nullable=True)
    load_avg_1 = Column(Float, nullable=True)
    net_in_bps = Column(Float, nullable=True)   # bytes/sec, agent-side delta
    net_out_bps = Column(Float, nullable=True)
    uptime_seconds = Column(BigInteger, nullable=True)

    vm = relationship("VM", back_populates="metric_samples")


class DiskSample(Base):
    """One row per mounted filesystem per heartbeat.

    A table rather than a JSON blob hanging off MetricSample. The blob is
    cheaper to write and answers "show me this VM's disks" just as well,
    but it cannot answer "which VMs have a disk over ninety percent"
    without reading every row of every VM -- and that is the question a
    monitoring tool exists to answer. Rows are narrow and the index earns
    its keep immediately.

    mount is the path as the agent sees it: "/" or "/var" on Linux, a drive
    letter such as "C:" on Windows.
    """
    __tablename__ = "disk_samples"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False)
    mount = Column(String, nullable=False)
    recorded_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    usage_percent = Column(Float, nullable=True)
    total_bytes = Column(BigInteger, nullable=True)
    free_bytes = Column(BigInteger, nullable=True)
    read_bps = Column(Float, nullable=True)   # bytes/sec, agent-side delta
    write_bps = Column(Float, nullable=True)

    vm = relationship("VM", back_populates="disk_samples")

    __table_args__ = (
        # How the charts read it: one VM's disks over a window.
        Index("ix_disk_samples_vm_recorded", "vm_id", "recorded_at"),
        # And how a single disk's own series is read.
        Index("ix_disk_samples_vm_mount_recorded", "vm_id", "mount", "recorded_at"),
    )


class MetricRollup(Base):
    """A tier of pre-averaged scalar metrics.

    Kept apart from metric_samples rather than marked with a tier column on
    it, so that no existing query can average a raw sample together with a
    summary of a thousand of them by forgetting a filter. The raw table goes
    on meaning exactly what it meant before this table existed.

    Each row also carries max alongside avg: averaging a day down to one
    number hides the spike that is the only reason anyone looks at a
    hundred-and-twenty-day chart.
    """
    __tablename__ = "metric_rollups"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False)
    tier = Column(String, nullable=False)          # "10m" | "1h" | "6h"
    bucket_start = Column(DateTime, nullable=False)
    sample_count = Column(Integer, nullable=False, default=0)

    cpu_avg = Column(Float, nullable=True)
    cpu_max = Column(Float, nullable=True)
    mem_avg = Column(Float, nullable=True)
    mem_max = Column(Float, nullable=True)
    disk_avg = Column(Float, nullable=True)
    disk_max = Column(Float, nullable=True)
    swap_avg = Column(Float, nullable=True)
    load_avg_1_avg = Column(Float, nullable=True)
    net_in_avg = Column(Float, nullable=True)
    net_out_avg = Column(Float, nullable=True)
    uptime_max = Column(BigInteger, nullable=True)

    vm = relationship("VM", back_populates="metric_rollups")

    __table_args__ = (
        # The rollup job inserts with ON CONFLICT DO NOTHING against this,
        # which is what makes re-running it over an overlapping window
        # harmless -- and it is the index the chart reads by.
        UniqueConstraint("vm_id", "tier", "bucket_start", name="uq_metric_rollup"),
        Index("ix_metric_rollups_tier_bucket", "tier", "bucket_start"),
    )


class DiskRollup(Base):
    """The same tiers, per mounted filesystem."""
    __tablename__ = "disk_rollups"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False)
    mount = Column(String, nullable=False)
    tier = Column(String, nullable=False)
    bucket_start = Column(DateTime, nullable=False)
    sample_count = Column(Integer, nullable=False, default=0)

    usage_avg = Column(Float, nullable=True)
    usage_max = Column(Float, nullable=True)
    free_bytes_min = Column(BigInteger, nullable=True)
    read_avg = Column(Float, nullable=True)
    write_avg = Column(Float, nullable=True)

    vm = relationship("VM", back_populates="disk_rollups")

    __table_args__ = (
        UniqueConstraint("vm_id", "mount", "tier", "bucket_start", name="uq_disk_rollup"),
        Index("ix_disk_rollups_tier_bucket", "tier", "bucket_start"),
    )


class UserVMAccess(Base):
    __tablename__ = "user_vm_access"
    __table_args__ = (UniqueConstraint("user_id", "vm_id", name="uq_user_vm"),)

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    user_id = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=False)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False)
    # Comma-separated; a namespace name cannot contain one. Kept on the grant
    # so that taking the VM away takes these with it. Empty means no pods.
    pod_namespaces = Column(Text, nullable=False, default="", server_default="")

    user = relationship("User", back_populates="vm_access")
    vm = relationship("VM", back_populates="access")


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    actor_email = Column(String, nullable=False)
    action = Column(String, nullable=False)
    target = Column(String, nullable=True)
    detail = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class AppSetting(Base):
    """Runtime-editable configuration, one row per key.

    Deliberately key/value rather than a typed single-row table: the set of
    things worth editing from the UI will grow, and every addition here
    would otherwise be another migration.
    """
    __tablename__ = "app_settings"

    key = Column(String, primary_key=True)
    value = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AlertGroup(Base):
    """A named set of addresses to notify. Members are free-form emails
    rather than InfraWatch users, so a group can point at a distribution
    list or an on-call address with no account here."""
    __tablename__ = "alert_groups"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    name = Column(String, unique=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    members = relationship("AlertGroupMember", back_populates="group", cascade="all, delete-orphan")
    vm_links = relationship("VMAlertGroup", back_populates="group", cascade="all, delete-orphan")


class AlertGroupMember(Base):
    __tablename__ = "alert_group_members"
    __table_args__ = (UniqueConstraint("group_id", "email", name="uq_group_email"),)

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    group_id = Column(UUID(as_uuid=False), ForeignKey("alert_groups.id"), nullable=False, index=True)
    email = Column(String, nullable=False)

    group = relationship("AlertGroup", back_populates="members")


class VMAlertGroup(Base):
    __tablename__ = "vm_alert_groups"
    __table_args__ = (UniqueConstraint("vm_id", "group_id", name="uq_vm_alert_group"),)

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=False, index=True)
    group_id = Column(UUID(as_uuid=False), ForeignKey("alert_groups.id"), nullable=False)

    vm = relationship("VM", back_populates="alert_groups")
    group = relationship("AlertGroup", back_populates="vm_links")


class UrlMonitor(Base):
    """An HTTP(S) endpoint watched on behalf of one VM, or on its own.

    The last result lives on the row rather than being derived from the sample
    table: every read of this list wants the current state, and samples exist
    only to draw recent history.
    """
    __tablename__ = "url_monitors"
    __table_args__ = (
        UniqueConstraint("vm_id", "name", name="uq_vm_monitor_name"),
        Index("uq_monitor_name_global", "name", unique=True,
              postgresql_where=text("vm_id IS NULL"), sqlite_where=text("vm_id IS NULL")),
    )

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    # Null for an endpoint that runs somewhere InfraWatch has no agent --
    # a partner API, a managed service, anything not on a VM in this fleet.
    vm_id = Column(UUID(as_uuid=False), ForeignKey("vms.id"), nullable=True, index=True)
    name = Column(String, nullable=False)
    url = Column(String, nullable=False)
    check_from = Column(String, nullable=False, default="server")  # "server" | "agent"
    method = Column(String, nullable=False, default="GET")
    expected_status = Column(String, nullable=True)   # "200-399, 401"
    body_contains = Column(String, nullable=True)
    headers = Column(Text, nullable=True)
    interval_seconds = Column(Integer, nullable=False, default=60)
    timeout_seconds = Column(Integer, nullable=False, default=10)
    failure_threshold = Column(Integer, nullable=False, default=2)
    slow_ms = Column(Integer, nullable=True)          # null disables the slow alert
    verify_tls = Column(Boolean, nullable=False, default=True)
    cert_warn_days = Column(String, nullable=True, default="30,14,7,1")
    enabled = Column(Boolean, nullable=False, default=True)
    # True when InfraWatch attached this to its VM itself, by resolving the
    # URL. Recorded rather than inferred, so the page can say why a monitor
    # is where it is -- and so a later DNS change can be told from a choice
    # somebody made on purpose.
    vm_auto_matched = Column(Boolean, nullable=False,
                             server_default=text("false"), default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    last_checked_at = Column(DateTime, nullable=True)
    last_status = Column(String, nullable=True)       # "up" | "slow" | "down"
    last_code = Column(Integer, nullable=True)
    last_response_ms = Column(Integer, nullable=True)
    last_error = Column(String, nullable=True)
    consecutive_failures = Column(Integer, nullable=False, default=0)
    cert_expires_at = Column(DateTime, nullable=True)
    cert_issuer = Column(String, nullable=True)
    cert_error = Column(String, nullable=True)

    vm = relationship("VM", back_populates="url_monitors")
    samples = relationship("UrlCheckSample", back_populates="monitor", cascade="all, delete-orphan")


class UrlCheckSample(Base):
    __tablename__ = "url_check_samples"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    monitor_id = Column(UUID(as_uuid=False), ForeignKey("url_monitors.id"), nullable=False, index=True)
    checked_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    ok = Column(Boolean, nullable=False)
    response_ms = Column(Integer, nullable=True)
    status_code = Column(Integer, nullable=True)

    monitor = relationship("UrlMonitor", back_populates="samples")


class AwsLogAccount(Base):
    """An AWS account whose CloudWatch Logs InfraWatch can read.

    Holds no secret. Access is by assuming role_arn from the EC2 instance
    role, so the credentials are temporary and nothing here is worth stealing
    on its own -- the external ID is a guard against confused-deputy use, not
    a password.
    """
    __tablename__ = "aws_log_accounts"
    __table_args__ = (UniqueConstraint("name", name="uq_aws_log_account_name"),)

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    name = Column(String, nullable=False)
    role_arn = Column(String, nullable=False)
    external_id = Column(String, nullable=True)
    region = Column(String, nullable=False, default="us-east-1")
    enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_checked_at = Column(DateTime, nullable=True)
    last_check_ok = Column(Boolean, nullable=True)
    last_check_detail = Column(String, nullable=True)


class UserAwsLogAccess(Base):
    """Which AWS accounts a read-only user may read logs from.

    Mirrors UserVMAccess so there is one permission model rather than two.
    Admins are not listed here; they see everything.
    """
    __tablename__ = "user_aws_log_access"
    __table_args__ = (UniqueConstraint("user_id", "account_id", name="uq_user_aws_account"),)

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    user_id = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=False, index=True)
    account_id = Column(UUID(as_uuid=False), ForeignKey("aws_log_accounts.id"), nullable=False)

    user = relationship("User", back_populates="aws_log_access")


class AwsLogLabel(Base):
    """A display name for one log group.

    ECS service names are discovered live; this is the manual override, and
    the only way to name anything ECS does not own.
    """
    __tablename__ = "aws_log_labels"
    __table_args__ = (UniqueConstraint("account_id", "log_group", name="uq_aws_log_label"),)

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    account_id = Column(UUID(as_uuid=False), ForeignKey("aws_log_accounts.id"), nullable=False)
    log_group = Column(String, nullable=False)
    label = Column(String, nullable=False)


class KubeCluster(Base):
    """A Kubernetes cluster whose pod logs InfraWatch can read.

    Like AwsLogAccount, this holds no long-lived secret. We never store a
    kubeconfig blob -- the client is rebuilt in memory for each request from
    api_server + ca_cert + a freshly minted token, so there is no stateful
    'current context' to switch and concurrent users on different clusters
    never clash.

    Two auth paths, picked by `cloud`:
      aws   -- assume the referenced aws_log_accounts role, then mint an
               EKS token for `eks_cluster_name` in `region`. No new AWS creds.
      azure -- exchange an Azure AD / managed-identity token (referenced by
               azure_credential_ref, not the secret itself) for the AKS
               cluster named by subscription/resource-group/aks_cluster_name.

    The CA cert is a public trust anchor, not a secret -- it only lets us
    verify the API server's TLS, same reasoning as the AWS external ID.
    """
    __tablename__ = "kube_clusters"
    __table_args__ = (UniqueConstraint("name", name="uq_kube_cluster_name"),)

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    name = Column(String, nullable=False)
    cloud = Column(String, nullable=False)              # "aws" | "azure"
    api_server = Column(String, nullable=False)         # https://... cluster endpoint
    ca_cert = Column(Text, nullable=True)               # cluster CA bundle (public)
    region = Column(String, nullable=True)              # EKS region (AWS)

    # AWS (EKS): reuse an existing registered AWS account for the AssumeRole.
    aws_account_id = Column(UUID(as_uuid=False), ForeignKey("aws_log_accounts.id"), nullable=True)
    eks_cluster_name = Column(String, nullable=True)

    # Azure (AKS): identifiers + a reference to a managed identity / key-vault
    # entry. Never the secret itself.
    azure_subscription_id = Column(String, nullable=True)
    azure_resource_group = Column(String, nullable=True)
    aks_cluster_name = Column(String, nullable=True)
    azure_credential_ref = Column(String, nullable=True)

    # How we authenticate to the cluster:
    #   "aws"   -- EKS: assume aws_account_id's role, mint an EKS token
    #   "aad"   -- AKS with Azure AD integration: mint an Azure AD token from the
    #              service principal in the environment (the original path)
    #   "token" -- any cluster: replay a stored ServiceAccount bearer token. The
    #              only mode that works on a plain AKS cluster with no Azure AD
    #              integration, and the only one that stores a secret at rest.
    # Null on rows predating this column means the cloud's default ("aad" for
    # azure, "aws" for aws) -- resolved in kube.auth_mode_of().
    auth_mode = Column(String, nullable=True)
    # A ServiceAccount bearer token, Fernet-encrypted (see secretbox.py). This is
    # the one recoverable secret InfraWatch stores; everything else is hashed or
    # role-based. Decrypted only in memory, per request, never returned by the API.
    sa_token_enc = Column(Text, nullable=True)

    enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_checked_at = Column(DateTime, nullable=True)
    last_check_ok = Column(Boolean, nullable=True)
    last_check_detail = Column(String, nullable=True)

    @property
    def has_sa_token(self) -> bool:
        """A ServiceAccount token is stored (its value is never exposed)."""
        return bool(self.sa_token_enc)


class UserKubeAccess(Base):
    """Which Kubernetes clusters a read-only user may read pod logs from.

    Mirrors UserAwsLogAccess exactly, so the permission model is the same one
    in a third place rather than a new idea. Admins are not listed here; they
    see every cluster. Default-deny: a read-only user with no grants sees none.
    """
    __tablename__ = "user_kube_access"
    __table_args__ = (UniqueConstraint("user_id", "cluster_id", name="uq_user_kube_cluster"),)

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    user_id = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=False, index=True)
    cluster_id = Column(UUID(as_uuid=False), ForeignKey("kube_clusters.id"), nullable=False)

    user = relationship("User", back_populates="kube_access")
