from datetime import datetime, timezone
from typing import Annotated, Optional

from pydantic import BaseModel, EmailStr, Field, field_validator


# Kubernetes itself only allows lowercase letters, digits, "-" and "." in
# these. Anything else did not come from a cluster, and the names end up in
# the page and in a kubectl command line, so it is refused at the door.
K8S_NAME = r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
Namespace = Annotated[str, Field(max_length=253, pattern=K8S_NAME)]
Namespaces = Annotated[list[Namespace], Field(max_length=500)]


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    id: str
    email: str
    name: str
    role: str
    created_at: datetime
    last_login_at: Optional[datetime] = None
    vm_ids: list[str] = []
    vm_namespaces: dict[str, list[str]] = {}  # vm id -> pod namespaces they may read
    aws_account_ids: list[str] = []

    class Config:
        from_attributes = True


class UserCreate(BaseModel):
    email: EmailStr
    name: str
    password: str
    role: str = "readonly"
    vm_ids: list[str] = []
    vm_namespaces: dict[str, Namespaces] = {}
    aws_account_ids: list[str] = []


class UserUpdate(BaseModel):
    name: Optional[str] = None
    role: Optional[str] = None
    password: Optional[str] = None
    vm_ids: Optional[list[str]] = None  # omitted/None leaves access untouched; [] clears it
    # A VM left out of this keeps the namespaces it has; [] clears them.
    vm_namespaces: Optional[dict[str, Namespaces]] = None
    aws_account_ids: Optional[list[str]] = None


class EnvironmentOut(BaseModel):
    id: str
    name: str
    vm_count: int = 0  # so the UI can warn before a delete that cannot happen

    class Config:
        from_attributes = True


class EnvironmentCreate(BaseModel):
    name: str


class VMCreate(BaseModel):
    name: str
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    environment_id: str


class VMUpdate(BaseModel):
    name: Optional[str] = None
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    environment_id: Optional[str] = None
    alert_group_ids: Optional[list[str]] = None  # None leaves assignments alone


class VMOut(BaseModel):
    id: str
    name: str
    hostname: Optional[str]
    ip_address: Optional[str]
    status: str
    last_heartbeat: Optional[datetime]
    cpu_percent: Optional[float]
    mem_percent: Optional[float]
    disk_percent: Optional[float]
    created_at: datetime
    environment: EnvironmentOut
    alert_group_ids: list[str] = []  # filled in by the router, not a column

    class Config:
        from_attributes = True


class VMCreated(VMOut):
    agent_token: str


class ContainerOut(BaseModel):
    id: str
    name: str
    image: Optional[str]
    status: str
    logs: Optional[str]
    cpu_percent: Optional[float]
    mem_usage: Optional[str]
    restart_count: Optional[int]
    ports: Optional[str]
    started_at: Optional[datetime] = None
    last_seen: datetime
    monitor_enabled: bool = True
    logs_enabled: bool = True

    class Config:
        from_attributes = True


class ServiceOut(BaseModel):
    id: str
    name: str
    status: str
    sub_state: Optional[str]
    is_custom: Optional[bool] = None
    started_at: Optional[datetime] = None
    mem_bytes: Optional[int] = None
    last_seen: datetime
    monitor_enabled: bool = True
    logs_enabled: bool = True

    class Config:
        from_attributes = True


class Pm2AppOut(BaseModel):
    id: str
    user: str
    name: str
    pm_id: Optional[int] = None
    pid: Optional[int] = None
    status: str
    cpu_percent: Optional[float] = None
    mem_bytes: Optional[int] = None
    restarts: Optional[int] = None
    started_at: Optional[datetime] = None
    interpreter: Optional[str] = None
    last_seen: datetime

    class Config:
        from_attributes = True


class ProcessOut(BaseModel):
    id: str
    pid: int
    user: Optional[str] = None
    name: str
    cmdline: Optional[str] = None
    cpu_percent: Optional[float] = None
    mem_percent: Optional[float] = None
    rss_bytes: Optional[int] = None
    started_at: Optional[datetime] = None
    last_seen: datetime

    class Config:
        from_attributes = True


class PodOut(BaseModel):
    id: str
    namespace: str
    name: str
    ready: Optional[str] = None
    status: str
    restarts: Optional[int] = None
    started_at: Optional[datetime] = None
    containers: Optional[str] = None
    node: Optional[str] = None
    last_seen: datetime

    class Config:
        from_attributes = True


def _naive_utc(value: Optional[datetime]) -> Optional[datetime]:
    """A stamp from the agent, as the rest of this app keeps time.

    The agent ends every instant with a Z, so pydantic hands back a
    timezone-aware datetime, while everything the backend produces --
    datetime.utcnow(), every default on a column -- is naive UTC. The two
    cannot be compared or subtracted, and the columns these land in are
    `timestamp without time zone` anyway, so the offset is dropped on the
    way into the database regardless. Dropping it here instead makes that
    deliberate, and keeps a comparison from raising halfway through a
    heartbeat.
    """
    if value is None or value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


class ContainerIn(BaseModel):
    name: str
    image: Optional[str] = None
    status: str
    logs: Optional[str] = None
    cpu_percent: Optional[float] = None
    mem_usage: Optional[str] = None
    restart_count: Optional[int] = None
    ports: Optional[str] = None
    started_at: Optional[datetime] = None

    @field_validator("started_at")
    @classmethod
    def _as_naive_utc(cls, value):
        return _naive_utc(value)


class ServiceIn(BaseModel):
    name: str
    status: str
    sub_state: Optional[str] = None
    started_at: Optional[datetime] = None
    mem_bytes: Optional[int] = Field(default=None, ge=0)

    @field_validator("started_at")
    @classmethod
    def _as_naive_utc(cls, value):
        return _naive_utc(value)
    custom: Optional[bool] = None  # True if the agent found a hand-written unit file at
    # /etc/systemd/system/<name> rather than one shipped by an OS package. Used only to pick
    # a sensible default the FIRST time this service is ever seen for a VM — never overrides
    # a monitor toggle the user already set. None means an older agent that doesn't report this
    # yet, in which case the existing "monitor everything" default is left alone.


class LogSourceOut(BaseModel):
    id: str
    name: str
    path: str
    container: Optional[str] = None   # null when the path is on the VM
    parent_id: Optional[str] = None   # set on a file some folder sync found
    synced_at: Optional[datetime] = None  # folders only
    created_at: datetime

    class Config:
        from_attributes = True


class LogSourceSyncOut(BaseModel):
    """What a folder sync changed, so the UI can say so rather than leaving
    a button that looks identical before and after it was pressed."""
    added: int
    removed: int
    total: int
    truncated: bool
    sources: list[LogSourceOut]


class LogSourceCreate(BaseModel):
    name: str
    path: str
    container: Optional[str] = None


class ResourceSettingOut(BaseModel):
    resource_type: str
    name: str
    monitor_enabled: bool
    logs_enabled: bool

    class Config:
        from_attributes = True


class ResourceSettingUpdate(BaseModel):
    resource_type: str
    name: str
    monitor_enabled: Optional[bool] = None
    logs_enabled: Optional[bool] = None


class AlertOut(BaseModel):
    id: str
    vm_id: Optional[str] = None   # null for an alert not tied to a VM
    resource_type: str
    resource_name: str
    rule: str
    severity: str
    message: str
    status: str
    first_seen: datetime
    last_seen: datetime
    resolved_at: Optional[datetime]
    acknowledged_at: Optional[datetime]
    acknowledged_by: Optional[str]
    snoozed_until: Optional[datetime]

    class Config:
        from_attributes = True


class AlertSnoozeRequest(BaseModel):
    hours: float


class MetricPointOut(BaseModel):
    t: datetime
    cpu_percent: Optional[float]
    mem_percent: Optional[float]
    disk_percent: Optional[float]
    # Added with the fuller metric set. Given defaults so that adding them
    # is a widening of the response and not a change of shape: a browser
    # still holding the previous page keeps working across the deploy, and
    # a VM whose agent has not self-updated simply reports nulls.
    cpu_max: Optional[float] = None
    mem_max: Optional[float] = None
    disk_max: Optional[float] = None
    swap_percent: Optional[float] = None
    load_avg_1: Optional[float] = None
    net_in_bps: Optional[float] = None
    net_out_bps: Optional[float] = None
    uptime_seconds: Optional[int] = None


class DiskPointOut(BaseModel):
    t: datetime
    usage_percent: Optional[float] = None
    usage_max: Optional[float] = None
    free_bytes: Optional[int] = None
    total_bytes: Optional[int] = None
    read_bps: Optional[float] = None
    write_bps: Optional[float] = None


class DiskSeriesOut(BaseModel):
    """One filesystem's history. Grouped by mount because that is how it
    is drawn -- one chart per disk -- and a flat list would only mean the
    frontend regrouping it."""
    mount: str
    points: list[DiskPointOut]


class DiskLatestOut(BaseModel):
    mount: str
    usage_percent: Optional[float] = None
    total_bytes: Optional[int] = None
    free_bytes: Optional[int] = None
    read_bps: Optional[float] = None
    write_bps: Optional[float] = None
    recorded_at: datetime


class ResourceSettingBulkUpdate(BaseModel):
    resource_type: str
    field: str
    value: bool


class DiskIn(BaseModel):
    """One mounted filesystem, as the agent sees it.

    Rates rather than counters for I/O: a counter resets to zero on reboot
    and draws a cliff through the middle of a chart. The agent does the
    differencing because only the agent knows whether the counter it just
    read belongs to the same boot as the previous one.
    """
    mount: str
    usage_percent: Optional[float] = None
    total_bytes: Optional[int] = None
    free_bytes: Optional[int] = None
    read_bps: Optional[float] = None
    write_bps: Optional[float] = None

    @field_validator("usage_percent")
    @classmethod
    def _within_a_hundred_percent(cls, value):
        if value is None:
            return None
        return max(0.0, min(100.0, float(value)))

    @field_validator("read_bps", "write_bps")
    @classmethod
    def _not_negative(cls, value):
        # A negative rate means the counter went backwards, which the agent
        # is supposed to suppress; drop it rather than chart a dip.
        return None if value is None or value < 0 else float(value)


class PodIn(BaseModel):
    namespace: str = Field(max_length=253, pattern=K8S_NAME)
    name: str = Field(max_length=253, pattern=K8S_NAME)
    ready: Optional[str] = Field(default=None, max_length=16)
    status: str = Field(max_length=64)
    restarts: Optional[int] = None
    started_at: Optional[datetime] = None
    containers: list[str] = Field(default_factory=list, max_length=32)
    node: Optional[str] = Field(default=None, max_length=253)

    @field_validator("started_at")
    @classmethod
    def _as_naive_utc(cls, value):
        return _naive_utc(value)


class Pm2AppIn(BaseModel):
    user: str = Field(max_length=64)
    name: str = Field(max_length=200)
    pm_id: Optional[int] = None
    pid: Optional[int] = None
    status: str = Field(max_length=32)
    cpu_percent: Optional[float] = None
    mem_bytes: Optional[int] = None
    restarts: Optional[int] = None
    started_at: Optional[datetime] = None
    interpreter: Optional[str] = Field(default=None, max_length=64)

    @field_validator("started_at")
    @classmethod
    def _as_naive_utc(cls, value):
        return _naive_utc(value)


class ProcessIn(BaseModel):
    pid: int
    user: Optional[str] = Field(default=None, max_length=64)
    name: str = Field(max_length=64)
    cmdline: Optional[str] = Field(default=None, max_length=400)
    cpu_percent: Optional[float] = None
    mem_percent: Optional[float] = None
    rss_bytes: Optional[int] = None
    started_at: Optional[datetime] = None

    @field_validator("started_at")
    @classmethod
    def _as_naive_utc(cls, value):
        return _naive_utc(value)


class HeartbeatIn(BaseModel):
    name: str
    token: str
    cpu_percent: Optional[float] = None
    mem_percent: Optional[float] = None
    disk_percent: Optional[float] = None
    # Everything below arrived with the fuller metric set. All optional, so
    # an agent that predates it validates unchanged and keeps reporting.
    swap_percent: Optional[float] = None
    load_avg_1: Optional[float] = None
    uptime_seconds: Optional[int] = None
    net_in_bps: Optional[float] = None
    net_out_bps: Optional[float] = None
    # Capped here as well as in the agent: the cap in the agent protects the
    # fleet from a pathological box, and the cap here protects the server
    # from an agent that is not ours.
    disks: list[DiskIn] = Field(default_factory=list, max_length=64)
    containers: list[ContainerIn] = []
    services: list[ServiceIn] = []
    # None means this agent has no cluster to read (or predates pods), which
    # is different from an empty list: a cluster with nothing running.
    pods: Optional[list[PodIn]] = Field(default=None, max_length=2000)
    # Same rule as pods: None is "nothing to report on", [] is "none running".
    pm2: Optional[list[Pm2AppIn]] = Field(default=None, max_length=400)
    processes: Optional[list[ProcessIn]] = Field(default=None, max_length=64)

    @field_validator("swap_percent")
    @classmethod
    def _swap_within_a_hundred_percent(cls, value):
        if value is None:
            return None
        return max(0.0, min(100.0, float(value)))

    @field_validator("cpu_percent", "mem_percent", "disk_percent")
    @classmethod
    def _within_a_hundred_percent(cls, value):
        """A percentage outside 0-100 is a fault in the reading, not a fact.

        Clamped rather than refused: the rest of the heartbeat -- the whole
        container and unit inventory -- is still worth having, and rejecting
        it would lose that too. Clamping also turns the common real case, a
        rounding artefact a hair over 100, into exactly 100 instead of a
        chart that will not scale.
        """
        if value is None:
            return None
        return max(0.0, min(100.0, float(value)))


class SmtpSettingsOut(BaseModel):
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_from: str
    frontend_url: str
    password_set: bool  # the stored password itself is never sent to a client


class SmtpSettingsIn(BaseModel):
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: Optional[str] = None  # omitted/blank keeps the stored one
    smtp_from: str = ""
    frontend_url: str = ""


class SmtpTestRequest(BaseModel):
    recipient: Optional[str] = None  # defaults to the requesting admin


class SmtpTestResult(BaseModel):
    status: str
    recipient: str


# ---- AI log-diagnosis assistant ----

class AiConfigOut(BaseModel):
    provider: str                 # "claude" | "gemini"
    model_claude: str
    model_gemini: str
    claude_key_set: bool          # key values themselves are never returned
    gemini_key_set: bool


class AiConfigIn(BaseModel):
    provider: str = "claude"
    model_claude: str = ""
    model_gemini: str = ""
    claude_key: Optional[str] = None   # omitted/blank keeps the stored key
    gemini_key: Optional[str] = None


class AiStatusOut(BaseModel):
    enabled: bool                 # a key exists for the active provider
    provider: str


class DiagnoseRequest(BaseModel):
    source: str = "logs"          # "vm" | "aws" | "k8s"
    context: dict = {}            # {cluster, namespace, pod} / {account, logGroup} / {vm}
    lines: list[str] = []


class DiagnosisOut(BaseModel):
    summary: str
    root_cause: str
    severity: str                 # info | warning | critical | unknown
    suggested_fix: list[str] = []
    confidence: str               # low | medium | high
    evidence_lines: list[int] = []
    provider: str
    model: str
    stub: bool = False            # True while the model call is not yet wired
    note: Optional[str] = None


class AlertGroupOut(BaseModel):
    id: str
    name: str
    emails: list[str]
    vm_count: int


class AlertGroupIn(BaseModel):
    name: str
    emails: list[str] = []


class VmMatchOut(BaseModel):
    monitor_id: str
    monitor_name: str
    url: str
    vm_id: str
    vm_name: str
    matched_by: str
    blocked: Optional[str] = None  # why it cannot be attached, if it cannot


class VmMatchPreview(BaseModel):
    considered: int   # standalone monitors looked at
    matches: list[VmMatchOut] = []


class VmMatchApply(BaseModel):
    monitor_ids: list[str] = []


class VmMatchResult(BaseModel):
    attached: int
    skipped: int


class UrlMonitorIn(BaseModel):
    name: str
    url: str
    # Honoured when editing: a VM id moves the monitor, null detaches it.
    # Ignored when creating, where the route already says where it belongs.
    vm_id: Optional[str] = None
    # Only server-side checks run (see checker.py). Agent-side was offered in
    # the UI but nothing ever executed it, so a monitor set to "agent" sat at
    # "pending" forever -- the field is pinned here until that is built.
    check_from: str = "server"
    method: str = "GET"

    @field_validator("url")
    @classmethod
    def _http_only(cls, v: str) -> str:
        # Immediate feedback at save time; the real security gate is
        # guard_target() at check time, which also re-checks DNS and
        # redirects. This just spares the operator a monitor that will only
        # ever report "Refused".
        scheme = (v or "").split("://", 1)[0].lower() if "://" in (v or "") else ""
        if scheme not in ("http", "https"):
            raise ValueError("URL must start with http:// or https://")
        return v

    @field_validator("check_from")
    @classmethod
    def _server_only(cls, v: str) -> str:
        if v != "server":
            raise ValueError("check_from must be 'server'; agent-side checks "
                             "are not implemented yet")
        return v
    expected_status: Optional[str] = "200-399"
    body_contains: Optional[str] = None
    headers: Optional[str] = None
    interval_seconds: int = 60
    timeout_seconds: int = 10
    failure_threshold: int = 2
    slow_ms: Optional[int] = None
    verify_tls: bool = True
    cert_warn_days: Optional[str] = "30,14,7,1"
    enabled: bool = True


class UrlMonitorOut(BaseModel):
    id: str
    vm_id: Optional[str] = None   # null for a standalone monitor
    vm_auto_matched: bool = False  # True when InfraWatch attached it, not a person
    name: str
    url: str
    check_from: str
    method: str
    expected_status: Optional[str]
    body_contains: Optional[str]
    headers: Optional[str]
    interval_seconds: int
    timeout_seconds: int
    failure_threshold: int
    slow_ms: Optional[int]
    verify_tls: bool
    cert_warn_days: Optional[str]
    enabled: bool
    last_checked_at: Optional[datetime]
    last_status: Optional[str]
    last_code: Optional[int]
    last_response_ms: Optional[int]
    last_error: Optional[str]
    consecutive_failures: int
    cert_expires_at: Optional[datetime]
    cert_issuer: Optional[str]
    cert_error: Optional[str]
    vm_name: Optional[str] = None           # filled in for fleet-wide listings
    uptime_7d: Optional[float] = None       # percent, null until there are samples
    daily: list[Optional[float]] = []       # 7 entries, oldest first; null = no data

    class Config:
        from_attributes = True


class AwsLogAccountIn(BaseModel):
    name: str
    role_arn: str
    external_id: Optional[str] = None
    region: str = "us-east-1"
    enabled: bool = True


class AwsLogAccountOut(BaseModel):
    id: str
    name: str
    role_arn: str
    external_id: Optional[str]
    region: str
    enabled: bool
    last_checked_at: Optional[datetime]
    last_check_ok: Optional[bool]
    last_check_detail: Optional[str]

    class Config:
        from_attributes = True


class KubeClusterIn(BaseModel):
    name: str
    cloud: str  # "aws" | "azure"
    api_server: str
    ca_cert: Optional[str] = None
    region: Optional[str] = None
    # AWS (EKS)
    aws_account_id: Optional[str] = None
    eks_cluster_name: Optional[str] = None
    # Azure (AKS)
    azure_subscription_id: Optional[str] = None
    azure_resource_group: Optional[str] = None
    aks_cluster_name: Optional[str] = None
    azure_credential_ref: Optional[str] = None
    # Auth method: "aws" | "aad" | "token". When "token", sa_token carries the
    # ServiceAccount bearer token (write-only -- never returned). On edit, leave
    # sa_token null to keep the stored token unchanged.
    auth_mode: Optional[str] = None
    sa_token: Optional[str] = None
    enabled: bool = True


class KubeClusterOut(BaseModel):
    id: str
    name: str
    cloud: str
    api_server: str
    ca_cert: Optional[str]
    region: Optional[str]
    aws_account_id: Optional[str]
    eks_cluster_name: Optional[str]
    azure_subscription_id: Optional[str]
    azure_resource_group: Optional[str]
    aks_cluster_name: Optional[str]
    azure_credential_ref: Optional[str]
    auth_mode: Optional[str]
    # Whether a ServiceAccount token is stored -- the token itself is never
    # returned, only this flag so the UI can show "token set" and let an edit
    # leave it untouched.
    has_sa_token: bool = False
    # The encrypted token is carried on the detached object the kube layer reads
    # (token-mode auth needs it), but excluded from every response, so it is
    # never serialized back to a client -- only the flag above ever is.
    sa_token_enc: Optional[str] = Field(default=None, exclude=True)
    enabled: bool
    last_checked_at: Optional[datetime]
    last_check_ok: Optional[bool]
    last_check_detail: Optional[str]

    class Config:
        from_attributes = True


class KubeNamespaceOut(BaseModel):
    name: str


class KubePodOut(BaseModel):
    name: str
    namespace: str
    phase: Optional[str] = None       # Running | Pending | Succeeded | Failed
    node: Optional[str] = None
    containers: list[str] = []


class KubeContainerOut(BaseModel):
    name: str
    pod: str
    namespace: str
    ready: Optional[bool] = None
    restart_count: Optional[int] = None


class LogGroupOut(BaseModel):
    name: str
    stored_bytes: Optional[int] = None
    retention_days: Optional[int] = None
    label: Optional[str] = None          # manual override, when one is set
    services: list[str] = []             # ECS services writing here, if discoverable
    cluster: Optional[str] = None


class LogGroupLabelIn(BaseModel):
    log_group: str
    label: str = ""                      # blank clears the override


class EcsServiceOut(BaseModel):
    name: Optional[str] = None
    cluster: Optional[str] = None
    running: int = 0
    desired: int = 0
    pending: int = 0
    deployState: str = "PRIMARY"         # PRIMARY (steady) | IN_PROGRESS (rolling out)
    lastDeployMins: Optional[int] = None
    taskDefRev: Optional[int] = None
    image: str = ""                      # short repo name, e.g. "conversational-prod"
    imageTag: str = ""
    imageAgeMins: Optional[int] = None   # None when ecr:DescribeImages is not granted
    uptimeMins: Optional[int] = None     # oldest running task's uptime; None without ecs:ListTasks/DescribeTasks


class EcsTaskOut(BaseModel):
    taskId: str = ""
    service: Optional[str] = None
    lastStatus: Optional[str] = None
    healthStatus: Optional[str] = None
    uptimeMins: Optional[int] = None
    taskDefRev: Optional[int] = None
    cpu: Optional[str] = None
    memory: Optional[str] = None
    az: Optional[str] = None
    stoppedMins: Optional[int] = None
    stoppedReason: Optional[str] = None
    privateIp: Optional[str] = None
    launchType: Optional[str] = None
    capacityProvider: Optional[str] = None
    startedBy: Optional[str] = None


class CloudFrontOut(BaseModel):
    id: Optional[str] = None
    domainName: Optional[str] = None
    aliases: list[str] = []
    enabled: bool = True
    status: Optional[str] = None
    lastModifiedMins: Optional[int] = None
    comment: str = ""
    priceClass: Optional[str] = None
    origins: list[str] = []


class CloudFrontInvalidationOut(BaseModel):
    id: Optional[str] = None
    status: Optional[str] = None
    created: Optional[str] = None
    createdMins: Optional[int] = None
