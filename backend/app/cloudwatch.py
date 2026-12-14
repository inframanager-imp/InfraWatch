"""Reading CloudWatch Logs from other AWS accounts.

InfraWatch runs on EC2 with an instance role, and each account it reads from
has a read-only role trusting that one. So nothing here holds a long-lived
secret: boto3 picks up the instance role, assumes the target role, and the
credentials it gets back expire within the hour.

Fargate tasks have no host to put an agent on, which is why these logs are
pulled by the server rather than pushed by an agent like every other source.
"""
import re
import threading
import time
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

# Assumed-role credentials last an hour; re-assuming on every call would add a
# round trip to each page of logs, so sessions are cached per account and
# retired early enough that none is ever used close to its expiry.
_SESSION_TTL = 45 * 60
_sessions: dict[str, tuple[float, boto3.Session]] = {}
_lock = threading.Lock()

_CLIENT_CONFIG = Config(retries={"max_attempts": 3, "mode": "standard"}, connect_timeout=5, read_timeout=20)


class CloudWatchError(Exception):
    """Anything AWS refused, phrased for an operator rather than a stack trace."""


def _friendly(e: Exception) -> str:
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "")
        message = e.response.get("Error", {}).get("Message", str(e))
        if code == "AccessDenied":
            # Only a permissions refusal names the action it wanted; a
            # refused assume-role does not. That is the tell.
            action = re.search(r"not authorized to perform:?\s*([\w-]+:[\w*]+)", message)
            if action:
                return (f"The role is missing {action.group(1)} — add it to the role's "
                        f"permissions policy in that AWS account.")
            return f"Access denied — check the role's trust policy and external ID. ({message})"
        if code in ("ResourceNotFoundException",):
            return f"Not found — the log group may have been deleted. ({message})"
        if code in ("ExpiredTokenException", "InvalidClientTokenId"):
            return "Credentials expired or invalid — InfraWatch will retry on the next request."
        return f"{code}: {message}" if code else message
    return f"{type(e).__name__}: {e}"


def session_for(connection) -> boto3.Session:
    """A boto3 session holding temporary credentials for one account."""
    key = f"{connection.id}:{connection.role_arn}:{connection.region}"
    now = time.monotonic()
    with _lock:
        cached = _sessions.get(key)
        if cached and cached[0] > now:
            return cached[1]

    try:
        sts = boto3.client("sts", region_name=connection.region, config=_CLIENT_CONFIG)
        params = {
            "RoleArn": connection.role_arn,
            "RoleSessionName": "infrawatch",
            "DurationSeconds": 3600,
        }
        if connection.external_id:
            params["ExternalId"] = connection.external_id
        creds = sts.assume_role(**params)["Credentials"]
    except (ClientError, BotoCoreError) as e:
        raise CloudWatchError(_friendly(e)) from e

    session = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=connection.region,
    )
    with _lock:
        _sessions[key] = (now + _SESSION_TTL, session)
    return session


def forget(connection_id: str) -> None:
    """Drop cached sessions and discovery for an account whose settings changed."""
    with _lock:
        for key in [k for k in _sessions if k.startswith(f"{connection_id}:")]:
            _sessions.pop(key, None)
    _ecs_cache.pop(str(connection_id), None)
    _ecs_detail_cache.pop(str(connection_id), None)
    _ecs_tasks_cache.pop(str(connection_id), None)
    _cf_cache.pop(str(connection_id), None)
    for k in [k for k in _cf_inv_cache if k.startswith(f"{connection_id}:")]:
        _cf_inv_cache.pop(k, None)


def check_connection(connection) -> dict:
    """Assume the role and read one page of log groups -- proves both the trust
    policy and the permissions, which fail for different reasons."""
    try:
        client = session_for(connection).client("logs", config=_CLIENT_CONFIG)
        groups = client.describe_log_groups(limit=5).get("logGroups", [])
        return {"ok": True, "detail": f"Connected. {len(groups)} log group(s) visible."}
    except CloudWatchError as e:
        return {"ok": False, "detail": str(e)}
    except (ClientError, BotoCoreError) as e:
        return {"ok": False, "detail": _friendly(e)}


def list_log_groups(connection, prefix: str | None = None, limit: int = 300) -> list[dict]:
    try:
        client = session_for(connection).client("logs", config=_CLIENT_CONFIG)
        paginator = client.get_paginator("describe_log_groups")
        kwargs = {"logGroupNamePrefix": prefix} if prefix else {}
        out = []
        for page in paginator.paginate(**kwargs):
            for group in page.get("logGroups", []):
                out.append({
                    "name": group["logGroupName"],
                    "stored_bytes": group.get("storedBytes"),
                    "retention_days": group.get("retentionInDays"),
                })
                if len(out) >= limit:
                    return out
        return out
    except (ClientError, BotoCoreError) as e:
        raise CloudWatchError(_friendly(e)) from e


def _format(event: dict, stream: str | None = None) -> str:
    """One CloudWatch event as a line, timestamped like the other log sources.

    The stream name is included because an ECS log group holds one stream per
    task, so without it a line gives no clue which task produced it.
    """
    ts = datetime.fromtimestamp(event["timestamp"] / 1000, tz=timezone.utc)
    name = stream or event.get("logStreamName") or ""
    short = name.rsplit("/", 1)[-1][:12] if name else ""
    prefix = f"{ts:%Y-%m-%d %H:%M:%S} " + (f"[{short}] " if short else "")
    return prefix + event.get("message", "").rstrip("\n")


# How many streams back to look for the newest lines. An ECS group holds one
# stream per task, so the recent lines live in however many tasks are running
# -- a handful -- while the group may hold thousands of dead ones behind them.
BACKLOG_STREAMS = 25


def fetch_backlog(connection, log_group: str, limit: int = 3000) -> list[str]:
    """The newest `limit` lines in the group, oldest first.

    Read from the end of the most recently written streams, not forward from
    a start time. FilterLogEvents reads forward: on a group busy enough to
    reach the limit it returns the oldest events in the window, so the viewer
    would fill with old lines and then jump to the live tail, with a silent
    gap in between. On a quiet group a time window has the opposite problem --
    three hours of a service that logs once a minute is 180 lines, not the
    3,000 the viewer says it is loading.

    Streams are taken newest-written first and read from their end. Several
    tasks logging at once all have recent lines, so this cannot stop at the
    first stream that fills the quota; it stops when a stream's last event is
    older than everything already held, which nothing after it can beat.
    """
    try:
        client = session_for(connection).client("logs", config=_CLIENT_CONFIG)
        try:
            streams = client.describe_log_streams(
                logGroupName=log_group, orderBy="LastEventTime", descending=True,
                limit=min(50, BACKLOG_STREAMS),
            ).get("logStreams", [])
        except ClientError as e:
            # A role granted only FilterLogEvents cannot read streams. Rather
            # than fail the viewer outright, fall back to what that role can
            # do -- which is what this did before, limitations and all.
            if e.response.get("Error", {}).get("Code") == "AccessDeniedException":
                # Said out loud: the degraded reading looks exactly like the
                # bug this replaced -- a short backlog on a busy group -- so
                # leaving it silent would send someone hunting the wrong
                # thing. The line reads in the viewer like any other.
                return ([
                    "[InfraWatch] This role cannot list log streams, so only the last "
                    "3 hours are shown. Add logs:DescribeLogStreams and logs:GetLogEvents "
                    "to it for the full backlog."
                ] + _fetch_backlog_by_window(client, log_group, limit))
            raise

        newest: list[dict] = []
        for stream in streams:
            name = stream.get("logStreamName")
            last = stream.get("lastEventTimestamp")
            if not name or not last:
                continue  # a stream that has never been written to
            if len(newest) >= limit and last < newest[0]["timestamp"]:
                # Streams arrive newest-written first, so this one and every
                # one after it is entirely older than what is already held.
                break
            page = client.get_log_events(
                logGroupName=log_group, logStreamName=name,
                limit=min(10000, limit), startFromHead=False,
            )
            events = page.get("events", [])
            for event in events:
                # GetLogEvents does not name the stream on each event the way
                # a filter does, and the formatter puts it on every line.
                event["logStreamName"] = name
            newest.extend(events)
            newest.sort(key=lambda e: e["timestamp"])
            newest = newest[-limit:]

        return [_format(e) for e in newest]
    except (ClientError, BotoCoreError) as e:
        raise CloudWatchError(_friendly(e)) from e


def _fetch_backlog_by_window(client, log_group: str, limit: int,
                             minutes: int = 180) -> list[str]:
    """The old reading, kept for roles that may not list streams.

    Carries the limitation it always had: on a group busy enough to fill the
    quota these are the oldest lines in the window, not the newest.
    """
    start = int((time.time() - minutes * 60) * 1000)
    events, token = [], None
    while len(events) < limit:
        kwargs = {"logGroupName": log_group, "startTime": start,
                  "limit": min(10000, limit - len(events))}
        if token:
            kwargs["nextToken"] = token
        page = client.filter_log_events(**kwargs)
        events.extend(page.get("events", []))
        token = page.get("nextToken")
        if not token:
            break
    events.sort(key=lambda e: e["timestamp"])
    return [_format(e) for e in events[-limit:]]



# Ten times the agent ceiling, on purpose. Nothing is shared on this path:
# CloudWatch is read directly rather than through one VM's single agent
# socket, so a big export costs the person who asked for it some patience
# and costs nobody else anything. Retrieval is not billed either -- only
# the bytes leaving AWS, which is cents even at this size.
EXPORT_MAX_LINES = 10_000_000


def export_range(connection, log_group: str, start_ms: int, end_ms: int,
                 max_lines: int = EXPORT_MAX_LINES):
    """Yield formatted lines for a time range, for a file download.

    A generator rather than a list: a week of a busy group is far more than
    belongs in memory, and the response streams straight to disk anyway.

    Ordering is per page. FilterLogEvents interleaves streams, so a global
    sort would mean buffering the whole range to order it -- which is the one
    thing this is written to avoid. Every line carries its own timestamp, so
    the handful that arrive out of order are still sortable afterwards.
    """
    try:
        client = session_for(connection).client("logs", config=_CLIENT_CONFIG)
        sent, token = 0, None
        while sent < max_lines:
            kwargs = {
                "logGroupName": log_group,
                "startTime": start_ms,
                "endTime": end_ms,
                "limit": min(10000, max_lines - sent),
            }
            if token:
                kwargs["nextToken"] = token
            page = client.filter_log_events(**kwargs)
            events = page.get("events", [])
            events.sort(key=lambda e: e["timestamp"])
            for event in events:
                yield _format(event)
                sent += 1
            token = page.get("nextToken")
            # No token means the range is exhausted. An empty page with a
            # token does not: CloudWatch returns those while it searches
            # streams that hold nothing in this window.
            if not token:
                return
    except (ClientError, BotoCoreError) as e:
        raise CloudWatchError(_friendly(e)) from e

def tail(connection, log_group: str, stop: threading.Event, on_line, poll_seconds: int = 3) -> None:
    """Follow a log group until `stop` is set, calling on_line for each line.

    Polls FilterLogEvents rather than using StartLiveTail: live tail bills per
    minute of an open session and is capped at a few concurrent sessions per
    account, which several people watching logs at once would exhaust.

    FilterLogEvents is not billed at all. It is throttled though, per account
    per region -- 25/sec in us-east-1, 10 or 5 elsewhere, and AWS marks the
    quota non-adjustable -- so what bounds this is the other callers in the
    same account, not money.
    """
    seen: set[str] = set()
    since = int((time.time() - 30) * 1000)
    while not stop.is_set():
        try:
            client = session_for(connection).client("logs", config=_CLIENT_CONFIG)
            page = client.filter_log_events(logGroupName=log_group, startTime=since, limit=1000)
            events = sorted(page.get("events", []), key=lambda e: e["timestamp"])
            for event in events:
                # Event ids rather than timestamps: several events can share a
                # millisecond, and advancing past them would lose lines.
                if event["eventId"] in seen:
                    continue
                seen.add(event["eventId"])
                on_line(_format(event))
                since = max(since, event["timestamp"])
            if len(seen) > 5000:
                seen = set(list(seen)[-2000:])
        except Exception as e:
            on_line(f"[InfraWatch] log stream error: {_friendly(e)}")
            stop.wait(10)
            continue
        stop.wait(poll_seconds)

# --------------------------------------------------------------- ECS names --
# A log group is named after a task definition, an ECS service after itself, and
# the two rarely match -- CREDA-CCM-UAT-API-TASK-service-ys4yod8t writes to
# /ecs/CREDA-CCM-UAT-API-TASK. Translating that by hand is exactly the friction
# that sends people back to the AWS console, so the mapping is read from ECS.
_ECS_TTL = 5 * 60
_ecs_cache: dict[str, tuple[float, list[dict]]] = {}


def discover_ecs_services(connection) -> list[dict]:
    """[{cluster, service, log_group}] for every ECS service in the account.

    Returns [] rather than raising when the role lacks ecs:* -- the log group
    list has to keep working whether or not those permissions were granted.
    """
    key = str(connection.id)
    now = time.monotonic()
    cached = _ecs_cache.get(key)
    if cached and cached[0] > now:
        return cached[1]

    found: list[dict] = []
    try:
        session = session_for(connection)
        ecs = session.client("ecs", config=_CLIENT_CONFIG)
        task_def_groups: dict[str, str | None] = {}

        for cluster_page in ecs.get_paginator("list_clusters").paginate():
            for cluster_arn in cluster_page.get("clusterArns", []):
                cluster = cluster_arn.rsplit("/", 1)[-1]
                for svc_page in ecs.get_paginator("list_services").paginate(cluster=cluster_arn):
                    arns = svc_page.get("serviceArns", [])
                    # describe_services takes at most 10 at a time.
                    for chunk in (arns[i:i + 10] for i in range(0, len(arns), 10)):
                        if not chunk:
                            continue
                        described = ecs.describe_services(cluster=cluster_arn, services=chunk)
                        for svc in described.get("services", []):
                            task_def = svc.get("taskDefinition")
                            if task_def not in task_def_groups:
                                task_def_groups[task_def] = _task_def_log_group(ecs, task_def)
                            found.append({
                                "cluster": cluster,
                                "service": svc.get("serviceName"),
                                "log_group": task_def_groups.get(task_def),
                            })
    except Exception:
        # Most often AccessDenied because ecs:* was never added. Cached as an
        # empty result so a missing permission does not mean an ECS call on
        # every page load.
        found = []

    _ecs_cache[key] = (now + _ECS_TTL, found)
    return found


def _task_def_log_group(ecs, task_definition: str | None) -> str | None:
    if not task_definition:
        return None
    try:
        described = ecs.describe_task_definition(taskDefinition=task_definition)
        for container in described["taskDefinition"].get("containerDefinitions", []):
            config = container.get("logConfiguration") or {}
            if config.get("logDriver") == "awslogs":
                return (config.get("options") or {}).get("awslogs-group")
    except Exception:
        return None
    return None


# ---- ECS service health for the Services tab (Phase 2) ----
# Separate, shorter-lived cache from discover_ecs_services: that one only maps
# log groups to names and can be stale for minutes; this drives a status panel
# people watch, so it refreshes more often. Describe* across many accounts is
# still not free, hence a cache rather than a live call per page view.
_ECS_DETAIL_TTL = 30
_ecs_detail_cache: dict[str, tuple[float, list[dict]]] = {}
_ecs_tasks_cache: dict[str, tuple[float, list[dict]]] = {}

# CloudFront distributions change rarely, so a slightly longer cache than ECS.
_CF_TTL = 60
_cf_cache: dict[str, tuple[float, list[dict]]] = {}
_cf_inv_cache: dict[str, tuple[float, list[dict]]] = {}   # keyed account:distId


def _ecs_revision(arn: str | None) -> int | None:
    if not arn:
        return None
    tail_part = arn.rsplit(":", 1)[-1]
    return int(tail_part) if tail_part.isdigit() else None


def _split_image(uri: str) -> tuple[str, str]:
    """A container image URI -> (short repo name, tag). Digests are dropped."""
    ref = (uri or "").split("@", 1)[0]
    slash = ref.rfind("/")
    colon = ref.rfind(":")
    if colon > slash:                       # a ':' after the last '/' is the tag
        repo_path, tag = ref[:colon], ref[colon + 1:]
    else:
        repo_path, tag = ref, "latest"
    name = repo_path.rsplit("/", 1)[-1]
    return name, tag


def _mins_ago(dt) -> int | None:
    if not dt:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0, int((datetime.now(timezone.utc) - dt).total_seconds() // 60))


def _describe_task_def_image(ecs, arn: str | None, cache: dict) -> dict:
    """{image_uri, image_name, image_tag} for a task definition, memoised."""
    if arn in cache:
        return cache[arn]
    res = {"image_uri": None, "image_name": "", "image_tag": ""}
    try:
        td = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
        containers = td.get("containerDefinitions", [])
        if containers:
            uri = containers[0].get("image", "") or ""
            name, tag = _split_image(uri)
            res = {"image_uri": uri, "image_name": name, "image_tag": tag}
    except Exception:
        pass
    cache[arn] = res
    return res


def _image_age_mins(session, uri: str | None, state: dict) -> int | None:
    """When the running image was pushed, via ECR -- best effort. Needs
    ecr:DescribeImages; the first AccessDenied stops us trying for this run so
    a missing permission costs one call, not one per service."""
    if not uri or ".dkr.ecr." not in uri or state["denied"]:
        return None
    ref = uri.split("@", 1)[0]
    host, _, rest = ref.partition("/")
    registry = host.split(".", 1)[0]                # account id
    parts = host.split(".")
    region = parts[3] if len(parts) > 3 else None   # 123.dkr.ecr.<region>.amazonaws.com
    colon = rest.rfind(":")
    repo = rest[:colon] if colon != -1 else rest
    tag = rest[colon + 1:] if colon != -1 else "latest"
    ck = (registry, region, repo, tag)
    if ck in state["cache"]:
        return state["cache"][ck]
    mins = None
    try:
        client = state["clients"].get(region)
        if client is None:
            client = session.client("ecr", region_name=region, config=_CLIENT_CONFIG)
            state["clients"][region] = client
        resp = client.describe_images(registryId=registry, repositoryName=repo,
                                       imageIds=[{"imageTag": tag}])
        imgs = resp.get("imageDetails", [])
        mins = _mins_ago(imgs[0].get("imagePushedAt")) if imgs else None
    except Exception as e:                           # AccessDenied, repo gone, etc.
        if "AccessDenied" in str(e) or "not authorized" in str(e):
            state["denied"] = True
    state["cache"][ck] = mins
    return mins


def _service_uptime_mins(ecs, cluster_arn: str, service_name: str, state: dict) -> int | None:
    """How long the service's longest-running task has been up, via
    ListTasks + DescribeTasks -- best effort. Needs ecs:ListTasks and
    ecs:DescribeTasks; the first AccessDenied stops us trying for this run so a
    missing permission costs one call, not one per service. Returns the oldest
    running task's uptime (so a card shows real age even after partial
    replacement); None when nothing is running or the permission is absent."""
    if state["denied"]:
        return None
    try:
        arns: list[str] = []
        for page in ecs.get_paginator("list_tasks").paginate(
                cluster=cluster_arn, serviceName=service_name, desiredStatus="RUNNING"):
            arns.extend(page.get("taskArns", []))
        oldest = None
        for chunk in (arns[i:i + 100] for i in range(0, len(arns), 100)):
            if not chunk:
                continue
            desc = ecs.describe_tasks(cluster=cluster_arn, tasks=chunk)
            for task in desc.get("tasks", []):
                started = task.get("startedAt")
                if started and (oldest is None or started < oldest):
                    oldest = started
        return _mins_ago(oldest)
    except (ClientError, BotoCoreError) as e:        # AccessDenied etc.
        if "AccessDenied" in str(e) or "not authorized" in str(e):
            state["denied"] = True
        return None


def _task_private_ip(task: dict) -> str | None:
    """Private IPv4 of a task: from the ENI attachment (awsvpc) or, failing
    that, a container's network interface (EC2 bridge mode)."""
    for att in task.get("attachments", []):
        if att.get("type") == "ElasticNetworkInterface":
            for d in att.get("details", []):
                if d.get("name") == "privateIPv4Address" and d.get("value"):
                    return d["value"]
    for c in task.get("containers", []):
        for ni in c.get("networkInterfaces", []):
            if ni.get("privateIpv4Address"):
                return ni["privateIpv4Address"]
    return None


def _task_row(task: dict) -> dict:
    """One per-task row for a service drill-down."""
    arn = task.get("taskArn") or ""
    return {
        "taskId": arn.rsplit("/", 1)[-1] if arn else "",
        "lastStatus": task.get("lastStatus"),
        "healthStatus": task.get("healthStatus"),
        "uptimeMins": _mins_ago(task.get("startedAt")),
        "taskDefRev": _ecs_revision(task.get("taskDefinitionArn")),
        "cpu": task.get("cpu") or None,
        "memory": task.get("memory") or None,
        "az": task.get("availabilityZone"),
        "stoppedMins": _mins_ago(task.get("stoppedAt")),
        "stoppedReason": task.get("stoppedReason"),
        "privateIp": _task_private_ip(task),
        "launchType": task.get("launchType"),
        "capacityProvider": task.get("capacityProviderName"),
        "startedBy": task.get("startedBy"),
    }


def describe_ecs_tasks(connection, cluster: str, service: str) -> list[dict]:
    """Per-task rows for one service's drill-down: status, health, uptime, size,
    placement and -- for stopped tasks -- when and why they stopped. Reuses the
    assumed-role session. Running tasks first, then the most recently stopped
    (capped so a crash-looping service can't return an unbounded table). Raises
    CloudWatchError if ECS cannot be read."""
    session = session_for(connection)               # may raise CloudWatchError
    try:
        ecs = session.client("ecs", config=_CLIENT_CONFIG)
        run_arns: list[str] = []
        for page in ecs.get_paginator("list_tasks").paginate(
                cluster=cluster, serviceName=service, desiredStatus="RUNNING"):
            run_arns.extend(page.get("taskArns", []))
        stop_arns: list[str] = []
        for page in ecs.get_paginator("list_tasks").paginate(
                cluster=cluster, serviceName=service, desiredStatus="STOPPED"):
            stop_arns.extend(page.get("taskArns", []))
            if len(stop_arns) >= 30:
                break
        arns = run_arns + stop_arns[:30]
        rows: list[dict] = []
        for chunk in (arns[i:i + 100] for i in range(0, len(arns), 100)):
            if not chunk:
                continue
            desc = ecs.describe_tasks(cluster=cluster, tasks=chunk)
            for task in desc.get("tasks", []):
                rows.append(_task_row(task))
    except (ClientError, BotoCoreError) as e:
        raise CloudWatchError(_friendly(e)) from e
    # Running first; among stopped, most recently stopped first.
    rows.sort(key=lambda r: (r.get("lastStatus") != "RUNNING",
                             r.get("stoppedMins") if r.get("stoppedMins") is not None else 0))
    return rows


def describe_ecs_all_tasks(connection, force: bool = False) -> list[dict]:
    """Every task across every service in the account, one flat list for the
    single-page task table. Lists tasks per cluster (not per service) so it is
    one pass, and takes each task's service from its `group` (service:NAME).
    Running tasks first, then the most recently stopped (stopped capped per
    cluster). Reuses the assumed-role session; raises CloudWatchError if ECS
    cannot be read. force=True bypasses the 30s cache (the Refresh button)."""
    key = str(connection.id)
    now = time.monotonic()
    cached = _ecs_tasks_cache.get(key)
    if not force and cached and cached[0] > now:
        return cached[1]

    session = session_for(connection)               # may raise CloudWatchError
    rows: list[dict] = []
    try:
        ecs = session.client("ecs", config=_CLIENT_CONFIG)
        for cluster_page in ecs.get_paginator("list_clusters").paginate():
            for cluster_arn in cluster_page.get("clusterArns", []):
                run_arns: list[str] = []
                for page in ecs.get_paginator("list_tasks").paginate(
                        cluster=cluster_arn, desiredStatus="RUNNING"):
                    run_arns.extend(page.get("taskArns", []))
                stop_arns: list[str] = []
                for page in ecs.get_paginator("list_tasks").paginate(
                        cluster=cluster_arn, desiredStatus="STOPPED"):
                    stop_arns.extend(page.get("taskArns", []))
                    if len(stop_arns) >= 50:
                        break
                arns = run_arns + stop_arns[:50]
                for chunk in (arns[i:i + 100] for i in range(0, len(arns), 100)):
                    if not chunk:
                        continue
                    desc = ecs.describe_tasks(cluster=cluster_arn, tasks=chunk)
                    for task in desc.get("tasks", []):
                        row = _task_row(task)
                        grp = task.get("group") or ""
                        row["service"] = grp[len("service:"):] if grp.startswith("service:") else (grp or None)
                        rows.append(row)
    except (ClientError, BotoCoreError) as e:
        raise CloudWatchError(_friendly(e)) from e
    rows.sort(key=lambda r: ((r.get("service") or "").lower(), r.get("lastStatus") != "RUNNING",
                             r.get("stoppedMins") if r.get("stoppedMins") is not None else 0))
    _ecs_tasks_cache[key] = (now + _ECS_DETAIL_TTL, rows)
    return rows


def describe_ecs_services(connection, force: bool = False) -> list[dict]:
    """Per-service task health, running image, last deploy and task-def revision
    for the Services tab. Reuses the assumed-role session. Raises
    CloudWatchError if ECS cannot be read (so the UI can show why); image age
    needs ecr:DescribeImages and is simply omitted when that is not granted.
    force=True bypasses the 30s cache (the Refresh button)."""
    key = str(connection.id)
    now = time.monotonic()
    cached = _ecs_detail_cache.get(key)
    if not force and cached and cached[0] > now:
        return cached[1]

    session = session_for(connection)               # may raise CloudWatchError
    out: list[dict] = []
    taskdef_cache: dict = {}
    ecr_state = {"denied": False, "cache": {}, "clients": {}}
    uptime_state = {"denied": False}
    try:
        ecs = session.client("ecs", config=_CLIENT_CONFIG)
        for cluster_page in ecs.get_paginator("list_clusters").paginate():
            for cluster_arn in cluster_page.get("clusterArns", []):
                cluster = cluster_arn.rsplit("/", 1)[-1]
                for svc_page in ecs.get_paginator("list_services").paginate(cluster=cluster_arn):
                    arns = svc_page.get("serviceArns", [])
                    for chunk in (arns[i:i + 10] for i in range(0, len(arns), 10)):
                        if not chunk:
                            continue
                        described = ecs.describe_services(cluster=cluster_arn, services=chunk)
                        for svc in described.get("services", []):
                            deployments = svc.get("deployments", [])
                            primary = next((d for d in deployments if d.get("status") == "PRIMARY"),
                                           deployments[0] if deployments else {})
                            in_progress = (primary.get("rolloutState") == "IN_PROGRESS"
                                           or len(deployments) > 1)
                            task_def = svc.get("taskDefinition")
                            img = _describe_task_def_image(ecs, task_def, taskdef_cache)
                            out.append({
                                "name": svc.get("serviceName"),
                                "cluster": cluster,
                                "running": svc.get("runningCount", 0),
                                "desired": svc.get("desiredCount", 0),
                                "pending": svc.get("pendingCount", 0),
                                "deployState": "IN_PROGRESS" if in_progress else "PRIMARY",
                                "lastDeployMins": _mins_ago(primary.get("updatedAt") or svc.get("createdAt")),
                                "taskDefRev": _ecs_revision(task_def),
                                "image": img["image_name"],
                                "imageTag": img["image_tag"],
                                "imageAgeMins": _image_age_mins(session, img["image_uri"], ecr_state),
                                "uptimeMins": _service_uptime_mins(
                                    ecs, cluster_arn, svc.get("serviceName"), uptime_state),
                            })
    except (ClientError, BotoCoreError) as e:
        raise CloudWatchError(_friendly(e)) from e

    out.sort(key=lambda s: (s.get("cluster") or "", s.get("name") or ""))
    _ecs_detail_cache[key] = (now + _ECS_DETAIL_TTL, out)
    return out


def describe_cloudfront(connection, force: bool = False) -> list[dict]:
    """Every CloudFront distribution in the account, for the CloudFront tab.

    CloudFront is a global service: its API and metrics live only in us-east-1
    regardless of the account's configured region, so the client is pinned
    there rather than taking connection.region like every other call here.
    Reuses the assumed-role session; raises CloudWatchError if CloudFront
    cannot be read (so the UI can show the missing-permission hint). Needs
    cloudfront:ListDistributions. force=True bypasses the 60s cache."""
    key = str(connection.id)
    now = time.monotonic()
    cached = _cf_cache.get(key)
    if not force and cached and cached[0] > now:
        return cached[1]

    session = session_for(connection)               # may raise CloudWatchError
    out: list[dict] = []
    try:
        cf = session.client("cloudfront", region_name="us-east-1", config=_CLIENT_CONFIG)
        for page in cf.get_paginator("list_distributions").paginate():
            dist_list = page.get("DistributionList") or {}
            for d in dist_list.get("Items", []) or []:
                aliases = (d.get("Aliases") or {}).get("Items", []) or []
                origins = [o.get("DomainName") for o in
                           (d.get("Origins") or {}).get("Items", []) or [] if o.get("DomainName")]
                out.append({
                    "id": d.get("Id"),
                    "domainName": d.get("DomainName"),
                    "aliases": aliases,
                    "enabled": bool(d.get("Enabled")),
                    "status": d.get("Status"),            # Deployed / InProgress
                    "lastModifiedMins": _mins_ago(d.get("LastModifiedTime")),
                    "comment": d.get("Comment") or "",
                    "priceClass": d.get("PriceClass"),
                    "origins": origins,
                })
    except (ClientError, BotoCoreError) as e:
        raise CloudWatchError(_friendly(e)) from e

    out.sort(key=lambda x: ((x.get("aliases") or [x.get("domainName") or ""])[0]).lower())
    _cf_cache[key] = (now + _CF_TTL, out)
    return out


def describe_cloudfront_invalidations(connection, dist_id: str, force: bool = False) -> list[dict]:
    """Invalidations for one CloudFront distribution, newest first -- the
    drill-down under the CloudFront tab. us-east-1 like the rest of CloudFront.
    Needs cloudfront:ListInvalidations. force=True bypasses the 60s cache."""
    key = f"{connection.id}:{dist_id}"
    now = time.monotonic()
    cached = _cf_inv_cache.get(key)
    if not force and cached and cached[0] > now:
        return cached[1]

    session = session_for(connection)               # may raise CloudWatchError
    out: list[dict] = []
    try:
        cf = session.client("cloudfront", region_name="us-east-1", config=_CLIENT_CONFIG)
        for page in cf.get_paginator("list_invalidations").paginate(DistributionId=dist_id):
            inv_list = page.get("InvalidationList") or {}
            for inv in inv_list.get("Items", []) or []:
                ct = inv.get("CreateTime")
                out.append({
                    "id": inv.get("Id"),
                    "status": inv.get("Status"),      # Completed / InProgress
                    "created": ct.isoformat() if ct else None,
                    "createdMins": _mins_ago(ct),
                })
    except (ClientError, BotoCoreError) as e:
        raise CloudWatchError(_friendly(e)) from e

    out.sort(key=lambda x: x.get("createdMins") if x.get("createdMins") is not None else 1_000_000_000)
    _cf_inv_cache[key] = (now + _CF_TTL, out)
    return out
