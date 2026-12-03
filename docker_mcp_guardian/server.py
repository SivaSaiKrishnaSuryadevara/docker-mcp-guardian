"""Docker MCP Guardian: a read-only-by-default Docker MCP server over stdio.

Every tool returns a JSON-serializable dict with an ``ok`` flag instead of
raising, so a missing daemon, a socket timeout, or a bad container name
never tears down the stdio JSON-RPC transport. Nothing is ever printed to
stdout — stdout is the protocol channel; diagnostics go to stderr logging.
"""

from __future__ import annotations

import logging
import os
import re
import stat
import sys
import time
from typing import Annotated, Any

import docker
import regex
from docker.errors import APIError, DockerException, NotFound
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import ReadTimeout

logging.basicConfig(stream=sys.stderr, level=os.environ.get("GUARDIAN_LOG_LEVEL", "INFO"))
log = logging.getLogger("docker-mcp-guardian")

DEFAULT_DENY_PATTERN = r"^(prod|db|kube|vault)-.*"
DEFAULT_ANOMALY_PATTERN = (
    r"(?i)\b(error|exception|fatal|panic|traceback|critical|oomkilled|out of memory|segfault|refused|timed? ?out)\b"
)
CONTAINER_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
MAX_TAIL = 5000
MAX_RETURNED_LINES = 500
MAX_REGEX_LENGTH = 512
MAX_IMAGES = 500
MAX_EVENTS = 200
MAX_EVENT_WINDOW_MINUTES = 1440
COMPOSE_PROJECT_LABEL = "com.docker.compose.project"
COMPOSE_SERVICE_LABEL = "com.docker.compose.service"

mcp = FastMCP("docker-mcp-guardian")

# Tool annotations tell MCP clients which calls change state, so they can skip
# confirmation for reads and ask before a restart. Guardian only talks to the
# local Docker daemon, so no tool reaches an open world.
READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RESTART = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

ContainerRef = Annotated[
    str,
    Field(description="Container name or ID, as shown by list_containers. Letters, digits, '_', '.', '-'; max 128."),
]


# ---------------------------------------------------------------------------
# Configuration (read per call so tests and operators can change env safely)
# ---------------------------------------------------------------------------


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _socket_timeout() -> int:
    try:
        return max(1, int(os.environ.get("GUARDIAN_DOCKER_TIMEOUT", "5")))
    except ValueError:
        return 5


def _regex_timeout() -> float:
    """Total seconds one log scan may spend matching, across all lines."""
    try:
        return max(0.01, float(os.environ.get("GUARDIAN_REGEX_TIMEOUT", "1")))
    except ValueError:
        return 1.0


def _deny_regex() -> re.Pattern[str]:
    return re.compile(os.environ.get("GUARDIAN_RESTART_DENY_REGEX", DEFAULT_DENY_PATTERN))


def _allow_regex() -> re.Pattern[str] | None:
    pattern = os.environ.get("GUARDIAN_RESTART_ALLOW_REGEX", "").strip()
    return re.compile(pattern) if pattern else None


def _error(code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"ok": False, "error": {"code": code, "message": message, **extra}}


# ---------------------------------------------------------------------------
# Docker client handling
# ---------------------------------------------------------------------------

ROOTFUL_SOCKET = "/var/run/docker.sock"


class DaemonUnavailable(Exception):
    """Raised internally when the Docker daemon cannot be reached."""


class SocketResolutionError(Exception):
    """Raised when no acceptable Docker endpoint can be chosen."""


def _is_socket(path: str) -> bool:
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


def _rootless_socket_candidates() -> list[str]:
    """Rootless socket locations, most specific first.

    MCP clients often spawn servers without ``XDG_RUNTIME_DIR``, so the
    systemd default ``/run/user/<uid>`` is checked as well.
    """
    candidates = []
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if runtime_dir:
        candidates.append(os.path.join(runtime_dir, "docker.sock"))
    getuid = getattr(os, "getuid", None)  # absent on Windows
    if getuid is not None:
        fallback = f"/run/user/{getuid()}/docker.sock"
        if fallback not in candidates:
            candidates.append(fallback)
    return candidates


def resolve_docker_host() -> tuple[str, str]:
    """Return ``(docker_host, reason)`` for the endpoint Guardian should use.

    Order: an explicit ``DOCKER_HOST``; then a rootless socket; then the rootful
    system socket, but only when ``GUARDIAN_ALLOW_ROOTFUL`` is set. The system
    socket is never chosen while a rootless socket exists, and nothing falls
    back silently: if no acceptable endpoint exists, this raises.
    """
    explicit = os.environ.get("DOCKER_HOST", "").strip()
    if explicit:
        return explicit, "DOCKER_HOST is set"

    for path in _rootless_socket_candidates():
        if _is_socket(path):
            return f"unix://{path}", "rootless Docker socket found"

    if _is_socket(ROOTFUL_SOCKET):
        if _env_flag("GUARDIAN_ALLOW_ROOTFUL"):
            return f"unix://{ROOTFUL_SOCKET}", "rootful socket allowed by GUARDIAN_ALLOW_ROOTFUL"
        raise SocketResolutionError(
            f"Only the rootful socket {ROOTFUL_SOCKET} was found, and Guardian does not use it implicitly. "
            f"Set DOCKER_HOST=unix://{ROOTFUL_SOCKET} or GUARDIAN_ALLOW_ROOTFUL=true to use it, "
            "or start rootless Docker and set DOCKER_HOST=unix://$XDG_RUNTIME_DIR/docker.sock."
        )

    raise SocketResolutionError(
        "No Docker socket found. Set DOCKER_HOST, for example unix://$XDG_RUNTIME_DIR/docker.sock for rootless Docker."
    )


_last_resolution: tuple[str, str] | None = None


def _log_resolution(docker_host: str, reason: str) -> None:
    """Log the chosen endpoint once, and again whenever it changes."""
    global _last_resolution
    if _last_resolution == (docker_host, reason):
        return
    _last_resolution = (docker_host, reason)
    if reason.startswith("rootful"):
        log.warning("Using the rootful Docker socket %s (%s); API access is root-equivalent.", docker_host, reason)
    else:
        log.info("Using Docker endpoint %s (%s).", docker_host, reason)


def get_client() -> docker.DockerClient:
    """Connect to the resolved Docker endpoint with a bounded timeout.

    ``ping()`` forces a round trip so a dead or missing socket surfaces here,
    not halfway through a tool call. The resolved host is passed through
    docker-py's normal environment handling, so TLS variables still apply.
    """
    docker_host, reason = resolve_docker_host()
    _log_resolution(docker_host, reason)
    environment = dict(os.environ, DOCKER_HOST=docker_host)
    try:
        client = docker.from_env(timeout=_socket_timeout(), environment=environment)
        client.ping()
        return client
    except (DockerException, RequestsConnectionError, ReadTimeout, OSError) as exc:
        raise DaemonUnavailable(str(exc)) from exc


def _validate_ref(ref: str) -> dict[str, Any] | None:
    if not isinstance(ref, str) or not CONTAINER_REF_RE.match(ref):
        return _error(
            "invalid_container_ref", "Container reference must be a name or ID: [A-Za-z0-9_.-], max 128 chars."
        )
    return None


def _run(action):
    """Run ``action(client)``, translating every daemon failure into a structured error."""
    try:
        client = get_client()
    except SocketResolutionError as exc:
        log.warning("Docker socket not resolved: %s", exc)
        return _error("docker_socket_unresolved", str(exc))
    except DaemonUnavailable as exc:
        log.warning("Docker daemon unavailable: %s", exc)
        return _error("daemon_unavailable", "Docker daemon is unreachable or timed out.", detail=str(exc))
    try:
        return action(client)
    except NotFound as exc:
        return _error("not_found", "No such container.", detail=str(exc))
    except (ReadTimeout, RequestsConnectionError) as exc:
        return _error("daemon_unavailable", "Docker daemon timed out mid-request.", detail=str(exc))
    except APIError as exc:
        return _error("docker_api_error", "Docker API rejected the request.", detail=str(exc))
    except DockerException as exc:
        return _error("docker_error", "Docker client error.", detail=str(exc))


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested directly)
# ---------------------------------------------------------------------------


def restart_policy_decision(name: str) -> tuple[bool, str]:
    """Return (allowed, reason) for restarting a container with this resolved name."""
    if not _env_flag("GUARDIAN_ALLOW_WRITE"):
        return False, "Server is in read-only mode (set GUARDIAN_ALLOW_WRITE=true to enable restarts)."
    if _deny_regex().search(name):
        return False, f"Container '{name}' matches the protected denylist pattern."
    allow = _allow_regex()
    if allow is not None and not allow.search(name):
        return False, f"Container '{name}' is not on the restart allowlist."
    return True, "allowed"


def scan_log_anomalies(text: str, pattern: str | None = None) -> dict[str, Any]:
    """Scan log lines for anomalies within a total time budget.

    The pattern may come from the agent and the text from any container, so a
    backtracking-heavy pair could otherwise stall the event loop that serves
    every tool. Matching uses the ``regex`` module's timeout and raises
    ``TimeoutError`` once ``GUARDIAN_REGEX_TIMEOUT`` is spent.
    """
    compiled = regex.compile(pattern or os.environ.get("GUARDIAN_ANOMALY_REGEX", DEFAULT_ANOMALY_PATTERN))
    deadline = time.monotonic() + _regex_timeout()
    lines = text.splitlines()
    hits = []
    for i, line in enumerate(lines, start=1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("anomaly scan exceeded its time budget")
        if m := compiled.search(line, timeout=remaining):
            hits.append({"line_number": i, "match": m.group(0), "line": line[:1000]})
    counts: dict[str, int] = {}
    for hit in hits:
        key = hit["match"].lower()
        counts[key] = counts.get(key, 0) + 1
    return {
        "total_lines": len(lines),
        "anomaly_count": len(hits),
        "anomaly_ratio": round(len(hits) / len(lines), 4) if lines else 0.0,
        "counts_by_keyword": counts,
        "anomalies": hits[:MAX_RETURNED_LINES],
        "truncated": len(hits) > MAX_RETURNED_LINES,
    }


MAX_HEALTH_LOG_ENTRIES = 5
MAX_HEALTH_OUTPUT_CHARS = 500


def summarize_stats(raw: dict[str, Any]) -> dict[str, Any]:
    """Reduce a one-shot ``docker stats`` sample to the numbers ``docker stats`` prints.

    CPU percent uses the delta between the sample and its pre-sample, scaled by the
    number of online CPUs; it is ``None`` when the daemon has no previous sample (a
    stopped container). Memory excludes the inactive file cache, as the CLI does.
    """
    cpu, pre = raw.get("cpu_stats") or {}, raw.get("precpu_stats") or {}
    cpu_delta = (cpu.get("cpu_usage") or {}).get("total_usage", 0) - (pre.get("cpu_usage") or {}).get("total_usage", 0)
    system_delta = (cpu.get("system_cpu_usage") or 0) - (pre.get("system_cpu_usage") or 0)
    online = cpu.get("online_cpus") or len((cpu.get("cpu_usage") or {}).get("percpu_usage") or []) or 1
    cpu_percent = round(cpu_delta / system_delta * online * 100, 2) if system_delta > 0 and cpu_delta >= 0 else None

    mem = raw.get("memory_stats") or {}
    mem_stats = mem.get("stats") or {}
    cache = mem_stats.get("inactive_file", mem_stats.get("total_inactive_file", 0))
    usage = max(0, (mem.get("usage") or 0) - cache) if mem.get("usage") is not None else None
    limit = mem.get("limit") or None
    mem_percent = round(usage / limit * 100, 2) if usage is not None and limit else None

    rx = sum((n or {}).get("rx_bytes", 0) for n in (raw.get("networks") or {}).values())
    tx = sum((n or {}).get("tx_bytes", 0) for n in (raw.get("networks") or {}).values())
    blk = (raw.get("blkio_stats") or {}).get("io_service_bytes_recursive") or []
    blk_read = sum(e.get("value", 0) for e in blk if str(e.get("op", "")).lower() == "read")
    blk_write = sum(e.get("value", 0) for e in blk if str(e.get("op", "")).lower() == "write")

    return {
        "cpu_percent": cpu_percent,
        "online_cpus": online,
        "memory_usage_bytes": usage,
        "memory_limit_bytes": limit,
        "memory_percent": mem_percent,
        "network_rx_bytes": rx,
        "network_tx_bytes": tx,
        "block_read_bytes": blk_read,
        "block_write_bytes": blk_write,
        "pids": (raw.get("pids_stats") or {}).get("current"),
    }


def summarize_health(state: dict[str, Any]) -> dict[str, Any]:
    """The health-check status and its most recent probe results, newest first."""
    health = state.get("Health")
    if not health:
        return {"configured": False, "status": None, "failing_streak": None, "recent_checks": []}
    log_entries = (health.get("Log") or [])[-MAX_HEALTH_LOG_ENTRIES:]
    return {
        "configured": True,
        "status": health.get("Status"),
        "failing_streak": health.get("FailingStreak"),
        "recent_checks": [
            {
                "start": e.get("Start"),
                "end": e.get("End"),
                "exit_code": e.get("ExitCode"),
                "output": (e.get("Output") or "")[:MAX_HEALTH_OUTPUT_CHARS],
            }
            for e in reversed(log_entries)
        ],
    }


def summarize_event(event: dict[str, Any]) -> dict[str, Any]:
    """Keep the fields an agent needs from a Docker container event.

    Exec events carry the full command line in their action (``exec_start: sh -c ...``),
    which can contain credentials, so only the action name is kept for those. Actor
    attributes are reduced to name, image, exit code and signal; labels are dropped.
    """
    action = str(event.get("Action") or event.get("status") or "")
    if action.startswith("exec_"):
        action = action.split(":", 1)[0]
    attrs = (event.get("Actor") or {}).get("Attributes") or {}
    ts = event.get("timeNano")
    return {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts / 1e9 if ts else event.get("time", 0))),
        "action": action,
        "container": attrs.get("name"),
        "image": attrs.get("image"),
        "exit_code": attrs.get("exitCode"),
        "signal": attrs.get("signal"),
    }


def group_compose_projects(containers: list[Any]) -> list[dict[str, Any]]:
    """Group containers by Compose project and service, with per-project status counts."""
    projects: dict[str, dict[str, Any]] = {}
    for obj in containers:
        labels = ((obj.attrs or {}).get("Config") or {}).get("Labels") or {}
        project = labels.get(COMPOSE_PROJECT_LABEL)
        if not project:
            continue
        entry = projects.setdefault(project, {"project": project, "services": {}, "status_counts": {}})
        state = (obj.attrs or {}).get("State") or {}
        entry["services"].setdefault(labels.get(COMPOSE_SERVICE_LABEL) or "(none)", []).append(
            {"name": obj.name, "status": obj.status, "health": (state.get("Health") or {}).get("Status")}
        )
        entry["status_counts"][obj.status] = entry["status_counts"].get(obj.status, 0) + 1
    return sorted(projects.values(), key=lambda p: p["project"])


def _summarize(container) -> dict[str, Any]:
    attrs = container.attrs or {}
    state = attrs.get("State", {})
    return {
        "id": container.short_id,
        "name": container.name,
        # The reference the container was created from, as `docker ps` shows it.
        # Reading `container.image` instead costs an image-inspect request per access.
        "image": attrs.get("Config", {}).get("Image"),
        "status": container.status,
        "health": (state.get("Health") or {}).get("Status"),
        "restart_count": attrs.get("RestartCount"),
        "started_at": state.get("StartedAt"),
    }


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------


@mcp.tool(title="List containers", annotations=READ_ONLY)
def list_containers(
    all: Annotated[bool, Field(description="Include stopped containers. Default: running only.")] = False,
) -> dict[str, Any]:
    """List containers (running only unless all=true). Read-only."""
    return _run(lambda c: {"ok": True, "containers": [_summarize(x) for x in c.containers.list(all=all)]})


@mcp.tool(title="Inspect container", annotations=READ_ONLY)
def inspect_container(container: ContainerRef) -> dict[str, Any]:
    """Inspect a container's state, config, and networking. Read-only; env values are redacted."""
    if bad := _validate_ref(container):
        return bad

    def action(c):
        obj = c.containers.get(container)
        attrs = obj.attrs or {}
        config = attrs.get("Config", {})
        env_keys = [e.split("=", 1)[0] for e in (config.get("Env") or [])]
        return {
            "ok": True,
            "container": {
                **_summarize(obj),
                "created": attrs.get("Created"),
                "exit_code": attrs.get("State", {}).get("ExitCode"),
                "oom_killed": attrs.get("State", {}).get("OOMKilled"),
                "env_keys": env_keys,  # values deliberately withheld — they routinely carry secrets
                "labels": config.get("Labels") or {},
                "ports": attrs.get("NetworkSettings", {}).get("Ports") or {},
                "mounts": [
                    {"source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")}
                    for m in attrs.get("Mounts") or []
                ],
                "restart_policy": attrs.get("HostConfig", {}).get("RestartPolicy"),
            },
        }

    return _run(action)


@mcp.tool(title="Get container logs", annotations=READ_ONLY)
def get_container_logs(
    container: ContainerRef,
    tail: Annotated[int, Field(description="Number of most recent log lines to read, 1-5000.")] = 200,
    anomaly_regex: Annotated[
        str | None,
        Field(
            description="Regex for lines to flag, max 512 chars. Default flags error, exception, fatal, OOM, timeouts."
        ),
    ] = None,
) -> dict[str, Any]:
    """Fetch the last `tail` log lines and scan them for error anomalies. Read-only."""
    if bad := _validate_ref(container):
        return bad
    if not isinstance(tail, int) or not 1 <= tail <= MAX_TAIL:
        return _error("invalid_tail", f"tail must be between 1 and {MAX_TAIL}.")
    if anomaly_regex is not None:
        if len(anomaly_regex) > MAX_REGEX_LENGTH:
            return _error("invalid_regex", f"anomaly_regex must be at most {MAX_REGEX_LENGTH} characters.")
        try:
            regex.compile(anomaly_regex)
        except regex.error as exc:
            return _error("invalid_regex", f"anomaly_regex does not compile: {exc}")

    def action(c):
        obj = c.containers.get(container)
        raw = obj.logs(tail=tail, stdout=True, stderr=True, timestamps=False)
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
        lines = text.splitlines()
        try:
            scan = scan_log_anomalies(text, anomaly_regex)
        except TimeoutError:
            log.warning("Log scan of %s exceeded GUARDIAN_REGEX_TIMEOUT", obj.name)
            return _error(
                "regex_timeout",
                "Log scan exceeded its time budget; use a simpler anomaly_regex or raise GUARDIAN_REGEX_TIMEOUT.",
                container=obj.name,
            )
        return {
            "ok": True,
            "container": obj.name,
            "tail": tail,
            "lines": lines[-MAX_RETURNED_LINES:],
            "scan": scan,
        }

    return _run(action)


@mcp.tool(title="Container resource stats", annotations=READ_ONLY)
def get_container_stats(container: ContainerRef) -> dict[str, Any]:
    """One sample of CPU, memory, network, block I/O and PIDs, like `docker stats --no-stream`. Read-only."""
    if bad := _validate_ref(container):
        return bad

    def action(c):
        obj = c.containers.get(container)
        return {
            "ok": True,
            "container": obj.name,
            "status": obj.status,
            "stats": summarize_stats(obj.stats(stream=False)),
        }

    return _run(action)


@mcp.tool(title="Container health checks", annotations=READ_ONLY)
def get_container_health(container: ContainerRef) -> dict[str, Any]:
    """A container's health-check status, failing streak and last 5 probe results (output truncated). Read-only."""
    if bad := _validate_ref(container):
        return bad

    def action(c):
        obj = c.containers.get(container)
        state = (obj.attrs or {}).get("State", {})
        return {"ok": True, "container": obj.name, "status": obj.status, "health": summarize_health(state)}

    return _run(action)


@mcp.tool(title="List images", annotations=READ_ONLY)
def list_images() -> dict[str, Any]:
    """List local images with tags, size and creation time (up to 500). Read-only."""

    def action(c):
        images = c.images.list()
        rows = [
            {
                "id": img.short_id,
                "tags": img.tags,
                "size_bytes": (img.attrs or {}).get("Size"),
                "created": (img.attrs or {}).get("Created"),
            }
            for img in images[:MAX_IMAGES]
        ]
        return {"ok": True, "images": rows, "total": len(images), "truncated": len(images) > MAX_IMAGES}

    return _run(action)


@mcp.tool(title="List Compose projects", annotations=READ_ONLY)
def list_compose_projects() -> dict[str, Any]:
    """Containers grouped by Docker Compose project and service, with status counts. Read-only."""
    return _run(
        lambda c: {
            "ok": True,
            "projects": group_compose_projects(c.containers.list(all=True, filters={"label": COMPOSE_PROJECT_LABEL})),
        }
    )


@mcp.tool(title="Recent container events", annotations=READ_ONLY)
def get_container_events(
    since_minutes: Annotated[int, Field(description="How far back to look, in minutes; clamped to 1-1440.")] = 15,
    container: Annotated[
        str | None, Field(description="Only events for this container name or ID. Default: all containers.")
    ] = None,
) -> dict[str, Any]:
    """Recent container events (start, die, oom, health_status, restart...), newest first, max 200. Read-only.

    since_minutes is clamped to 1-1440. Exec events report the action only, never the command.
    """
    if container is not None and (bad := _validate_ref(container)):
        return bad
    try:
        minutes = min(max(int(since_minutes), 1), MAX_EVENT_WINDOW_MINUTES)
    except (TypeError, ValueError):
        return _error("invalid_argument", "since_minutes must be an integer.")

    def action(c):
        now = int(time.time())
        filters: dict[str, Any] = {"type": "container"}
        if container is not None:
            filters["container"] = container
        events = [
            summarize_event(e) for e in c.events(since=now - minutes * 60, until=now, filters=filters, decode=True)
        ]
        events.reverse()
        return {
            "ok": True,
            "since_minutes": minutes,
            "events": events[:MAX_EVENTS],
            "truncated": len(events) > MAX_EVENTS,
        }

    return _run(action)


@mcp.tool(title="Restart container (guarded)", annotations=RESTART)
def safe_restart_container(
    container: ContainerRef,
    timeout: Annotated[int, Field(description="Seconds to wait for a clean stop before killing, 0-120.")] = 10,
) -> dict[str, Any]:
    """Restart a container only if write mode is enabled and its name passes the deny/allow guard."""
    if bad := _validate_ref(container):
        return bad
    if not isinstance(timeout, int) or not 0 <= timeout <= 120:
        return _error("invalid_timeout", "timeout must be between 0 and 120 seconds.")
    if not _env_flag("GUARDIAN_ALLOW_WRITE"):
        # Fail closed before touching the daemon at all.
        _, reason = restart_policy_decision(container)
        return _error("forbidden", reason)

    def action(c):
        obj = c.containers.get(container)
        # Decide on the daemon-resolved name, never the caller's input — otherwise
        # passing a container ID would bypass the name-based denylist.
        resolved = obj.name.lstrip("/")
        allowed, reason = restart_policy_decision(resolved)
        if not allowed:
            log.warning("Blocked restart of %s: %s", resolved, reason)
            return _error("forbidden", reason, container=resolved)
        obj.restart(timeout=timeout)
        obj.reload()
        log.info("Restarted container %s", resolved)
        return {"ok": True, "container": resolved, "status": obj.status}

    return _run(action)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
