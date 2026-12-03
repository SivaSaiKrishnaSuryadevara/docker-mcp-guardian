from __future__ import annotations

import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, PropertyMock

import pytest
from docker.errors import DockerException, NotFound
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import ReadTimeout

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from docker_mcp_guardian import server  # noqa: E402


def make_container(name="web-api", status="running", logs=b"", attrs=None):
    c = MagicMock()
    c.name = name
    c.short_id = "abc123def456"
    c.status = status
    c.image.tags = ["web-api:1.4.2"]
    c.attrs = attrs or {
        "Created": "2026-10-01T00:00:00Z",
        "RestartCount": 2,
        "State": {
            "StartedAt": "2026-10-01T00:00:01Z",
            "ExitCode": 0,
            "OOMKilled": False,
            "Health": {"Status": "healthy"},
        },
        "Config": {
            "Image": "web-api:1.4.2",
            "Env": ["DATABASE_URL=postgres://u:secret@db/app", "PORT=8080"],
            "Labels": {"team": "core"},
        },
        "NetworkSettings": {"Ports": {"8080/tcp": [{"HostPort": "8080"}]}},
        "Mounts": [{"Source": "/data", "Destination": "/var/data", "RW": False}],
        "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}},
    }
    c.logs.return_value = logs
    return c


TEST_DOCKER_HOST = "unix:///tmp/guardian-test-docker.sock"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in (
        "GUARDIAN_ALLOW_WRITE",
        "GUARDIAN_RESTART_DENY_REGEX",
        "GUARDIAN_RESTART_ALLOW_REGEX",
        "GUARDIAN_ANOMALY_REGEX",
        "GUARDIAN_REGEX_TIMEOUT",
        "GUARDIAN_ALLOW_ROOTFUL",
        "XDG_RUNTIME_DIR",
    ):
        monkeypatch.delenv(var, raising=False)
    # Tool tests mock docker.from_env; give them an explicit endpoint so socket
    # resolution never depends on the machine running the tests.
    monkeypatch.setenv("DOCKER_HOST", TEST_DOCKER_HOST)
    monkeypatch.setattr(server, "_last_resolution", None)


@pytest.fixture
def client(monkeypatch):
    fake = MagicMock()
    monkeypatch.setattr(server.docker, "from_env", MagicMock(return_value=fake))
    return fake


# ---------------------------------------------------------------- a) read-only inspection


class TestReadOnlyInspection:
    def test_inspect_returns_summary_without_mutating(self, client):
        container = make_container()
        client.containers.get.return_value = container

        result = server.inspect_container("web-api")

        assert result["ok"] is True
        info = result["container"]
        assert info["name"] == "web-api"
        assert info["status"] == "running"
        assert info["health"] == "healthy"
        assert info["mounts"] == [{"source": "/data", "destination": "/var/data", "rw": False}]
        container.restart.assert_not_called()
        container.stop.assert_not_called()
        container.remove.assert_not_called()
        container.kill.assert_not_called()

    def test_inspect_redacts_env_values(self, client):
        client.containers.get.return_value = make_container()
        info = server.inspect_container("web-api")["container"]
        assert info["env_keys"] == ["DATABASE_URL", "PORT"]
        assert "secret" not in repr(info)

    def test_list_does_not_inspect_images(self, client):
        container = make_container()
        type(container).image = PropertyMock(side_effect=AssertionError("image lookup per container"))
        client.containers.list.return_value = [container]

        result = server.list_containers()

        assert result["containers"][0]["image"] == "web-api:1.4.2"

    def test_list_containers(self, client):
        client.containers.list.return_value = [make_container("a"), make_container("b", status="exited")]
        result = server.list_containers(all=True)
        assert result["ok"] is True
        assert [c["name"] for c in result["containers"]] == ["a", "b"]
        client.containers.list.assert_called_once_with(all=True)

    def test_inspect_not_found(self, client):
        client.containers.get.side_effect = NotFound("No such container: ghost")
        result = server.inspect_container("ghost")
        assert result["ok"] is False
        assert result["error"]["code"] == "not_found"

    @pytest.mark.parametrize("ref", ["", "../etc", "web api", "a" * 200, "web;rm -rf /", None])
    def test_inspect_rejects_malformed_refs_before_touching_docker(self, client, ref):
        result = server.inspect_container(ref)
        assert result["error"]["code"] == "invalid_container_ref"
        client.containers.get.assert_not_called()


# ---------------------------------------------------------------- b) restart guard


class TestRestartGuard:
    def test_read_only_by_default_blocks_any_restart(self, client):
        result = server.safe_restart_container("web-api")
        assert result["ok"] is False
        assert result["error"]["code"] == "forbidden"
        assert "read-only" in result["error"]["message"]
        server.docker.from_env.assert_not_called()

    @pytest.mark.parametrize("name", ["prod-api", "db-primary", "kube-proxy", "vault-0"])
    def test_denylist_blocks_protected_containers(self, client, monkeypatch, name):
        monkeypatch.setenv("GUARDIAN_ALLOW_WRITE", "true")
        container = make_container(name)
        client.containers.get.return_value = container

        result = server.safe_restart_container(name)

        assert result["error"]["code"] == "forbidden"
        assert "denylist" in result["error"]["message"]
        container.restart.assert_not_called()

    def test_denylist_applies_to_resolved_name_not_caller_input(self, client, monkeypatch):
        # Passing an ID must not bypass a name-based denylist.
        monkeypatch.setenv("GUARDIAN_ALLOW_WRITE", "true")
        container = make_container("prod-payments")
        client.containers.get.return_value = container

        result = server.safe_restart_container("abc123def456")

        assert result["error"]["code"] == "forbidden"
        assert result["error"]["container"] == "prod-payments"
        container.restart.assert_not_called()

    def test_allowed_container_restarts(self, client, monkeypatch):
        monkeypatch.setenv("GUARDIAN_ALLOW_WRITE", "true")
        container = make_container("staging-worker")
        client.containers.get.return_value = container

        result = server.safe_restart_container("staging-worker", timeout=5)

        assert result == {"ok": True, "container": "staging-worker", "status": "running"}
        container.restart.assert_called_once_with(timeout=5)

    def test_allowlist_restricts_further(self, client, monkeypatch):
        monkeypatch.setenv("GUARDIAN_ALLOW_WRITE", "true")
        monkeypatch.setenv("GUARDIAN_RESTART_ALLOW_REGEX", r"^staging-")
        container = make_container("dev-sandbox")
        client.containers.get.return_value = container

        result = server.safe_restart_container("dev-sandbox")

        assert result["error"]["code"] == "forbidden"
        assert "allowlist" in result["error"]["message"]
        container.restart.assert_not_called()

    def test_denylist_wins_over_allowlist(self, monkeypatch):
        monkeypatch.setenv("GUARDIAN_ALLOW_WRITE", "true")
        monkeypatch.setenv("GUARDIAN_RESTART_ALLOW_REGEX", r".*")
        allowed, reason = server.restart_policy_decision("vault-1")
        assert allowed is False
        assert "denylist" in reason

    def test_invalid_timeout_rejected(self, client, monkeypatch):
        monkeypatch.setenv("GUARDIAN_ALLOW_WRITE", "true")
        assert server.safe_restart_container("web-api", timeout=999)["error"]["code"] == "invalid_timeout"


# ---------------------------------------------------------------- c) daemon down / timeouts


class TestDaemonFailures:
    @pytest.mark.parametrize(
        "exc",
        [
            DockerException("Error while fetching server API version: Connection refused"),
            RequestsConnectionError("connection refused"),
            ReadTimeout("socket read timed out"),
            FileNotFoundError("/var/run/docker.sock"),
        ],
    )
    @pytest.mark.parametrize(
        "call",
        [
            lambda: server.list_containers(),
            lambda: server.inspect_container("web-api"),
            lambda: server.get_container_logs("web-api"),
        ],
    )
    def test_daemon_unreachable_returns_structured_error(self, monkeypatch, exc, call):
        monkeypatch.setattr(server.docker, "from_env", MagicMock(side_effect=exc))
        result = call()
        assert result["ok"] is False
        assert result["error"]["code"] == "daemon_unavailable"

    def test_ping_timeout_is_handled(self, client):
        client.ping.side_effect = ReadTimeout("ping timed out")
        result = server.list_containers()
        assert result["error"]["code"] == "daemon_unavailable"

    def test_timeout_mid_request_is_handled(self, client):
        client.containers.list.side_effect = ReadTimeout("read timed out")
        result = server.list_containers()
        assert result["error"]["code"] == "daemon_unavailable"

    def test_client_uses_configured_timeout(self, client, monkeypatch):
        monkeypatch.setenv("GUARDIAN_DOCKER_TIMEOUT", "3")
        client.containers.list.return_value = []
        server.list_containers()
        server.docker.from_env.assert_called_once()
        assert server.docker.from_env.call_args.kwargs["timeout"] == 3

    def test_restart_with_daemon_down(self, monkeypatch):
        monkeypatch.setenv("GUARDIAN_ALLOW_WRITE", "true")
        monkeypatch.setattr(server.docker, "from_env", MagicMock(side_effect=DockerException("daemon down")))
        assert server.safe_restart_container("web-api")["error"]["code"] == "daemon_unavailable"


# ---------------------------------------------------------------- socket resolution

ROOTFUL = "/var/run/docker.sock"


@pytest.fixture
def sockets(monkeypatch):
    """Declare which paths exist as sockets; everything else is absent."""
    existing: set[str] = set()
    monkeypatch.setattr(server, "_is_socket", lambda path: path in existing)
    monkeypatch.setattr(server.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    return existing


class TestSocketResolution:
    def test_explicit_docker_host_wins_over_rootless(self, sockets, monkeypatch):
        sockets.add("/run/user/1000/docker.sock")
        monkeypatch.setenv("DOCKER_HOST", "tcp://10.0.0.5:2376")
        assert server.resolve_docker_host() == ("tcp://10.0.0.5:2376", "DOCKER_HOST is set")

    def test_blank_docker_host_is_treated_as_unset(self, sockets, monkeypatch):
        sockets.add("/run/user/1000/docker.sock")
        monkeypatch.setenv("DOCKER_HOST", "   ")
        assert server.resolve_docker_host()[0] == "unix:///run/user/1000/docker.sock"

    def test_rootless_socket_from_xdg_runtime_dir(self, sockets, monkeypatch):
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/2000")
        sockets.add("/run/user/2000/docker.sock")
        assert server.resolve_docker_host() == ("unix:///run/user/2000/docker.sock", "rootless Docker socket found")

    def test_rootless_socket_found_without_xdg_runtime_dir(self, sockets):
        # MCP clients often spawn servers without XDG_RUNTIME_DIR.
        sockets.add("/run/user/1000/docker.sock")
        assert server.resolve_docker_host()[0] == "unix:///run/user/1000/docker.sock"

    def test_xdg_path_that_is_not_a_socket_falls_through(self, sockets, monkeypatch):
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/tmp/not-a-runtime-dir")
        sockets.add("/run/user/1000/docker.sock")
        assert server.resolve_docker_host()[0] == "unix:///run/user/1000/docker.sock"

    def test_rootless_preferred_even_when_rootful_is_allowed(self, sockets, monkeypatch):
        monkeypatch.setenv("GUARDIAN_ALLOW_ROOTFUL", "true")
        sockets.update({ROOTFUL, "/run/user/1000/docker.sock"})
        assert server.resolve_docker_host()[0] == "unix:///run/user/1000/docker.sock"

    def test_rootful_socket_refused_without_opt_in(self, sockets):
        sockets.add(ROOTFUL)
        with pytest.raises(server.SocketResolutionError, match="GUARDIAN_ALLOW_ROOTFUL=true"):
            server.resolve_docker_host()

    def test_rootful_socket_used_with_opt_in_and_warns(self, sockets, monkeypatch, caplog):
        monkeypatch.setenv("GUARDIAN_ALLOW_ROOTFUL", "true")
        sockets.add(ROOTFUL)
        fake = MagicMock()
        monkeypatch.setattr(server.docker, "from_env", MagicMock(return_value=fake))
        fake.containers.list.return_value = []
        with caplog.at_level("WARNING", logger="docker-mcp-guardian"):
            assert server.list_containers()["ok"] is True
        assert "root-equivalent" in caplog.text
        assert server.docker.from_env.call_args.kwargs["environment"]["DOCKER_HOST"] == f"unix://{ROOTFUL}"

    def test_no_socket_fails_closed(self, sockets):
        with pytest.raises(server.SocketResolutionError, match="No Docker socket found"):
            server.resolve_docker_host()

    def test_tools_return_structured_error_and_never_connect(self, sockets, monkeypatch):
        sockets.add(ROOTFUL)  # present but not opted in
        monkeypatch.setattr(server.docker, "from_env", MagicMock())
        result = server.list_containers()
        assert result["ok"] is False
        assert result["error"]["code"] == "docker_socket_unresolved"
        server.docker.from_env.assert_not_called()

    def test_client_receives_resolved_host_and_keeps_tls_settings(self, sockets, monkeypatch):
        sockets.add("/run/user/1000/docker.sock")
        monkeypatch.setenv("DOCKER_TLS_VERIFY", "1")
        fake = MagicMock()
        monkeypatch.setattr(server.docker, "from_env", MagicMock(return_value=fake))
        fake.containers.list.return_value = []
        server.list_containers()
        env = server.docker.from_env.call_args.kwargs["environment"]
        assert env["DOCKER_HOST"] == "unix:///run/user/1000/docker.sock"
        assert env["DOCKER_TLS_VERIFY"] == "1"

    def test_resolution_is_logged_once_per_change(self, sockets, monkeypatch, caplog):
        sockets.add("/run/user/1000/docker.sock")
        fake = MagicMock()
        monkeypatch.setattr(server.docker, "from_env", MagicMock(return_value=fake))
        fake.containers.list.return_value = []
        with caplog.at_level("INFO", logger="docker-mcp-guardian"):
            server.list_containers()
            server.list_containers()
        assert caplog.text.count("Using Docker endpoint unix:///run/user/1000/docker.sock") == 1

    @pytest.mark.skipif(not hasattr(__import__("socket"), "AF_UNIX"), reason="needs Unix domain sockets")
    def test_real_socket_detection(self):
        import shutil
        import socket
        import tempfile

        # Short directory: Unix socket paths are limited to ~104 bytes on macOS.
        workdir = Path(tempfile.mkdtemp(dir="/tmp"))
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(workdir / "d.sock"))
            assert server._is_socket(str(workdir / "d.sock")) is True
            (workdir / "file").write_text("x")
            assert server._is_socket(str(workdir / "file")) is False
            assert server._is_socket(str(workdir / "missing")) is False
        finally:
            sock.close()
            shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------- d) log anomaly scanner

LOG_SAMPLE = b"""2026-10-04 INFO server started on :8080
2026-10-04 INFO GET /health 200
2026-10-04 ERROR failed to connect to postgres
2026-10-04 WARN retrying
Traceback (most recent call last):
2026-10-04 FATAL out of memory
2026-10-04 INFO request completed
"""


class TestLogAnomalyScanner:
    def test_scanner_finds_anomalies_with_line_numbers(self):
        scan = server.scan_log_anomalies(LOG_SAMPLE.decode())
        assert scan["total_lines"] == 7
        assert scan["anomaly_count"] == 3
        assert [a["line_number"] for a in scan["anomalies"]] == [3, 5, 6]
        assert scan["counts_by_keyword"] == {"error": 1, "traceback": 1, "fatal": 1}
        assert scan["anomaly_ratio"] == round(3 / 7, 4)

    def test_scanner_clean_logs(self):
        scan = server.scan_log_anomalies("INFO ok\nINFO still ok\n")
        assert scan["anomaly_count"] == 0
        assert scan["anomalies"] == []

    def test_scanner_does_not_match_inside_words(self):
        assert server.scan_log_anomalies("INFO errorless shutdown")["anomaly_count"] == 0

    def test_get_logs_returns_lines_and_scan(self, client):
        container = make_container(logs=LOG_SAMPLE)
        client.containers.get.return_value = container

        result = server.get_container_logs("web-api", tail=50)

        assert result["ok"] is True
        assert len(result["lines"]) == 7
        assert result["scan"]["anomaly_count"] == 3
        container.logs.assert_called_once_with(tail=50, stdout=True, stderr=True, timestamps=False)

    def test_custom_anomaly_regex(self, client):
        client.containers.get.return_value = make_container(logs=LOG_SAMPLE)
        result = server.get_container_logs("web-api", anomaly_regex=r"WARN")
        assert result["scan"]["anomaly_count"] == 1
        assert result["scan"]["anomalies"][0]["line_number"] == 4

    def test_invalid_anomaly_regex_rejected(self, client):
        result = server.get_container_logs("web-api", anomaly_regex="(unclosed")
        assert result["error"]["code"] == "invalid_regex"
        client.containers.get.assert_not_called()

    @pytest.mark.parametrize("tail", [0, -1, 5001])
    def test_tail_bounds(self, client, tail):
        assert server.get_container_logs("web-api", tail=tail)["error"]["code"] == "invalid_tail"

    def test_non_utf8_logs_do_not_crash(self, client):
        client.containers.get.return_value = make_container(logs=b"\xff\xfe ERROR bad bytes\n")
        result = server.get_container_logs("web-api")
        assert result["ok"] is True
        assert result["scan"]["anomaly_count"] == 1


# ---------------------------------------------------------------- e) regex time budget

# Backreferences defeat the regex module's backtracking safeguards, so this
# pair runs far past any reasonable budget without a timeout.
SLOW_REGEX = r"(a|aa)+\1$"
SLOW_LOG = b"a" * 40 + b"!\n"


class TestRegexTimeBudget:
    def test_slow_agent_regex_returns_structured_error(self, client, monkeypatch):
        monkeypatch.setenv("GUARDIAN_REGEX_TIMEOUT", "0.2")
        client.containers.get.return_value = make_container(logs=SLOW_LOG)

        started = time.monotonic()
        result = server.get_container_logs("web-api", anomaly_regex=SLOW_REGEX)

        assert result["error"]["code"] == "regex_timeout"
        assert result["error"]["container"] == "web-api"
        assert time.monotonic() - started < 2

    def test_slow_operator_default_is_bounded_too(self, client, monkeypatch):
        monkeypatch.setenv("GUARDIAN_REGEX_TIMEOUT", "0.2")
        monkeypatch.setenv("GUARDIAN_ANOMALY_REGEX", SLOW_REGEX)
        client.containers.get.return_value = make_container(logs=SLOW_LOG)
        assert server.get_container_logs("web-api")["error"]["code"] == "regex_timeout"

    def test_budget_covers_the_whole_scan_not_each_line(self, monkeypatch):
        monkeypatch.setenv("GUARDIAN_REGEX_TIMEOUT", "0.2")
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            server.scan_log_anomalies(SLOW_LOG.decode() * 50, SLOW_REGEX)
        assert time.monotonic() - started < 2

    def test_overlong_regex_rejected_before_touching_docker(self, client):
        result = server.get_container_logs("web-api", anomaly_regex="a" * (server.MAX_REGEX_LENGTH + 1))
        assert result["error"]["code"] == "invalid_regex"
        client.containers.get.assert_not_called()

    @pytest.mark.parametrize("raw, expected", [("2.5", 2.5), ("bogus", 1.0), ("0", 0.01), ("-3", 0.01)])
    def test_timeout_setting_is_parsed_defensively(self, monkeypatch, raw, expected):
        monkeypatch.setenv("GUARDIAN_REGEX_TIMEOUT", raw)
        assert server._regex_timeout() == expected


# ---------------------------------------------------------------- stats and health


def make_stats(cgroup="v2"):
    mem_stats = {"inactive_file": 20_000_000} if cgroup == "v2" else {"total_inactive_file": 20_000_000}
    return {
        "cpu_stats": {
            "cpu_usage": {"total_usage": 2_000_000_000},
            "system_cpu_usage": 120_000_000_000,
            "online_cpus": 4,
        },
        "precpu_stats": {"cpu_usage": {"total_usage": 1_000_000_000}, "system_cpu_usage": 100_000_000_000},
        "memory_stats": {"usage": 120_000_000, "limit": 1_000_000_000, "stats": mem_stats},
        "networks": {"eth0": {"rx_bytes": 1000, "tx_bytes": 400}, "eth1": {"rx_bytes": 24, "tx_bytes": 0}},
        "blkio_stats": {
            "io_service_bytes_recursive": [
                {"op": "read", "value": 4096},
                {"op": "write", "value": 8192},
                {"op": "Read", "value": 4},
            ]
        },
        "pids_stats": {"current": 7},
    }


class TestStatsSummary:
    @pytest.mark.parametrize("cgroup", ["v1", "v2"])
    def test_matches_docker_cli_arithmetic(self, cgroup):
        out = server.summarize_stats(make_stats(cgroup))
        # cpu: 1e9 / 20e9 * 4 CPUs * 100
        assert out["cpu_percent"] == 20.0
        assert out["online_cpus"] == 4
        # memory excludes inactive file cache: 120 MB - 20 MB
        assert out["memory_usage_bytes"] == 100_000_000
        assert out["memory_percent"] == 10.0
        assert (out["network_rx_bytes"], out["network_tx_bytes"]) == (1024, 400)
        assert (out["block_read_bytes"], out["block_write_bytes"]) == (4100, 8192)
        assert out["pids"] == 7

    def test_stopped_container_has_no_cpu_percent(self):
        out = server.summarize_stats({"cpu_stats": {}, "precpu_stats": {}, "memory_stats": {}})
        assert out["cpu_percent"] is None
        assert out["memory_usage_bytes"] is None
        assert out["memory_percent"] is None
        assert out["network_rx_bytes"] == 0

    def test_online_cpus_falls_back_to_percpu_count(self):
        raw = make_stats()
        del raw["cpu_stats"]["online_cpus"]
        raw["cpu_stats"]["cpu_usage"]["percpu_usage"] = [1, 1]
        assert server.summarize_stats(raw)["cpu_percent"] == 10.0


class TestStatsAndHealthTools:
    def test_stats_takes_one_sample_and_mutates_nothing(self, client):
        container = make_container()
        container.stats.return_value = make_stats()
        client.containers.get.return_value = container

        out = server.get_container_stats("web-api")

        assert out["ok"] is True
        assert out["stats"]["cpu_percent"] == 20.0
        container.stats.assert_called_once_with(stream=False)
        container.restart.assert_not_called()
        container.stop.assert_not_called()

    def test_health_returns_newest_checks_first_and_truncates_output(self, client):
        checks = [{"Start": f"t{i}", "End": f"t{i}", "ExitCode": i % 2, "Output": "x" * 2000} for i in range(8)]
        attrs = {"State": {"Health": {"Status": "unhealthy", "FailingStreak": 3, "Log": checks}}}
        client.containers.get.return_value = make_container(attrs=attrs)

        out = server.get_container_health("web-api")

        health = out["health"]
        assert health["configured"] is True
        assert health["status"] == "unhealthy"
        assert health["failing_streak"] == 3
        assert [c["start"] for c in health["recent_checks"]] == ["t7", "t6", "t5", "t4", "t3"]
        assert all(len(c["output"]) == server.MAX_HEALTH_OUTPUT_CHARS for c in health["recent_checks"])

    def test_health_without_healthcheck(self, client):
        client.containers.get.return_value = make_container(attrs={"State": {"Status": "running"}})
        health = server.get_container_health("web-api")["health"]
        assert health == {"configured": False, "status": None, "failing_streak": None, "recent_checks": []}

    @pytest.mark.parametrize("tool", ["get_container_stats", "get_container_health"])
    def test_invalid_ref_never_reaches_docker(self, tool, client):
        out = getattr(server, tool)("../etc; rm -rf /")
        assert out["error"]["code"] == "invalid_container_ref"
        client.containers.get.assert_not_called()

    @pytest.mark.parametrize("tool", ["get_container_stats", "get_container_health"])
    def test_missing_container_is_structured_error(self, tool, client):
        client.containers.get.side_effect = NotFound("gone")
        assert getattr(server, tool)("ghost")["error"]["code"] == "not_found"


# ---------------------------------------------------------------- images, compose, events


def make_image(short_id, tags, size=1000):
    img = MagicMock()
    img.short_id = short_id
    img.tags = tags
    img.attrs = {"Size": size, "Created": "2026-11-01T00:00:00Z"}
    return img


def compose_container(name, project, service, status="running", health=None):
    state = {"Health": {"Status": health}} if health else {}
    labels = {"com.docker.compose.project": project, "com.docker.compose.service": service}
    return make_container(name=name, status=status, attrs={"State": state, "Config": {"Labels": labels}})


class TestImagesComposeEvents:
    def test_list_images(self, client):
        client.images.list.return_value = [make_image("sha256:aaa", ["nginx:alpine"], 50), make_image("sha256:bbb", [])]
        out = server.list_images()
        assert out["ok"] is True
        assert out["total"] == 2 and out["truncated"] is False
        assert out["images"][0] == {
            "id": "sha256:aaa",
            "tags": ["nginx:alpine"],
            "size_bytes": 50,
            "created": "2026-11-01T00:00:00Z",
        }
        client.images.remove.assert_not_called()

    def test_list_images_caps_output(self, client):
        client.images.list.return_value = [make_image(f"id{i}", []) for i in range(server.MAX_IMAGES + 3)]
        out = server.list_images()
        assert len(out["images"]) == server.MAX_IMAGES
        assert out["total"] == server.MAX_IMAGES + 3 and out["truncated"] is True

    def test_compose_projects_grouped_by_project_and_service(self, client):
        client.containers.list.return_value = [
            compose_container("shop-web-1", "shop", "web", health="healthy"),
            compose_container("shop-web-2", "shop", "web", status="exited"),
            compose_container("shop-db-1", "shop", "db"),
            compose_container("blog-app-1", "blog", "app"),
        ]
        out = server.list_compose_projects()
        client.containers.list.assert_called_once_with(all=True, filters={"label": "com.docker.compose.project"})
        assert [p["project"] for p in out["projects"]] == ["blog", "shop"]
        shop = out["projects"][1]
        assert shop["status_counts"] == {"running": 2, "exited": 1}
        assert [c["name"] for c in shop["services"]["web"]] == ["shop-web-1", "shop-web-2"]
        assert shop["services"]["web"][0]["health"] == "healthy"

    def test_events_newest_first_and_exec_commands_stripped(self, client):
        def ev(action, name, t, **attrs):
            return {"Action": action, "timeNano": t * 10**9, "Actor": {"Attributes": {"name": name, **attrs}}}

        client.events.return_value = iter(
            [
                ev("start", "web-api", 1_800_000_000, image="nginx"),
                ev("exec_start: sh -c PGPASSWORD=hunter2 psql", "web-api", 1_800_000_010),
                ev("die", "web-api", 1_800_000_020, exitCode="137", signal="9"),
            ]
        )
        out = server.get_container_events(since_minutes=30, container="web-api")
        assert [e["action"] for e in out["events"]] == ["die", "exec_start", "start"]
        assert "hunter2" not in str(out)
        assert out["events"][0]["exit_code"] == "137"
        assert out["events"][0]["time"] == "2027-01-15T08:00:20Z"
        kwargs = client.events.call_args.kwargs
        assert kwargs["filters"] == {"type": "container", "container": "web-api"}
        assert kwargs["until"] - kwargs["since"] == 30 * 60
        assert kwargs["decode"] is True

    @pytest.mark.parametrize("given, used", [(0, 1), (-5, 1), (99999, 1440), (60, 60)])
    def test_event_window_is_clamped(self, client, given, used):
        client.events.return_value = iter([])
        assert server.get_container_events(since_minutes=given)["since_minutes"] == used

    def test_events_reject_bad_input_before_docker(self, client):
        assert server.get_container_events(container="../x")["error"]["code"] == "invalid_container_ref"
        assert server.get_container_events(since_minutes="soon")["error"]["code"] == "invalid_argument"
        client.events.assert_not_called()

    def test_events_capped(self, client):
        client.events.return_value = iter(
            [
                {"Action": "start", "time": i, "Actor": {"Attributes": {"name": "x"}}}
                for i in range(server.MAX_EVENTS + 5)
            ]
        )
        out = server.get_container_events()
        assert len(out["events"]) == server.MAX_EVENTS and out["truncated"] is True


# ---------------------------------------------------------------- MCP registration


def test_all_tools_registered():
    import asyncio

    tools = asyncio.run(server.mcp.list_tools())
    assert {t.name for t in tools} == {
        "list_containers",
        "inspect_container",
        "get_container_logs",
        "safe_restart_container",
        "get_container_stats",
        "get_container_health",
        "list_images",
        "list_compose_projects",
        "get_container_events",
    }


def _listed_tools():
    import asyncio

    return {t.name: t for t in asyncio.run(server.mcp.list_tools())}


def test_every_tool_parameter_is_described():
    for name, tool in _listed_tools().items():
        for param, schema in tool.inputSchema.get("properties", {}).items():
            assert schema.get("description"), f"{name}.{param} has no description"


def test_tool_annotations_mark_reads_and_the_restart():
    tools = _listed_tools()
    for name, tool in tools.items():
        ann = tool.annotations
        assert ann is not None and tool.title, name
        assert ann.openWorldHint is False
        if name == "safe_restart_container":
            assert (ann.readOnlyHint, ann.destructiveHint) == (False, True)
        else:
            assert (ann.readOnlyHint, ann.destructiveHint, ann.idempotentHint) == (True, False, True), name
