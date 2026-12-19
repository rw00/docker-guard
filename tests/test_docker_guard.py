"""Comprehensive parameterized test suite for bin/docker-guard."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_PATH = REPO_ROOT / "bin" / "docker-guard"


def _load_cli_module() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("docker_guard_cli", str(BIN_PATH))
    spec = importlib.util.spec_from_loader("docker_guard_cli", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["docker_guard_cli"] = module
    loader.exec_module(module)
    return module


dg = _load_cli_module()


def _valid_service(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "image": "postgres:17.4-alpine",
        "ports": ["127.0.0.1:5432:5432"],
        "mem_limit": "512m",
        "cpus": 1.0,
        "security_opt": ["no-new-privileges:true"],
        "healthcheck": {
            "test": ["CMD-SHELL", "pg_isready -U postgres"],
            "interval": "30s",
            "timeout": "5s",
            "retries": 3,
        },
    }
    base.update(overrides)
    return base


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(BIN_PATH), *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
    )


# ---------------------------------------------------------------------------
# DG001: Port exposure (Compose short/long syntax + shell/workflow)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("port_spec", "should_fail"),
    [
        ("8000:8000", True),
        ("8001:8000/tcp", True),
        ("0.0.0.0:8000:8000", True),
        ("[::]:8000:8000", True),
        ("*:8000:8000", True),
        (":8000:8000", True),
        ("192.168.1.10:8000:8000", True),
        ("${PORT}:8000", True),
        ("${BIND_IP:-0.0.0.0}:8000:8000", True),
        ("127.0.0.1:8000:8000", False),
        ("127.0.0.1:8000:8000/udp", False),
        ("[::1]:8000:8000", False),
        ("${BIND_IP:-127.0.0.1}:8000:8000", False),
        ("8000", False),
        ("8000/tcp", False),
    ],
)
def test_dg001_short_port_specs(port_spec: str, should_fail: bool) -> None:
    reason = dg.check_port_spec(port_spec)
    assert (reason is not None) is should_fail


@pytest.mark.parametrize(
    ("port_mapping", "should_fail"),
    [
        ({"target": 8000, "published": 8001, "host_ip": "127.0.0.1"}, False),
        ({"target": 8000, "published": 8001, "host_ip": "::1"}, False),
        ({"target": 8000, "published": 8001}, True),
        ({"target": 8000, "published": 8001, "host_ip": "0.0.0.0"}, True),
        ({"target": 8000, "published": 8001, "host_ip": "::"}, True),
    ],
)
def test_dg001_compose_long_syntax(
    tmp_path: Path, port_mapping: dict[str, object], should_fail: bool
) -> None:
    import yaml

    compose = tmp_path / "docker-compose.yml"
    doc = {"services": {"app": _valid_service(ports=[port_mapping])}}
    content = yaml.safe_dump(doc)
    viols = dg.check_compose_content(
        "docker-compose.yml", compose, content, frozenset(), lambda _p: None
    )
    dg001 = [v for v in viols if v.rule == "DG001"]
    assert (len(dg001) > 0) is should_fail


# ---------------------------------------------------------------------------
# DG002: Daemonized docker run in shell scripts & GitHub Actions workflows
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("script", "expected_rules"),
    [
        ("docker run -d --name app myimg:1.0\n", {"DG002"}),
        ("docker run --detach myimg:1.0\n", {"DG002"}),
        ("docker run --restart=always myimg:1.0\n", {"DG002"}),
        ("docker run --restart unless-stopped myimg:1.0\n", {"DG002"}),
        ("docker run -dit myimg:1.0\n", {"DG002"}),
        ("docker container run -d -p 3000:3000 myimg:1.0\n", {"DG001", "DG002"}),
        (
            "docker run \\\n  -d \\\n  --publish 8080:8080 \\\n  myimg:1.0\n",
            {"DG001", "DG002"},
        ),
        ("docker run --rm -v $PWD:/work node:22 npm test\n", set()),
        ("docker run --rm --entrypoint promtool prom/prometheus:v3.2.0 check config\n", set()),
        ("docker run --rm -p 127.0.0.1:8080:8080 myimg:1.0\n", set()),
        ("docker run --rm --restart=no myimg:1.0\n", set()),
        (
            "docker run --rm -v/var/run/docker.sock:/var/run/docker.sock -eMODE=dev myimg:1.0\n",
            set(),
        ),
        ("# docker run -d commented-out:1.0\n", set()),
    ],
)
def test_dg001_dg002_shell_scripts(script: str, expected_rules: set[str]) -> None:
    viols = dg.check_shell_content("deploy.sh", script, frozenset())
    assert {v.rule for v in viols} == expected_rules


def test_dg002_workflow_run_and_ssh_script_blocks() -> None:
    workflow = """\
name: Deploy
on: workflow_dispatch
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - name: Validate config (allowed ephemeral)
        run: |
          docker run --rm -v "$PWD:/cfg" prom/prometheus:v3.2.0 --version
      - name: Direct bad run
        run: |
          docker run -d \\
            -p 3000:3000 \\
            myapp:1.0
      - name: SSH action bad run
        uses: appleboy/ssh-action@v1.2.5
        with:
          script: |
            docker run -d --restart unless-stopped -p 127.0.0.1:3210:3210 myapp:1.0
"""
    viols = dg.check_workflow_content(".github/workflows/deploy.yml", workflow, frozenset())
    rules_and_lines = [(v.rule, v.line) for v in viols]
    assert ("DG002", 12) in rules_and_lines
    assert ("DG001", 12) in rules_and_lines
    assert ("DG002", 19) in rules_and_lines
    assert len(viols) == 3


# ---------------------------------------------------------------------------
# DG003: Resource limits (memory & CPU)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "should_fail"),
    [
        ({"mem_limit": "512m", "cpus": 0.5}, False),
        (
            {
                "mem_limit": None,
                "cpus": None,
                "deploy": {"resources": {"limits": {"memory": "256M", "cpus": "0.5"}}},
            },
            False,
        ),
        ({"mem_limit": "512m", "cpus": None}, True),
        ({"mem_limit": None, "cpus": 1.0}, True),
        ({"mem_limit": None, "cpus": None}, True),
    ],
)
def test_dg003_resource_limits(
    tmp_path: Path, overrides: dict[str, object], should_fail: bool
) -> None:
    import yaml

    svc = _valid_service(**overrides)
    svc = {k: v for k, v in svc.items() if v is not None}
    content = yaml.safe_dump({"services": {"app": svc}})
    viols = dg.check_compose_content(
        "docker-compose.yml", tmp_path / "docker-compose.yml", content, frozenset(), lambda _p: None
    )
    dg003 = [v for v in viols if v.rule == "DG003"]
    assert (len(dg003) > 0) is should_fail


# ---------------------------------------------------------------------------
# DG004: Healthcheck + one-shot exemptions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("svc_name", "overrides", "should_fail"),
    [
        ("app", {}, False),
        ("app", {"healthcheck": None}, True),
        ("app", {"healthcheck": {"test": ["CMD", "true"]}}, True),
        ("app", {"healthcheck": {"disable": True}}, True),
        ("app", {"healthcheck": None, "restart": "no"}, False),
        ("app", {"healthcheck": None, "restart": False}, False),
        ("db-migrate", {"healthcheck": None, "profiles": ["migration"]}, False),
        ("worker", {"healthcheck": None, "profiles": ["production"]}, True),
    ],
)
def test_dg004_healthcheck(
    tmp_path: Path, svc_name: str, overrides: dict[str, object], should_fail: bool
) -> None:
    import yaml

    svc = _valid_service(**overrides)
    svc = {k: v for k, v in svc.items() if v is not None}
    content = yaml.safe_dump({"services": {svc_name: svc}})
    viols = dg.check_compose_content(
        "docker-compose.yml", tmp_path / "docker-compose.yml", content, frozenset(), lambda _p: None
    )
    dg004 = [v for v in viols if v.rule == "DG004"]
    assert (len(dg004) > 0) is should_fail


# ---------------------------------------------------------------------------
# DG005: no-new-privileges:true
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sec_opt", "should_fail"),
    [
        (["no-new-privileges:true"], False),
        (["seccomp:unconfined", "no-new-privileges:true"], False),
        (["seccomp:unconfined"], True),
        (["no-new-privileges:false"], True),
        (None, True),
    ],
)
def test_dg005_security_opt(tmp_path: Path, sec_opt: list[str] | None, should_fail: bool) -> None:
    import yaml

    svc = _valid_service(security_opt=sec_opt)
    svc = {k: v for k, v in svc.items() if v is not None}
    content = yaml.safe_dump({"services": {"app": svc}})
    viols = dg.check_compose_content(
        "docker-compose.yml", tmp_path / "docker-compose.yml", content, frozenset(), lambda _p: None
    )
    dg005 = [v for v in viols if v.rule == "DG005"]
    assert (len(dg005) > 0) is should_fail


# ---------------------------------------------------------------------------
# DG006: Image pinning
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("image", "should_fail"),
    [
        ("postgres:17.4-alpine", False),
        ("gcr.io/cadvisor/cadvisor:v0.52.1", False),
        ("localhost:5000/myapp:1.2.3", False),
        ("postgres@sha256:0123456789abcdef", False),
        ("myorg/app:${IMAGE_TAG}", False),
        ("myorg/app:${IMAGE_TAG:-1.2.3}", False),
        ("postgres", True),
        ("localhost:5000/myapp", True),
        ("grafana/grafana:latest", True),
        ("myorg/app:${TAG:-latest}", True),
        ("myorg/app:${TAG-latest}", True),
    ],
)
def test_dg006_image_pinning(image: str, should_fail: bool) -> None:
    reason = dg._check_image_pinning(image)
    assert (reason is not None) is should_fail


def test_dg006_build_only_service_exempt(tmp_path: Path) -> None:
    import yaml

    svc = _valid_service(build=".")
    del svc["image"]
    content = yaml.safe_dump({"services": {"local-app": svc}})
    viols = dg.check_compose_content(
        "docker-compose.yml", tmp_path / "docker-compose.yml", content, frozenset(), lambda _p: None
    )
    assert viols == []


# ---------------------------------------------------------------------------
# Override merging, YAML anchors, and inline pragmas
# ---------------------------------------------------------------------------


def test_compose_override_merges_base_and_still_checks_dg001(tmp_path: Path) -> None:
    base_yml = """\
services:
  api:
    image: myorg/api:1.2.0
    mem_limit: 512m
    cpus: 1.0
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8000/health"]
      interval: 30s
      timeout: 5s
      retries: 3
"""
    override_yml = """\
services:
  api:
    ports:
      - "8000:8000"
"""
    (tmp_path / "docker-compose.yml").write_text(base_yml, encoding="utf-8")
    (tmp_path / "docker-compose.vps.yml").write_text(override_yml, encoding="utf-8")

    viols, count = dg.scan_paths([tmp_path], frozenset())
    assert count == 2
    assert len(viols) == 1
    assert viols[0].rule == "DG001"
    assert viols[0].file.endswith("docker-compose.vps.yml")


def test_yaml_anchors_pass_cleanly(tmp_path: Path) -> None:
    compose = """\
x-defaults: &defaults
  mem_limit: 256m
  cpus: 0.5
  security_opt:
    - no-new-privileges:true
  healthcheck:
    test: ["CMD", "true"]
    interval: 30s
    timeout: 5s
    retries: 3

services:
  web:
    <<: *defaults
    image: nginx:1.27-alpine
    ports:
      - "127.0.0.1:8080:80"
"""
    f = tmp_path / "docker-compose.yml"
    f.write_text(compose, encoding="utf-8")
    viols, _ = dg.scan_paths([f], frozenset())
    assert viols == []


def test_inline_pragmas_valid_and_invalid(tmp_path: Path) -> None:
    valid_compose = """\
services:
  caddy:
    image: caddy:2.9-alpine
    mem_limit: 256m
    cpus: 0.5
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "caddy", "version"]
      interval: 30s
      timeout: 5s
      retries: 3
    ports:
      # docker-guard: allow=DG001 -- edge reverse proxy must bind public 80/443
      - "80:80"
      - "443:443"
"""
    f1 = tmp_path / "docker-compose.yml"
    f1.write_text(valid_compose, encoding="utf-8")
    viols, _ = dg.scan_paths([f1], frozenset())
    assert viols == []

    missing_reason = valid_compose.replace(
        "# docker-guard: allow=DG001 -- edge reverse proxy must bind public 80/443",
        "# docker-guard: allow=DG001",
    )
    f1.write_text(missing_reason, encoding="utf-8")
    viols, _ = dg.scan_paths([f1], frozenset())
    assert any(v.rule == "PRAGMA" for v in viols)
    assert any(v.rule == "DG001" for v in viols)


# ---------------------------------------------------------------------------
# End-to-end CLI: --staged (reads git index), --audit, --format json, --ignore
# ---------------------------------------------------------------------------


def test_staged_mode_reads_git_index_not_working_tree(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    bad_compose = "services:\n  app:\n    image: postgres:latest\n"
    good_compose = """\
services:
  app:
    image: postgres:17.4-alpine
    mem_limit: 256m
    cpus: 0.5
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "pg_isready"]
      interval: 30s
      timeout: 5s
      retries: 3
"""
    compose_path = tmp_path / "docker-compose.yml"
    compose_path.write_text(bad_compose, encoding="utf-8")
    subprocess.run(["git", "add", "docker-compose.yml"], cwd=tmp_path, check=True)

    # Fix working tree WITHOUT staging the fix: --staged must still catch the staged bad content!
    compose_path.write_text(good_compose, encoding="utf-8")
    res = _run_cli("--staged", "--format", "json", cwd=tmp_path)
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["violation_count"] > 0

    # Stage the fix: --staged must now pass!
    subprocess.run(["git", "add", "docker-compose.yml"], cwd=tmp_path, check=True)
    res_clean = _run_cli("--staged", cwd=tmp_path)
    assert res_clean.returncode == 0


def test_cli_audit_ignore_and_parse_error(tmp_path: Path) -> None:
    repo_a = tmp_path / "repo-a"
    repo_a.mkdir()
    (repo_a / ".git").mkdir()
    (repo_a / "docker-compose.yml").write_text(
        """\
services:
  app:
    image: nginx:latest
    mem_limit: 128m
    cpus: 0.25
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "true"]
      interval: 30s
      timeout: 5s
      retries: 3
""",
        encoding="utf-8",
    )

    res = _run_cli("--audit", str(tmp_path), "--format", "json")
    assert res.returncode == 1
    payload = json.loads(res.stdout)
    assert payload["total_violations"] == 1
    assert payload["repos"][0]["violations"][0]["rule"] == "DG006"

    res_ignored = _run_cli("--audit", str(tmp_path), "--ignore", "DG006")
    assert res_ignored.returncode == 0

    # Invalid YAML -> exit code 2
    bad_yaml = tmp_path / "bad"
    bad_yaml.mkdir()
    (bad_yaml / "docker-compose.yml").write_text("services:\n  app: [unclosed\n", encoding="utf-8")
    res_err = _run_cli(str(bad_yaml))
    assert res_err.returncode == 2


# ---------------------------------------------------------------------------
# DG007: Non-root USER in Dockerfile final stage
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "expected_kind"),
    [
        ("Dockerfile", "dockerfile"),
        ("Dockerfile.prod", "dockerfile"),
        ("app.Dockerfile", "dockerfile"),
        ("dockerfile.dev", "dockerfile"),
        ("Dockerfile.bak", "dockerfile"),
        ("README.md", None),
        ("docker-compose.yml", "compose"),
    ],
)
def test_dg007_dockerfile_classification(filename: str, expected_kind: str | None) -> None:
    assert dg.classify_file(Path(filename)) == expected_kind


@pytest.mark.parametrize(
    ("dockerfile", "should_fail"),
    [
        ('FROM node:20-alpine\nWORKDIR /app\nCMD ["node", "server.js"]\n', True),
        ('FROM node:20-alpine\nUSER root\nCMD ["node", "server.js"]\n', True),
        ('FROM node:20-alpine\nUSER 0\nCMD ["node", "server.js"]\n', True),
        ('FROM node:20-alpine\nUSER 00:0\nCMD ["node", "server.js"]\n', True),
        ('FROM node:20-alpine\nUSER 0:0\nCMD ["node", "server.js"]\n', True),
        ('FROM node:20-alpine\nUSER root:root\nCMD ["node", "server.js"]\n', True),
        ('FROM node:20-alpine\nUSER ${APP_USER:-root}\nCMD ["node", "server.js"]\n', True),
        ('FROM node:20-alpine\nUSER node\nUSER root\nCMD ["node", "server.js"]\n', True),
        (
            'FROM node:20-alpine AS builder\nUSER node\nFROM node:20-alpine\nCMD ["node"]\n',
            True,
        ),
        (
            'FROM node:20-alpine\nRUN <<EOF\nUSER node\nEOF\nCMD ["node"]\n',
            True,
        ),
        ('FROM node:20-alpine\nUSER node\nCMD ["node", "server.js"]\n', False),
        ('FROM node:20-alpine\nUSER 1000:1000\nCMD ["node", "server.js"]\n', False),
        ('FROM node:20-alpine\nUSER root\nRUN true\nUSER app\nCMD ["app"]\n', False),
        ('FROM node:20-alpine\nUSER ${APP_USER:-app}\nCMD ["app"]\n', False),
        ('FROM --platform=linux/amd64 scratch\nCOPY app /app\nENTRYPOINT ["/app"]\n', False),
        (
            "FROM node:20-alpine AS base\nUSER node\n"
            'FROM base AS prod\nCMD ["node", "server.js"]\n',
            False,
        ),
        (
            'FROM scratch AS base\nFROM base\nENTRYPOINT ["/app"]\n',
            False,
        ),
        (
            "FROM \\\n# comment inside continuation\nnode:20-alpine\n"
            "USER \\\n# non-root user\nnode\n"
            'CMD ["node"]\n',
            False,
        ),
        (
            "FROM node:20-alpine\nUSER node\n"
            "COPY <<'EOF' /app/template\nFROM alpine\nUSER root\nEOF\n"
            'CMD ["node"]\n',
            False,
        ),
        (
            '# docker-guard: allow=DG007 -- requires root for init\nFROM alpine:3.21\nCMD ["sh"]\n',
            False,
        ),
        (
            "FROM alpine:3.21 AS builder\n"
            "# docker-guard: allow=DG007 -- legacy runtime requires root\n"
            'FROM alpine:3.21\nCMD ["sh"]\n',
            False,
        ),
        (
            "FROM alpine:3.21\n"
            "# docker-guard: allow=DG007 -- explicit root override\n"
            'USER root\nCMD ["sh"]\n',
            False,
        ),
    ],
)
def test_dg007_dockerfile_non_root(dockerfile: str, should_fail: bool) -> None:
    viols = dg.check_dockerfile_content("Dockerfile", dockerfile, frozenset())
    dg007 = [v for v in viols if v.rule == "DG007"]
    assert (len(dg007) > 0) is should_fail


def test_dg007_cli_discovery_and_ignore(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text('FROM alpine:3.21\nCMD ["sh"]\n', encoding="utf-8")

    res = _run_cli(str(tmp_path), "--format", "json")
    assert res.returncode == 1
    payload = json.loads(res.stdout)
    assert payload["violation_count"] == 1
    assert payload["violations"][0]["rule"] == "DG007"

    res_ignored = _run_cli(str(tmp_path), "--ignore", "DG007")
    assert res_ignored.returncode == 0
