# docker-guard

Deterministic, zero-friction enforcement of Docker and Docker Compose standards (`DG001`–`DG007`) across local `pre-commit` hooks, GitHub Actions CI, and multi-repo workspace audits.

## Rules

| Rule | Applies To | Violation | Required Pattern |
| :--- | :--- | :--- | :--- |
| **`DG001`** | Compose, GitHub Workflows, `*.sh` | Port published on `0.0.0.0`, `[::]`, or without a host IP (bypasses UFW) | Bind explicitly to loopback (`127.0.0.1:8001:8000`, `[::1]:8001:8000`, or `host_ip: 127.0.0.1`) or keep ports internal. |
| **`DG002`** | GitHub Workflows, `*.sh` | Daemonized `docker run` (`-d`, `--detach`, `--restart`) | Deploy with `docker compose up -d --remove-orphans --wait`. Ephemeral `docker run --rm` commands are allowed. |
| **`DG003`** | Compose (`services.*`) | Missing memory and/or CPU resource limits | Set `mem_limit` + `cpus` or `deploy.resources.limits.{memory,cpus}`. |
| **`DG004`** | Compose (`services.*`) | Missing `healthcheck:` on a long-running service | Define `healthcheck` with `test`, `interval`, `timeout`, and `retries`. One-shot services (`restart: "no"` or init/migration `profiles:`) are automatically exempt. |
| **`DG005`** | Compose (`services.*`) | Missing `no-new-privileges:true` in `security_opt:` | Add `security_opt: ["no-new-privileges:true"]`. |
| **`DG006`** | Compose (`services.*`) | Unpinned image (`:latest`, untagged, or `${TAG:-latest}`) | Pin an explicit version tag (e.g. `postgres:17.4-alpine`) or `@sha256:...` digest. `build:`-only services without `image:` are allowed. |
| **`DG007`** | `Dockerfile`, `Dockerfile.*`, `*.Dockerfile` | Final build stage has no non-root `USER` instruction (or ends on `USER root` / `USER 0`) | Add a non-root user (e.g. `USER node`, `USER app`, `USER 101`) in the final stage. `FROM scratch` stages are exempt. |

## Requirements

- Python 3.10+
- PyYAML (`python3-yaml` or `pip install pyyaml`)

## Usage

```bash
# Scan current directory (or specific paths)
docker-guard
docker-guard docker-compose.yml .github/workflows/

# Scan only git-staged files (used by pre-commit hooks; reads from git index)
docker-guard --staged

# Audit all git repositories under a workspace directory
docker-guard --audit ~/workspace

# Machine-readable JSON output
docker-guard --format json .

# Ignore specific rules (comma-separated or repeatable)
docker-guard --ignore DG006 .
```

Exit codes: `0` = clean, `1` = violations found, `2` = runtime or YAML parse error.

## Inline Exceptions (Pragmas)

Suppress a rule on the immediately following service, port block/item, or shell command with a mandatory justification:

```yaml
services:
  caddy:
    image: caddy:2.9-alpine
    ports:
      # docker-guard: allow=DG001 -- edge reverse proxy must bind public 80/443
      - "80:80"
      - "443:443"
```

Pragmas without `-- <reason>` are rejected.

## GitHub Actions (Reusable Workflow)

Add to any repository in 3 lines:

```yaml
jobs:
  docker-guard:
    uses: rw00/docker-guard/.github/workflows/docker-guard.yml@main
```

Optional inputs: `paths` (default `.`), `ignore` (default `""`), `guard_ref` (default `main`).
