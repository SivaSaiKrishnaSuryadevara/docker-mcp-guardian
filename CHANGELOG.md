# Changelog

## 0.3.0 (unreleased)

**Breaking:** three tools are renamed to follow the verb-first naming of the others. Update any prompts, allow-lists or client configs that name them:

| Before | After |
|---|---|
| `container_stats` | `get_container_stats` |
| `container_health` | `get_container_health` |
| `container_events` | `get_container_events` |

Arguments and responses are unchanged.

## 0.2.1 (2026-12-03)

- Every tool parameter has a description in its schema.
- Tool titles and MCP annotations: eight read-only tools, and `safe_restart_container` marked destructive.
- Container image based on Python 3.15; CI tests 3.10, 3.12, 3.13 and 3.15.

## 0.2.0 (2026-12-02)

- New read-only tools: `container_stats`, `container_health`, `list_images`, `list_compose_projects`, `container_events` (exec command lines stripped from events).

## 0.1.1 (2026-12-02)

- Published to PyPI: `uvx docker-mcp-guardian`.

## 0.1.0 (2026-12-02)

- First tagged release. The container image adds the mounted Docker socket's group at startup and drops to UID 10001 with no capabilities.
- Listed on the official MCP Registry.
