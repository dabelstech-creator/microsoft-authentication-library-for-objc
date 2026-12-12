# AuthPlatform MCP Server

A separately deployable, bearer-authenticated MCP Streamable HTTP service for controlled development automation. It exposes repository status, safe file listing/reading, Git diffs, environment-variable presence checks, and one fixed non-production test suite. It does not expose arbitrary shell execution, file writes, Git push, deployment, database access, or backup execution.

## Run locally

The server reads `AUTOMATION_REPO_ROOT` (default `/workspace/authplatform`), `AUTHPLATFORM_MCP_TOKEN` (required for MCP requests; random and at least 32 characters), `HOST` (default `127.0.0.1`) and `PORT` (default `8765`). It can boot before the token is provisioned, but `/ready` returns 503 and `/mcp` rejects requests until the token is configured.

```sh
export AUTOMATION_REPO_ROOT="$PWD"
export AUTHPLATFORM_MCP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
python3 AuthPlatform/MCPServer/server.py
```

MCP endpoint: `POST /mcp`; health endpoint: `GET /health`. Use HTTPS at the ingress/reverse proxy and configure the bearer token in the MCP client's secret store. Never commit the token or expose the unauthenticated HTTP port to the public internet.

## Docker

Build with `docker build -f AuthPlatform/MCPServer/Dockerfile -t authplatform-mcp .` from the repository root. The image includes a read-only source snapshot (not `.git` metadata); repository status reports the deployed branch/commit and diffs are delegated to the connected GitHub integration. Inject `AUTHPLATFORM_MCP_TOKEN` from the host's secret manager. Run behind TLS ingress; do not bake credentials into the image.

## Tools

- `repo_status`
- `list_files`
- `read_file` (blocks `.git`, `.env*`, key and certificate files)
- `git_diff`
- `validate_config` (reports missing names only, never values)
- `run_checks` (`backup-runner` fixed Python syntax/unit checks)

The independent Brainbase agent is configured separately. Register this MCP endpoint with it only after deployment behind HTTPS and provisioning the token in Brainbase's credential UI. No production resources are changed by this service.
