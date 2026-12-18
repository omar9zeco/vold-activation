# VOLD Activation Server

Device-bound license activation and remote kill switch for VOLD.

Small stdlib-only Python HTTP service. It reads a license database containing
SHA-256 hashes only (never the private key) and keeps bindings / kill switches
in a separate state file.

## Endpoints

Client:

- `POST /api/activate` `{"key","hwid","hostname"}` — bind the first device;
  another device gets `409`; disabled/expired keys get `403`.
- `POST /api/heartbeat` `{"key","hwid"}` — re-check binding and live status.

Admin (`X-Admin-Token` header):

- `GET /admin/state`
- `POST /admin/disable` `{"target": user-id | hash | license-key}`
- `POST /admin/enable` `{"target": ...}`
- `POST /admin/global` `{"off": true|false}`
- `POST /admin/unbind` `{"target": ... | "all"}`

`GET` / `HEAD /health` returns service status.

## Environment

Local mode (default):

- `VOLD_ACTIVATION_ADMIN_TOKEN` — admin token (otherwise `admin_token.txt`)
- `--db`, `--state`, `--host`, `--port` flags

Remote persistence (ephemeral PaaS filesystem, state in a private GitHub repo):

- `VOLD_GITHUB_STATE_REPO=owner/private-repo`
- `VOLD_GITHUB_STATE_TOKEN=<token with Contents read/write>`
- `VOLD_GITHUB_STATE_BRANCH=main` (optional)
- `VOLD_GITHUB_STATE_FILE=activation_state.json` (optional)
- `VOLD_GITHUB_DB_FILE=licenses_db.json` (optional)
- `VOLD_GITHUB_DB_TTL_SECONDS=30` (optional)
- `VOLD_GITHUB_API_URL=https://api.github.com` (optional)
- `PORT` — listen port when `--port` is not passed

In remote mode the service boots from the repo (fail closed if state or
database cannot be read) and persists every state mutation before answering.
Heartbeats only update `last_seen` in memory, so commits happen on real events
(activation, kill switch, unbind), not on every poll.

## Run

```bash
python activation_server.py --host 0.0.0.0 --port 8787 \
    --db licenses_db.json --state activation_state.json
```

Admin CLI:

```bash
python activation_admin.py --url https://HOST state
python activation_admin.py --url https://HOST disable <user-id|key|hash>
python activation_admin.py --url https://HOST global off
```

Expose over HTTPS in production. Plain HTTP is accepted by the client only for
loopback.
