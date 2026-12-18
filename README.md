# VOLD Activation Server

Device-bound license activation and remote kill switch for VOLD.

Small stdlib-only Python HTTP service. It reads a license database containing
SHA-256 hashes only (never the private key) and keeps bindings / kill switches
in a separate state file. The same code supports local file persistence or a
private GitHub repository via the Contents API when hosted on a PaaS with an
ephemeral filesystem.

## Live deployment

- URL: https://tray-long-cat.abasthan.app
- Dashboard: https://dashboard.abasthan.com/apps/6b256585ae469279d12ff31e
- App: `vold-activation` — Python 3.12, Free plan (512 MB RAM / 0.1 vCPU,
  sleeps after inactivity)
- Build: `pip install -r requirements.txt`
- Start: `python activation_server.py --host 0.0.0.0` (reads the platform
  `PORT` env var)
- Persistent state: private repo `omar9zeco/vold-activation-state`
  (`activation_state.json`, `licenses_db.json`)

Secrets are configured only in Abasthan environment variables
(`VOLD_ACTIVATION_ADMIN_TOKEN`, `VOLD_GITHUB_STATE_REPO`,
`VOLD_GITHUB_STATE_TOKEN`, `PYTHONUNBUFFERED=1`) and never committed here.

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

`GET` / `HEAD /health` returns service status, including `"store": "github"`
for remote persistence mode.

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
A concurrent content conflict reloads the repo state and re-applies the
mutation (up to three attempts); a store outage returns `503` and leaves
in-memory state unchanged. Heartbeats only update `last_seen` in memory, so
commits happen on real events (activation, kill switch, unbind), not on every
poll. The database is cached for `VOLD_GITHUB_DB_TTL_SECONDS`; admin requests
force a fresh read.

## Run

```bash
python activation_server.py --host 0.0.0.0 --port 8787 \
    --db licenses_db.json --state activation_state.json
```

Admin CLI:

```bash
python activation_admin.py --url https://HOST --token-file admin_token.txt state
python activation_admin.py --url https://HOST --token-file admin_token.txt disable <user-id|key|hash>
python activation_admin.py --url https://HOST --token-file admin_token.txt global off
```

The CLI sends `User-Agent: VOLD-Admin/1.0` (required through Cloudflare; the
default `Python-urllib` UA gets error 1010) and uses a 60s default timeout so a
sleeping free-tier instance has time to wake (`--timeout` overrides it).

Expose over HTTPS in production. Plain HTTP is accepted by the client only for
loopback.
