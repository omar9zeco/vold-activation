#!/usr/bin/env python3
"""VOLD Activation Server - device binding + remote kill switch.

Small stdlib-only HTTP/JSON service.  Reads the license database owned by
VOLD ADMIN / license_admin.py (SHA-256 hashes only - it never needs the
private key) and keeps device bindings / server-side kill switches in its own
state file.

Client API:
  POST /api/activate   {"key","hwid","hostname"}  bind first device, reject others
  POST /api/heartbeat  {"key","hwid"}             re-check binding + status

Admin API (X-Admin-Token):
  GET  /admin/state
  POST /admin/disable  {"target": user-id | hash | license-key}
  POST /admin/enable   {"target": ...}
  POST /admin/global   {"off": true|false}
  POST /admin/unbind   {"target": user-id | hash | license-key | "all"}

Run (local / reverse-proxied host):
  python activation_server.py --host 0.0.0.0 --port 8787 \\
      --db ../license-admin/licenses_db.json --state activation_state.json

Remote persistence (free PaaS with an ephemeral filesystem):
  VOLD_GITHUB_STATE_REPO=owner/private-repo   e.g. omar9zeco/vold-activation-state
  VOLD_GITHUB_STATE_TOKEN=ghp_...             Contents read/write on that repo
  VOLD_GITHUB_STATE_BRANCH=main               optional
  VOLD_GITHUB_STATE_FILE=activation_state.json
  VOLD_GITHUB_DB_FILE=licenses_db.json
  VOLD_GITHUB_DB_TTL_SECONDS=30               db re-fetch interval; admin reads force
  When VOLD_GITHUB_STATE_REPO is set the server boots from the repo (fail
  closed if state/db cannot be read) and persists every state mutation there
  before answering.  Heartbeats only touch last_seen in memory, so commits
  happen on real events (activation, kill switch, unbind), not per poll.

Admin token: VOLD_ACTIVATION_ADMIN_TOKEN or admin_token.txt next to script.
Plain HTTP is accepted only for loopback tests; expose over HTTPS.
"""

import argparse
import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
KEY_PREFIX = "VOLD"
BODY_LEN = 32
MAX_BODY = 64 * 1024
DEFAULT_GITHUB_API = "https://api.github.com"
STORE_RETRY_DELAYS = (0.5, 1.5)


# ------------------------------------------------------------------ helpers

def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def fmt_iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_key(text):
    if not text:
        return None
    raw = re.sub(r"[^A-Za-z0-9]", "", str(text)).upper()
    if not raw.startswith(KEY_PREFIX):
        return None
    body = raw[len(KEY_PREFIX):]
    body = body.replace("O", "0").replace("I", "1").replace("L", "1")
    if len(body) != BODY_LEN or any(c not in ALPHABET for c in body):
        return None
    return KEY_PREFIX + body


def hash_key(canonical):
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def valid_hwid(text):
    return isinstance(text, str) and re.fullmatch(r"[0-9a-f]{32}", text) is not None


def normalize_state(raw):
    state = {"schema": 1, "bindings": {}, "blocked": [], "global_blocked": False}
    if raw is None:
        return state
    if not isinstance(raw, dict):
        raise ValueError("state root is not a JSON object")
    bindings = raw.get("bindings") or {}
    if not isinstance(bindings, dict):
        raise ValueError("state bindings is not a JSON object")
    for key_hash, binding in bindings.items():
        if not isinstance(binding, dict):
            raise ValueError("state binding is not a JSON object")
        state["bindings"][str(key_hash).lower()] = dict(binding)
    blocked = raw.get("blocked") or []
    if not isinstance(blocked, list):
        raise ValueError("state blocked is not a JSON list")
    state["blocked"] = sorted({str(h).lower() for h in blocked if str(h).strip()})
    state["global_blocked"] = bool(raw.get("global_blocked", False))
    return state


def normalize_db(data):
    if not isinstance(data, dict):
        raise ValueError("license database is not a JSON object")
    users = data.get("users")
    if users is None:
        users = []
    if not isinstance(users, list) or any(not isinstance(u, dict) for u in users):
        raise ValueError("license database users is not a list of objects")
    db = dict(data)
    db["global"] = bool(data.get("global", True))
    db["users"] = [dict(u) for u in users]
    return db


def env_float(name, default):
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


# ----------------------------------------------------------- remote store

class StoreError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class StateConflict(StoreError):
    pass


class GitHubRepoStore:
    """Tiny GitHub Contents API client for two JSON files in one repo.

    Every call carries the blob sha it was based on.  A concurrent writer
    makes GitHub answer 409/422 and we surface StateConflict so the server
    can reload the fresh file and re-apply its mutation instead of losing
    the other writer's change.
    """

    def __init__(self, repo, token, branch="main", api_base=DEFAULT_GITHUB_API,
                 timeout=20.0):
        if not isinstance(repo, str) or re.fullmatch(
                r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) is None:
            raise ValueError("invalid GitHub state repo: %r" % (repo,))
        if not token:
            raise ValueError("GitHub state token is empty")
        self.repo = repo
        self.token = token
        self.branch = branch or "main"
        self.api_base = (api_base or DEFAULT_GITHUB_API).rstrip("/")
        self.timeout = float(timeout)

    def _file_url(self, path):
        safe = urllib.parse.quote(path.lstrip("/"), safe="/")
        return "%s/repos/%s/contents/%s" % (self.api_base, self.repo, safe)

    def _call(self, method, url, body=None, retries=3):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        last = None
        for attempt in range(retries):
            request = urllib.request.Request(url, data=data, method=method)
            request.add_header("Authorization", "Bearer " + self.token)
            request.add_header("Accept", "application/vnd.github+json")
            request.add_header("X-GitHub-Api-Version", "2022-11-28")
            request.add_header("User-Agent", "VOLD-Activation/1.0")
            if data is not None:
                request.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read()
                    if not raw:
                        return response.status, {}
                    return response.status, json.loads(raw.decode("utf-8"))
            except urllib.error.HTTPError as exc:
                status = exc.code
                message = ""
                try:
                    err_raw = exc.read().decode("utf-8", "replace")
                    err_json = json.loads(err_raw) if err_raw else {}
                    if isinstance(err_json, dict):
                        message = str(err_json.get("message", ""))
                except Exception:
                    pass
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass
                if status == 409 or (status == 422 and "sha" in message.lower()):
                    raise StateConflict(message or "github content conflict", status)
                if status >= 500 and attempt + 1 < retries:
                    last = StoreError("github http %d" % status, status)
                    time.sleep(STORE_RETRY_DELAYS[min(attempt, len(STORE_RETRY_DELAYS) - 1)])
                    continue
                raise StoreError("github http %d: %s" % (status, message[:160]), status)
            except (urllib.error.URLError, OSError, ValueError) as exc:
                last = StoreError("github request failed: %s" % exc)
                if attempt + 1 < retries:
                    time.sleep(STORE_RETRY_DELAYS[min(attempt, len(STORE_RETRY_DELAYS) - 1)])
                    continue
                raise last
        raise last or StoreError("github request failed")

    def get_file(self, path, ref=None):
        """Return (text, sha) or None when the file does not exist."""
        url = self._file_url(path) + "?" + urllib.parse.urlencode(
            {"ref": ref or self.branch})
        try:
            _status, data = self._call("GET", url)
        except StoreError as exc:
            if exc.status == 404:
                return None
            raise
        if not isinstance(data, dict):
            raise StoreError("github get returned unexpected payload")
        if data.get("type") != "file" or data.get("encoding") != "base64":
            raise StoreError("github get returned non-file payload")
        try:
            raw = base64.b64decode(data.get("content") or "")
            return raw.decode("utf-8"), str(data.get("sha") or "")
        except Exception as exc:
            raise StoreError("github get decode failed: %s" % exc)

    def put_file(self, path, text, sha, message):
        """Create/update path with text; returns the new blob sha."""
        url = self._file_url(path)
        body = {
            "message": message,
            "content": base64.b64encode(text.encode("utf-8")).decode("ascii"),
            "branch": self.branch,
        }
        if sha:
            body["sha"] = sha
        _status, data = self._call("PUT", url, body)
        if not isinstance(data, dict):
            raise StoreError("github put returned unexpected payload")
        content = data.get("content")
        if not isinstance(content, dict) or not content.get("sha"):
            raise StoreError("github put returned no sha")
        return str(content["sha"])


# ------------------------------------------------------------------ server

class ActivationServer:
    def __init__(self, db_path, state_path, token, store=None,
                 state_file="activation_state.json", db_file="licenses_db.json",
                 db_ttl=30.0):
        self.db_path = Path(db_path)
        self.state_path = Path(state_path)
        self.token = token
        self.lock = threading.RLock()
        self.store = store
        self.state_file = state_file
        self.db_file = db_file
        self.db_ttl = max(1.0, min(3600.0, float(db_ttl)))
        self._state_sha = None
        self._db_cache = None
        self._db_cache_expires = 0.0
        self._db_retry_after = 0.0

        if store is None:
            self.state = self._load_local_state()
        else:
            self.state = self._load_remote_state()
            # Fail fast at boot: a bad token/repo/branch must not boot serving
            # an empty or stale database.  Admin reads still fall back to the
            # last good cache during a later GitHub outage.
            self._db_cache = self._fetch_remote_db()
            self._db_cache_expires = time.monotonic() + self.db_ttl

    # ------------------------------------------------------------ state

    def _load_local_state(self):
        state = {"schema": 1, "bindings": {}, "blocked": [], "global_blocked": False}
        try:
            if self.state_path.exists():
                raw = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    state["bindings"] = dict(raw.get("bindings") or {})
                    state["blocked"] = list(raw.get("blocked") or [])
                    state["global_blocked"] = bool(raw.get("global_blocked", False))
        except Exception as exc:
            raise SystemExit("cannot read activation state %s: %s" % (self.state_path, exc))
        return state

    def _load_remote_state(self):
        try:
            got = self.store.get_file(self.state_file)
        except Exception as exc:
            raise SystemExit("cannot load activation state from GitHub: %s" % exc)
        if got is None:
            self._state_sha = None
            return normalize_state(None)
        text, sha = got
        try:
            state = normalize_state(json.loads(text))
        except Exception as exc:
            raise SystemExit("invalid activation state in GitHub repo: %s" % exc)
        self._state_sha = sha
        return state

    def _reload_remote_state(self):
        try:
            got = self.store.get_file(self.state_file)
        except Exception as exc:
            raise StoreError("cannot reload activation state: %s" % exc)
        if got is None:
            raise StoreError("remote activation state file is missing")
        text, sha = got
        try:
            state = normalize_state(json.loads(text))
        except Exception as exc:
            raise StoreError("remote activation state is invalid: %s" % exc)
        self.state = state
        self._state_sha = sha

    @staticmethod
    def _state_text(state):
        return json.dumps(state, indent=2, sort_keys=True) + "\n"

    def _store_state(self, candidate, message):
        text = self._state_text(candidate)
        if self.store is None:
            try:
                self.state_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.state_path.with_name(self.state_path.name + ".tmp")
                tmp.write_text(text, encoding="utf-8")
                os.replace(tmp, self.state_path)
            except OSError as exc:
                raise StoreError("cannot write activation state: %s" % exc)
            return
        try:
            self._state_sha = self.store.put_file(
                self.state_file, text, self._state_sha, message)
        except StateConflict:
            raise
        except Exception as exc:
            raise StoreError("cannot persist activation state: %s" % exc)

    def _mutate_state(self, mutate, message):
        """Apply mutate(copy) -> ((status, payload), changed).

        The copy is persisted before it becomes live; on failure the live
        state is untouched (fail closed).  A remote conflict reloads the
        repo's state and re-applies the mutation on top of it.
        """
        with self.lock:
            for attempt in range(3):
                candidate = copy.deepcopy(self.state)
                result, changed = mutate(candidate)
                if result[0] >= 400:
                    return result
                if not changed:
                    self.state = candidate
                    return result
                try:
                    self._store_state(candidate, message)
                except StateConflict:
                    if attempt == 2:
                        return 503, {"ok": False, "error": "activation state conflict; retry"}
                    try:
                        self._reload_remote_state()
                    except StoreError:
                        return 503, {"ok": False, "error": "activation state store unavailable"}
                    continue
                except StoreError:
                    return 503, {"ok": False, "error": "activation state store unavailable"}
                self.state = candidate
                return result
            return 503, {"ok": False, "error": "activation state conflict; retry"}

    # -------------------------------------------------------------- db

    def _fetch_remote_db(self):
        got = self.store.get_file(self.db_file)
        if got is None:
            raise StoreError("license database not found in state repo: %s" % self.db_file)
        text, _sha = got
        return normalize_db(json.loads(text))

    def _load_db(self, force=False):
        if self.store is None:
            if not self.db_path.exists():
                raise RuntimeError("license database not found: %s" % self.db_path)
            return normalize_db(json.loads(self.db_path.read_text(encoding="utf-8")))

        with self.lock:
            now = time.monotonic()
            if not force and self._db_cache is not None and now < self._db_cache_expires:
                return copy.deepcopy(self._db_cache)
            if not force and self._db_cache is not None and now < self._db_retry_after:
                return copy.deepcopy(self._db_cache)
            try:
                db = self._fetch_remote_db()
            except Exception:
                # Keep serving the last good database for a short window; admin
                # writes still fail closed because they persist state remotely.
                self._db_retry_after = time.monotonic() + 5.0
                if self._db_cache is not None:
                    return copy.deepcopy(self._db_cache)
                raise
            self._db_cache = db
            self._db_cache_expires = time.monotonic() + self.db_ttl
            self._db_retry_after = 0.0
            return copy.deepcopy(db)

    @staticmethod
    def _expired(expires):
        if not expires:
            return False
        try:
            parsed = datetime.fromisoformat(str(expires).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return False
        return parsed.astimezone(timezone.utc) <= utc_now()

    def _user_for_hash(self, db, key_hash):
        for user in db.get("users", []):
            if str(user.get("hash", "")).lower() == key_hash.lower():
                return user
        return None

    def _check_status(self, db, key_hash):
        user = self._user_for_hash(db, key_hash)
        if user is None:
            return None, 404, "license key not recognised"
        if self.state.get("global_blocked") or not bool(db.get("global", True)):
            return None, 403, "access disabled by owner"
        if key_hash.lower() in {h.lower() for h in self.state.get("blocked", [])}:
            return None, 403, "license disabled"
        if not bool(user.get("enabled", True)):
            return None, 403, "license disabled"
        if self._expired(user.get("expires")):
            return None, 403, "license expired %s" % str(user.get("expires"))[:10]
        return user, 200, ""

    def health_payload(self):
        return {
            "ok": True,
            "service": "vold-activation",
            "store": "github" if self.store is not None else "local",
            "server_utc": fmt_iso(utc_now()),
        }

    @staticmethod
    def _ok_response(user, binding):
        return {
            "ok": True,
            "user_id": user.get("id", ""),
            "label": user.get("label", ""),
            "expires": user.get("expires"),
            "bound_at": binding.get("bound_at", ""),
            "server_utc": fmt_iso(utc_now()),
        }

    # ------------------------------------------------------------- client

    def api_activate(self, body):
        canonical = normalize_key(body.get("key"))
        if canonical is None:
            return 400, {"ok": False, "error": "license key not recognised"}
        hwid = str(body.get("hwid", "")).strip().lower()
        if not valid_hwid(hwid):
            return 400, {"ok": False, "error": "invalid device id"}
        hostname = str(body.get("hostname", ""))[:64]
        key_hash = hash_key(canonical)

        with self.lock:
            try:
                db = self._load_db()
            except Exception:
                return 500, {"ok": False, "error": "license database unavailable"}
            user, status, error = self._check_status(db, key_hash)
            if user is None:
                return status, {"ok": False, "error": error}

            now = fmt_iso(utc_now())
            user_id = str(user.get("id", ""))
            label = str(user.get("label", ""))
            persist_always = self.store is None

            def mutate(state):
                bindings = state["bindings"]
                binding = bindings.get(key_hash)
                if binding is not None and binding.get("hwid") != hwid:
                    return ((409, {"ok": False,
                                   "error": "license already activated on another device"}),
                            False)
                if binding is None:
                    binding = {
                        "user_id": user_id,
                        "label": label,
                        "hwid": hwid,
                        "hostname": hostname,
                        "bound_at": now,
                        "last_seen": now,
                    }
                    bindings[key_hash] = binding
                    return (200, self._ok_response(user, binding)), True
                changed = False
                if hostname and binding.get("hostname") != hostname:
                    binding["hostname"] = hostname
                    changed = True
                if binding.get("user_id") != user_id:
                    binding["user_id"] = user_id
                    changed = True
                if binding.get("label") != label:
                    binding["label"] = label
                    changed = True
                binding["last_seen"] = now
                return (200, self._ok_response(user, binding)), (changed or persist_always)

            return self._mutate_state(mutate, "vold: activate %s" % (user_id or "license"))

    def api_heartbeat(self, body):
        canonical = normalize_key(body.get("key"))
        if canonical is None:
            return 400, {"ok": False, "error": "license key not recognised"}
        hwid = str(body.get("hwid", "")).strip().lower()
        if not valid_hwid(hwid):
            return 400, {"ok": False, "error": "invalid device id"}
        key_hash = hash_key(canonical)

        with self.lock:
            try:
                db = self._load_db()
            except Exception:
                return 500, {"ok": False, "error": "license database unavailable"}
            user, status, error = self._check_status(db, key_hash)
            if user is None:
                return status, {"ok": False, "error": error}

            binding = self.state["bindings"].get(key_hash)
            if binding is None:
                return 403, {"ok": False, "error": "not activated"}
            if binding.get("hwid") != hwid:
                return 409, {"ok": False, "error": "license already activated on another device"}

            now = fmt_iso(utc_now())
            user_id = str(user.get("id", ""))
            label = str(user.get("label", ""))
            persist_always = self.store is None

            def mutate(state):
                current = state["bindings"].get(key_hash)
                if current is None:
                    return (403, {"ok": False, "error": "not activated"}), False
                if current.get("hwid") != hwid:
                    return ((409, {"ok": False,
                                   "error": "license already activated on another device"}),
                            False)
                current["last_seen"] = now
                current["user_id"] = user_id
                current["label"] = label
                # Remote mode keeps heartbeats in memory: no commit per poll.
                return (200, self._ok_response(user, current)), persist_always

            return self._mutate_state(mutate, "vold: heartbeat")

    # ------------------------------------------------------------- admin

    def _resolve_target(self, db, target):
        if target is None:
            return None
        text = str(target).strip()
        if not text:
            return None
        canonical = normalize_key(text)
        if canonical:
            return hash_key(canonical)
        lowered = text.lower()
        if re.fullmatch(r"[0-9a-f]{64}", lowered):
            return lowered
        for user in db.get("users", []):
            if str(user.get("id", "")) == text:
                return str(user.get("hash", "")).lower()
        for key_hash, binding in self.state.get("bindings", {}).items():
            if str(binding.get("user_id", "")) == text:
                return key_hash.lower()
        return None

    def admin_state(self):
        with self.lock:
            try:
                db = self._load_db(force=True)
            except Exception:
                return 500, {"ok": False, "error": "license database unavailable"}
            blocked = {h.lower() for h in self.state.get("blocked", [])}
            users = []
            for user in db.get("users", []):
                key_hash = str(user.get("hash", "")).lower()
                users.append({
                    "id": user.get("id", ""),
                    "label": user.get("label", ""),
                    "hash": key_hash,
                    "enabled": bool(user.get("enabled", True)),
                    "expires": user.get("expires"),
                    "blocked": key_hash in blocked,
                    "binding": self.state["bindings"].get(key_hash),
                })
            return 200, {
                "ok": True,
                "store": "github" if self.store is not None else "local",
                "global": bool(db.get("global", True)),
                "global_blocked": bool(self.state.get("global_blocked", False)),
                "users": users,
                "bindings": self.state["bindings"],
                "blocked": sorted(blocked),
            }

    def admin_disable(self, body):
        with self.lock:
            try:
                db = self._load_db(force=True)
            except Exception:
                return 500, {"ok": False, "error": "license database unavailable"}
            key_hash = self._resolve_target(db, body.get("target"))
            if key_hash is None:
                return 404, {"ok": False, "error": "unknown license target"}

            def mutate(state):
                blocked = {h.lower() for h in state.get("blocked", [])}
                changed = key_hash not in blocked
                blocked.add(key_hash)
                state["blocked"] = sorted(blocked)
                return (200, {"ok": True, "hash": key_hash, "blocked": True}), changed

            return self._mutate_state(mutate, "vold: disable %s" % key_hash[:12])

    def admin_enable(self, body):
        with self.lock:
            try:
                db = self._load_db(force=True)
            except Exception:
                return 500, {"ok": False, "error": "license database unavailable"}
            key_hash = self._resolve_target(db, body.get("target"))
            if key_hash is None:
                return 404, {"ok": False, "error": "unknown license target"}

            def mutate(state):
                blocked = {h.lower() for h in state.get("blocked", [])}
                changed = key_hash in blocked
                blocked.discard(key_hash)
                state["blocked"] = sorted(blocked)
                return (200, {"ok": True, "hash": key_hash, "blocked": False}), changed

            return self._mutate_state(mutate, "vold: enable %s" % key_hash[:12])

    def admin_global(self, body):
        if "off" not in body:
            return 400, {"ok": False, "error": "missing 'off' boolean"}
        desired = bool(body.get("off"))

        def mutate(state):
            changed = bool(state.get("global_blocked", False)) != desired
            state["global_blocked"] = desired
            return (200, {"ok": True, "global_blocked": desired}), changed

        return self._mutate_state(mutate, "vold: global %s" % ("off" if desired else "on"))

    def admin_unbind(self, body):
        with self.lock:
            target = body.get("target")
            if str(target).strip().lower() == "all":
                def mutate(state):
                    count = len(state["bindings"])
                    state["bindings"] = {}
                    return (200, {"ok": True, "unbound": count}), count > 0

                return self._mutate_state(mutate, "vold: unbind all")
            try:
                db = self._load_db(force=True)
            except Exception:
                return 500, {"ok": False, "error": "license database unavailable"}
            key_hash = self._resolve_target(db, target)
            if key_hash is None:
                return 404, {"ok": False, "error": "unknown license target"}

            def mutate(state):
                removed = 1 if state["bindings"].pop(key_hash, None) is not None else 0
                return (200, {"ok": True, "hash": key_hash, "unbound": removed}), removed > 0

            return self._mutate_state(mutate, "vold: unbind %s" % key_hash[:12])


# ------------------------------------------------------------------ http

def make_handler(server):
    class Handler(BaseHTTPRequestHandler):
        server_version = "VOLD-Activation/1.1"

        def log_message(self, fmt, *args):
            stamp = utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")
            sys.stderr.write("[%s] %s %s\n" % (stamp, self.address_string(), fmt % args))

        def _send(self, status, payload, head_only=False):
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if head_only:
                return
            try:
                self.wfile.write(body)
            except Exception:
                pass

        def _read_json(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                return None, (413, {"ok": False, "error": "request too large"})
            raw = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                return None, (400, {"ok": False, "error": "invalid json"})
            if not isinstance(data, dict):
                return None, (400, {"ok": False, "error": "invalid json object"})
            return data, None

        def _admin_ok(self):
            supplied = self.headers.get("X-Admin-Token", "")
            return hmac.compare_digest(supplied, server.token)

        def do_HEAD(self):
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send(200, server.health_payload(), head_only=True)
            else:
                self._send(404, {"ok": False, "error": "not found"}, head_only=True)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            try:
                if path == "/health":
                    self._send(200, server.health_payload())
                elif path == "/admin/state":
                    if not self._admin_ok():
                        self._send(401, {"ok": False, "error": "unauthorized"})
                        return
                    self._send(*server.admin_state())
                else:
                    self._send(404, {"ok": False, "error": "not found"})
            except Exception:
                self._send(500, {"ok": False, "error": "internal error"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            try:
                if path in ("/admin/disable", "/admin/enable", "/admin/global", "/admin/unbind"):
                    if not self._admin_ok():
                        self._send(401, {"ok": False, "error": "unauthorized"})
                        return
                    body, err = self._read_json()
                    if err:
                        self._send(*err)
                        return
                    handler = {
                        "/admin/disable": server.admin_disable,
                        "/admin/enable": server.admin_enable,
                        "/admin/global": server.admin_global,
                        "/admin/unbind": server.admin_unbind,
                    }[path]
                    self._send(*handler(body))
                    return

                if path in ("/api/activate", "/api/heartbeat"):
                    body, err = self._read_json()
                    if err:
                        self._send(*err)
                        return
                    handler = server.api_activate if path == "/api/activate" else server.api_heartbeat
                    self._send(*handler(body))
                    return

                self._send(404, {"ok": False, "error": "not found"})
            except Exception:
                self._send(500, {"ok": False, "error": "internal error"})

    return Handler


def load_or_create_token(token_file, env_token):
    if env_token:
        return env_token
    path = Path(token_file)
    try:
        if path.exists():
            token = path.read_text(encoding="utf-8").strip()
            if token:
                return token
        path.parent.mkdir(parents=True, exist_ok=True)
        token = secrets.token_hex(24)
        path.write_text(token + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
        return token
    except Exception as exc:
        raise SystemExit("cannot load/create admin token %s: %s" % (path, exc))


def github_store_from_env():
    repo = (os.environ.get("VOLD_GITHUB_STATE_REPO") or "").strip()
    if not repo:
        return None
    token = (os.environ.get("VOLD_GITHUB_STATE_TOKEN") or "").strip()
    if not token:
        raise SystemExit("VOLD_GITHUB_STATE_REPO is set but VOLD_GITHUB_STATE_TOKEN is empty")
    branch = (os.environ.get("VOLD_GITHUB_STATE_BRANCH") or "main").strip() or "main"
    api_base = (os.environ.get("VOLD_GITHUB_API_URL") or DEFAULT_GITHUB_API).strip()
    try:
        return GitHubRepoStore(repo, token, branch=branch, api_base=api_base)
    except ValueError as exc:
        raise SystemExit("invalid GitHub state configuration: %s" % exc)


def env_port():
    raw = (os.environ.get("PORT") or "").strip()
    if not raw:
        return 8787
    try:
        return int(raw)
    except ValueError:
        return 8787


def main(argv=None):
    here = Path(__file__).resolve().parent
    root = here.parent
    parser = argparse.ArgumentParser(description="VOLD activation server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=env_port())
    parser.add_argument("--db", default=str(root / "license-admin" / "licenses_db.json"))
    parser.add_argument("--state", default=str(here / "activation_state.json"))
    parser.add_argument("--token-file", default=str(here / "admin_token.txt"))
    args = parser.parse_args(argv)

    token = load_or_create_token(args.token_file,
                                 os.environ.get("VOLD_ACTIVATION_ADMIN_TOKEN", "").strip())
    store = github_store_from_env()
    state_file = (os.environ.get("VOLD_GITHUB_STATE_FILE") or "activation_state.json").strip()
    db_file = (os.environ.get("VOLD_GITHUB_DB_FILE") or "licenses_db.json").strip()
    db_ttl = env_float("VOLD_GITHUB_DB_TTL_SECONDS", 30.0)
    activation = ActivationServer(
        args.db, args.state, token, store=store,
        state_file=state_file or "activation_state.json",
        db_file=db_file or "licenses_db.json",
        db_ttl=db_ttl)
    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(activation))
    if store is not None:
        detail = "store=github:%s@%s state=%s db=%s ttl=%.0fs" % (
            store.repo, store.branch, activation.state_file, activation.db_file,
            activation.db_ttl)
    else:
        detail = "store=local db=%s state=%s" % (args.db, args.state)
    print("VOLD activation server on http://%s:%d  %s" % (
        args.host, args.port, detail), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
