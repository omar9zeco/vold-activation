#!/usr/bin/env python3
"""Admin CLI for the VOLD Activation Server.

Usage:
  python activation_admin.py state
  python activation_admin.py disable <user-id | key | hash>
  python activation_admin.py enable  <user-id | key | hash>
  python activation_admin.py global off|on
  python activation_admin.py unbind <user-id | key | hash | all>

Server URL: --url, VOLD_ACTIVATION_URL, or http://127.0.0.1:8787
Admin token: --token, VOLD_ACTIVATION_ADMIN_TOKEN, or activation-server/admin_token.txt
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read_token(args):
    if args.token:
        return args.token
    env = os.environ.get("VOLD_ACTIVATION_ADMIN_TOKEN", "").strip()
    if env:
        return env
    path = Path(args.token_file)
    if not path.exists():
        raise SystemExit("admin token not found: %s (start the server first)" % path)
    return path.read_text(encoding="utf-8").strip()


def call(args, method, path, body=None):
    url = args.url.rstrip("/") + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "VOLD-Admin/1.0")
    req.add_header("X-Admin-Token", read_token(args))
    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as resp:
            raw = resp.read().decode("utf-8")
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        status = exc.code
    except Exception as exc:
        raise SystemExit("activation server unreachable: %s" % exc)
    try:
        payload = json.loads(raw)
    except Exception:
        payload = {"ok": False, "error": raw}
    return status, payload


def main(argv=None):
    parser = argparse.ArgumentParser(description="VOLD activation server admin")
    parser.add_argument("--url", default=os.environ.get("VOLD_ACTIVATION_URL", "http://127.0.0.1:8787"))
    parser.add_argument("--token", default=None)
    parser.add_argument("--token-file", default=str(HERE / "admin_token.txt"))
    parser.add_argument("--timeout", type=float, default=60.0,
                        help="HTTP timeout seconds (free-tier cold start)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("state")

    for name in ("disable", "enable", "unbind"):
        p = sub.add_parser(name)
        p.add_argument("target")

    p = sub.add_parser("global")
    p.add_argument("state", choices=["on", "off"])

    args = parser.parse_args(argv)

    if args.cmd == "state":
        status, payload = call(args, "GET", "/admin/state")
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif args.cmd == "disable":
        status, payload = call(args, "POST", "/admin/disable", {"target": args.target})
        print(json.dumps(payload, sort_keys=True))
    elif args.cmd == "enable":
        status, payload = call(args, "POST", "/admin/enable", {"target": args.target})
        print(json.dumps(payload, sort_keys=True))
    elif args.cmd == "unbind":
        status, payload = call(args, "POST", "/admin/unbind", {"target": args.target})
        print(json.dumps(payload, sort_keys=True))
    else:
        status, payload = call(args, "POST", "/admin/global", {"off": args.state == "off"})
        print(json.dumps(payload, sort_keys=True))
    return 0 if 200 <= status < 300 and payload.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
