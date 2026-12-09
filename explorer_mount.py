"""Mount the upstream file explorer (misc/file-explorer/server.py) behind Google OAuth.

Upstream gates by Tailscale IP. Here the bot's Flask app owns Google login
(file_browser.py) and this module swaps the explorer's identity layer for the
OAuth session:

- No session → redirect to /files/login (the existing Google flow).
- Developers (file_browser._DEVELOPERS) are ring 1: supervisor pages
  (conversations, models, tasks, git buttons) unlock.
- Everyone else on the domain is ring 2 and sees what the old browser let
  editors see (file_browser._is_hidden_for_editor).
- Secrets are denied for everyone (file_browser._is_sensitive plus a few
  machine-level paths the old browser never listed).

dispatcher() returns a WSGI app: bot-owned paths go to the bot's Flask app,
everything else to the explorer.
"""

from __future__ import annotations

import os
import pathlib
import sys

from flask import Response, redirect, request, session

import file_browser

EXPLORER_DIR = pathlib.Path(__file__).resolve().parent / "misc" / "file-explorer"

# Paths the bot app keeps; everything else is the explorer.
_BOT_PREFIXES = ("/slack/", "/internal/", "/files", "/auth/", "/health")

# Denied for everyone, developers included, on top of file_browser._is_sensitive.
_EXTRA_DENIED_TOP = {"secrets", "gh-config", "vnc-passwd-plain", "lost+found"}

# Request fields that carry a filesystem path, checked before any route runs.
_PATH_ARGS = ("path", "dir", "dest")
_PATH_LISTS = ("paths",)


def _email() -> str:
    return session.get("user_email", "").lower()


def _denied(path_str: str, ring: int) -> bool:
    try:
        p = pathlib.Path(path_str).resolve()
        rel = p.relative_to(file_browser._ROOT)
    except (ValueError, OSError):
        return True
    if rel.parts and rel.parts[0] in _EXTRA_DENIED_TOP:
        return True
    if file_browser._is_sensitive(p):
        return True
    if ring > 1 and file_browser._is_hidden_for_editor(p):
        return True
    return False


def _load_explorer():
    root = str(file_browser._ROOT)
    os.environ.setdefault("FILE_EXPLORER_BASE_DIR", root)
    os.environ.setdefault("FILE_EXPLORER_NAME", "Andy")
    os.environ.setdefault("FILE_EXPLORER_BOT_DIR", str(pathlib.Path(__file__).resolve().parent))
    os.environ.setdefault("FILE_EXPLORER_BOT_PYTHON", sys.executable)
    os.environ.setdefault("FILE_EXPLORER_CONVERSATIONS_DIR", "/data/.claude/projects/-data")
    os.environ.setdefault("FILE_EXPLORER_TRUST_BATTERY_DIR", "/data/home/andy/trust-battery")
    os.environ.setdefault("FILE_EXPLORER_SLACK_TEAM", "everytocompany")
    team = ("U0AH2TTHDK8:Nityesh,U0AHTFQQ8SH:Kate,U0AHTFPNELD:Eleanor,"
            "U0AJ9RSCJF3:Katie,U0ALTES2AJ2:Laura")
    os.environ.setdefault("FILE_EXPLORER_DM_USERS", team)
    os.environ.setdefault("FILE_EXPLORER_SLACK_USERS", team)
    sys.path.insert(0, str(EXPLORER_DIR))
    import server  # noqa: E402  (upstream module, kept unmodified)

    server._SEARCH_SKIP_DIRS.update({
        "playwright", "chrome-profile", "bun-global", "node", "node-v20.18.1-linux-x64",
        "dev-browser-daemon", "gws", "secrets", "gh-config", "lost+found", "bin",
    })

    def get_visitor():
        email = _email()
        name = session.get("user_name") or email or "Visitor"
        ring = 1 if email in file_browser._DEVELOPERS else 2
        return {"name": name, "ring": ring}

    def is_path_allowed(path_str, ring):
        return not _denied(path_str, ring)

    server.get_visitor = get_visitor
    server.is_path_allowed = is_path_allowed

    app = server.app
    app.secret_key = os.environ["FLASK_SECRET_KEY"]  # same signed session cookie as the bot app

    # Upstream's IP gate runs first; replace it with the OAuth gate.
    funcs = app.before_request_funcs.setdefault(None, [])
    funcs[:] = [f for f in funcs if f.__name__ != "_tailnet_only"]

    def _oauth_gate():
        email = _email()
        if not email.endswith("@" + file_browser._ALLOWED_DOMAIN.lower()):
            if request.method == "GET" and not request.path.startswith("/api/"):
                return redirect("/files/login")
            return Response("Sign in at /files/login", status=401)
        ring = get_visitor()["ring"]
        candidates = []
        if request.view_args and request.view_args.get("filepath"):
            candidates.append("/" + request.view_args["filepath"])
        candidates += [request.args.get(k) for k in _PATH_ARGS]
        body = request.get_json(silent=True) if request.is_json else None
        if isinstance(body, dict):
            candidates += [body.get(k) for k in _PATH_ARGS]
            for k in _PATH_LISTS:
                if isinstance(body.get(k), list):
                    candidates += body[k]
        for c in candidates:
            if isinstance(c, str) and c and _denied(c, ring):
                return Response("Access denied", status=403)
        return None

    funcs.insert(0, _oauth_gate)
    return app


def dispatcher(bot_app):
    """WSGI app: bot routes to bot_app, the rest to the explorer."""
    from werkzeug.middleware.proxy_fix import ProxyFix

    explorer = _load_explorer()

    @bot_app.before_request
    def _old_browser_redirect():
        # The old /files/ browser is retired; keep its links working.
        path = request.path
        if not path.startswith("/files") or path in ("/files/login", "/files/logout"):
            return None
        sub = path[len("/files"):].strip("/")
        if sub.startswith("conversations"):
            return redirect("/" + sub)
        return redirect("/browse" + str(file_browser._ROOT / sub) if sub else "/")

    bot_wsgi = bot_app.wsgi_app
    explorer_wsgi = ProxyFix(explorer.wsgi_app, x_proto=1, x_host=1)

    def app(environ, start_response):
        path = environ.get("PATH_INFO", "")
        if path.startswith(_BOT_PREFIXES):
            return bot_wsgi(environ, start_response)
        return explorer_wsgi(environ, start_response)

    return app
