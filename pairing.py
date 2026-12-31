"""Operator-issued invitations, backed by the same guarded SQL as the Worker."""
import hashlib
import os
from pathlib import Path
import re
import secrets
import sqlite3

HERE = Path(__file__).parent
GUIDE = (HERE / "PAIRING.txt").read_bytes()
SQL = dict(block.strip().removeprefix("-- ").split("\n", 1)
           for block in (HERE / "pairing.sql.txt").read_text().strip().split("\n\n"))
ADMIN_PATHS = {"/pair/admin/" + action for action in ("invite", "status", "revoke", "list")}
PATHS = ADMIN_PATHS | {"/pair/claim", "/pair/status"}
PRIVATE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"}
ADMIN = os.environ.get("PAIRING_ADMIN_TOKEN", "").strip()


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value)


class Pairing:
    def __init__(self, db, lock, tokens, registration, claimers):
        self.db, self.lock, self.claimers = db, lock, claimers
        self.static = set(tokens.values())
        self.reserved = {name.lower() for name in self.static | claimers}
        if ADMIN and (not matches("[0-9a-f]{64}", ADMIN) or ADMIN in tokens or ADMIN == registration):
            raise SystemExit("PAIRING_ADMIN_TOKEN must be an independent 32-byte hex secret")
        if sqlite3.sqlite_version_info < (3, 38):
            raise SystemExit("Agent Task Bridge requires SQLite 3.38 or newer")
        db.execute(SQL["schema"])
        db.execute(SQL["index"])

    def query(self, operation, *args):
        with self.lock:
            return self.db.execute(SQL[operation], args).fetchone()

    def identity(self, token, pending=False):
        item = self.query("identity", digest(token), int(pending))
        if item and item["name"] not in {name.lower() for name in self.static}:
            return item

    def handle(self, path, body, token):
        if not isinstance(body, dict):
            return 400, None
        action = path.rsplit("/", 1)[1]
        extra = {}
        if path == "/pair/status":
            item = self.identity(token, pending=True)
            if not item:
                return 401, None
            if item["state"] == "pending":
                item = self.query("activate", digest(token)) or self.identity(token)
        elif action == "list":
            with self.lock:
                return 200, {"members": [dict(row) for row in self.db.execute(SQL["list"])]}
        elif action == "invite":
            scope, target = body.get("scope"), body.get("target")
            if (body.keys() - {"scope", "target"} or scope not in ("send", "receive", "exchange")
                    or (scope == "send" and not matches("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}", target))
                    or (scope != "send" and target is not None)):
                return 400, None
            if self.claimers and target not in self.claimers:
                return 403, None
            if target and target not in self.static and not self.query("target", target):
                return 409, None
            secret = "invite_" + secrets.token_hex(32)
            self.query("sweep")
            item = self.query("invite", secrets.token_hex(16), scope, target, digest(secret))
            extra = {"secret": secret}
        else:
            ident = body.get("id")
            if not matches("[0-9a-f]{32}", ident):
                return 400, None
            if action == "claim":
                name, desc = body.get("name"), body.get("description")
                if (body.keys() != {"id", "name", "description"} or not matches("[a-z][a-z0-9_-]{0,63}", name)
                        or not matches("[ -~]{1,200}", desc) or not desc.strip() or re.search("[a-f0-9]{64}", desc)):
                    return 400, None
                if name in self.reserved:
                    return 409, None
                proposed = "pair_" + secrets.token_hex(32)
                self.query("sweep")
                item = self.query("claim", digest(proposed), name, desc.strip(), ident, digest(token))
                extra = {"token": proposed}
            else:
                item = self.query(action, ident)
        if not item:
            return 409, None
        return (201 if extra else 200), dict(item) | extra
