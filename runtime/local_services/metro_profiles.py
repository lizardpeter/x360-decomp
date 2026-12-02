"""Loopback profile and presence service for the hosted Metro runtime."""

import argparse
from contextlib import closing
import hashlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import sqlite3
import time
import uuid


LOOPBACK = "127.0.0.1"
PRESENCE_SECONDS = 90
DISPLAY_NAME = re.compile(r"[A-Za-z][A-Za-z0-9 ]{0,14}")
PROFILE_KEY = re.compile(r"[A-Za-z0-9_-]{43}")


def key_digest(key):
    return hashlib.sha256(key.encode("ascii")).digest()


class Profiles:
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("""
                CREATE TABLE IF NOT EXISTS local_profiles (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT UNIQUE COLLATE NOCASE NOT NULL,
                    key_digest BLOB UNIQUE NOT NULL,
                    presence TEXT,
                    presence_until REAL
                )
            """)

    def create(self, name):
        if name != name.strip() or DISPLAY_NAME.fullmatch(name) is None:
            raise ValueError("use 1 to 15 ASCII letters, digits or spaces, starting with a letter")
        profile = {"id": uuid.uuid4().hex, "name": name}
        key = secrets.token_urlsafe(32)
        with closing(sqlite3.connect(self.path)) as database, database:
            row = database.execute("""
                INSERT INTO local_profiles (id, name, key_digest) VALUES (?, ?, ?)
                ON CONFLICT(name) DO NOTHING
            """, (profile["id"], name, key_digest(key)))
            if row.rowcount != 1:
                raise ValueError("that local profile name is already in use")
        return profile, key

    def authenticate(self, key):
        if PROFILE_KEY.fullmatch(key) is None:
            return None
        with closing(sqlite3.connect(self.path)) as database:
            row = database.execute(
                "SELECT id, name FROM local_profiles WHERE key_digest = ?", (key_digest(key),)
            ).fetchone()
        return {"id": row[0], "name": row[1]} if row else None

    def set_presence(self, profile_id, state):
        until = None if state is None else self.clock() + PRESENCE_SECONDS
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute(
                "UPDATE local_profiles SET presence = ?, presence_until = ? WHERE id = ?",
                (state, until, profile_id),
            )

    def presence(self):
        now = self.clock()
        with closing(sqlite3.connect(self.path)) as database:
            rows = database.execute("""
                SELECT id, name, presence FROM local_profiles
                WHERE presence_until > ? AND presence_until <= ?
                ORDER BY name COLLATE NOCASE
            """, (now, now + PRESENCE_SECONDS)).fetchall()
        return [{"id": profile_id, "name": name, "status": state}
                for profile_id, name, state in rows]


class LocalService(ThreadingHTTPServer):
    def __init__(self, profiles, port):
        self.profiles = profiles
        super().__init__((LOOPBACK, port), LocalRequest)


class LocalRequest(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, format, *args):
        # Request targets and authorization headers are private local data.
        pass

    def reply(self, status, value):
        data = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def require_profile(self):
        scheme, _, key = self.headers.get("Authorization", "").partition(" ")
        profile = self.server.profiles.authenticate(key) if scheme.lower() == "bearer" else None
        if profile is None:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "local profile key required"})
        return profile

    def do_GET(self):
        if self.path not in ("/v1/profile", "/v1/presence"):
            self.reply(HTTPStatus.NOT_FOUND, {"error": "unknown route"})
            return
        profile = self.require_profile()
        if profile is not None:
            result = (profile if self.path == "/v1/profile"
                      else {"profiles": self.server.profiles.presence()})
            self.reply(HTTPStatus.OK, result)

    def do_PUT(self):
        if self.path != "/v1/presence":
            self.reply(HTTPStatus.NOT_FOUND, {"error": "unknown route"})
            return
        profile = self.require_profile()
        if profile is None:
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if self.headers.get_content_type() != "application/json" or not 0 < length <= 256:
                raise ValueError
            value = json.loads(self.rfile.read(length))
            if not isinstance(value, dict) or value.keys() != {"status"}:
                raise ValueError
            state = value["status"]
            if state not in ("online", "away", "offline"):
                raise ValueError
        except (ValueError, TimeoutError):
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "expected a local presence status"})
            return
        self.server.profiles.set_presence(profile["id"], None if state == "offline" else state)
        self.reply(HTTPStatus.OK, {"status": state})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="create a local profile and print its private key")
    create.add_argument("name")
    serve = commands.add_parser("serve", help="serve profiles and presence on loopback")
    serve.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        profiles = Profiles(args.database)
        if args.command == "create":
            profile, key = profiles.create(args.name)
            print(json.dumps({"profile": profile, "key": key}))
            return
        with LocalService(profiles, args.port) as server:
            print(f"Metro local service listening at http://{LOOPBACK}:{server.server_port}",
                  flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return
    except (OSError, sqlite3.Error, ValueError, OverflowError) as error:
        parser.exit(1, f"Metro local service: {error}\n")


if __name__ == "__main__":
    main()
