"""Relay matching original XAM sign-in events to a local Metro profile service."""

import argparse
from getpass import getpass
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


EVENTS = {
    "METRO_LOCAL_SERVICE_PRESENCE=local": "online",
    "METRO_LOCAL_SERVICE_PRESENCE=offline": "offline",
}
XUID = re.compile(r"[0-9a-fA-F]{16}")


class LocalPresence:
    def __init__(self, port, key):
        self.port = port
        self.headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}

    def request(self, method, route, value=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            body = None if value is None else json.dumps(value)
            connection.request(method, route, body=body, headers=self.headers)
            with connection.getresponse() as response:
                if response.status != 200:
                    raise RuntimeError(f"local service returned HTTP {response.status}")
                return json.load(response)
        finally:
            connection.close()

    def verify_profile(self, profile_id):
        if self.request("GET", "/v1/profile")["id"] != profile_id:
            raise RuntimeError("the local key does not belong to the paired service profile")

    def set_presence(self, state):
        self.request("PUT", "/v1/presence", {"status": state})


def relay_events(lines, service, clock=time.monotonic):
    current = "offline"
    attempted = None
    next_attempt = 0
    try:
        for line in lines:
            state = EVENTS.get(line.strip())
            if state is None:
                continue
            now = clock()
            if (state == current and state == "offline") or (state == attempted and now < next_attempt):
                continue
            if state != current or state == "online":
                attempted = state
                next_attempt = now + 5
                try:
                    service.set_presence(state)
                except (OSError, http.client.HTTPException, RuntimeError) as error:
                    print(f"Metro presence update failed: {error}", file=sys.stderr)
                    continue
                current = state
                next_attempt = now + 20
    finally:
        if current == "online":
            try:
                service.set_presence("offline")
            except (OSError, http.client.HTTPException, RuntimeError) as error:
                print(f"Metro presence cleanup failed: {error}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path, help="path to the packaged dash_17559.exe")
    parser.add_argument("--profile", required=True, help="local service profile ID")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    guest_xuid = getpass("Paired guest XUID (16 hex digits): ").strip()
    if not XUID.fullmatch(guest_xuid) or int(guest_xuid, 16) == 0:
        parser.error("enter a nonzero local guest XUID")
    key = getpass("Local service profile key: ").strip()
    service = LocalPresence(args.port, key)
    try:
        service.verify_profile(args.profile)
        exe = args.exe.resolve(strict=True)
        env = dict(os.environ, X360_METRO_SERVICE_GUEST_XUID=guest_xuid)
        with subprocess.Popen([str(exe)], cwd=exe.parent, env=env, stderr=subprocess.PIPE,
                              text=True, errors="replace") as dashboard:
            print("Connected to local profile service. Waiting for matching XAM sign-in.", flush=True)
            relay_events(dashboard.stderr, service)
            return dashboard.wait()
    except (OSError, http.client.HTTPException, RuntimeError) as error:
        parser.exit(1, f"Metro connection failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
