"""The Xbox Live tokens the online modules ask for as JSON, before they call a web service.

My Activity (Dash.Social.lex) signs its own requests: it trades the member's Windows Live ticket
for a user token, and that for a token for the service it calls:

  POST https://user.auth.xboxlive.com/user/authenticate
    {"RelyingParty", "TokenType", "Properties": {"AuthMethod": "RPS", "SiteName", "RpsTicket"}}
    -> {"Token", "DisplayClaims": {"xui": [{"uhs"}]}, "XErr": 0}
  POST https://xsts.auth.xboxlive.com/xsts/authorize
    {"RelyingParty", "TokenType", "Properties": {"SandboxId", "UserTokens": ["..."]}}
    -> the same, with the member's agg, gtg, prv and xid beside uhs

The requests that follow carry "Authorization: XBL3.0 x=<uhs>;<token>". Tokens are opaque to the
console, which keeps at most 2,500 characters of one; the service records those it issues
(state/xtokens.json, not in git).
"""
from __future__ import annotations

import datetime
import json
import logging
import os
import threading
from pathlib import Path

import accounts
import liveid
import userservices

LOG = logging.getLogger("live.xtoken")
STATE = Path(__file__).resolve().parent / "state"
HOSTS = {"user.auth.xboxlive.com": "/user/authenticate",
         "xsts.auth.xboxlive.com": "/xsts/authorize"}
LIFETIME = datetime.timedelta(hours=16)
_LOCK = threading.Lock()


def _load(state: Path) -> dict:
    path = state / "xtokens.json"
    return json.loads(path.read_text()) if path.exists() else {}


def _issue(state: Path, kind: str, xuid: str, relying_party: str, claims: dict) -> dict:
    now = datetime.datetime.now(datetime.timezone.utc)
    token = os.urandom(48).hex()
    form = "%Y-%m-%dT%H:%M:%SZ"
    with _LOCK:
        tokens = {k: v for k, v in _load(state).items() if v["until"] > now.strftime(form)}
        tokens[token] = {"kind": kind, "xuid": xuid, "relying_party": relying_party,
                         "until": (now + LIFETIME).strftime(form)}
        state.mkdir(parents=True, exist_ok=True)
        (state / "xtokens.json").write_text(json.dumps(tokens, indent=1))
    LOG.info("%s token for XUID %s, for %s", kind, xuid, relying_party)
    return {"IssueInstant": now.strftime(form), "NotAfter": (now + LIFETIME).strftime(form),
            "Token": token, "DisplayClaims": {"xui": [claims]}, "XErr": 0}


def _refuse(why: str) -> tuple[str, bytes]:
    LOG.warning("refused: %s", why)
    return "401 Unauthorized", b""


def user_hash(xuid: str) -> str:
    """The number that names the member in the header; it only has to be theirs alone."""
    return str(int(xuid, 16))


def answer(host: str, method: str, path: str, body: bytes,
           state: Path | None = None) -> tuple[str, bytes]:
    state = state or STATE
    if method != "POST" or path.split("?", 1)[0].lower() != HOSTS[host]:
        LOG.warning("no answer for %s https://%s%s", method, host, path)
        return "404 Not Found", b""
    try:
        request = json.loads(body)
        party, properties = request["RelyingParty"], request["Properties"]
        if HOSTS[host] == "/user/authenticate":
            ticket = properties["RpsTicket"]
        else:
            with _LOCK:
                held = [_load(state).get(token) for token in properties["UserTokens"]]
    except (ValueError, KeyError, TypeError) as error:
        LOG.warning("not a token request (%s: %s)", type(error).__name__, error)
        return "400 Bad Request", b""
    if HOSTS[host] == "/user/authenticate":
        xuid = liveid.ticket_member(ticket)
        if xuid is None:
            return _refuse("the Windows Live ticket is not one the service issued")
        answered = _issue(state, "user", xuid, party, {"uhs": user_hash(xuid)})
    else:
        if len(held) != 1 or held[0] is None or held[0]["kind"] != "user":
            return _refuse("the user token is not one the service issued")
        xuid = held[0]["xuid"]
        account = next((a for a in accounts.load().values() if a["xuid"] == xuid), None)
        if account is None:
            return _refuse(f"no account has the XUID {xuid}")
        held_privileges = userservices.group_privileges(userservices.GROUP_ADULT)
        answered = _issue(state, "service", xuid, party, {
            "uhs": user_hash(xuid), "xid": str(int(xuid, 16)), "gtg": account["gamertag"],
            "agg": "Adult",
            "prv": " ".join(str(p) for p, granted in sorted(held_privileges.items()) if granted)})
    return "200 OK", json.dumps(answered).encode()
