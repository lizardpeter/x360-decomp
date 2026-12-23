"""The Windows Live ID login service, as the 17559 Live ID client (User-Agent MSMSGS) uses it.

XAM's Live ID flow (state machine 8199AA88) runs in steps, each a request to this service:

  1  GET  https://nexus.passport.com/federationmetadata/2006-12/FederationMetaData.xml
          the WS-Trust endpoint: <fed:Federation><fed:TargetServiceEndpoint><wsa:Address>
  4  GET  https://login.live.com/.well-known/openid-configuration
          the OAuth token endpoint: "token_endpoint": "<url>" (819A2060 reads the quoted value)
  40 POST https://login.live.com/ppsecure/deviceaddcredential.srf   (only for a new console)
          <DeviceAddRequest>...<Membername>11<device></Membername><Password>...</Password>
          -> <DeviceAddResponse Success="true"><puid>HEX</puid> (81998CC0)
  100 POST <RST endpoint>, a RequestSecurityToken for http://Passport.NET/tb with the device's
          UsernameToken (Id "devicesoftware")
          -> <S:Body><wst:RequestSecurityTokenResponse ...><wst:RequestedSecurityToken>TOKEN
             </wst:RequestedSecurityToken>, <wst:Lifetime><wsu:Created>/<wsu:Expires> (81999520)
  400 POST <RST endpoint>, the member's RequestSecurityToken: their UsernameToken (Id "user")
          and the device token, for a service target and policy
          -> <wst:RequestedSecurityToken><wsse:BinarySecurityToken Id="Compact0">TOKEN
             </wsse:BinarySecurityToken>, <wst:RequestedProofToken><wst:BinarySecret>KEY
             </wst:BinarySecret>, <wst:Lifetime> (81999660)
  1000 POST <token endpoint>, OAuth grant_type=refresh_token (or password)
          -> "access_token", "refresh_token", "expires_in"; "invalid_grant" on refusal

Every step is logged in full. Steps the service does not answer yet are refused explicitly.
"""

from __future__ import annotations

import base64
import datetime
import json
import logging
import os
import re
import threading
from pathlib import Path

LOG = logging.getLogger("live")

STATE = Path(__file__).resolve().parent / "state"
LOGIN_HOST = "login.live.com"
RST_PATH = "/RST2.srf"
TOKEN_PATH = "/oauth20_token.srf"
OPENID_PATH = "/.well-known/openid-configuration"
DEVICE_ADD_PATH = "/ppsecure/deviceaddcredential.srf"
FEDERATION_METADATA_PATH = "/federationmetadata/2006-12/FederationMetaData.xml"
TOKEN_LIFETIME = datetime.timedelta(hours=24)

_LOCK = threading.Lock()


def _devices_path() -> Path:
    return STATE / "liveid-devices.json"


def _load_devices() -> dict:
    path = _devices_path()
    return json.loads(path.read_text()) if path.exists() else {}


def _save_devices(devices: dict) -> None:
    STATE.mkdir(exist_ok=True)
    _devices_path().write_text(json.dumps(devices, indent=2))


def federation_metadata() -> bytes:
    return ('<?xml version="1.0" encoding="utf-8"?>'
            '<fed:FederationMetadata xmlns:fed="http://schemas.xmlsoap.org/ws/2006/12/federation"'
            ' xmlns:wsa="http://www.w3.org/2005/08/addressing">'
            '<fed:Federation>'
            '<fed:TargetServiceEndpoint>'
            f'<wsa:Address>https://{LOGIN_HOST}{RST_PATH}</wsa:Address>'
            '</fed:TargetServiceEndpoint>'
            '</fed:Federation>'
            '</fed:FederationMetadata>').encode("ascii")


def openid_configuration() -> bytes:
    return json.dumps({
        "issuer": f"https://{LOGIN_HOST}",
        "token_endpoint": f"https://{LOGIN_HOST}{TOKEN_PATH}",
    }).encode("ascii")


def _element(text: str, name: str) -> str | None:
    match = re.search(f"<{re.escape(name)}(?:\\s[^>]*)?>(.*?)</{re.escape(name)}>", text, re.S)
    return match.group(1) if match else None


def device_add(body: bytes) -> bytes:
    """Registers the console's Live ID device credential and gives the device its PUID."""
    text = body.decode("utf-8", errors="replace")
    member, password = _element(text, "Membername"), _element(text, "Password")
    if not member or not password:
        raise ValueError("DeviceAddRequest without a member name and password")
    with _LOCK:
        devices = _load_devices()
        device = devices.get(member)
        if device is None:
            device = {"puid": f"{int.from_bytes(os.urandom(8), 'big') | 1 << 52:016X}"}
        device["password"] = password
        devices[member] = device
        _save_devices(devices)
    LOG.info("Live ID device %s registered, PUID %s", member, device["puid"])
    return (f'<?xml version="1.0" encoding="utf-8"?><DeviceAddResponse Success="true">'
            f'<puid>{device["puid"]}</puid></DeviceAddResponse>').encode("ascii")


def _timestamps() -> tuple[str, str]:
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return now.strftime(fmt), (now + TOKEN_LIFETIME).strftime(fmt)


def _rstr(inner: str) -> bytes:
    created, expires = _timestamps()
    return ('<?xml version="1.0" encoding="utf-8"?>'
            '<S:Envelope xmlns:S="http://www.w3.org/2003/05/soap-envelope"'
            ' xmlns:wst="http://schemas.xmlsoap.org/ws/2005/02/trust"'
            ' xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-'
            'secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-'
            'wssecurity-utility-1.0.xsd"><S:Body>'
            '<wst:RequestSecurityTokenResponse>'
            f'{inner}'
            f'<wst:Lifetime><wsu:Created>{created}</wsu:Created>'
            f'<wsu:Expires>{expires}</wsu:Expires></wst:Lifetime>'
            '</wst:RequestSecurityTokenResponse></S:Body></S:Envelope>').encode("ascii")


def request_security_token(body: bytes) -> bytes | None:
    """Answers the device's RequestSecurityToken; the member's is not answered yet (None)."""
    text = body.decode("utf-8", errors="replace")
    token_id = re.search(r'<wsse:UsernameToken wsu:Id="([^"]+)"', text)
    username = _element(text, "wsse:Username")
    password = _element(text, "wsse:Password")
    kind = token_id.group(1) if token_id else None
    if kind == "devicesoftware":
        with _LOCK:
            device = _load_devices().get(username or "")
        if device is None or device.get("password") != password:
            LOG.warning("Live ID device token refused: unknown device %s", username)
            return None
        token = base64.b64encode(b"x360-decomp device " + os.urandom(48)).decode("ascii")
        with _LOCK:
            devices = _load_devices()
            devices[username]["token"] = token
            _save_devices(devices)
        LOG.info("Live ID device token issued to %s", username)
        return _rstr(f"<wst:RequestedSecurityToken>{token}</wst:RequestedSecurityToken>")
    if kind == "user":
        return member_token(text, username or "", password or "")
    LOG.warning("Live ID RequestSecurityToken for %s (%s) is not answered", kind, username)
    return None


def _tickets_path() -> Path:
    return STATE / "liveid-tickets.json"


def member_token(text: str, member: str, password: str) -> bytes | None:
    """The member's ticket for the service the request applies to, with its proof key."""
    import accounts  # the Live accounts and their Windows Live IDs
    account = next((a for a in accounts.load().values()
                    if a.get("passport", "").lower() == member.lower()), None)
    if account is None or account.get("passport_password") != password:
        LOG.warning("Live ID member token refused: no account with member name %s and that "
                    "password", member)
        return None
    device_token = re.search(r'<wsse:BinarySecurityToken ValueType="urn:liveid:device"[^>]*>'
                             r'(.*?)</wsse:BinarySecurityToken>', text, re.S)
    with _LOCK:
        devices = _load_devices()
    if not device_token or not any(d.get("token") == device_token.group(1)
                                   for d in devices.values()):
        LOG.warning("Live ID member token refused: the device token is not one the service "
                    "issued")
        return None
    body = text[text.find("<s:Body>"):]
    target = re.search(r"<wsa:Address>(.*?)</wsa:Address>", body, re.S)
    policy = re.search(r'<wsp:PolicyReference URI="([^"]*)"', body)
    ticket = "t=" + base64.b64encode(b"x360-decomp member " + os.urandom(48)).decode("ascii")
    proof = base64.b64encode(os.urandom(32)).decode("ascii")
    with _LOCK:
        path = _tickets_path()
        tickets = json.loads(path.read_text()) if path.exists() else {}
        tickets[ticket] = {"member": member, "xuid": account["xuid"], "proof": proof,
                           "target": target.group(1) if target else "",
                           "policy": policy.group(1) if policy else ""}
        STATE.mkdir(exist_ok=True)
        path.write_text(json.dumps(tickets, indent=2))
    LOG.info("Live ID member token issued to %s (XUID %s) for %s, policy %s", member,
             account["xuid"], target.group(1) if target else None,
             policy.group(1) if policy else None)
    return _rstr("<wst:TokenType>urn:passport:compact</wst:TokenType>"
                 "<wsp:AppliesTo xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\">"
                 "<wsa:EndpointReference xmlns:wsa=\"http://www.w3.org/2005/08/addressing\">"
                 f"<wsa:Address>{target.group(1) if target else ''}</wsa:Address>"
                 "</wsa:EndpointReference></wsp:AppliesTo>"
                 "<wst:RequestedSecurityToken>"
                 f'<wsse:BinarySecurityToken Id="Compact0">{ticket}</wsse:BinarySecurityToken>'
                 "</wst:RequestedSecurityToken>"
                 "<wst:RequestedProofToken>"
                 f"<wst:BinarySecret>{proof}</wst:BinarySecret>"
                 "</wst:RequestedProofToken>")


def _access_path() -> Path:
    return STATE / "liveid-access.json"


def ticket_member(ticket: str) -> str | None:
    """The XUID of the member a compact ticket or an access token was issued to."""
    import accounts
    with _LOCK:
        tickets, access = ({}, {})
        if _tickets_path().exists():
            tickets = json.loads(_tickets_path().read_text())
        if _access_path().exists():
            access = json.loads(_access_path().read_text())
    # A relying party may name the kind of ticket in front of it ("d=", "t=").
    for form in (ticket, ticket[2:] if ticket[:2] in ("d=", "t=") else ticket):
        if form in tickets:
            return tickets[form]["xuid"]
        if form in access:
            member = access[form]["member"].lower()
            return next((a["xuid"] for a in accounts.load().values()
                         if a.get("passport", "").lower() == member), None)
    return None


def _refresh_path() -> Path:
    return STATE / "liveid-refresh.json"


def oauth_token(body: bytes) -> tuple[str, bytes]:
    """The OAuth token endpoint: a refresh_token grant for a refresh token the service issued,
    or a password grant for an account's Windows Live ID; anything else is invalid_grant."""
    import urllib.parse
    import accounts
    form = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode("ascii", "replace")).items()}
    grant, scope = form.get("grant_type", ""), form.get("scope", "")
    with _LOCK:
        path = _refresh_path()
        refresh = json.loads(path.read_text()) if path.exists() else {}
    member = None
    if grant == "refresh_token":
        # XAM sends the token as it got it, not form encoded, so a "+" arrives here as a space.
        # Tokens issued now have none; profiles made before may hold one that does.
        member = refresh.get(form.get("refresh_token", "").replace(" ", "+"), {}).get("member")
    elif grant == "password":
        account = next((a for a in accounts.load().values()
                        if a.get("passport", "").lower() == form.get("username", "").lower()),
                       None)
        if account and account.get("passport_password") == form.get("password"):
            member = account["passport"]
    if member is None:
        LOG.warning("Live ID OAuth %s grant refused (scope %s)", grant, scope)
        return "400 Bad Request", json.dumps({"error": "invalid_grant"}).encode("ascii")
    access = base64.b64encode(b"x360-decomp access " + os.urandom(48)).decode("ascii")
    new_refresh = base64.urlsafe_b64encode(b"x360-decomp refresh " + os.urandom(48)).decode("ascii")
    with _LOCK:
        refresh[new_refresh] = {"member": member, "scope": scope}
        STATE.mkdir(exist_ok=True)
        _refresh_path().write_text(json.dumps(refresh, indent=2))
        held = json.loads(_access_path().read_text()) if _access_path().exists() else {}
        held[access] = {"member": member, "scope": scope}
        _access_path().write_text(json.dumps(held, indent=2))
    LOG.info("Live ID OAuth %s grant for %s, scope %s", grant, member, scope)
    return "200 OK", json.dumps({"token_type": "bearer", "expires_in": 86400, "scope": scope,
                                 "access_token": access,
                                 "refresh_token": new_refresh}).encode("ascii")
