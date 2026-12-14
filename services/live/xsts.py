"""The Xbox Secure Token Service (XSTS), as the 17559 console asks it for relying-party tokens.

XAM's TokenRequest (XamRequestToken, 2015 reference 81782E58) posts a WS-Trust 1.3 Issue request
through the gateway (service port 33, HTTP/1.1, application/soap+xml):

  POST /xsts/xsts.svc/IWSTrust13
    <trust:RequestSecurityToken> with <wsp:AppliesTo> (the relying party, for example
    http://xam.xboxlive.com), KeyType Bearer, TokenType SAML 2.0, and AdditionalContext items
    for the device id (claims/device/id) and, for a user token, the user's XUID
    (claims/user/xuid)

TokenRequest::EndMessage (817821C8) keeps exactly what lies between <trust:RequestedSecurityToken>
and its end tag, compared without case, and TokenRequest::Complete stores it in XAM's STS token
cache for the relying party (XampStoreSTSTokenInCache); XAM does not read the token itself. The
service answers with a RequestSecurityTokenResponseCollection whose token is a SAML 2.0
assertion it issued: the relying party as its audience, the device and the users on the
gateway association the request came through as attributes, a lifetime, and an ID the service
records (services/live/state/xsts-tokens.json, not in git) so its own relying parties can check
it.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

LOG = logging.getLogger("live.xsts")

PATH = b"/xsts/xsts.svc/IWSTrust13"
STATE = Path(__file__).resolve().parent / "state"
ISSUER = "http://sts.xboxlive.com"
LIFETIME = dt.timedelta(hours=16)
SAML2 = "http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLV2.0"
BEARER = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer"
CLAIMS = "http://schemas.microsoft.com/xbox/2011/07/claims"
_LOCK = threading.Lock()


class XstsError(Exception):
    pass


@dataclass
class TokenRequest:
    message_id: str
    applies_to: str
    token_type: str
    key_type: str
    context: dict[str, str] = field(default_factory=dict)


def _text(pattern: str, body: str) -> str | None:
    found = re.search(pattern, body, re.S)
    return found.group(1).strip() if found else None


def parse_request(body: bytes) -> TokenRequest:
    text = body.decode("utf-8", "replace")
    if "RequestSecurityToken" not in text:
        raise XstsError("not a RequestSecurityToken")
    applies_to = _text(r"<wsp:AppliesTo[^>]*>.*?<(?:\w+:)?Address>(.*?)</(?:\w+:)?Address>", text)
    if not applies_to:
        raise XstsError("the request names no relying party (AppliesTo)")
    context = {name: value.strip() for name, value in re.findall(
        r'<auth:ContextItem Name="([^"]+)">\s*<auth:Value>(.*?)</auth:Value>', text, re.S)}
    return TokenRequest(
        message_id=_text(r"<a:MessageID>(.*?)</a:MessageID>", text) or "",
        applies_to=applies_to,
        token_type=_text(r"<trust:TokenType>(.*?)</trust:TokenType>", text) or "",
        key_type=_text(r"<trust:KeyType>(.*?)</trust:KeyType>", text) or "",
        context=context)


def _when(moment: dt.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def issue(request: TokenRequest, users: list[str], state: Path | None = None,
          now: dt.datetime | None = None) -> tuple[str, bytes]:
    """Records a token for the request and returns its ID and the SOAP response."""
    if request.token_type and request.token_type != SAML2:
        raise XstsError(f"token type {request.token_type} is not issued")
    if request.key_type and request.key_type != BEARER:
        raise XstsError(f"key type {request.key_type} is not issued")
    now = (now or dt.datetime.now(dt.timezone.utc)).replace(tzinfo=None)
    expires = now + LIFETIME
    token_id = "_" + os.urandom(16).hex()
    device = request.context.get(f"{CLAIMS}/device/id", "")
    xuid = request.context.get(f"{CLAIMS}/user/xuid", "")
    attributes = [("device/id", device)] if device else []
    if xuid:
        attributes.append(("user/xuid", xuid))
    attributes += [("user/gamertag", user) for user in users]
    assertion = (
        f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{token_id}" '
        f'Version="2.0" IssueInstant="{_when(now)}"><saml:Issuer>{ISSUER}</saml:Issuer>'
        f'<saml:Subject><saml:NameID>{escape(device or token_id)}</saml:NameID>'
        f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>'
        f'</saml:Subject><saml:Conditions NotBefore="{_when(now)}" '
        f'NotOnOrAfter="{_when(expires)}"><saml:AudienceRestriction><saml:Audience>'
        f'{escape(request.applies_to)}</saml:Audience></saml:AudienceRestriction>'
        f'</saml:Conditions><saml:AttributeStatement>' +
        "".join(f'<saml:Attribute Name="{CLAIMS}/{name}"><saml:AttributeValue>{escape(value)}'
                f'</saml:AttributeValue></saml:Attribute>' for name, value in attributes) +
        '</saml:AttributeStatement></saml:Assertion>')
    path = (state or STATE) / "xsts-tokens.json"
    with _LOCK:
        tokens = json.loads(path.read_text()) if path.exists() else {}
        tokens[token_id] = {"applies_to": request.applies_to, "device": device, "xuid": xuid,
                            "users": users, "expires": _when(expires)}
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(tokens, indent=1, sort_keys=True))
    response = (
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:a="http://www.w3.org/2005/08/addressing" '
        'xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
        '<s:Header><a:Action s:mustUnderstand="1">'
        'http://docs.oasis-open.org/ws-sx/ws-trust/200512/RSTRC/IssueFinal</a:Action>'
        f'<a:RelatesTo>{escape(request.message_id)}</a:RelatesTo></s:Header><s:Body>'
        '<trust:RequestSecurityTokenResponseCollection '
        'xmlns:trust="http://docs.oasis-open.org/ws-sx/ws-trust/200512">'
        '<trust:RequestSecurityTokenResponse>'
        f'<trust:Lifetime><u:Created>{_when(now)}</u:Created><u:Expires>{_when(expires)}'
        '</u:Expires></trust:Lifetime>'
        '<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy">'
        '<EndpointReference xmlns="http://www.w3.org/2005/08/addressing">'
        f'<Address>{escape(request.applies_to)}</Address></EndpointReference></wsp:AppliesTo>'
        f'<trust:RequestedSecurityToken>{assertion}</trust:RequestedSecurityToken>'
        f'<trust:TokenType>{SAML2}</trust:TokenType>'
        '<trust:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue'
        f'</trust:RequestType><trust:KeyType>{BEARER}</trust:KeyType>'
        '</trust:RequestSecurityTokenResponse></trust:RequestSecurityTokenResponseCollection>'
        '</s:Body></s:Envelope>')
    LOG.info("XSTS token %s for %s: device %s, xuid %s, users %s, until %s", token_id,
             request.applies_to, device or "-", xuid or "-", users, _when(expires))
    return token_id, response.encode("utf-8")


def http_response(status: str, body: bytes) -> bytes:
    return (f"HTTP/1.1 {status}\r\nContent-Type: application/soap+xml; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode("ascii") + body
