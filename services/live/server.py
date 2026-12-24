#!/usr/bin/env python3
"""The project's own Xbox Live service.

The hosted console's original XAM reaches this server through the hosted router: every
*.XBOXLIVE.COM name resolves to the router's service address, and each datagram to service:port
arrives here at port + offset (the runtime's kernel.live_port_offset). The service answers the
Live protocols as XAM's client code expects them; it never contacts Microsoft.

Ports: 88 Kerberos (XEMACS machine accounts, XEAS, XETGS), 3074 the security gateway.

Usage: server.py [--host 127.0.0.1] [--port-offset 20000] [--log live.log]
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import accounts  # noqa: E402
import connsrv  # noqa: E402
import epix  # noqa: E402
import der  # noqa: E402
import gateway  # noqa: E402
import liveinfo  # noqa: E402
import marketplace  # noqa: E402
import messages  # noqa: E402
import presence  # noqa: E402
import rest  # noqa: E402
import userservices  # noqa: E402
import xsts  # noqa: E402
import web  # noqa: E402
import xsig  # noqa: E402
import kerberos  # noqa: E402
import xcrypto  # noqa: E402

LOG = logging.getLogger("live")


class Service(asyncio.DatagramProtocol):
    def __init__(self, port: int, handler):
        self.port = port
        self.handler = handler
        self.transport: asyncio.DatagramTransport | None = None
        self.peer = None  # the address the last datagram came from

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        LOG.info("port %d <- %s:%d %d bytes", self.port, addr[0], addr[1], len(data))
        self.peer = addr
        try:
            replies = self.handler(data) or []
        except Exception:  # a malformed request must not stop the service
            LOG.exception("port %d handler failed", self.port)
            return
        for reply in replies:
            LOG.info("port %d -> %s:%d %d bytes", self.port, addr[0], addr[1], len(reply))
            self.transport.sendto(reply, addr)


STATE = Path(__file__).resolve().parent / "state"


def kdc_key() -> bytes:
    """The KDC's own key, kept so tickets it issued stay valid when the service restarts."""
    STATE.mkdir(exist_ok=True)
    path = STATE / "kdc.key"
    if path.exists():
        return bytes.fromhex(path.read_text().strip())
    key = os.urandom(16)
    path.write_text(key.hex())
    return key


KDC = kerberos.Kdc(kdc_key())
# The address the console reaches the service at (the hosted router's service address).
SERVICE_ADDRESS = bytes([10, 36, 0, 2])


def machine_account(serial: bytes) -> kerberos.MachineAccount:
    """The machine account XMACS issues to a console, kept so a console keeps its account."""
    STATE.mkdir(exist_ok=True)
    path = STATE / f"machine-{serial.decode('ascii', 'replace')}.json"
    if path.exists():
        saved = json.loads(path.read_text())
        return kerberos.MachineAccount(int(saved["xuid"], 16), bytes.fromhex(saved["name"]),
                                       saved["domain"], saved["realm"], bytes.fromhex(saved["key"]))
    digits = int(serial.decode("ascii")) if serial.isdigit() else int.from_bytes(serial, "big")
    account = kerberos.MachineAccount(
        xuid=0xFA00000000000000 | (digits & 0xFFFFFFFFFFFF),
        name=serial[:16], domain="xbox.com", realm="XBOX.COM", key=os.urandom(16))
    path.write_text(json.dumps({"xuid": f"{account.xuid:016X}", "name": account.name.hex(),
                                "domain": account.domain, "realm": account.realm,
                                "key": account.key.hex()}))
    LOG.info("XMACS created machine account %016X for console serial %s", account.xuid, serial)
    return account


def handle_kerberos(data: bytes) -> list[bytes]:
    try:
        message = der.decode(data)
        LOG.info("kerberos message:\n%s", der.dump(message))
    except der.DerError as error:
        LOG.warning("kerberos: not DER (%s): %s", error, data[:256].hex())
        return []
    if message.cls == der.APPLICATION and message.tag == 12:
        return answer_tgs(data)
    if message.cls != der.APPLICATION or message.tag != 10:
        LOG.warning("kerberos: [APP %d] has no handler yet", message.tag)
        return []
    request = kerberos.parse_as_req(data)
    LOG.info("AS-REQ cname=%s realm=%s sname=%s nonce=%08X etypes=%s padata=%s", request.cname,
             request.realm, request.sname, request.nonce, request.etypes,
             [(t, len(v)) for t, v in request.padata])
    # XMACS: one preauth carries the client's key encrypted to the XMACS key (0x100 bytes), the
    # time, the console serial number, and the console certificate and signature.
    for kind, value in request.padata:
        if len(value) < 0x114:
            continue
        client_key = xcrypto.xmacs_decrypt(value[:0x100])
        if client_key is None:
            continue
        serial = value[0x108:0x114].rstrip(b"\0")
        LOG.info("XMACS request: preauth %d, key %d bytes, serial %s", kind, len(client_key), serial)
        account = machine_account(serial)
        padata = [(kerberos.PA_XBOX_ACCOUNT_CREATION,
                   kerberos.account_creation_padata(client_key, request.nonce, account))]
        return [KDC.as_reply(request, client_key, request.realm or "MACS.XBOX.COM",
                             request.cname or [serial.decode()], padata)]
    return answer_as(request)


def principal_key(request: kerberos.AsRequest) -> tuple[str, bytes] | None:
    """The account an AS-REQ names: a machine account by its name, or a member by gamertag."""
    if not request.cname:
        return None
    name = request.cname[0]
    for path in STATE.glob("machine-*.json"):
        saved = json.loads(path.read_text())
        account = bytes.fromhex(saved["name"]).rstrip(b"\0").decode("latin-1")
        # The console names its machine account as name@domain (XNetLogonMachineAccount).
        if name.lower() in (account.lower(), f"{account}@{saved['domain']}".lower()):
            return f"machine {saved['xuid']}", bytes.fromhex(saved["key"])
    for account in accounts.load().values():
        # A member logs on as gamertag@domain (run 49132478000: "bavmfpyp@xbox.com").
        names = (account["gamertag"].lower(), account["xuid"].lower(),
                 f"{account['gamertag']}@{account['domain']}".lower())
        if name.lower() in names:
            return f"member {account['gamertag']}", bytes.fromhex(account["key"])
    return None


def answer_as(request: kerberos.AsRequest) -> list[bytes]:
    found = principal_key(request)
    if found is None:
        LOG.warning("AS-REQ for unknown principal %s@%s has no reply", request.cname, request.realm)
        return []
    who, key = found
    machine = request.pa(kerberos.PA_COMPOUND_IDENTITY)
    if machine is not None:
        # A SEQUENCE OF Ticket: run 49139501014 sent 30 81 F3 61 81 F0 ...
        tickets = der.decode(machine).children
        holder = KDC.open_ticket(tickets[0]) if tickets else None
        if holder is None:
            LOG.warning("AS-REQ for %s: the machine ticket was not issued by this KDC", who)
            return []
        LOG.info("AS-REQ for %s beside the machine TGT of %s", who, holder.cname)
        key = kerberos.compound_identity_key(key, holder.session_key)
    passport = request.pa(kerberos.PA_ENCRYPTED_PASSPORT_TICKET)
    if passport is not None:
        sealed = der.decode(passport).child(2).value
        plain = xcrypto.rc4_hmac_decrypt(key, kerberos.USAGE_PASSPORT_TICKET, sealed)
        LOG.info("AS-REQ for %s: passport ticket %s", who,
                 plain.hex() if plain is not None else "does not decrypt")
    stamp = request.pa(kerberos.PA_ENC_TIMESTAMP)
    if stamp is not None:
        sealed = der.decode(stamp).child(2).value
        plain = xcrypto.rc4_hmac_decrypt(key, kerberos.USAGE_PA_ENC_TIMESTAMP, sealed)
        if plain is None:
            LOG.warning("AS-REQ for %s: the timestamp does not decrypt with its key", who)
            return []
        LOG.info("AS-REQ for %s: timestamp %s", who, der.dump(der.decode(plain)))
    LOG.info("AS-REP for %s", who)
    return [KDC.as_reply(request, key, request.realm, request.cname)]


def answer_tgs(data: bytes) -> list[bytes]:
    """A service ticket for the logged-on principal, with the Xenon service address padata."""
    request = kerberos.parse_tgs_req(data)
    LOG.info("TGS-REQ realm=%s sname=%s nonce=%08X padata=%s", request.realm, request.sname,
             request.nonce, [(t, len(v)) for t, v in request.padata])
    ap_req = request.pa(kerberos.PA_TGS_REQ)
    if ap_req is None:
        LOG.warning("TGS-REQ without PA-TGS-REQ has no reply")
        return []
    ap = der.decode(ap_req)
    holder = KDC.open_ticket(ap.children[0].child(3))
    if holder is None:
        LOG.warning("TGS-REQ ticket was not issued by this KDC")
        return []
    authenticator = ap.children[0].child(4).child(2).value
    if xcrypto.rc4_hmac_decrypt(holder.session_key, kerberos.USAGE_TGS_AUTHENTICATOR,
                                authenticator) is None:
        LOG.warning("TGS-REQ authenticator does not decrypt with the ticket's session key")
        return []
    LOG.info("TGS-REQ from %s@%s", holder.cname, holder.crealm)
    wanted = request.pa(kerberos.PA_XENON_SERVICE_REQUEST)
    title = 0
    if wanted is not None:
        sealed = der.decode(wanted).child(2).value
        plain = xcrypto.rc4_hmac_decrypt(kerberos.nonce_key(holder.session_key, request.nonce),
                                         kerberos.USAGE_SERVICE_REQUEST, sealed)
        if plain is None:
            LOG.warning("TGS-REQ service request does not decrypt")
            return []
        title = kerberos.service_request_title(plain)
        LOG.info("service request for title %08X: %s", title, plain.hex())
    block = kerberos.service_address_block(SERVICE_ADDRESS, os.urandom(8), title)
    padata = [(kerberos.PA_XENON_SERVICE_ADDRESS,
               kerberos.service_address_padata(holder.session_key, request.nonce, block))]
    LOG.info("TGS-REP for %s", request.sname)
    return [KDC.tgs_reply(request, holder, padata)]


# The console's address on the hosted network, as the gateway reports it back to the console.
CONSOLE_ADDRESS = bytes([10, 36, 0, 100])


# The console's Live Hive (GetLiveConfig). SMRevision is the system manifest's revision, which
# CXLiveLogon::CheckStoragePackageTask compares with the console's own; main() fills it in from
# --system-manifest. SOMRevision names the system online manifest the console must have: XAM
# (8168BEF0) compares it with the revision it last applied and loads that manifest from its cache
# (\\sap\\online\\system.online.manifest.<revision>), or, when they differ, downloads
# <UpdateUriRoot1>/fffe07d1/manifests/<revision>/system.online.manifest. Only Microsoft can sign
# one; --system-online-manifest names the genuine one the console holds. Without it the service
# names none (an empty revision), and the logon stops at "A system update is required".
#
# The dashboard's home and other hub channels come from an Epix manifest it downloads once the
# member is on Live (the dash's homepage manager, 9232BDF0, reads EpixXManUriRoot and
# EpixXManManifestUriPath; 9232C2B0 joins them with the manifest's name and puts the console's
# locale in place of "$locale"). The root is https because Dash.Search reads its settings from there
# too and takes an unsigned file only from a secure address. Until a manifest arrives it shows its built-in dashhome-offline.xml,
# whose home tile asks to connect to Xbox Live. The service names its own manifest root,
# which web.py serves (epix.py).
EPIX_ROOT = "https://manifest.xboxlive.com/epix/"
EPIX_MANIFEST_PATH = "$locale/"
LIVE_HIVE: dict[str, str] = {"SOMRevision": "", "EpixXManUriRoot": EPIX_ROOT,
                             "EpixXManManifestUriPath": EPIX_MANIFEST_PATH,
                             # The parties page's own default, which its script cannot take when
                             # the console knows of no value (PartiesDataProvider.lua:177).
                             "EpixPartyRefreshMinDelayInSeconds": "60",
                             # The marketplace pages read the catalogue from marketplace.xboxlive.com
                             # with this and from catalog.xboxlive.com without. Their reader for the
                             # old one is broken in these modules: it takes a game from "Items",
                             # which that catalogue's feed never had (Marketplace.ContentInfo.lua
                             # _CollectGameInfo).
                             "FASTEnabled": "true", **rest.HIVE}


def online_manifest_revision(path: str) -> int:
    """The revision of a signed system online manifest ("xonm" body at 0x138, u64 at +0x18)."""
    data = Path(path).read_bytes()
    if data[:4] != b"XMNP" or data[0x138:0x13C] != b"xonm":
        raise ValueError(f"{path} is not a system online manifest")
    return struct.unpack_from(">Q", data, 0x138 + 0x18)[0]


def manifest_revision(path: str) -> int:
    """The revision of a signed system.manifest (CXamUpdateManifest::ValidateAndAssignBody: an
    "XMNP" signed header, the body at 0x138 starting "xsym"/"xonm", its u64 revision at +0x18)."""
    data = Path(path).read_bytes()
    if data[:4] != b"XMNP" or data[0x138:0x13C] not in (b"xsym", b"xonm"):
        raise ValueError(f"{path} is not a system manifest")
    return struct.unpack_from(">Q", data, 0x138 + 0x18)[0]


def connection_server(data: bytes) -> gateway.Stream:
    try:
        messages, consumed = connsrv.split(data)
    except connsrv.CsError as error:
        LOG.warning("connection server: %s: %s", error, data[:256].hex())
        return gateway.Stream(b"", len(data))
    out = b"".join(r for r in (connsrv.answer(h, b) for h, b in messages) if r is not None)
    return gateway.Stream(out, consumed)


def service_request(connection: gateway.TcpConnection, data: bytes) -> bytes | gateway.Stream | None:
    """What the console sends to a service port through the gateway, logged in full. Requests no
    service implements are refused explicitly (501)."""
    if connection.service_port == connsrv.PORT:
        return connection_server(data)
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        LOG.info("service port %d: %d bytes so far: %r", connection.service_port, len(data),
                 data[:2048])
        return None
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    if len(body) < length:
        return None
    LOG.info("service port %d request: %r", connection.service_port, head)
    LOG.info("service port %d body (%d bytes): %s", connection.service_port, len(body), body.hex())
    request_line = head.split(b"\r\n")[0].split()
    if request_line[:2] == [b"POST", liveinfo.GET_LIVE_CONFIG]:
        try:
            platform = liveinfo.parse_platform(body[:length])
            answer = liveinfo.get_live_config_response(LIVE_HIVE)
        except liveinfo.XonError as error:
            LOG.warning("GetLiveConfig refused: %s", error)
            return liveinfo.http_response("400 Bad Request", b"")
        LOG.info("GetLiveConfig for %s: %s", platform, LIVE_HIVE)
        return liveinfo.http_response("200 OK", answer)
    if request_line[:2] == [b"POST", xsig.VALIDATE_CERTIFICATE]:
        try:
            status, answer, headers = xsig.validate_certificate_response(
                body[:length], web.ensure_certificates()[0])
        except xsig.XsigError as error:
            LOG.warning("ValidateCertificate refused: %s", error)
            return xsig.http_response("400 Bad Request", b"", {})
        return xsig.http_response(status, answer, headers)
    if request_line[:1] == [b"POST"] and request_line[1:2] and request_line[1] in userservices.SERVICES:
        path = request_line[1]
        service = userservices.SERVICES[path]
        try:
            if path == userservices.AGE_GROUP:
                _, answer = userservices.age_group(body[:length])
            elif path == userservices.ENUM_TITLES:
                answer = userservices.enum_titles(body[:length])
            elif path == userservices.GROUP_TEMPLATES:
                answer = userservices.group_templates(body[:length])
            elif path == userservices.PARENTAL_CONTROLS:
                answer = userservices.parental_controls(body[:length])
            elif path == userservices.ACCOUNT_INFO:
                answer = userservices.account_info(body[:length])
            elif path == userservices.USER_GROUPS:
                answer = userservices.user_groups(body[:length])
            elif path == userservices.ENUM_FAMILY:
                answer = userservices.enum_family(body[:length])
            elif path == userservices.QUERY_DOWNLOAD_QUEUES:
                answer = userservices.query_download_queues(body[:length])
            elif path == userservices.ANONYMOUS_ID:
                answer = userservices.anonymous_id(body[:length])
            elif path == userservices.USER_TENURE:
                answer = userservices.user_tenure(body[:length])
            elif path == userservices.SUBSCRIPTION_INFO:
                answer = userservices.subscription_info(body[:length])
            elif path == userservices.FAMILY_GOLD_USERS:
                answer = userservices.family_gold_users(body[:length])
            elif path == userservices.ENUM_SUBSCRIPTIONS:
                answer = userservices.enum_subscriptions(body[:length])
            elif path == userservices.TITLE_STRINGS:
                answer = userservices.title_strings(body[:length])
            elif path == userservices.VET_STRINGS:
                answer = userservices.vet_strings(body[:length])
            elif path == userservices.AVATAR_ASSETS:
                answer = userservices.avatar_assets(body[:length])
            elif path == userservices.ENUM_ACHIEVEMENTS:
                answer = userservices.enum_achievements(body[:length])
            elif path == userservices.WRITE_FILE:
                answer = userservices.write_file(body[:length])
            elif path == userservices.SYNC_ACHIEVEMENTS:
                answer = userservices.sync_achievements(body[:length], STATE)
            elif path == userservices.VALIDATE_AVATAR:
                answer = userservices.validate_avatar(body[:length])
            elif path == userservices.SYNC_AVATAR_ASSETS:
                answer = userservices.sync_avatar_assets(body[:length])
            elif path == userservices.READ_SETTINGS:
                answer = userservices.read_settings(body[:length], STATE)
            else:
                answer = userservices.sync_settings(body[:length], STATE)
        except userservices.UserServiceError as error:
            LOG.warning("%s refused: %s", path.decode(), error)
            return userservices.http_response("400 Bad Request", b"", service)
        return userservices.http_response("200 OK", answer, service)
    if request_line[:2] == [b"POST", xsts.PATH]:
        try:
            token_request = xsts.parse_request(body[:length])
            users = [u.split("@")[0] for u in getattr(connection.association, "users", [])]
            _, answer = xsts.issue(token_request, users, STATE)
        except xsts.XstsError as error:
            LOG.warning("XSTS refused: %s", error)
            return xsts.http_response("400 Bad Request", b"")
        return xsts.http_response("200 OK", answer)
    if request_line[:2] == [b"POST", presence.PATH]:
        try:
            if body[:4] == struct.pack("<I", presence.LIST_MESSAGES):
                return presence.http_response("200 OK", presence.message_list(body[:length]))
            kind = int.from_bytes(body[:4], "little")
            if kind == presence.FIND_USER:
                return presence.http_response("200 OK", presence.find_user(body[:length]))
            if kind == presence.FRIENDS_OF:
                return presence.http_response("200 OK", presence.friends_of(body[:length]))
            if kind in presence.FRIEND_MESSAGES:
                LOG.info("friend message %#x from %016X about %016X",
                         *presence.friend_message(body[:length]))
                return presence.http_response("200 OK", b"")
            alive = presence.parse_alive(body[:length])
        except presence.PresenceError as error:
            LOG.warning("presence refused: %s", error)
            return presence.http_response("400 Bad Request", b"")
        LOG.info("presence Alive from %s (%016X), seq %d", alive.gamertag, alive.xuid, alive.seq)
        return presence.http_response("200 OK", presence.alive_response(alive))
    if request_line[:2] == [b"POST", messages.PATH]:
        try:
            return messages.http_response("200 OK", messages.answer(body[:length], STATE))
        except messages.MessageError as error:
            LOG.warning("message request refused: %s", error)
            return messages.http_response("400 Bad Request", b"")
    if request_line[:2] == [b"POST", marketplace.OFFERS_PATH]:
        try:
            answer = marketplace.subscription_offers(body[:length])
        except marketplace.MarketplaceError as error:
            LOG.warning("subscription offers refused: %s", error)
            return marketplace.http_response("400 Bad Request", b"")
        LOG.info("subscription offers: none on sale")
        return marketplace.http_response("200 OK", answer)
    if request_line[:2] == [b"POST", marketplace.PATH]:
        try:
            answer = marketplace.purchase_history(body[:length])
        except marketplace.MarketplaceError as error:
            LOG.warning("purchase history refused: %s", error)
            return marketplace.http_response("501 Not Implemented", b"")
        LOG.info("purchase history: no purchases")
        return marketplace.http_response("200 OK", answer)
    LOG.warning("service port %d: no service implemented for this request", connection.service_port)
    message = b"no service implemented for this request\n"
    return (b"HTTP/1.0 501 Not Implemented\r\nContent-Type: text/plain\r\n"
            b"Content-Length: " + str(len(message)).encode() + b"\r\n\r\n" + message)


GATEWAY = gateway.Gateway(KDC, CONSOLE_ADDRESS, service=service_request)


# The plain HTTP service: update downloads under http://download.xbox.com/content, as
# UpdateUriRoot1 names it, and the Epix home manifest under EPIX_ROOT. The
# console fetches <root>/fffe07d1/manifests/<SOMRevision>/system.online.manifest over plain HTTP
# (the hosted router carries TCP to this port). Only files the service was given are served.
UPDATE_ROOT = "http://download.xbox.com/content"
UPDATE_FILES: dict[str, bytes] = {}
MAX_BODY = 1 << 20


# The system online extensions the system online manifest names (luaext.xex, Dash.Social.lex,
# Guide.*.xex ...): the console downloads each from download.xbox.com/content/<title>/files/
# <SHA-1>/<name> and checks it itself. Staged as <content>/system-online/<SHA-1>/<name>.
SYSTEM_ONLINE_FILE = re.compile(r"/content/[0-9a-fA-F]{8}/files/([0-9A-Fa-f]{40})/([A-Za-z0-9_.]+)")


def system_online_file(path: str) -> bytes | None:
    match = SYSTEM_ONLINE_FILE.fullmatch(path)
    if not match or epix.CONTENT is None:
        return None
    file = epix.CONTENT / "system-online" / match[1].upper() / match[2]
    if not file.is_file():
        return None
    data = file.read_bytes()
    if hashlib.sha1(data).hexdigest().upper() != match[1].upper():
        raise ValueError(f"{file} does not have the SHA-1 its path names")
    return data


def header(head: str, name: str) -> str:
    match = re.search(rf"^{name}:[ \t]*([^\r\n]*)", head, re.I | re.M)
    return match[1].strip() if match else ""


def update_request(request: bytes) -> bytes:
    """The answer to one plain HTTP request, for an update file or a web service, logged in full."""
    head, _, sent = request.partition(b"\r\n\r\n")
    head = head.decode("latin-1")
    LOG.info("update request: %r", head)
    content_type = "application/octet-stream"
    parts = head.split("\r\n", 1)[0].split()
    path = parts[1] if len(parts) >= 2 else ""
    try:
        page = (marketplace.catalog(sent) if parts[:2] == ["POST", marketplace.CATALOG_PATH]
                else marketplace.product(path) if parts[:1] == ["GET"] else None)
    except ValueError as error:
        LOG.warning("catalogue query refused: %s; body %r", error, sent[:600])
        page, path = None, ""
    if page is not None:
        status, body, content_type = "200 OK", page, "text/xml; charset=utf-8"
    elif len(parts) < 3 or parts[0] not in ("GET", "HEAD") or not path:
        status, body = "400 Bad Request", b""
    elif path in UPDATE_FILES:
        status, body = "200 OK", UPDATE_FILES[path]
    elif (page := epix.lookup(path)) is not None:
        status, body, content_type = "200 OK", page, "text/xml"
    elif (image := epix.asset(path)) is not None:
        (body, content_type), status = image, "200 OK"
    elif (extension := system_online_file(path)) is not None:
        status, body = "200 OK", extension
    else:
        LOG.warning("update request for a file the service does not have: %s", path)
        status, body = "404 Not Found", b""
    LOG.info("update answer: %s, %d bytes", status, len(body))
    head_out = (f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
    return head_out + (body if parts and parts[0] != "HEAD" else b"")


async def handle_update(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    request = b""
    try:
        while b"\r\n\r\n" not in request:
            chunk = await reader.read(4096)
            if not chunk:
                break
            request += chunk
        head, _, sent = request.partition(b"\r\n\r\n")
        length = header(head.decode("latin-1"), "Content-Length")
        if length.isdigit() and int(length) <= MAX_BODY:
            missing = int(length) - len(sent)
            if missing > 0:
                request += await reader.readexactly(missing)
        if request:
            writer.write(update_request(request))
            await writer.drain()
    except asyncio.IncompleteReadError:
        LOG.warning("update request cut short: %r", request[:400])
    finally:
        writer.close()


def handle_gateway(data: bytes) -> list[bytes]:
    if len(data) < 4:
        return []
    spi = struct.unpack_from(">I", data, 0)[0]
    if spi != 0:
        return GATEWAY.secure(data) + GATEWAY.news()
    try:
        return [bytes(4) + GATEWAY.answer(data[4:])]
    except (gateway.KeyExchangeError, der.DerError) as error:
        LOG.warning("gateway: key exchange refused: %s; datagram %s", error, data.hex())
        return []


async def pulse_gateway(service: Service) -> None:
    """Keeps the console's gateway associations alive (Gateway.keepalives)."""
    while True:
        await asyncio.sleep(gateway.Gateway.PULSE_INTERVAL)
        if service.peer is None or service.transport is None:
            continue
        for datagram in GATEWAY.keepalives():
            LOG.info("port 3074 -> %s:%d %d bytes (pulse)", service.peer[0], service.peer[1],
                     len(datagram))
            service.transport.sendto(datagram, service.peer)


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port-offset", type=int, default=0)
    parser.add_argument("--log")
    parser.add_argument("--system-manifest",
                        help="the console's system.manifest, for the Live Hive's SMRevision")
    parser.add_argument("--system-online-manifest",
                        help="the system online manifest the console caches, for SOMRevision")
    parser.add_argument("--live-content", type=Path,
                        help="staged genuine Live content: epix/<layout>/ and system-online/")
    parser.add_argument("--epix-layout", default=epix.SERVICE_LAYOUT,
                        help="the Epix layout to serve until state/epix-layout chooses one")
    args = parser.parse_args()
    handlers = [logging.StreamHandler()]
    if args.log:
        handlers.append(logging.FileHandler(args.log))
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(message)s")
    if args.system_manifest:
        LIVE_HIVE["SMRevision"] = f"{manifest_revision(args.system_manifest):016X}"
        LOG.info("Live Hive SMRevision %s from %s", LIVE_HIVE["SMRevision"], args.system_manifest)
    if args.system_online_manifest:
        LIVE_HIVE["SOMRevision"] = f"{online_manifest_revision(args.system_online_manifest):016X}"
        LIVE_HIVE["UpdateUriRoot1"] = UPDATE_ROOT
        UPDATE_FILES[f"/content/fffe07d1/manifests/{LIVE_HIVE['SOMRevision']}/"
                     "system.online.manifest"] = Path(args.system_online_manifest).read_bytes()
        LOG.info("Live Hive SOMRevision %s from %s, served under %s", LIVE_HIVE["SOMRevision"],
                 args.system_online_manifest, UPDATE_ROOT)
    epix.CONTENT, epix.STATE, epix.DEFAULT_LAYOUT = args.live_content, STATE, args.epix_layout
    LOG.info("Epix layouts: %s; serving %s", ", ".join(epix.layouts()), epix.current_layout())
    loop = asyncio.get_running_loop()
    services = {}
    for port, handler in ((88, handle_kerberos), (3074, handle_gateway)):
        bound = port + args.port_offset
        _, services[port] = await loop.create_datagram_endpoint(
            lambda p=port, h=handler: Service(p, h), local_addr=(args.host, bound))
        LOG.info("serving Live port %d on %s:%d", port, args.host, bound)
    loop.create_task(pulse_gateway(services[3074]))
    await asyncio.start_server(handle_update, args.host, 80 + args.port_offset)
    LOG.info("serving update downloads (TCP port 80) on %s:%d", args.host, 80 + args.port_offset)
    await web.serve(args.host, 443 + args.port_offset)
    await asyncio.Event().wait()
    return 0


if __name__ == "__main__":
    try:
        # Windows' default (proactor) loop stops reading a UDP socket after one failed send to a
        # console that has closed; the selector loop reports it and goes on.
        factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
        with asyncio.Runner(loop_factory=factory) as runner:
            sys.exit(runner.run(main()))
    except KeyboardInterrupt:
        pass
