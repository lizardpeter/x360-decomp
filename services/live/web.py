"""The Windows Live web services the Live logon reaches over HTTPS, answered by the project.

Before a member's Xbox Live Kerberos logon, retail 17559 asks for a Windows Live ticket: it reads
https://nexus.passport.com/federationmetadata/2006-12/FederationMetaData.xml (hard-coded in XAM at
8199A778) and then talks to the login service. The hosted router resolves those names to the
service address and carries TCP port 443 to this server at 443 + offset.

The server speaks TLS with a certificate issued by a certificate authority the project makes for
each install (`state/web-ca.pem`, `state/web.pem`); nothing of it is kept in git. Every handshake,
TLS alert and request is logged in full, so the console's side can be followed. Requests the
service does not implement get 404.
"""

from __future__ import annotations

import asyncio
import base64
import datetime
import logging
import re
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import epix
import liveid
import rest
import xtoken

LOG = logging.getLogger("live")

STATE = Path(__file__).resolve().parent / "state"

# The names the console's TLS client asks for.
SERVER_NAMES = ("nexus.passport.com", "login.live.com", "login.passport.com", "*.passport.com",
                "*.live.com", "*.passport-int.com", "*.live-int.com", "*.xboxlive.com",
                "*.auth.xboxlive.com",
                "*.xbox.com", "*.xboxservices.com")


# The certificates are valid from 2010 on, so a console clock behind the host's (the hosted
# console keeps its own) still finds them in date (IsCertificateExpired, 81954038).
NOT_BEFORE = datetime.datetime(2010, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2049, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc)
CA_SERIAL, SERVER_SERIAL = 0x1000, 0x1001


def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def _key_usage(**used: bool) -> x509.KeyUsage:
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
             "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{name: used.get(name, False) for name in names})


# sha256WithRSAEncryption and sha1WithRSAEncryption (1.2.840.113549.1.1.11 and .5), DER.
SHA256_RSA = bytes.fromhex("06092a864886f70d01010b")
SHA1_RSA = bytes.fromhex("06092a864886f70d010105")


def _issue(subject: str, key: rsa.RSAPrivateKey, serial: int, extensions: list, issuer: x509.Name,
           issuer_key: rsa.RSAPrivateKey) -> bytes:
    """A certificate (PEM) with RSA 2048 and a SHA-1 signature: what the 17559 TLS client
    verifies (CryptpX509VerifyCertificateSignature). Current `cryptography` releases refuse to
    sign certificates with SHA-1, so it builds the body, which then names SHA-1 and is signed
    with it here."""
    builder = (x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(issuer)
               .public_key(key.public_key()).serial_number(serial)
               .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER))
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)
    body = builder.sign(issuer_key, hashes.SHA256()).tbs_certificate_bytes
    if body.count(SHA256_RSA) != 1:
        raise ValueError("unexpected certificate body")
    body = body.replace(SHA256_RSA, SHA1_RSA)
    signature = issuer_key.sign(body, padding.PKCS1v15(), hashes.SHA1())
    algorithm = b"\x30\x0d" + SHA1_RSA + b"\x05\x00"
    rest = body + algorithm + b"\x03\x82" + (len(signature) + 1).to_bytes(2, "big") + b"\0" + signature
    certificate = b"\x30\x82" + len(rest).to_bytes(2, "big") + rest
    text = base64.encodebytes(certificate).replace(b"\n", b"")
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return b"\n".join([b"-----BEGIN CERTIFICATE-----", *lines, b"-----END CERTIFICATE-----", b""])


def _write_key(path: Path, key: rsa.RSAPrivateKey) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def _names_current(cert: Path) -> bool:
    """Whether the server's certificate covers every name; an earlier install's may not."""
    names = x509.load_pem_x509_certificate(cert.read_bytes()).extensions.get_extension_for_class(
        x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    return set(SERVER_NAMES) <= set(names)


def ensure_certificates(state: Path | None = None) -> tuple[Path, Path, Path]:
    """The install's CA certificate and the server's certificate and key, made once."""
    state = state or STATE
    state.mkdir(exist_ok=True)
    ca_key_path, ca_cert = state / "web-ca.key", state / "web-ca.pem"
    key_path, cert = state / "web.key", state / "web.pem"
    if not ca_cert.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = "x360-decomp Live Root CA"
        issued = _issue(name, key, CA_SERIAL,
                        [(x509.BasicConstraints(ca=True, path_length=None), True),
                         (_key_usage(key_cert_sign=True, crl_sign=True), True),
                         (x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)],
                        _name(name), key)
        _write_key(ca_key_path, key)
        ca_cert.write_bytes(issued)
    if not cert.exists() or not _names_current(cert):
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), None)
        issuer = x509.load_pem_x509_certificate(ca_cert.read_bytes()).subject
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        issued = _issue(SERVER_NAMES[0], key, SERVER_SERIAL,
                        [(x509.BasicConstraints(ca=False, path_length=None), False),
                         (_key_usage(digital_signature=True, key_encipherment=True), False),
                         (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False),
                         (x509.SubjectAlternativeName([x509.DNSName(n) for n in SERVER_NAMES]),
                          False),
                         (x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False),
                         (x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                          False)], issuer, ca_key)
        _write_key(key_path, key)
        cert.write_bytes(issued)
    return ca_cert, cert, key_path


def tls_context(cert: Path, key: Path, ca_cert: Path) -> ssl.SSLContext:
    """A server context the 17559 client can complete: TLS 1.0 and its RSA key exchange."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1
    # The console offers TLS 1.2 with RSA key exchange, AES-GCM and AES-CBC (run 49071872427)
    # and closed the connection when the server chose AES256-GCM-SHA384 after accepting its
    # certificate. AES-CBC with SHA-1 is the oldest suite it offers, as its servers used.
    context.set_ciphers("AES128-SHA:AES256-SHA:@SECLEVEL=0")
    # The server sends its certificate and the CA, as a web server sends its chain.
    chain = cert.parent / "web-chain.pem"
    chain.write_bytes(cert.read_bytes() + ca_cert.read_bytes())
    context.load_cert_chain(chain, key)

    def trace(connection, direction, version, content_type, msg_type, data):
        # Handshake messages and alerts, as the console sends and receives them.
        if content_type in (21, 22):
            LOG.info("web tls %s %s type %s/%s %d bytes %s", direction, version, content_type,
                     msg_type, len(data), bytes(data[:512 if msg_type in (1, 2) else 64]).hex())

    context._msg_callback = trace  # noqa: SLF001 - the only hook OpenSSL's tracing has here
    return context


def _response(status: str, body: bytes, content_type: str) -> bytes:
    return (f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


def web_request(request: bytes) -> bytes:
    """The answer to one HTTPS request, logged in full."""
    head, _, body = request.partition(b"\r\n\r\n")
    LOG.info("web request: %r", head.decode("latin-1"))
    if body:
        LOG.info("web request body (%d bytes): %r", len(body), body[:4096])
    line = head.split(b"\r\n", 1)[0].split()
    host = re.search(rb"^host:[ \t]*([^\r\n:]*)", head, re.I | re.M)
    if len(line) == 3 and host and host[1].strip().lower().decode("latin-1") in rest.hosts():
        found = re.search(rb"^accept:[ \t]*([^\r\n]*)", head, re.I | re.M)
        accept = found[1].decode("latin-1") if found else ""
        target = line[1].decode("latin-1")
        status, answer = rest.answer(line[0].decode("latin-1"), target, body, accept=accept)
        return _response(status, answer, "text/xml; charset=utf-8" if rest.wants_xml(target, accept)
                         else "application/json; charset=utf-8")
    if len(line) == 3 and host and host[1].strip().lower().decode("latin-1") in xtoken.HOSTS:
        status, answer = xtoken.answer(host[1].strip().lower().decode("latin-1"),
                                       line[0].decode("latin-1"), line[1].decode("latin-1"), body)
        return _response(status, answer, "application/json; charset=utf-8")
    method, path = (line[0], line[1].decode("latin-1")) if len(line) >= 2 else (b"", "")
    if method == b"GET" and (image := epix.asset(path)) is not None:
        return _response("200 OK", *image)
    if method == b"GET" and (page := epix.lookup(path.split("?", 1)[0])) is not None:
        return _response("200 OK", page, "text/xml")
    path = path.split("?", 1)[0].lower()
    if method == b"GET" and path == liveid.FEDERATION_METADATA_PATH.lower():
        LOG.info("web: federation metadata, RST endpoint https://%s%s", liveid.LOGIN_HOST,
                 liveid.RST_PATH)
        return _response("200 OK", liveid.federation_metadata(), "text/xml; charset=utf-8")
    if method == b"GET" and path == liveid.OPENID_PATH:
        return _response("200 OK", liveid.openid_configuration(), "application/json")
    if method == b"POST" and path == liveid.DEVICE_ADD_PATH:
        try:
            return _response("200 OK", liveid.device_add(body), "text/xml; charset=utf-8")
        except ValueError as error:
            LOG.warning("web: DeviceAdd refused: %s", error)
            return _response("400 Bad Request", b"", "text/plain")
    if method == b"POST" and path == liveid.RST_PATH.lower():
        answer = liveid.request_security_token(body)
        if answer is not None:
            return _response("200 OK", answer, "application/soap+xml; charset=utf-8")
        return _response("501 Not Implemented", b"", "text/plain")
    if method == b"POST" and path == liveid.TOKEN_PATH:
        status, answer = liveid.oauth_token(body)
        return _response(status, answer, "application/json")
    LOG.warning("web: no service implemented for this request")
    return _response("404 Not Found", b"", "text/plain")


async def handle_web(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername")
    tls = writer.get_extra_info("ssl_object")
    LOG.info("web connection from %s: %s %s server name %s", peer, tls.version() if tls else None,
             tls.cipher() if tls else None, getattr(tls, "server_hostname", None))
    request = b""
    try:
        while b"\r\n\r\n" not in request:
            chunk = await reader.read(4096)
            if not chunk:
                break
            request += chunk
        head = request.split(b"\r\n\r\n", 1)[0].lower()
        for line in head.split(b"\r\n"):
            if line.startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
                while len(request.split(b"\r\n\r\n", 1)[1]) < length:
                    chunk = await reader.read(4096)
                    if not chunk:
                        break
                    request += chunk
        if request:
            writer.write(web_request(request))
            await writer.drain()
        else:
            LOG.info("web connection from %s closed without a request", peer)
    except (ssl.SSLError, ConnectionError) as error:
        LOG.warning("web connection from %s failed: %s", peer, error)
    finally:
        writer.close()


async def serve(host: str, port: int) -> asyncio.Server:
    ca_cert, cert, key = ensure_certificates()
    context = tls_context(cert, key, ca_cert)

    async def accept(reader, writer):
        await handle_web(reader, writer)

    server = await asyncio.start_server(accept, host, port, ssl=context,
                                        ssl_handshake_timeout=30)
    # asyncio logs a failed handshake itself; also log it as a web event.
    LOG.info("serving Windows Live web services (TCP port 443, TLS) on %s:%d, CA %s", host, port,
             ca_cert)
    return server
