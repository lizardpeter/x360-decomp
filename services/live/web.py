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
import logging
import ssl
import subprocess
from pathlib import Path

import epix
import liveid

LOG = logging.getLogger("live")

STATE = Path(__file__).resolve().parent / "state"

# The names the console's TLS client asks for.
SERVER_NAMES = ("nexus.passport.com", "login.live.com", "login.passport.com", "*.passport.com",
                "*.live.com", "*.passport-int.com", "*.live-int.com", "*.xboxlive.com",
                "*.xbox.com", "*.xboxservices.com")


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


# The certificates are valid from 2010 on, so a console clock behind the host's (the hosted
# console keeps its own) still finds them in date (IsCertificateExpired, 81954038).
NOT_BEFORE, NOT_AFTER = "20100101000000Z", "20491231235959Z"


def _sign(state: Path, csr: Path, out: Path, extensions: str, ca_key: Path,
          ca_cert: Path | None) -> None:
    """Issues a certificate for the request with `openssl ca`, which takes explicit dates."""
    (state / "ca-index.txt").touch()
    serial = state / "ca-serial"
    if not serial.exists():
        serial.write_text("1000\n")
    config = state / "ca.cnf"
    config.write_text("[ca]\ndefault_ca=project\n[project]\n"
                      f"database={state / 'ca-index.txt'}\nserial={serial}\n"
                      f"new_certs_dir={state}\ndefault_md=sha1\npolicy=anything\n"
                      "unique_subject=no\ncopy_extensions=none\n"
                      "[anything]\ncommonName=supplied\n"
                      f"[extensions]\n{extensions}")
    args = ["ca", "-batch", "-config", str(config), "-extensions", "extensions",
            "-startdate", NOT_BEFORE, "-enddate", NOT_AFTER, "-keyfile", str(ca_key),
            "-in", str(csr), "-out", str(out), "-notext"]
    args += ["-selfsign"] if ca_cert is None else ["-cert", str(ca_cert)]
    _openssl(*args)


def ensure_certificates(state: Path | None = None) -> tuple[Path, Path, Path]:
    """The install's CA certificate and the server's certificate chain and key, made once."""
    state = state or STATE
    state.mkdir(exist_ok=True)
    ca_key, ca_cert = state / "web-ca.key", state / "web-ca.pem"
    key, cert = state / "web.key", state / "web.pem"
    if not ca_cert.exists():
        # RSA 2048 with SHA-1 signatures: what the 17559 TLS client verifies
        # (CryptpX509VerifyCertificateSignature).
        csr = state / "web-ca.csr"
        _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out",
                 str(csr), "-subj", "/CN=x360-decomp Live Root CA")
        _sign(state, csr, ca_cert, "basicConstraints=critical,CA:TRUE\n"
              "keyUsage=critical,keyCertSign,cRLSign\n", ca_key, None)
        csr.unlink()
    if not cert.exists():
        csr = state / "web.csr"
        _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr),
                 "-subj", f"/CN={SERVER_NAMES[0]}")
        _sign(state, csr, cert, "basicConstraints=CA:FALSE\n"
              "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
              "subjectAltName=" + ",".join(f"DNS:{n}" for n in SERVER_NAMES) + "\n",
              ca_key, ca_cert)
        csr.unlink()
    return ca_cert, cert, key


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
    method, path = (line[0], line[1].decode("latin-1")) if len(line) >= 2 else (b"", "")
    if method == b"GET" and (image := epix.asset(path)) is not None:
        return _response("200 OK", *image)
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
