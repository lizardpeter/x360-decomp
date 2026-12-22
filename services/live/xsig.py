"""The Live signature service's certificate validation (XON over HTTP through the gateway).

The 17559 TLS client does not trust server certificates itself: its root stores hold no web roots
(XAM's Schannel root store global 81B4AF2C is never written), so when a handshake reaches the
server's certificate XHttp (81773940) sends the certificate to Xbox Live and continues only if
Live accepts it:

  POST /xsig/ValidateCertificate.ashx (service 12, schema ordinal 0x0C0B, sent inside 0x0C0C)
    request   u16 length and the server certificate (DER)
    response  u32, then 8 bytes (the 12-byte native response: a result and a FILETIME)

The overlapped result XHttp waits on (XGetOverlappedResult at 81773A4C) is the request's own
result, so the service answers 200 for a certificate it issued and an error (X-Err) for any
other. The service trusts exactly the certificates its own web CA issued (web.py).
"""

from __future__ import annotations

import datetime
import logging
import struct
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

LOG = logging.getLogger("live")

VALIDATE_CERTIFICATE = b"/xsig/ValidateCertificate.ashx"
SERVICE = 12
SEC_E_UNTRUSTED_ROOT = 0x80090325
FILETIME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


class XsigError(Exception):
    pass


def parse_certificate(body: bytes) -> bytes:
    if len(body) < 2:
        raise XsigError("ValidateCertificate request too short")
    length = struct.unpack_from("<H", body)[0]
    certificate = body[2:2 + length]
    if len(certificate) != length or not certificate.startswith(b"\x30\x82"):
        raise XsigError("ValidateCertificate certificate is malformed")
    return certificate


def issued_by(certificate: bytes, ca_cert: Path) -> tuple[bool, str]:
    """Whether the CA issued the certificate (issuer name and signature), and why not."""
    # The CA signs RSA with SHA-1 only (web.py), so that is the one signature accepted.
    try:
        subject = x509.load_der_x509_certificate(certificate)
        issuer = x509.load_pem_x509_certificate(ca_cert.read_bytes())
        if subject.issuer != issuer.subject:
            return False, "another issuer"
        issuer.public_key().verify(subject.signature, subject.tbs_certificate_bytes,
                                   padding.PKCS1v15(), hashes.SHA1())
    except InvalidSignature:
        return False, "the CA did not sign it"
    except ValueError as error:
        return False, str(error)
    return True, "signature verified"


def not_after_filetime(certificate: bytes) -> int:
    parsed = x509.load_der_x509_certificate(certificate)
    if hasattr(parsed, "not_valid_after_utc"):  # cryptography 42 and newer
        when = parsed.not_valid_after_utc
    else:
        when = parsed.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return int((when - FILETIME_EPOCH).total_seconds()) * 10_000_000


def validate_certificate_response(body: bytes, ca_cert: Path) -> tuple[str, bytes, dict]:
    """The HTTP status, XON body and extra headers answering one ValidateCertificate."""
    certificate = parse_certificate(body)
    trusted, detail = issued_by(certificate, ca_cert)
    LOG.info("ValidateCertificate: %d-byte certificate, %s (%s)", len(certificate),
             "issued by the project's web CA" if trusted else "not trusted", detail)
    if not trusted:
        return "403 Forbidden", b"", {"X-Err": f"0x{SEC_E_UNTRUSTED_ROOT:08X}"}
    return "200 OK", struct.pack("<IQ", 0, not_after_filetime(certificate)), {}


def http_response(status: str, body: bytes, headers: dict) -> bytes:
    extra = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    return (f"HTTP/1.0 {status}\r\nContent-Type: xon/{SERVICE:x}\r\n{extra}"
            f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
