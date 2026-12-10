"""The project's Live service answers an XMACS machine-account request as the original XAM reads it."""

import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

LIVE = Path(__file__).resolve().parents[1] / "services" / "live"
sys.path.insert(0, str(LIVE))

import der  # noqa: E402
import kerberos  # noqa: E402
import server  # noqa: E402
import xcrypto  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402


def xmacs_request(client_key: bytes, nonce: int) -> bytes:
    public = serialization.load_pem_private_key(
        (LIVE / "keys" / "xmacs_private.pem").read_bytes(), None).public_key()
    encrypted = public.encrypt(client_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),
                                                        algorithm=hashes.SHA1(), label=None))
    # KerbEncryptWithXmacsKey leaves the RSA block as a little-endian number.
    blob = encrypted[::-1] + bytes(8) + b"123456789012" + bytes(0x1A8 + 0x80)
    body = der.seq(
        der.ctx(0, der.bit_string(0x40810010)),
        der.ctx(1, kerberos.principal_name(1, ["123456789012"])),
        der.ctx(2, der.general_string("MACS.XBOX.COM")),
        der.ctx(3, kerberos.principal_name(2, ["krbtgt", "MACS.XBOX.COM"])),
        der.ctx(5, der.generalized_time("20370913024805Z")),
        der.ctx(7, der.integer(nonce)),
        der.ctx(8, der.seq(der.integer(23))),
    )
    return der.app(10, der.seq(
        der.ctx(1, der.integer(5)), der.ctx(2, der.integer(10)),
        der.ctx(3, der.seq(der.seq(der.ctx(1, der.integer(204)), der.ctx(2, der.octets(blob))))),
        der.ctx(4, body)))


class XmacsTest(unittest.TestCase):
    def test_machine_account_reply(self):
        with tempfile.TemporaryDirectory() as folder:
            server.STATE = Path(folder)
            client_key = os.urandom(16)
            replies = server.handle_kerberos(xmacs_request(client_key, 0x1234ABCD))
        self.assertEqual(len(replies), 1)
        reply = der.decode(replies[0])
        self.assertEqual((reply.cls, reply.tag), (der.APPLICATION, 11))
        body = reply.children[0]
        self.assertEqual(body.child(1).int(), 11)
        pa = body.child(2).children[0]
        self.assertEqual(pa.child(1).int(), 203)
        creation = der.decode(pa.child(2).value)
        cipher = creation.child(2).value
        self.assertEqual(len(cipher), 0x6C)  # KerbVerifyAccountCreationPreAuth requires it
        block = xcrypto.rc4_hmac_decrypt(kerberos.nonce_key(client_key, 0x1234ABCD), 1203, cipher)
        self.assertEqual(len(block), 0x54)
        self.assertNotEqual(struct.unpack("<Q", block[:8])[0], 0)
        enc = body.child(6).child(2).value
        part = der.decode(xcrypto.rc4_hmac_decrypt(client_key, 8, enc))
        self.assertEqual((part.cls, part.tag), (der.APPLICATION, 25))
        self.assertEqual(part.children[0].child(2).int() & 0xFFFFFFFF, 0x1234ABCD)


if __name__ == "__main__":
    unittest.main()
