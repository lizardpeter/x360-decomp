"""The project's Live service answers an XMACS machine-account request as the original XAM reads it."""

import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

LIVE = Path(__file__).resolve().parents[1] / "services" / "live"
sys.path.insert(0, str(LIVE))

import accounts  # noqa: E402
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


class TgsTest(unittest.TestCase):
    def test_service_ticket_carries_the_service_address(self):
        import datetime as dt
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        session = os.urandom(16)
        tgt = server.KDC.ticket("XBOX.COM", ["krbtgt", "XBOX.COM"], session,
                                ["123456789012@xbox.com"], "XBOX.COM", now, now + dt.timedelta(hours=1))
        authenticator = der.app(2, der.seq(der.ctx(0, der.integer(5)),
                                           der.ctx(1, der.general_string("XBOX.COM"))))
        sealed = xcrypto.rc4_hmac_encrypt(session, 7, authenticator, os.urandom(8))
        ap_req = der.app(14, der.seq(
            der.ctx(0, der.integer(5)), der.ctx(1, der.integer(14)),
            der.ctx(2, der.bit_string(0)), der.ctx(3, tgt),
            der.ctx(4, kerberos.encrypted_data(23, sealed))))
        nonce = 0xC5916E5F
        body = der.seq(
            der.ctx(0, der.bit_string(0x00010000)),
            der.ctx(2, der.general_string("XBOX.COM")),
            der.ctx(3, kerberos.principal_name(2, ["sg", "S0"])),
            der.ctx(5, der.generalized_time("20370913024805Z")),
            der.ctx(7, der.integer(kerberos.signed_nonce(nonce))),
            der.ctx(8, der.seq(der.integer(23))))
        request = der.app(12, der.seq(
            der.ctx(1, der.integer(5)), der.ctx(2, der.integer(12)),
            der.ctx(3, der.seq(der.seq(der.ctx(1, der.integer(1)), der.ctx(2, der.octets(ap_req))))),
            der.ctx(4, body)))
        replies = server.handle_kerberos(request)
        self.assertEqual(len(replies), 1)
        reply = der.decode(replies[0])
        self.assertEqual((reply.cls, reply.tag), (der.APPLICATION, 13))
        rep = reply.children[0]
        pa = rep.child(2).children[0]
        self.assertEqual(pa.child(1).int(), 215)
        cipher = der.decode(pa.child(2).value).child(2).value
        self.assertEqual(len(cipher), 0xD0)  # KerbVerifyXenonServiceAddressPreAuth requires it
        block = xcrypto.rc4_hmac_decrypt(kerberos.nonce_key(session, nonce), 1202, cipher)
        self.assertEqual(len(block), 0xB8)
        self.assertEqual(struct.unpack_from("<i", block, 0)[0], 0)
        self.assertEqual(block[0x24:0x28], bytes([10, 36, 0, 2]))
        part = der.decode(xcrypto.rc4_hmac_decrypt(session, 8, rep.child(6).child(2).value))
        self.assertEqual((part.cls, part.tag), (der.APPLICATION, 26))
        self.assertEqual(part.children[0].child(2).int() & 0xFFFFFFFF, nonce)
        holder = server.KDC.open_ticket(rep.child(5))
        self.assertEqual(holder.cname, ["123456789012@xbox.com"])
        self.assertEqual(holder.session_key, part.children[0].child(0).child(1).value)


class AccountTest(unittest.TestCase):
    def test_account_record_passes_the_console_checks(self):
        with tempfile.TemporaryDirectory() as folder:
            accounts.STATE = Path(folder)
            account = accounts.create("Lizard 360")
            with self.assertRaises(ValueError):
                accounts.create("lizard 360")
            record = accounts.account_info(account)
        self.assertEqual(len(record), 0x17C)
        flags, = struct.unpack_from(">I", record, 0)
        self.assertEqual(flags & 0x60000000, 0x20000000)  # Live enabled, not recovering
        self.assertEqual(record[0x08:0x1C].decode("utf-16-be"), "Lizard 360")
        self.assertEqual(record[0x26:0x28], b"\0\0")
        xuid, = struct.unpack_from(">Q", record, 0x28)
        self.assertEqual(xuid >> 48, 0x0009)
        self.assertEqual(record[0x3C:0x44], b"xbox.com")
        self.assertEqual(record[0x4F], 0)
        self.assertEqual(record[0x67], 0)
        self.assertNotEqual(record[0x68:0x78], bytes(16))


if __name__ == "__main__":
    unittest.main()
