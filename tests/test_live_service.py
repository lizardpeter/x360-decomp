"""The project's Live service answers an XMACS machine-account request as the original XAM reads it."""

import datetime
import os
import hmac
import hashlib
import struct
from xml.etree import ElementTree
import sys
import shutil
import tempfile
import json
import unittest
from unittest import mock
import urllib.parse
from pathlib import Path

LIVE = Path(__file__).resolve().parents[1] / "services" / "live"
sys.path.insert(0, str(LIVE))

import accounts  # noqa: E402
import connsrv  # noqa: E402
import friends  # noqa: E402
import der  # noqa: E402
import gateway  # noqa: E402
import kerberos  # noqa: E402
import epix  # noqa: E402
import server  # noqa: E402
import xcrypto  # noqa: E402
import xsp  # noqa: E402
import liveinfo  # noqa: E402
import marketplace  # noqa: E402
import presence  # noqa: E402
import userservices  # noqa: E402
import xsts  # noqa: E402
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


class AccountQueryTest(unittest.TestCase):
    XUID = struct.pack("<Q", 0x0009FD9C33ACC081)

    def ask(self, path, body):
        class Connection:
            service_port = 5
        head = b"POST " + path + b" HTTP/1.0\r\nContent-Length: %d\r\n\r\n" % len(body)
        answer = server.service_request(Connection(), head + body)
        self.assertTrue(answer.startswith(b"HTTP/1.0 200 OK"), answer[:80])
        return answer.partition(b"\r\n\r\n")[2]

    def test_the_account_queries_have_answers(self):
        name = self.ask(b"/xuacs/XeGetANID.ashx", self.XUID)
        self.assertEqual(struct.unpack_from("<H", name)[0], 32)
        self.assertEqual((len(name), name[34:]), (38, bytes(4)))
        self.assertNotIn(b"0009FD9C33ACC081", name)
        years, _, until = struct.unpack("<IIQ", self.ask(
            b"/xuacs/GetUserTenure.ashx", self.XUID + struct.pack("<I", 0xFFFE07D1)))
        self.assertEqual(years, 0)
        self.assertGreater(until, 134000000000000000)
        self.assertEqual(self.ask(b"/xuacs/GetSubscriptionInfo.ashx", self.XUID), b"\x01" + bytes(4))
        self.assertEqual(self.ask(b"/xuacs/FamilySubscriptionGoldUserCount.ashx", self.XUID), bytes(4))
        self.assertEqual(self.ask(b"/xbos/XeSubscriptionEnumerate.ashx", bytes(48)), bytes(6))


    def test_the_privacy_page_finds_every_privilege_it_looks_up(self):
        answer = self.ask(b"/xuacs/GetParentalControlGroupTemplates.ashx", self.XUID)
        at, groups = 0, []
        for _ in range(3):
            groups.append(struct.unpack_from("<I", answer, at)[0])
            at += 4
            found = []
            for _ in range(2):
                count = answer[at]
                found.append(dict(struct.unpack_from("<IB", answer, at + 1 + 5 * i) for i in range(count)))
                at += 1 + 5 * count
            self.assertEqual(set(found[0]), {
                0xFF, 0xFE, 0xFC, 0xFB, 0xEB, 0xEA, 0xD9, 0xF4, 0xF3, 0xE6, 0xE5, 0xF9, 0xF8, 0xF7,
                0xF6, 0xF5, 0xED, 0xD3, 0xDC, 0xD4})
            self.assertEqual(set(found[1]), {1, 2, 4, 8})
        self.assertEqual((groups, at), ([2, 1, 0], len(answer)))
        self.assertEqual(self.ask(b"/xuacs/GetUserParentalControlGroup.ashx",
                                  self.XUID + b"\x01" + self.XUID),
                         b"\x01" + self.XUID + struct.pack("<IB", 0, 0))
        # Walk run 51083078626: the page asks for the member's own choices too.
        bits = struct.unpack("<16I", self.ask(b"/xuacs/GetParentalControls.ashx", self.XUID * 2))
        held = {n for n in range(256) if bits[n >> 5] >> (n & 31) & 1}
        self.assertEqual(held, {0xFF, 0xFE, 0xFC, 0xEB, 0xD9, 0xF4, 0xE6, 0xF9, 0xF7, 0xF5, 0xED,
                                0xD3, 0xDC, 0xD4})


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
        # What the dashboard sends (walk run 51030437474): title FFFE07D1.
        service_request = bytes.fromhex(
            "0600020000009744000000974420d107feff00974420ffffffffffff00000000000001000100").ljust(0x7E, b"\0")
        wanted = kerberos.encrypted_data(23, xcrypto.rc4_hmac_encrypt(
            kerberos.nonce_key(session, nonce), 1201, service_request, os.urandom(8)))
        body = der.seq(
            der.ctx(0, der.bit_string(0x00010000)),
            der.ctx(2, der.general_string("XBOX.COM")),
            der.ctx(3, kerberos.principal_name(2, ["sg", "S0"])),
            der.ctx(5, der.generalized_time("20370913024805Z")),
            der.ctx(7, der.integer(kerberos.signed_nonce(nonce))),
            der.ctx(8, der.seq(der.integer(23))))
        request = der.app(12, der.seq(
            der.ctx(1, der.integer(5)), der.ctx(2, der.integer(12)),
            der.ctx(3, der.seq(der.seq(der.ctx(1, der.integer(1)), der.ctx(2, der.octets(ap_req))),
                               der.seq(der.ctx(1, der.integer(214)), der.ctx(2, der.octets(wanted))))),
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
        # Every user holds every privilege: 0xA0-0xFF per user, 0x80-0x9F shared. Without
        # 0xD4 (unsafe programming) the dashboard runs in family mode.
        self.assertEqual(struct.unpack_from("<12I", block, 0x28), (0xFFFFFFFF,) * 12)
        self.assertEqual(struct.unpack_from("<I", block, 0x58)[0], 0xFFFFFFFF)
        self.assertEqual(block[0x5C:0x7C], bytes(0x20))
        # The title that is signed in, without which XAM never asks for a member's token.
        self.assertEqual(struct.unpack_from("<I", block, 0x98)[0], 0xFFFE07D1)
        self.assertEqual(block[0x9C:0xB0], bytes(0x14))
        part = der.decode(xcrypto.rc4_hmac_decrypt(session, 8, rep.child(6).child(2).value))
        self.assertEqual((part.cls, part.tag), (der.APPLICATION, 26))
        self.assertEqual(part.children[0].child(2).int() & 0xFFFFFFFF, nonce)
        holder = server.KDC.open_ticket(rep.child(5))
        self.assertEqual(holder.cname, ["123456789012@xbox.com"])
        self.assertEqual(holder.session_key, part.children[0].child(0).child(1).value)


class MemberAsTest(unittest.TestCase):
    def test_member_logs_on_beside_the_machine_tgt(self):
        import datetime as dt
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        machine_session = os.urandom(16)
        tgt = server.KDC.ticket("XBOX.COM", ["krbtgt", "XBOX.COM"], machine_session,
                                ["123456789012@xbox.com"], "XBOX.COM", now, now + dt.timedelta(hours=1))
        with tempfile.TemporaryDirectory() as folder:
            accounts.STATE = server.STATE = Path(folder)
            account = accounts.create("abcdefgh", accounts.TEST_MEMBER, accounts.TEST_PASSWORD)
            member_key = bytes.fromhex(account["key"])
            key = kerberos.compound_identity_key(member_key, machine_session)
            stamp = der.seq(der.ctx(0, der.generalized_time(now.strftime("%Y%m%d%H%M%SZ"))))
            sealed = xcrypto.rc4_hmac_encrypt(key, 1, stamp, os.urandom(8))
            passport = xcrypto.rc4_hmac_encrypt(key, 1206, bytes(69), os.urandom(8))
            body = der.seq(
                der.ctx(0, der.bit_string(0x40810010)),
                der.ctx(1, kerberos.principal_name(1, ["abcdefgh@xbox.com"])),
                der.ctx(2, der.general_string("XBOX.COM")),
                der.ctx(3, kerberos.principal_name(2, ["krbtgt", "XBOX.COM"])),
                der.ctx(5, der.generalized_time("20370913024805Z")),
                der.ctx(7, der.integer(0x0D52300F)),
                der.ctx(8, der.seq(der.integer(23))))
            pa = [(218, kerberos.encrypted_data(23, passport)), (2, kerberos.encrypted_data(23, sealed)),
                  (130, der.seq(tgt))]
            request = der.app(10, der.seq(
                der.ctx(1, der.integer(5)), der.ctx(2, der.integer(10)),
                der.ctx(3, der.seq(*[der.seq(der.ctx(1, der.integer(t)), der.ctx(2, der.octets(v)))
                                     for t, v in pa])),
                der.ctx(4, body)))
            replies = server.handle_kerberos(request)
            self.assertEqual(len(replies), 1)
            enc = der.decode(replies[0]).children[0].child(6).child(2).value
            self.assertIsNone(xcrypto.rc4_hmac_decrypt(member_key, 8, enc))
            part = der.decode(xcrypto.rc4_hmac_decrypt(key, 8, enc))
            self.assertEqual((part.cls, part.tag), (der.APPLICATION, 25))


class GatewayTest(unittest.TestCase):
    """The gateway's answer, checked the way IpRecvKeyExSgToXb and SecRegSetKey read it."""

    def console_key_exchange(self, session):
        import datetime as dt
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        ticket = server.KDC.ticket("XBOX.COM", ["sg", "S0"], session, ["123456789012@xbox.com"],
                                   "XBOX.COM", now, now + dt.timedelta(hours=1))
        x = int.from_bytes(os.urandom(0x60), "big")
        public = pow(2, x, gateway.OAKLEY_GROUP_1).to_bytes(0x60, "little")
        nonce = os.urandom(8)
        header = (struct.pack(">H", 0x0258) + struct.pack("<H", 0x18) + bytes(4) +
                  bytes.fromhex("0076c300") + nonce + bytes(4))
        dh_entry = struct.pack(">H", 0x8058) + struct.pack("<H", 0x64) + public
        checksum = hmac.new(session, header + dh_entry, hashlib.sha1).digest()
        authenticator = der.app(2, der.seq(
            der.ctx(0, der.integer(5)), der.ctx(1, der.general_string("XBOX.COM")),
            der.ctx(3, der.seq(der.ctx(0, der.integer(-131)), der.ctx(1, der.octets(checksum)))),
            der.ctx(4, der.integer(123456)), der.ctx(5, der.generalized_time("20261211120000Z"))))
        sealed = xcrypto.rc4_hmac_encrypt(session, 11, authenticator, os.urandom(8))
        ap_req = der.app(14, der.seq(
            der.ctx(0, der.integer(5)), der.ctx(1, der.integer(14)),
            der.ctx(2, der.bit_string(0x20000000)), der.ctx(3, ticket),
            der.ctx(4, kerberos.encrypted_data(23, sealed))))
        ap_entry = struct.pack(">H", 0x8258) + struct.pack("<H", 4 + len(ap_req)) + ap_req
        pad = struct.pack(">H", 0x8658) + struct.pack("<H", 0x40) + os.urandom(0x3C)
        return bytes(4) + header + dh_entry + ap_entry + pad, x, nonce

    def test_answer_is_what_the_console_accepts(self):
        session = os.urandom(16)
        datagram, x, nonce = self.console_key_exchange(session)
        replies = server.handle_gateway(datagram)
        self.assertEqual(len(replies), 1)
        reply = replies[0]
        self.assertEqual(reply[:4], bytes(4))
        r = reply[4:]
        self.assertEqual(struct.unpack_from(">H", r, 0)[0], 0x0358)
        self.assertEqual(struct.unpack_from("<H", r, 2)[0], 0x40)
        self.assertEqual(struct.unpack_from(">H", r, 6)[0] & 0x0F00, 0x0400)
        self.assertEqual(r[8:12], bytes.fromhex("0076c300"))
        spi = struct.unpack_from(">I", r, 12)[0]
        self.assertTrue(spi & 0xFFFFFF and not spi >> 24)
        self.assertEqual(r[16:24], nonce)
        gateway_nonce = r[24:32]
        found = list(gateway.entries(r, 0x40))
        self.assertEqual([k for _, k, _ in found], [0x8058, 0x8358])
        public = int.from_bytes(found[0][2], "little")
        self.assertTrue(1 < public < gateway.OAKLEY_GROUP_1 - 1)  # XeCryptBnDwLeDhInvalBase
        # XkerbVerifyApReply: AP-REP enc-part under the session key, usage 12, ctime/cusec echoed,
        # subkey type -131 holding the HMAC of the header and Diffie-Hellman entry.
        rep = der.decode(found[1][2])
        self.assertEqual((rep.tag, rep.children[0].child(1).int()), (15, 15))
        part = der.decode(xcrypto.rc4_hmac_decrypt(session, 12, rep.children[0].child(2).child(2).value))
        self.assertEqual(part.tag, 27)
        body = part.children[0]
        self.assertEqual(body.child(0).text(), "20261211120000Z")
        self.assertEqual(body.child(1).int(), 123456)
        self.assertEqual(body.child(2).child(0).int(), -131)
        signed = r[:found[1][0]]
        self.assertEqual(body.child(2).child(1).value, hmac.new(session, signed, hashlib.sha1).digest())
        # SecRegSetKey on the console's side, then the hidden header bytes.
        shared = pow(public, x, gateway.OAKLEY_GROUP_1).to_bytes(0x60, "little")
        keys = gateway.GatewayKeys.from_material(
            gateway.key_material(session, shared, nonce, gateway_nonce))
        hidden = gateway.aes_cbc(keys.key_68, nonce + gateway_nonce, r[0x20:0x40], False)
        self.assertEqual(hidden[0x14:0x18], bytes([10, 36, 0, 100]))
        self.assertEqual(hidden[0x1E:0x20], bytes(2))

    def test_refuses_a_wrong_checksum(self):
        datagram, _, _ = self.console_key_exchange(os.urandom(16))
        tampered = bytearray(datagram)
        tampered[4 + 0x18 + 4 + 5] ^= 1  # a Diffie-Hellman byte the checksum covers
        self.assertEqual(server.handle_gateway(bytes(tampered)), [])


class XspTest(unittest.TestCase):
    """Secure datagrams the hosted console sent on a gateway association (CI run 48810046019),
    with the keys this service made for that association."""
    KEYS = dict(hmac=bytes.fromhex("a3f3cb65abb04e9d670562d3598778b8"),
                key=bytes.fromhex("10e39ce517bf8becfb2733e2b55dd969"),
                iv=bytes.fromhex("42ccf0aeac45262b63d4b1aa4207a4d7"))
    def captured(self):
        log = Path(__file__).with_name("data") / "live_xsp_capture.txt"
        return [bytes.fromhex(line.split()[0]) for line in log.read_text().splitlines()
                if line.strip() and not line.startswith("#")]

    def test_console_datagrams_open_and_reseal_identically(self):
        packets = []
        for datagram in self.captured():
            packet = xsp.open_datagram(datagram, self.KEYS["hmac"], self.KEYS["key"], self.KEYS["iv"])
            again = xsp.seal(packet, int.from_bytes(datagram[1:4], "big"), self.KEYS["hmac"],
                             self.KEYS["key"], self.KEYS["iv"])
            self.assertEqual(again, datagram)
            packets.append(packet)
        self.assertEqual(xsp.parse_secmsg(packets[0].payload), (xsp.SECMSG_PULSE, b""))
        syn = packets[1]
        self.assertEqual((syn.kind, syn.tcp_flags, syn.tcp_offset, syn.payload),
                         (xsp.KIND_TCP, xsp.TCP_SYN, 24, bytes.fromhex("020404f0")))
        self.assertEqual(xsp.parse_secmsg(packets[-1].payload), (xsp.SECMSG_DELETE, bytes(4)))

    def test_a_tampered_datagram_is_refused(self):
        datagram = bytearray(self.captured()[1])
        datagram[-13] ^= 1  # a clear TCP header byte the HMAC covers
        with self.assertRaises(xsp.XspError):
            xsp.open_datagram(bytes(datagram), self.KEYS["hmac"], self.KEYS["key"], self.KEYS["iv"])

    def test_gateway_accepts_a_tcp_connection(self):
        keys = gateway.GatewayKeys(self.KEYS["hmac"], self.KEYS["key"], os.urandom(16),
                                   os.urandom(16), self.KEYS["iv"], os.urandom(16))
        inbound = (keys.hmac_58, keys.key_68, keys.iv_78)  # what the console receives with
        requests = []

        def service(connection, data):
            requests.append(data)
            return b"HTTP/1.1 501 Not Implemented\r\n\r\n" if data.endswith(b"\r\n\r\n") else None

        gw = gateway.Gateway(server.KDC, bytes(4), service=service)
        gw.associations[0x82D695] = gateway.Association(bytes.fromhex("00112233"), 0x82D695, keys,
                                                         bytes(16), None)
        syn = self.captured()[1]
        replies = gw.secure(syn)
        self.assertEqual(len(replies), 1)
        syn_ack = xsp.open_datagram(replies[0], *inbound)
        self.assertEqual(replies[0][1:4], bytes.fromhex("112233"))
        self.assertEqual(syn_ack.tcp_flags, xsp.TCP_SYN | xsp.TCP_ACK)
        self.assertEqual((syn_ack.source_port, syn_ack.dest_port), (25, 61090))
        self.assertEqual(syn_ack.tcp_ack, 0x166B6997)

        def console(seq, flags, data=b""):
            return xsp.seal(xsp.Packet(xsp.KIND_TCP, seq, data, 61090, 25, 0x166B6997,
                                       (syn_ack.tcp_seq + 1) & 0xFFFFFFFF, 20, flags, 0x4000),
                            0x82D695, keys.hmac_88, keys.key_98, keys.iv_a8)

        self.assertEqual(gw.secure(console(10, xsp.TCP_ACK)), [])
        request = b"POST /x HTTP/1.1\r\nHost: s\r\n\r\n"
        replies = gw.secure(console(11, xsp.TCP_PSH | xsp.TCP_ACK, request))
        self.assertEqual(requests, [request])
        answer = xsp.open_datagram(replies[0], *inbound)
        self.assertEqual(answer.payload, b"HTTP/1.1 501 Not Implemented\r\n\r\n")
        self.assertEqual(answer.tcp_ack, 0x166B6997 + len(request))
        fin = xsp.open_datagram(replies[1], *inbound)  # HTTP/1.0: the answer closes
        self.assertEqual(fin.tcp_flags, xsp.TCP_FIN | xsp.TCP_ACK)

    def test_change_users_is_acknowledged_with_its_id(self):
        import datetime as dt
        keys = gateway.GatewayKeys(*(os.urandom(16) for _ in range(6)))
        gw = gateway.Gateway(server.KDC, bytes(4))
        gw.associations[0x82D695] = gateway.Association(bytes.fromhex("00112233"), 0x82D695, keys,
                                                         bytes(16), None)
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        session = os.urandom(16)
        ticket = server.KDC.ticket("XBOX.COM", ["sg", "S0"], session, ["abcdefgh@xbox.com"],
                                   "XBOX.COM", now, now + dt.timedelta(hours=1))
        authenticator = der.app(2, der.seq(der.ctx(0, der.integer(5)),
                                           der.ctx(1, der.general_string("XBOX.COM"))))
        ap_req = der.app(14, der.seq(
            der.ctx(0, der.integer(5)), der.ctx(1, der.integer(14)),
            der.ctx(2, der.bit_string(0x20000000)), der.ctx(3, ticket),
            der.ctx(4, kerberos.encrypted_data(
                23, xcrypto.rc4_hmac_encrypt(session, 11, authenticator, os.urandom(8))))))
        # The console's shape (run 49142802883): 00000020, the id, the AP-REQ, then more.
        ident = bytes.fromhex("7a9ab5392d8bdd01")
        payload = bytes.fromhex("00000020") + ident + ap_req + os.urandom(0x9C)
        datagram = xsp.seal(xsp.Packet(xsp.KIND_SECMSG, 5,
                                       xsp.secmsg(xsp.SECMSG_CHANGE_USERS, payload)),
                            0x82D695, keys.hmac_88, keys.key_98, keys.iv_a8)
        replies = gw.secure(datagram)
        self.assertEqual(len(replies), 1)
        ack = xsp.open_datagram(replies[0], keys.hmac_58, keys.key_68, keys.iv_78)
        self.assertEqual(ack.payload, bytes.fromhex("0653") + struct.pack("<H", 12) + ident)

    def test_gateway_pulses_open_associations(self):
        keys = gateway.GatewayKeys(*(os.urandom(16) for _ in range(6)))
        gw = gateway.Gateway(server.KDC, bytes(4))
        gw.associations[0x82D695] = gateway.Association(bytes.fromhex("00112233"), 0x82D695, keys,
                                                         bytes(16), None)
        pulses = gw.keepalives()
        self.assertEqual(len(pulses), 1)
        self.assertEqual(pulses[0][1:4], bytes.fromhex("112233"))
        pulse = xsp.open_datagram(pulses[0], keys.hmac_58, keys.key_68, keys.iv_78)
        self.assertEqual(xsp.parse_secmsg(pulse.payload), (xsp.SECMSG_PULSE, b""))
        self.assertEqual(len(pulse.payload), 4)  # IpRecvSecMsg takes 0x0153 of exactly 4 bytes

    def test_console_request_datagrams(self):
        """Datagrams whose clear remainder is the whole header (pad 0) and 13 bytes (pad 3)."""
        path = Path(__file__).with_name("data") / "live_xsp_request.txt"
        text = path.read_text()
        keys = {n: bytes.fromhex(v) for n, v in
                (item.split("=") for item in text.splitlines()[1].split() if "=" in item)}
        datagrams = [bytes.fromhex(line) for line in text.splitlines() if line and line[0] != "#"]
        packets = []
        for datagram in datagrams:
            packet = xsp.open_datagram(datagram, keys["hmac_88"], keys["key_98"], keys["iv_a8"])
            self.assertEqual(xsp.seal(packet, int.from_bytes(datagram[1:4], "big"), keys["hmac_88"],
                                      keys["key_98"], keys["iv_a8"]), datagram)
            packets.append(packet)
        self.assertEqual((packets[0].tcp_flags, packets[0].payload), (xsp.TCP_ACK, b""))
        head, _, body = packets[1].payload.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"POST /liveinfo/GetLiveConfig.ashx HTTP/1.0"))
        self.assertEqual(liveinfo.parse_platform(body), "xenon")


class ConnectionServerTest(unittest.TestCase):
    # The console's CsConnectMessage on service port 26 (run 49146589595).
    CONNECT = bytes.fromhex("0100000064000000dd00000001000000220000000000000001"
                            "00d7f983385bb90900")

    def test_connect_is_answered_and_the_connection_stays_open(self):
        class Connection:
            service_port = connsrv.PORT
        answer = server.service_request(Connection(), self.CONNECT + self.CONNECT[:10])
        self.assertIsInstance(answer, gateway.Stream)
        self.assertEqual(answer.consumed, len(self.CONNECT))  # the partial second one waits
        version, kind, seq, users, size, flags = struct.unpack_from("<6I", answer.data)
        self.assertEqual((version, kind, seq, users, size), (1, 301, 0xDD, 1, 0x1C))
        self.assertEqual(len(answer.data), 0x1C)  # InternalReceive reads exactly 0x1C for 301
        self.assertEqual(struct.unpack_from("<i", answer.data, 0x18)[0], 0)

    def test_unknown_request_gets_no_reply(self):
        message = connsrv.HEADER.pack(1, 199, 7, 1, 0x1C, 0) + bytes(4)
        messages, consumed = connsrv.split(message)
        self.assertEqual(consumed, len(message))
        self.assertIsNone(connsrv.answer(*messages[0]))


class PresenceTest(unittest.TestCase):
    # The console's Alive (run 49153462007).
    ALIVE = bytes.fromhex(
        "0104000081000000020000000000000000000000000000000000000000000000b5a3a85446d40900"
        "09000a2400640a240064020c024e901b9a7f0000000000000000000000000000000000000000882f"
        "0dd5c2473d3f5f696ce7e4ad48c7d01c9f8669a9fb7e00000000000000000000000000000100000000"
        "000000000000000000000000000000000000000000000000000000000000007079686b7279736e00")

    def test_alive_is_read_and_answered(self):
        alive = presence.parse_alive(self.ALIVE)
        self.assertEqual((alive.kind, alive.seq, alive.xuid, alive.gamertag),
                         (0x401, 2, 0x0009D44654A8A3B5, "pyhkrysn"))
        self.assertEqual(alive.ina, bytes([10, 36, 0, 100]))
        with tempfile.TemporaryDirectory() as folder:
            answer = presence.alive_response(alive, Path(folder))
        kind, length, seq, _ = presence.HEADER.unpack_from(answer)
        self.assertEqual((kind, length, seq), (0x401, len(answer) - 32, 2))
        # result S_OK, friends version, friends, blocks version, no blocks
        count = len(friends.HOUSE)
        self.assertEqual(struct.unpack_from("<iIHIH", answer, 32), (0, 1, count, 0, 0))
        at, names = 48, set()
        for _ in range(count):
            xuid, size, status = struct.unpack_from("<QHB", answer, at)
            names.add(answer[at + 11:at + 11 + size])
            self.assertEqual((xuid >> 48, status), (9, friends.FRIEND))
            at += 11 + size
        self.assertEqual(at, len(answer))
        self.assertEqual(names, {row[0].encode() + b"\0" for row in friends.HOUSE})

    def friend_call(self, kind, *fields):
        body = b"".join(struct.pack("<Q", x) if isinstance(x, int) else x for x in fields)
        return presence.HEADER.pack(kind, len(body), 3, bytes(20)) + body

    def test_a_friend_is_found_added_and_removed(self):
        me = 0x0009D44654A8A3B5
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(friends.accounts, "STATE", Path(folder)):
            asked = self.friend_call(presence.FIND_USER, me, 0, b"New Friend 2".ljust(16, b"\0"))
            xuid, name = struct.unpack_from("<Q16s", presence.find_user(asked), presence.HEADER.size)
            self.assertEqual(name.rstrip(b"\0"), b"New Friend 2")
            version, before = friends.listed(me)
            presence.friend_message(self.friend_call(presence.REQUEST_FRIEND, me, xuid, bytes(20)))
            after, now = friends.listed(me)
            self.assertEqual((after, len(now)), (version + 1, len(before) + 1))
            self.assertIn((xuid, "New Friend 2", friends.FRIEND), now)
            presence.friend_message(self.friend_call(presence.REMOVE_FRIEND, me, xuid))
            self.assertEqual(friends.listed(me)[1], before)
            with self.assertRaises(presence.PresenceError):
                presence.friend_message(self.friend_call(presence.ACCEPT_FRIEND, me, 5))
            with self.assertRaises(presence.PresenceError):
                presence.find_user(self.friend_call(presence.FIND_USER, me, 0, b"9bad!".ljust(16, b"\0")))

    def test_presence_and_profiles_of_friends(self):
        me = 0x0009D44654A8A3B5
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(friends.accounts, "STATE", Path(folder)):
            xuid = next(x for x, name, _ in friends.listed(me)[1] if name == "CobaltFerret")
            body = struct.pack("<I", 3) + b"".join(
                connsrv.OBJECT.pack(size, kind, 0, who) for size, kind, who in (
                    (0x40, connsrv.BASIC_PRESENCE, xuid), (0xA2 + 128, connsrv.RICH_PRESENCE, xuid),
                    (0x40, connsrv.BASIC_PRESENCE, 7)))
            header = (1, connsrv.SUBSCRIBE, 9, 1, connsrv.HEADER.size + len(body), 0)
            answer = connsrv.answer(header, body)
            self.assertEqual(connsrv.HEADER.unpack_from(answer), (1, 303, 9, 1, len(answer), 0))
            self.assertEqual(struct.unpack_from("<iI", answer, 24), (0, 2))
            size, kind, _, who = connsrv.OBJECT.unpack_from(answer, 32)
            self.assertEqual((size, kind, who), (20 + 36, connsrv.BASIC_PRESENCE, xuid))
            name, title, _, _, state = struct.unpack_from("<16sII8sI", answer, 52)
            self.assertEqual((name.rstrip(b"\0"), state, title), (b"CobaltFerret", 3, 0x4D5307E6))
            count = struct.unpack_from("<H", answer, 32 + size + 20)[0]
            text = answer[32 + size + 22:]
            self.assertEqual((len(text), text[:count].decode("utf-16-le")), (2 * count, "Playing Halo 3"))

            request = (struct.pack("<IQHQH", 0xFFFE07D1, me, 1, xuid, 2) +
                       struct.pack("<II", userservices.GAMER_PICTURE, 0x1234))
            answer = userservices.read_settings(request, Path(folder))
            self.assertEqual(struct.unpack_from("<HIQIH", answer),
                             (1, 1, xuid, userservices.GAMER_PICTURE, 50))
            with self.assertRaises(userservices.UserServiceError):
                userservices.read_settings(request[:-1], Path(folder))

    def test_a_truncated_alive_is_refused(self):
        with self.assertRaises(presence.PresenceError):
            presence.parse_alive(self.ALIVE[:-1])

    def test_no_family_and_no_offers(self):
        self.assertEqual(userservices.enum_family(bytes.fromhex("abcfec7214970900")), bytes(2))
        with self.assertRaises(userservices.UserServiceError):
            userservices.enum_family(bytes(7))

    def test_title_names(self):
        # As sent in walk run 51224058744, for a friend in each of the two games.
        with mock.patch.object(userservices.epix, "apps_by_title", dict):
            answer = userservices.title_strings(bytes.fromhex("010001000200a7085454e607534d"))
            self.assertEqual(userservices.title_strings(struct.pack("<HHHI", 1, 1, 1, 5)),
                             struct.pack("<HH", 1, 0))
        self.assertEqual(struct.unpack_from("<HH", answer), (2, 38))
        self.assertEqual(answer[4:4 + 76].decode("utf-16-le").rstrip("\0"), "Grand Theft Auto V")
        self.assertEqual(answer[82:].decode("utf-16-le").rstrip("\0"), "Halo 3")
        with self.assertRaises(userservices.UserServiceError):
            userservices.title_strings(bytes.fromhex("0100010002000000"))

    def test_avatar_awards(self):
        asked = struct.pack("<IQQHHH", 0x584D07D1, 1, 2, 0, 100, 0)
        self.assertEqual(userservices.avatar_assets(asked), bytes(2))
        self.assertEqual(userservices.sync_avatar_assets(asked), struct.pack("<QIH", 2, 0, 0))
        with self.assertRaises(userservices.UserServiceError):
            userservices.sync_avatar_assets(asked[:-2] + b"\1\0")
        for path in (userservices.AVATAR_ASSETS, userservices.SYNC_AVATAR_ASSETS):
            self.assertEqual(userservices.SERVICES[path], "23")

    def test_avatar_pictures(self):
        def ask(path, data, xuid=0x0009ECE896DC1714):
            return (bytes(12) + struct.pack("<QQH", xuid, 0, len(path)) + path + bytes(156)
                    + struct.pack("<IHI", len(data), 0, len(data)) + data)
        picture = b"\x89PNG\r\n\x1a\nrest"
        name = b"//avatar/u:0009ece896dc1714/avatar-body.png"
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            self.assertEqual(userservices.write_file(ask(name, picture), state), b"")
            self.assertEqual((state / "avatars/0009ece896dc1714/avatar-body.png").read_bytes(),
                             picture)
            for bad in (b"", ask(name, picture)[:-1], ask(name, b"text"), ask(name, picture, 1),
                        ask(b"//avatar/u:0009ece896dc1714/../x.png", picture)):
                with self.assertRaises(userservices.UserServiceError):
                    userservices.write_file(bad, state)

    def test_achievements(self):
        asked = bytes.fromhex("d1074d58290a3b66b9bd09000000000000000000000000000000")
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(userservices.sync_achievements(asked, Path(folder)), bytes(12))
        self.assertEqual(userservices.enum_achievements(bytes.fromhex(
            "e607534d617422474c3509009bf082b000f00900000000000400")), bytes(2))
        with self.assertRaises(userservices.UserServiceError):
            userservices.enum_achievements(asked[:-1])
        with self.assertRaises(userservices.UserServiceError):
            userservices.sync_achievements(asked[:-2] + b"\1\0")
        self.assertEqual(userservices.SERVICES[userservices.SYNC_ACHIEVEMENTS], "23")

    def test_avatar_validation(self):
        ask = lambda size, data: struct.pack("<QIH", 0x0009000000000001, 0, size) + data
        self.assertEqual(userservices.validate_avatar(ask(1000, b"\1" * 1000)), b"\1")
        self.assertEqual(userservices.validate_avatar(ask(1000, bytes(1000))), b"\0")
        self.assertEqual(userservices.validate_avatar(ask(4, b"\1" * 4)), b"\0")
        for broken in (b"", ask(1000, b"\1" * 999)):
            with self.assertRaises(userservices.UserServiceError):
                userservices.validate_avatar(broken)
        self.assertEqual(userservices.SERVICES[userservices.VALIDATE_AVATAR], "22")
        owned = marketplace.subscription_offers(
            b"MachinePuid=1&PostCSV=true&QueryModifiers=22&UserPuid=2&Names=PaymentTypes&Values=2")
        root = ElementTree.fromstring(owned)
        live = "{http://www.live.com/marketplace}"
        entry = root.find("{http://www.w3.org/2005/Atom}entry")
        self.assertEqual(entry.findtext(live + "subscriptionGroupReducedTitle"), "Xbox LIVE Gold")
        self.assertEqual(len(entry.findall(f".//{live}offerInstance")), 1)
        self.assertEqual(root.findtext(live + "totalItems"), "1")
        offers = marketplace.subscription_offers(b"MachinePuid=1&PostCSV=true&UserPuid=2")
        self.assertIn(b"<live:totalItems>0</live:totalItems>", offers)
        with self.assertRaises(marketplace.MarketplaceError):
            marketplace.subscription_offers(b"MachinePuid=1")

    def test_the_member_has_no_messages(self):
        # Walk run 51004476008, opening the Guide's Community page.
        request = bytes.fromhex("1f04000014000000040000000000000000000000000000000000000000000000"
                                "597794a2787a0900010000003200000000000000")
        answer = presence.message_list(request)
        kind, length, seq, _ = presence.HEADER.unpack_from(answer)
        self.assertEqual((kind, length, seq), (presence.LIST_MESSAGES, 8, 4))
        self.assertEqual(answer[presence.HEADER.size:], bytes(8))
        with self.assertRaises(presence.PresenceError):
            presence.message_list(request[:-1])


class UserServicesTest(unittest.TestCase):
    # The console's requests after the member's Live logon (run 49178968145).
    AGE = bytes.fromhex("022348deff950900f522f3b0df0000fa00000000")
    TITLES = bytes.fromhex("022348deff950900022348deff950900000000000001")
    SYNC = bytes.fromhex("d107feff022348deff95090000000000000000000000010001000000"
                         "022348deff95090005000410040067000000")

    # Run 49200503446's request.
    QUEUES = bytes.fromhex("8e7743b0910a0900000000800000000000000000010000000000000001000000")

    def test_a_member_has_no_download_queues(self):
        self.assertEqual(userservices.query_download_queues(self.QUEUES), bytes(4))
        with self.assertRaises(userservices.UserServiceError):
            userservices.query_download_queues(self.QUEUES[:-1])

    def test_age_group_is_adult(self):
        xuid, answer = userservices.age_group(self.AGE)
        self.assertEqual(xuid, 0x000995FFDE482302)
        self.assertEqual(struct.unpack("<I", answer)[0], 2)

    def test_a_new_account_has_played_no_titles(self):
        self.assertEqual(userservices.enum_titles(self.TITLES), struct.pack("<H", 0))

    def test_settings_are_kept_and_returned(self):
        with tempfile.TemporaryDirectory() as folder:
            answer = userservices.sync_settings(self.SYNC, Path(folder))
            version, _, count = struct.unpack_from("<QHH", answer)
            self.assertEqual((version, count), (1, 1))
            entry, xuid, setting_id, length = struct.unpack_from("<IQIH", answer, 12)
            self.assertEqual((entry, xuid, setting_id), (1, 0x000995FFDE482302, 0x10040005))
            self.assertEqual(answer[30:30 + length], bytes.fromhex("67000000"))
            self.assertEqual(len(answer), 30 + length)
            # A later sync that sends nothing still gets the held setting, at a new version.
            empty = self.SYNC[:22] + struct.pack("<H", 0)
            answer = userservices.sync_settings(empty, Path(folder))
            self.assertEqual(struct.unpack_from("<QHH", answer), (2, 0, 1))

    def test_server_routes_the_requests(self):
        class Connection:
            service_port = 5
        with tempfile.TemporaryDirectory() as folder:
            server.STATE = Path(folder)
            for path, body in ((b"/xuacs/XeUserGetAgeGroup.ashx", self.AGE),
                               (b"/xstats/enumtitles.ashx", self.TITLES),
                               (b"/xstats/syncsettings.ashx", self.SYNC)):
                request = (b"POST " + path + b" HTTP/1.0\r\nContent-Length: " +
                           str(len(body)).encode() + b"\r\n\r\n" + body)
                answer = server.service_request(Connection(), request)
                self.assertTrue(answer.startswith(b"HTTP/1.0 200 OK"), answer[:40])


class XstsTest(unittest.TestCase):
    # The console's RequestSecurityToken for http://xam.xboxlive.com (run 49178968145).
    REQUEST = (Path(__file__).with_name("data") / "live_xsts_request.xml").read_bytes()

    def test_request_is_read(self):
        request = xsts.parse_request(self.REQUEST)
        self.assertEqual(request.applies_to, "http://xam.xboxlive.com")
        self.assertEqual(request.token_type, xsts.SAML2)
        self.assertEqual(request.key_type, xsts.BEARER)
        self.assertEqual(request.context[xsts.CLAIMS + "/device/id"], "fa0000dfb0f322f5")

    def test_token_is_what_token_request_keeps(self):
        import re
        with tempfile.TemporaryDirectory() as folder:
            token_id, answer = xsts.issue(xsts.parse_request(self.REQUEST), ["abcdefgh"],
                                          Path(folder))
            saved = json.loads((Path(folder) / "xsts-tokens.json").read_text())
        self.assertEqual(saved[token_id]["applies_to"], "http://xam.xboxlive.com")
        # TokenRequest::EndMessage keeps what lies between the tags, compared without case.
        text = answer.decode()
        kept = re.search(r"<trust:requestedsecuritytoken>(.*)</trust:requestedsecuritytoken>",
                         text, re.I | re.S).group(1)
        self.assertTrue(kept.startswith("<saml:Assertion") and kept.endswith("</saml:Assertion>"))
        self.assertIn(f'ID="{token_id}"', kept)
        self.assertIn("<saml:Audience>http://xam.xboxlive.com</saml:Audience>", kept)
        self.assertIn("<saml:AttributeValue>abcdefgh</saml:AttributeValue>", kept)
        self.assertIn("<saml:AttributeValue>fa0000dfb0f322f5</saml:AttributeValue>", kept)
        import xml.dom.minidom
        xml.dom.minidom.parseString(answer)  # well formed

    def test_server_answers_the_request(self):
        class Association:
            users = ["abcdefgh@xbox.com"]

        class Connection:
            service_port = 33
            association = Association()
        with tempfile.TemporaryDirectory() as folder:
            server.STATE = Path(folder)
            request = (b"POST /xsts/xsts.svc/IWSTrust13 HTTP/1.1\r\nContent-Type:application/soap+xml"
                       b"\r\nContent-Length: " + str(len(self.REQUEST)).encode() + b"\r\n\r\n" +
                       self.REQUEST)
            answer = server.service_request(Connection(), request)
        self.assertTrue(answer.startswith(b"HTTP/1.1 200 OK"), answer[:60])
        self.assertIn(b"<saml:AttributeValue>abcdefgh</saml:AttributeValue>", answer)


class LiveInfoTest(unittest.TestCase):
    def test_get_live_config_response_is_what_continue_download_reads(self):
        values = {"SMRevision": "126D69EB6CF3737C", "Odd;Name": "a=b^c"}
        body = liveinfo.get_live_config_response(values)
        total, count = struct.unpack_from("<IH", body)
        self.assertEqual(count, 1)
        length = struct.unpack_from("<H", body, 6)[0]
        text = body[8:8 + length]
        self.assertEqual((total, len(body)), (length, 8 + length))
        # CLiveHiveTable's parser: name=value; with ^ escaping the next character.
        parsed, i = {}, 0
        while i < len(text):
            out = {"name": "", "value": ""}
            for part in ("name", "value"):
                while i < len(text) and chr(text[i]) not in ("=" if part == "name" else ";"):
                    if text[i] == ord("^"):
                        i += 1
                    out[part] += chr(text[i])
                    i += 1
                i += 1
            parsed[out["name"]] = out["value"]
        self.assertEqual(parsed, values)

    def test_manifest_revision_is_read_from_the_signed_body(self):
        data = bytearray(0x200)
        data[:4] = b"XMNP"
        data[0x138:0x13C] = b"xsym"
        data[0x150:0x158] = bytes.fromhex("126d69eb6cf3737c")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "system.manifest"
            path.write_bytes(data)
            self.assertEqual(server.manifest_revision(str(path)), 0x126D69EB6CF3737C)
            path.write_bytes(b"NOPE" + data[4:])
            with self.assertRaises(ValueError):
                server.manifest_revision(str(path))

    def test_server_answers_get_live_config(self):
        server.LIVE_HIVE["SMRevision"] = "126D69EB6CF3737C"
        request = (b"POST /liveinfo/GetLiveConfig.ashx HTTP/1.0\r\nContent-Type: xon/19\r\n"
                   b"Content-Length: 8\r\n\r\n\x06\x00xenon\x00")

        class Connection:
            service_port = 25
        answer = server.service_request(Connection(), request)
        head, _, body = answer.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.0 200 OK"))
        self.assertIn(b"SMRevision=126D69EB6CF3737C;", body)


class WebTest(unittest.TestCase):
    def test_tls10_client_reaches_the_web_service(self):
        import asyncio
        import ssl
        import web
        with tempfile.TemporaryDirectory() as folder:
            web.STATE = Path(folder)

            async def run():
                server = await web.serve("127.0.0.1", 0)
                port = server.sockets[0].getsockname()[1]
                client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                client.minimum_version = client.maximum_version = ssl.TLSVersion.TLSv1
                client.set_ciphers("AES128-SHA:@SECLEVEL=0")
                client.load_verify_locations(Path(folder) / "web-ca.pem")
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", port, ssl=client, server_hostname="nexus.passport.com")
                writer.write(b"GET /federationmetadata/2006-12/FederationMetaData.xml "
                             b"HTTP/1.1\r\nHost: nexus.passport.com\r\n\r\n")
                answer = await reader.read()
                writer.close()
                server.close()
                return answer

            answer = asyncio.run(run())
        self.assertTrue(answer.startswith(b"HTTP/1.1 200"))
        self.assertIn(b"<fed:TargetServiceEndpoint><wsa:Address>https://login.live.com/RST2.srf"
                      b"</wsa:Address>", answer)


class ValidateCertificateTest(unittest.TestCase):
    def test_trusts_only_certificates_from_the_web_ca(self):
        import ssl
        import web
        import xsig
        with tempfile.TemporaryDirectory() as folder:
            ca, cert, _ = web.ensure_certificates(Path(folder))
            der = ssl.PEM_cert_to_DER_cert(cert.read_text())
            status, body, headers = xsig.validate_certificate_response(
                struct.pack("<H", len(der)) + der, ca)
            self.assertEqual(status, "200 OK")
            result, expiry = struct.unpack("<IQ", body)
            self.assertEqual(result, 0)
            self.assertGreater(expiry, 0x01D0000000000000)
            other = Path(folder) / "other"
            other.mkdir()
            other_ca, _, _ = web.ensure_certificates(other)
            status, _, headers = xsig.validate_certificate_response(
                struct.pack("<H", len(der)) + der, other_ca)
            self.assertEqual(status, "403 Forbidden")
            self.assertEqual(headers["X-Err"], "0x80090325")
            tampered = der[:-1] + bytes([der[-1] ^ 1])
            status, _, _ = xsig.validate_certificate_response(
                struct.pack("<H", len(tampered)) + tampered, ca)
            self.assertEqual(status, "403 Forbidden")
        with self.assertRaises(xsig.XsigError):
            xsig.parse_certificate(b"\x05\x00abc")


class LiveIdTest(unittest.TestCase):
    @staticmethod
    def token(text, starts, end):
        """XAM's StrToken: find each start in turn, then the text up to end."""
        at = 0
        for start in starts:
            at = text.index(start, at) + len(start)
        return text[at:text.index(end, at)]

    def test_device_registration_and_token(self):
        import liveid
        with tempfile.TemporaryDirectory() as folder:
            liveid.STATE = Path(folder)
            added = liveid.device_add(
                b'<DeviceAddRequest><ClientInfo name="FE5B80E5-82FB-4060-AAFE-AC5C4605EA76" '
                b'version="1.0"/><Authentication><Membername>11abcdef</Membername>'
                b'<Password>secret</Password></Authentication></DeviceAddRequest>').decode()
            self.assertEqual(self.token(added, ['<DeviceAddResponse Success="'], '">'), "true")
            puid = self.token(added, ['<DeviceAddResponse Success="', "<puid>"], "</puid>")
            int(puid, 16)
            envelope = ('<s:Envelope><s:Header><wsse:Security><wsse:UsernameToken '
                        'wsu:Id="devicesoftware"><wsse:Username>11abcdef</wsse:Username>'
                        '<wsse:Password>secret</wsse:Password></wsse:UsernameToken>'
                        '</wsse:Security></s:Header></s:Envelope>').encode()
            answer = liveid.request_security_token(envelope).decode()
            body = answer[answer.index("<S:Body>"):]
            self.assertIn("<wst:RequestSecurityTokenResponse", body)
            self.assertTrue(self.token(body, ["<wst:RequestedSecurityToken>"],
                                       "</wst:RequestedSecurityToken>"))
            self.assertTrue(self.token(body, ["<wst:Lifetime>", "<wsu:Expires>"],
                                       "</wsu:Expires>"))
            self.assertIsNone(liveid.request_security_token(envelope.replace(b"secret", b"x")))
            device_token = self.token(body, ["<wst:RequestedSecurityToken>"],
                                      "</wst:RequestedSecurityToken>")
            accounts.STATE = Path(folder)
            accounts.create("Lizard 360")
            member = ('<s:Envelope><s:Header><wsse:Security><wsse:UsernameToken wsu:Id="user">'
                      '<wsse:Username>test@xboxlivetest.com</wsse:Username>'
                      '<wsse:Password>testing123</wsse:Password></wsse:UsernameToken>'
                      '<wsse:BinarySecurityToken ValueType="urn:liveid:device" '
                      f'id="DeviceDAToken">{device_token}</wsse:BinarySecurityToken>'
                      '</wsse:Security></s:Header><s:Body><wst:RequestSecurityToken Id="RST0">'
                      '<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>xboxlive.com'
                      '</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>'
                      '<wsp:PolicyReference URI="MBI_SSL"></wsp:PolicyReference>'
                      '</wst:RequestSecurityToken></s:Body></s:Envelope>')
            answer = liveid.request_security_token(member.encode()).decode()
            body = answer[answer.index("<S:Body>"):]
            ticket = self.token(body, ["<wst:RequestedSecurityToken>",
                                       '<wsse:BinarySecurityToken Id="Compact0">'],
                                "</wsse:BinarySecurityToken>")
            self.assertTrue(ticket.startswith("t="))
            self.assertTrue(self.token(body, ["<wst:RequestedProofToken>", "<wst:BinarySecret>"],
                                       "</wst:BinarySecret>"))
            self.assertIsNone(liveid.request_security_token(
                member.replace("testing123", "wrong").encode()))
            status, answer = liveid.oauth_token(
                b"client_id=bba26dcd-9b84-4bdf-885f-8e83bf118bab&grant_type=password"
                b"&scope=service::user.auth.xboxlive.com::MBI_SSL"
                b"&username=test%40xboxlivetest.com&password=testing123&XboxDeviceID=1234")
            self.assertEqual(status, "200 OK")
            issued = json.loads(answer)
            status, answer = liveid.oauth_token(
                ("client_id=x&grant_type=refresh_token&refresh_token="
                 + urllib.parse.quote(issued["refresh_token"]) + "&scope=s").encode())
            self.assertEqual(status, "200 OK")
            self.assertIn("access_token", json.loads(answer))
            # XAM does not form encode the token it sends back.
            for _ in range(20):
                held = json.loads(answer)["refresh_token"]
                self.assertNotRegex(held, r"[+/&%]")
                status, answer = liveid.oauth_token(
                    f"grant_type=refresh_token&refresh_token={held}&scope=s".encode())
                self.assertEqual(status, "200 OK")
            liveid._refresh_path().write_text(json.dumps({"a+b/c=": {"member": "m", "scope": "s"}}))
            status, answer = liveid.oauth_token(
                b"grant_type=refresh_token&refresh_token=a+b/c=&scope=s")
            self.assertEqual(status, "200 OK")
            status, answer = liveid.oauth_token(b"grant_type=refresh_token&refresh_token=nope")
            self.assertEqual(json.loads(answer)["error"], "invalid_grant")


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
        flags = struct.unpack_from(">I", record, 0x30)[0]
        self.assertEqual((flags >> 20 & 0xF, flags >> 8 & 0xFF, flags >> 25 & 0x1F), (6, 0x67, 1))
        self.assertEqual(record[0x4F], 0)
        self.assertEqual(record[0x67], 0)
        self.assertNotEqual(record[0x68:0x78], bytes(16))
        member = record[0x78:0xEA].rstrip(b"\0")
        self.assertEqual(member, b"test@xboxlivetest.com")
        self.assertEqual(record[0xE9], 0)
        password = record[0xEA:0x10A].rstrip(b"\0")
        self.assertEqual(password, b"testing123")
        self.assertEqual(record[0x109], 0)
        self.assertEqual(record[0x10A:0x17C], bytes(0x72))  # no owner: an adult account


if __name__ == "__main__":
    unittest.main()


class EpixHomeTest(unittest.TestCase):
    def test_the_console_gets_the_service_home(self):
        # Run 49205560497's request.
        answer = server.update_request(b"GET /epix/en-US/dashhome.xml HTTP/1.1\r\n"
                                       b"Host:manifest.xboxlive.com\r\n\r\n")
        head, body = answer.split(b"\r\n\r\n", 1)
        self.assertIn(b"200 OK", head)
        self.assertIn(b"Content-Type: text/xml", head)
        manifest = ElementTree.fromstring(body)
        self.assertEqual(manifest.findtext("id"), "nuihub")
        self.assertEqual([c.findtext("id") for c in manifest.findall("channel")],
                         ["HOME", "social", "GAMES", "VIDEO", "APPS", "SETTINGS"])
        home = manifest.find("channel/channeldef")
        self.assertEqual(len(home.findall("slotgroup")), 4)
        self.assertNotIn(b"EcConnectToLive", body)
        self.assertEqual(len(manifest.find("channel[id='SETTINGS']/channeldef")
                             .findall("slotgroup")), 8)

    def test_other_files_are_not_found(self):
        answer = server.update_request(b"GET /epix/en-US/ad.jpg HTTP/1.1\r\n\r\n")
        self.assertIn(b"404 Not Found", answer.split(b"\r\n", 1)[0])


class EpixTreatmentTest(unittest.TestCase):
    def test_experiment_slots_are_left_out(self):
        home = (b'<manifest><channel><channeldef><slotgroup>'
                b'<slot condition="@treatment.90000:0 == 90001"><name>A</name></slot>\n'
                b'<slot condition="@treatment.90000:0 in [90003,90004]"><name>B</name></slot>'
                b'<slot showcontrollerrequired="yes"><name>C</name></slot>'
                b'<slot><name>D</name></slot></slotgroup></channeldef></channel></manifest>')
        served = epix.assign_treatments(home)
        names = [s.findtext("name") for s in ElementTree.fromstring(served).iter("slot")]
        self.assertEqual(names, ["C", "D"])
        self.assertNotIn(b"@treatment", served)
        plain = b"<manifest><slot><name>D</name></slot></manifest>"
        self.assertIs(epix.assign_treatments(plain), plain)


class PurchaseHistoryTest(unittest.TestCase):
    BODY = (b"UserPuid=2772984023654514&MachinePuid=18014399084047164826&methodName=PurchaseHistory"
            b"&Names=Locale&Values=en-US&Names=PageSize&Values=250&Names=MediaTypes&Values=1"
            b"&Names=MediaTypes&Values=5")

    def test_query_parameters(self):
        method, parameters = marketplace.parse_query(self.BODY)
        self.assertEqual(method, "PurchaseHistory")
        self.assertEqual(parameters["MediaTypes"], ["1", "5"])

    def test_empty_history_is_a_catalog_feed(self):
        when = datetime.datetime(2026, 12, 16, 19, 2, 14, 467000, tzinfo=datetime.timezone.utc)
        feed = ElementTree.fromstring(marketplace.purchase_history(self.BODY, when))
        atom, live = "{http://www.w3.org/2005/Atom}", "{http://www.live.com/marketplace}"
        self.assertEqual(feed.tag, atom + "feed")
        self.assertEqual(feed.findtext(live + "totalItems"), "0")
        self.assertEqual(feed.findtext(live + "numItems"), "0")
        self.assertEqual(feed.findtext(atom + "updated"), "2026-12-16T19:02:14.467Z")
        self.assertEqual(feed.findall(atom + "entry"), [])

    def test_other_methods_and_bad_queries_are_refused(self):
        for body in (b"methodName=DownloadHistory", b"Names=Locale", b"methodName=PurchaseHistory&Names=A"):
            with self.assertRaises(marketplace.MarketplaceError):
                marketplace.purchase_history(body)


class EpixPreviewAudienceTest(unittest.TestCase):
    HOME = (b'<manifest>\r\n  <infomode>description</infomode>\r\n  <description>PREVIEW</description>\r\n'
            b'  <description2>Culture: [en-US]</description2>\r\n'
            b'  <channel>\r\n    <id>HOME</id>\r\n    <channeldef><description>home</description><slotgroup>'
            b'<slot><name>A</name><description3>Current</description3></slot>'
            b'<slot><name>B</name><description3>Validation - Green | Current</description3></slot>'
            b'<slot><name>C</name><description3>Current | Sub Ending - 1, 15, Xbox LIVE 3 mo. Gold Membership</description3></slot>'
            b'<slot><name>D</name><description3>Game Not Played - ZumbaFit | Start: May-15-2012 09:00 UTC</description3></slot>'
            b'<slot><name>E</name><description3>Game Played - ZumbaFit | Start: May-15-2012 09:00 UTC</description3></slot>'
            b'</slotgroup></channeldef>\r\n  </channel>\r\n'
            b'  <channel>\r\n    <id>SOCIAL</id>\r\n    <description>[B] social</description>\r\n'
            b'    <definitionpath>channel://dash.social.lex/epix:DashSocialApps.xml</definitionpath>\r\n  </channel>\r\n'
            b'  <channel>\r\n    <id>SOCIAL</id>\r\n    <description>[B] social</description>\r\n'
            b'    <definitionpath>channel://dash.social.lex/avatareditor:storelist:storefront</definitionpath>\r\n  </channel>\r\n'
            b'  <channel>\r\n    <id>TV___FIOS_INSTALLED</id>\r\n    <channeldef><description>[C] tv</description></channeldef>\r\n  </channel>\r\n'
            b'  <channel>\r\n    <id>TV___NOT_INSTALLED</id>\r\n    <channeldef><description>[C] tv</description></channeldef>\r\n  </channel>\r\n'
            b'  <channel>\r\n    <id>PLAYGROUNDS</id>\r\n    <channeldef><description>[H] playgrounds</description></channeldef>\r\n  </channel>\r\n'
            b'</manifest>')

    def test_member_gets_its_own_audience(self):
        served = ElementTree.fromstring(epix.assign_preview_audience(self.HOME))
        self.assertEqual(served.findtext("infomode"), "Gamertag")
        self.assertIsNone(served.find("description2"))
        self.assertEqual([c.findtext("id") for c in served.findall("channel")], ["HOME", "SOCIAL", "TV___NOT_INSTALLED"])
        self.assertIn("storefront", served.findall("channel")[1].findtext("definitionpath"))
        self.assertEqual([s.findtext("name") for s in served.iter("slot")], ["A", "D"])
        self.assertEqual([d.text for d in served.iter("description")][1:], ["home", "social", "tv"])

    def test_retail_manifests_are_unchanged(self):
        plain = b"<manifest><infomode>Gamertag</infomode><channel><id>SOCIAL</id></channel></manifest>"
        self.assertIs(epix.assign_preview_audience(plain), plain)


class EpixLayoutTest(unittest.TestCase):
    XML = b'\xef\xbb\xbf<?xml version="1.0" encoding="utf-8"?>\r\n<manifest><id>dashhome</id></manifest>'

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.saved = epix.CONTENT, epix.STATE, epix.DEFAULT_LAYOUT
        self.addCleanup(self.restore)
        current = self.dir / "content" / "epix" / "current"
        (current / "assets").mkdir(parents=True)
        (current / "dashhome.xml").write_bytes(bytes(0x130) + self.XML)
        classic = self.dir / "content" / "epix" / "classic"
        (classic / "assets").mkdir(parents=True)
        (classic / "dashhome.xml").write_bytes(b"<manifest><id>classic</id></manifest>")
        (classic / "exl-HELP-on-360.xml").write_bytes(b"<manifest><id>help</id></manifest>")
        (classic / "assets" / "44ff20d8-3e50-4620-868f-a27522bc2c9f.jpg").write_bytes(b"\xff\xd8jpeg")
        epix.CONTENT, epix.STATE, epix.DEFAULT_LAYOUT = self.dir / "content", self.dir / "state", "current"

    def restore(self):
        epix.CONTENT, epix.STATE, epix.DEFAULT_LAYOUT = self.saved

    def test_a_blank_signature_header_is_dropped(self):
        self.assertEqual(epix.genuine_file(bytes(0x130) + self.XML), self.XML)
        self.assertEqual(epix.lookup("/epix/en-US/dashhome.xml"), self.XML)

    def test_a_signed_file_is_served_unchanged(self):
        signed = b"YTGR" + bytes(0x12C) + self.XML
        self.assertEqual(epix.genuine_file(signed), signed)

    def test_other_files_are_refused(self):
        with self.assertRaises(ValueError):
            epix.genuine_file(b"\x01" * 0x200)

    def test_browse_apps_is_composed_from_archived_tiles(self):
        def slot(name, asset, param):
            return (f"<slot><name>x</name><vui><visiblephrase>{name}</visiblephrase></vui><shallowimg>"
                    f"http://epix.xbox.com/shaXam/0201/aa/bb/{asset}.JPG?v=1#a.JPG</shallowimg><onclick>"
                    f"<cmd>EcNavToURI</cmd><param>{param}</param></onclick></slot>")
        have, lost = "0" * 8 + "-0000-0000-0000-" + "0" * 12, "1" * 8 + "-0000-0000-0000-" + "0" * 12
        pages = self.dir / "content" / epix.PAGES
        (pages / "assets").mkdir(parents=True, exist_ok=True)
        (pages / "assets" / f"{have}.jpg").write_bytes(b"x")
        (pages / epix.APPS_PAGE).write_bytes(b"<manifest><surface>no</surface></manifest>")
        self.assertNotIn(b"<channel>", epix.lookup("/epix/en-US/DashAppsMP.xml"))
        (pages / "a.xml").write_text(
            "<manifest>" + slot("Zed", have, "app:00000001")
            + slot("Zed again", have, "appdetails:MediaId=66acd000-77fe-1000-9115-d80200000001")
            + slot("An episode", have, "app:00000002?DeepLink=1") + slot("No picture", lost, "app:00000003")
            + "".join(slot(f"App {n}", have, f"app:000001{n:02}") for n in range(8)) + "</manifest>")
        page = ElementTree.fromstring(epix.lookup("/epix/en-US/DashAppsMP.xml"))
        channels = page.findall("channel")
        self.assertEqual([len(c.findall(".//slot")) for c in channels], [8, 1])
        self.assertEqual(channels[1].findtext(".//visiblephrase"), "Zed")
        self.assertEqual(page.findtext("defaultchannelid"), channels[0].findtext("id"))

    def test_switching_layouts(self):
        self.assertEqual(epix.layouts(), ["service", "classic", "current"])
        epix.use_layout("classic")
        self.assertEqual(epix.lookup("/epix/en-US/dashhome.xml"), b"<manifest><id>classic</id></manifest>")
        self.assertEqual(epix.lookup("/epix/en-US/exl-HELP-on-360.xml"), b"<manifest><id>help</id></manifest>")
        self.assertIsNone(epix.lookup("/epix/en-US/missing.xml"))
        self.assertIsNone(epix.lookup("/epix/en-US/../dashhome.xml"))
        self.assertEqual(epix.asset("/assets/44/ff/44ff20d8-3e50-4620-868f-a27522bc2c9f.jpg?n=slot.jpg"),
                         (b"\xff\xd8jpeg", "image/jpeg"))
        self.assertEqual(epix.asset("/shaXam/0201/44/ff/44ff20d8-3e50-4620-868f-a27522bc2c9f.JPG?v=1"),
                         (b"\xff\xd8jpeg", "image/jpeg"))
        epix.use_layout("service")
        self.assertIn(b"<id>nuihub</id>", epix.lookup("/epix/en-US/dashhome.xml"))
        self.assertIsNone(epix.asset("/assets/44/ff/44ff20d8-3e50-4620-868f-a27522bc2c9f.jpg"))
        with self.assertRaises(LookupError):
            epix.use_layout("2012")

    def test_system_online_files_are_checked(self):
        data = b"an extension"
        sha = hashlib.sha1(data).hexdigest().upper()
        folder = self.dir / "content" / "system-online" / sha
        folder.mkdir(parents=True)
        (folder / "luaext.xex").write_bytes(data)
        self.assertEqual(server.system_online_file(f"/content/fffe07d1/files/{sha}/luaext.xex"), data)
        self.assertIsNone(server.system_online_file(f"/content/fffe07d1/files/{sha}/other.xex"))
        (folder / "luaext.xex").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            server.system_online_file(f"/content/fffe07d1/files/{sha}/luaext.xex")
