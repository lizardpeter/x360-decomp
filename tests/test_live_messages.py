import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "live"))
import friends  # noqa: E402
import messages  # noqa: E402
import presence  # noqa: E402

# A party invite as the dashboard sent it (walk run 51257862417).
INVITE = bytes.fromhex(
    "11000000b0000000040000000000000000000000000000000000000000000000617422474c350900000000000000000000000000"
    "d107feff0a007a0001000c57616c6b65720000000000000000009bf082b000f0090004006600850500008608080087082e008808"
    "40008aa951caeda3a5f124000a2400640a2400640c026a3b1c9bbef0000000000000000000000000000000000000000010006847"
    "b8992f72ba6be934f0eb7941095f2400000000000000000000000000000000000000000000000000000000000000000000000000")
WALKER = 0x0009354C47227461


def ask(kind, rest):
    return messages.HEADER.pack(kind, len(rest), 7, bytes(20)) + rest


class Messages(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)
        friends.listed(WALKER, self.state)      # makes the service's own members
        self.friend = struct.unpack_from("<Q", INVITE, 78)[0]

    def read(self, kind, *values):
        out = messages.answer(ask(kind, messages.REQUESTS[kind].pack(*values)), self.state)
        self.assertEqual(messages.HEADER.unpack_from(out)[:3], (kind, len(out) - 32, 7))
        return struct.unpack_from("<i", out, 32)[0], out[36:]

    def test_an_invite_arrives_whole(self):
        self.assertIsNotNone(friends.member(self.friend, self.state))
        out = messages.answer(INVITE, self.state)
        self.assertEqual(out[32:], struct.pack("<iHQi", 0, 1, self.friend, 0))
        result, listed = self.read(messages.ENUMERATE, self.friend)
        self.assertEqual((result, len(listed)), (0, 2 + 0x5C))
        sender, _, _, ident, _, title, minutes, size, kind, name = messages.SUMMARY.unpack_from(listed, 2)
        self.assertEqual((sender, ident, title, minutes, size, kind, name.rstrip(b"\0")),
                         (WALKER, 1, 0xFFFE07D1, 10, 0x7A, messages.PARTY_INVITE, b"Walker"))
        result, details = self.read(messages.DETAILS, self.friend, 1, 0x10, 0)
        self.assertEqual((result, details[messages.SUMMARY.size:]), (0, INVITE[86:]))
        self.assertEqual({k: len(v) for k, v in messages.properties(INVITE[86:]).items()},
                         {0x585: 8, 0x886: 0x26, 0x887: 0x12, 0x888: 0x26})
        # Reading it set the flag.
        self.assertEqual(struct.unpack_from("<I", self.read(messages.SUMMARY_OF, self.friend, 1)[1], 24)[0], 0x10)

    def test_a_text_message_and_its_answer(self):
        # The properties as the Guide sent them (walk run 51357747106).
        details = bytes.fromhex("02000a00" "c4060000" "c5040600" "040031323300" "01000000")
        self.assertEqual(bytes.fromhex(messages.text_message(1, "x", "123")["details"]), details)
        messages.answer(ask(messages.SEND, messages.SEND_REQUEST.pack(
            WALKER, 0, 8, 0xFFFE07D1, 0, len(details), 1, messages.TEXT, b"Walker")
            + struct.pack("<Q", self.friend) + details), self.state)
        listed = self.read(messages.ENUMERATE, self.friend)[1]
        self.assertEqual(messages.SUMMARY.unpack_from(listed, 2)[6], messages.DEFAULT_MINUTES)
        self.assertEqual(listed[2 + messages.SUMMARY.size:][:8], "123\0".encode("utf-16-le"))
        listed = self.read(messages.ENUMERATE, WALKER)[1]
        self.assertEqual(messages.SUMMARY.unpack_from(listed, 2)[0], self.friend)
        details = self.read(messages.DETAILS, WALKER, 1, 0x10, 0)[1][messages.SUMMARY.size:]
        self.assertEqual(messages.text_of(messages.properties(details)), messages.REPLY)

    def test_the_console_hears_of_messages(self):
        def values(xuid):
            told = messages.notice(xuid, self.state)
            self.assertEqual(struct.unpack_from("<Q", told)[0], xuid)
            self.assertEqual(told[-4:], bytes(4))
            return struct.unpack("<8I", told[8:-4])
        self.assertEqual(values(self.friend), (0x10F, 0, 0, 0, 0x12F, 0, 0, 0))
        messages.answer(INVITE, self.state)
        messages.answer(INVITE, self.state)
        self.assertEqual(values(self.friend)[:4], (0x30F, 2, 1, 0))
        # A deletion by the console itself is not news to it.
        self.assertEqual(self.read(messages.DELETE, self.friend, 1, 0), (0, b""))
        self.assertEqual(values(self.friend)[4:], (0x12F, 0, 0, 0))
        self.assertEqual(self.read(messages.SUMMARY_OF, self.friend, 1)[0], messages.NOT_FOUND)
        # Its time is over: gone, and the console is told.
        held = messages.load(self.state)
        held[friends.key(self.friend)]["messages"][0]["sent"] -= 601
        messages.save(held, self.state)
        self.assertEqual(values(self.friend)[4:], (0x22F, 2, 0, 0))

    def test_a_friend_has_no_other_friends(self):
        asked = bytes.fromhex("2d04000010000000040000000000000000000000000000000000000000000000"
                              "b2f7582e044b09009bf082b000f00900")
        out = presence.friends_of(asked)
        self.assertEqual(out[32:], struct.pack("<iQII", 0, self.friend, 0, 0))
        with self.assertRaises(presence.PresenceError):
            presence.friends_of(asked[:-1])

    def test_broken_requests_are_refused(self):
        for body in (b"", INVITE[:-1], ask(messages.ENUMERATE, bytes(9)), ask(0x55, bytes(8)),
                     ask(messages.SEND, INVITE[32:-1])):
            with self.assertRaises(messages.MessageError):
                messages.answer(body, self.state)
        unknown = ask(messages.SEND, INVITE[32:78] + bytes(8) + INVITE[86:])
        self.assertEqual(messages.answer(unknown, self.state)[32:],
                         struct.pack("<iHQi", 0, 1, 0, messages.NO_SUCH_MEMBER))


if __name__ == "__main__":
    unittest.main()
