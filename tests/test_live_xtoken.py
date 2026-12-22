import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "live"))
import accounts  # noqa: E402
import epix  # noqa: E402
import liveid  # noqa: E402
import userservices  # noqa: E402
import web  # noqa: E402
import xtoken  # noqa: E402


class TestXToken(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)
        for module in (accounts, liveid, xtoken):
            patch = mock.patch.object(module, "STATE", self.state)
            patch.start()
            self.addCleanup(patch.stop)
        self.account = accounts.create("Walker")

    def post(self, host, path, body):
        data = json.dumps(body).encode()
        answer = web.web_request(f"POST {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode() + data)
        head, _, sent = answer.partition(b"\r\n\r\n")
        return int(head.split()[1]), json.loads(sent) if sent else None

    def user(self, ticket):
        return self.post("user.auth.xboxlive.com", "/user/authenticate", {
            "RelyingParty": "http://auth.xboxlive.com", "TokenType": "JWT",
            "Properties": {"AuthMethod": "RPS", "SiteName": "user.auth.xboxlive.com",
                           "RpsTicket": ticket}})

    def test_a_ticket_becomes_a_service_token(self):
        _, granted = liveid.oauth_token(
            b"grant_type=password&username=test%40xboxlivetest.com&password=testing123&scope=s")
        for prefix in ("", "d="):
            status, user = self.user(prefix + json.loads(granted)["access_token"])
            self.assertEqual((status, user["XErr"]), (200, 0))
        status, service = self.post("xsts.auth.xboxlive.com", "/xsts/authorize", {
            "RelyingParty": "http://xboxlive.com", "TokenType": "JWT",
            "Properties": {"SandboxId": "RETAIL", "UserTokens": [user["Token"]]}})
        self.assertEqual(status, 200)
        claims = service["DisplayClaims"]["xui"][0]
        self.assertEqual(claims["gtg"], "Walker")
        self.assertEqual(claims["xid"], str(int(self.account["xuid"], 16)))
        self.assertEqual(claims["uhs"], user["DisplayClaims"]["xui"][0]["uhs"])
        self.assertLessEqual(len(service["Token"]), 2500)

    def test_unknown_tickets_and_tokens_are_refused(self):
        self.assertEqual(self.user("d=nobody")[0], 401)
        self.assertEqual(self.post("xsts.auth.xboxlive.com", "/xsts/authorize", {
            "RelyingParty": "r", "TokenType": "JWT",
            "Properties": {"SandboxId": "RETAIL", "UserTokens": ["x"]}})[0], 401)
        self.assertEqual(self.post("xsts.auth.xboxlive.com", "/xsts/authorize", {})[0], 400)
        self.assertEqual(self.post("user.auth.xboxlive.com", "/else", {})[0], 404)

    def test_an_older_certificate_is_replaced_and_the_root_kept(self):
        with mock.patch.object(web, "SERVER_NAMES", ("*.xboxlive.com",)):
            root, cert, _ = web.ensure_certificates(self.state)
        before = root.read_bytes(), cert.read_bytes()
        web.ensure_certificates(self.state)
        self.assertEqual(root.read_bytes(), before[0])
        self.assertNotEqual(cert.read_bytes(), before[1])
        after = cert.read_bytes()
        web.ensure_certificates(self.state)
        self.assertEqual(cert.read_bytes(), after)

    def test_the_manifests_are_served_over_https(self):
        for name, part in (("dashhome.xml", b"<channeldef"),
                           ("searchsettings.xml", b"<name>GamesEnabled</name><value>TRUE</value>")):
            answer = web.web_request(f"GET /epix/en-US/{name} HTTP/1.1\r\n"
                                     "Host: manifest.xboxlive.com\r\n\r\n".encode())
            self.assertIn(b"200 OK", answer.split(b"\r\n", 1)[0])
            self.assertIn(part, answer)
        self.assertNotRegex(epix.search_settings(), rb">\s+<")

    def test_account_information_holds_nothing_personal(self):
        answer = userservices.account_info(bytes(20))
        self.assertEqual(len(answer), 2 * 2 + 8 + 2 + 6 * 2 + 3 * 2 + 2 + 4)
        self.assertEqual(answer.strip(b"\0"), b"\x67")


if __name__ == "__main__":
    unittest.main()
