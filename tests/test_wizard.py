import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.request
import urllib.error
from flasher import RecoveryClient, verify_backup
from wizard import create_server
from test_flasher import Fake


class WizardTests(unittest.TestCase):
    def setUp(self):
        self.server, self.token = create_server(lambda addr: RecoveryClient(addr, Fake()))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = "http://127.0.0.1:%d" % self.server.server_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def req(self, path, data=None, token=True, origin=None):
        headers = {}
        if token:
            headers["X-Graphite-Session"] = self.token
        if data is not None:
            headers.update({"Content-Type": "application/json", "Origin": origin or self.origin})
        req = urllib.request.Request(self.origin + path, headers=headers,
                                     data=None if data is None else json.dumps(data).encode())
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())

    def test_local_session_and_full_backup(self):
        with urllib.request.urlopen(self.origin + "/") as r:
            html = r.read().decode()
            self.assertIn(self.token, html)
            self.assertIn("Content-Security-Policy", r.headers)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.req("/api/inspect", {"address": "192.168.0.1"}, token=False)
        self.assertEqual(ctx.exception.code, 403)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.req("/api/inspect", {"address": "192.168.0.1"}, origin="https://example.test")
        self.assertEqual(ctx.exception.code, 403)
        result = self.req("/api/inspect", {"address": "192.168.0.1"})
        self.assertIn("Nokia", result["device"]["model"])
        with tempfile.TemporaryDirectory() as dest:
            self.req("/api/backup", {"dest": dest, "scope": "full"})
            for _ in range(50):
                state = self.req("/api/state")
                if not state["busy"]:
                    break
                time.sleep(.1)
            self.assertFalse(state["busy"])
            self.assertTrue(state["archive"])
            self.assertEqual(len(verify_backup(Path(state["archive"]))["files"]), 3)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.req("/api/flash", {})
        self.assertEqual(ctx.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
