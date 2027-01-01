import hashlib,json,tempfile,threading,time,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from flasher import RecoveryClient
from release_manifest import layout_match
from wizard import create_server
from test_prepare import Fake
import test_wizard

class WizardPrepareTests(test_wizard.WizardTests):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.fake=Fake(variant=False)
        client=RecoveryClient("192.168.0.1",self.fake)
        match=layout_match(client.inspect(), "standard")
        data=b"fixture-not-firmware"
        (self.root/"fixture.itb").write_bytes(data)
        catalog=json.dumps({"schema":"graphite-flasher-release-v1","release":"test-only",
            "assets":[{"filename":"fixture.itb","kind":"sysupgrade-itb","sha256":hashlib.sha256(data).hexdigest(),"size":len(data),"match":match}]}).encode()
        key=Ed25519PrivateKey.generate()
        pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        (self.root/"release.json").write_bytes(catalog)
        (self.root/"release.sig").write_bytes(key.sign(catalog))
        self.server,self.token=create_server(lambda addr:RecoveryClient(addr,self.fake),release_dir=self.root,trusted_key=pub)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.origin="http://127.0.0.1:%d"%self.server.server_port
    def tearDown(self):
        super().tearDown()
        self.tmp.cleanup()
    def wait_for_result(self):
        for _ in range(100):
            s=self.req("/api/state")
            if not s["busy"]: return s
            time.sleep(.05)
        self.fail("Wizard operation timed out")
    def test_local_session_and_full_backup(self):
        self.req("/api/inspect",{"address":"192.168.0.1"})
        self.req("/api/backup",{"dest":str(self.root/"backups"),"scope":"full"})
        s=self.wait_for_result()
        self.assertTrue(s["archive"])
        self.req("/api/prepare",{"confirmed_standard":False})
        self.assertIsNone(self.wait_for_result()["review"])
        self.assertIsNone(self.fake.raw)
        self.req("/api/prepare",{"confirmed_standard":True})
        s=self.wait_for_result()
        self.assertTrue(s["review"]["ready"])
        self.assertFalse(s["review"]["writes_performed"])
        self.assertEqual(self.fake.calls.count(("/api/v1/task",True)),1)
        self.assertEqual(s["release"],"test-only")
