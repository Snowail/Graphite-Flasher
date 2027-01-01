import json, urllib.error
import test_wizard_prepare
from flasher import FlasherError

class ExecuteFake(test_wizard_prepare.Fake):
    def __init__(self):
        super().__init__(variant=False)
        self.flash_count=0
        self.lose_response=False
        self.status_timeouts=0
        self.wrong_session=False
    def request(self,path,payload=None,limit=None):
        if path=="/api/v1/task" and payload and payload.get("operation")=="system-upgrade":
            self.flash_count+=1
            assert self.prepared and payload["preflight_id"]==3
            self.prepared=False
            if self.lose_response:
                raise FlasherError("simulated lost response")
            return b'{"id":2}'
        result=super().request(path,payload,limit)
        if path=="/api/v1/status":
            result=json.loads(result)
            result["preflight_id"]=3 if self.prepared else 0
            if self.flash_count:
                if self.status_timeouts:
                    self.status_timeouts-=1
                    raise FlasherError("simulated NAND busy")
                result.update(id=2,state="done",busy=False,code=0,layout_id="d"*64,
                              backup_id=0,backup_sha256="",backup_size=0)
                if self.wrong_session:
                    result["session_id"]="c"*32
            return json.dumps(result).encode()
        return result

class ExecuteTests(test_wizard_prepare.WizardPrepareTests):
    def setUp(self):
        super().setUp()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        import threading
        from wizard import create_server
        from flasher import RecoveryClient
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        self.fake=ExecuteFake()
        # This existing executor fixture has a deliberately tiny synthetic
        # NAND layout. Mock the independently tested signed-FIP readback gate,
        # not the actual token, receipt or execution transport.
        from unittest.mock import patch
        self.fip_gate=patch("existing_openwrt.check_recovery_fip",side_effect=lambda rec,d,b,k:
                           {"ready":True,"message":"fixture verified FIP","release":b[3]["release"],"session":d["v1"]})
        self.fip_gate.start();self.addCleanup(self.fip_gate.stop)
        raw=(self.root/"release.json").read_bytes()
        key=Ed25519PrivateKey.generate()
        pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        (self.root/"release.sig").write_bytes(key.sign(raw))
        self.server,self.token=create_server(lambda addr:RecoveryClient(addr,self.fake),
            release_dir=self.root,trusted_key=pub,lab_write=True)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.origin="http://127.0.0.1:%d"%self.server.server_port
    def prepare(self):
        self.req("/api/inspect",{"address":"192.168.0.1"})
        self.req("/api/backup",{"dest":str(self.root/"backups"),"scope":"full"})
        self.assertTrue(self.wait_for_result()["archive"])
        self.req("/api/prepare",{"confirmed_standard":True})
        self.assertTrue(self.wait_for_result()["review"]["ready"])
    def test_confirm_and_no_replay(self):
        self.prepare()
        with self.assertRaises(urllib.error.HTTPError):
            self.req("/api/execute",{"confirmation":"wrong"})
        self.assertEqual(self.fake.flash_count,0)
        self.req("/api/execute",{"confirmation":"ERASE SETTINGS"})
        self.assertEqual(self.wait_for_result()["flash"]["state"],"complete")
        with self.assertRaises(urllib.error.HTTPError):
            self.req("/api/execute",{"confirmation":"ERASE SETTINGS"})
        self.assertEqual(self.fake.flash_count,1)
    def test_lost_confirmation_no_replay(self):
        self.prepare()
        self.fake.lose_response=True
        self.fake.status_timeouts=2
        self.req("/api/execute",{"confirmation":"ERASE SETTINGS"})
        self.assertEqual(self.wait_for_result()["flash"]["state"],"complete")
        with self.assertRaises(urllib.error.HTTPError):
            self.req("/api/prepare",{"confirmed_standard":True})
        self.assertEqual(self.fake.flash_count,1)
    def test_stale_preflight_no_write(self):
        self.prepare()
        self.fake.prepared=False
        self.req("/api/execute",{"confirmation":"ERASE SETTINGS"})
        self.assertEqual(self.wait_for_result()["flash"]["state"],"blocked")
        self.assertEqual(self.fake.flash_count,0)

    def test_wrong_session_never_success_or_replay(self):
        self.prepare()
        self.fake.wrong_session=True
        self.req("/api/execute",{"confirmation":"ERASE SETTINGS"})
        self.assertEqual(self.wait_for_result()["flash"]["state"],"uncertain")
        with self.assertRaises(urllib.error.HTTPError):
            self.req("/api/execute",{"confirmation":"ERASE SETTINGS"})
        self.assertEqual(self.fake.flash_count,1)

    def test_missing_bootloader_proof_blocks_execution(self):
        from unittest.mock import patch
        with patch("existing_openwrt.check_recovery_fip",return_value={"ready":False,"message":"Update Graphite U-Boot"}):
            self.prepare()
        self.assertFalse(self.wait_for_result()["review"]["bootloader_ready"])
        with self.assertRaises(urllib.error.HTTPError):
            self.req("/api/execute",{"confirmation":"ERASE SETTINGS"})
        self.assertEqual(self.fake.flash_count,0)
