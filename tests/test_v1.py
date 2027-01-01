import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from flasher import CHUNK, RecoveryClient, FlasherError, verify_backup


class V1Fake:
    def __init__(self, bad_receipt=False, swapped=False):
        self.common = {"api":1,"session_id":"a"*32,"board":"nokia,xg-040g-md-ubi","layout_id":"b"*64}
        self.data=b"X"*CHUNK+b"Y"*17
        self.task=0
        self.streamed=0
        self.bad_receipt=bad_receipt
        self.swapped=swapped

    def request(self,path,payload=None,limit=None):
        if path=="/api/v1/capabilities":
            v={"api":1,"backup":"physical-main-no-oob","backup_segment_max":4*CHUNK,
               "system_upgrade":True,"first_install":"preflight-only"}
        elif path in ("/api/v1/device","/api/v1/layout","/api/v1/preflight"):
            layout={"board":self.common["board"],"nand":{"bytes":len(self.data),"format":"physical-main-no-oob"},
                    "board_data":[{"name":"bosa","declared_size":32},{"name":"ri","declared_size":16}]}
            v=dict(self.common,layout=layout,model="Nokia XG-040G-MD",version="Graphite U-Boot",
                   backup_supported=True,system_upgrade_ready=True)
            if self.swapped and path=="/api/v1/layout":
                v["session_id"]="c"*32
        elif path=="/api/v1/task":
            assert payload==dict(self.common,operation="backup") or payload=={
                "board":self.common["board"],"layout_id":self.common["layout_id"],
                "session_id":self.common["session_id"],"operation":"backup"}
            self.task=1
            v={"id":1}
        elif path=="/api/v1/status":
            done=self.streamed==len(self.data)
            v=dict(self.common,id=self.task,busy=self.task==1 and not done,code=0,
                   state="done" if self.task else "idle",
                   download_id=1 if self.task else 0,download_size=len(self.data),
                   backup_id=1 if done else 0,backup_size=len(self.data),
                   backup_streamed=self.streamed,
                   backup_sha256=("0"*64 if self.bad_receipt else hashlib.sha256(self.data).hexdigest()) if done else "")
        elif path.startswith("/api/v1/download/"):
            _,_,_,_,tid,off,n=path.split("/")
            assert int(tid)==self.task and int(off)==self.streamed
            raw=self.data[int(off):int(off)+int(n)]
            self.streamed+=len(raw)
            return raw
        else:
            raise AssertionError("Unexpected or legacy path: "+path)
        return json.dumps(v).encode()


class GraphiteProtocolTests(unittest.TestCase):
    def test_receipt_and_archive_integrity(self):
        with tempfile.TemporaryDirectory() as temp:
            f=V1Fake()
            archive=RecoveryClient("192.168.0.1",f).backup(temp)
            data=verify_backup(archive)
            self.assertEqual(data["receipt"]["backup_sha256"],hashlib.sha256(f.data).hexdigest())
            self.assertEqual(data["receipt"]["backup_size"],len(f.data))
            self.assertEqual(data["device"]["protocol"],"graphite-v1")
            data["receipt"]["layout_id"]="0"*64
            (archive/"manifest.json").write_text(json.dumps(data))
            with self.assertRaises(FlasherError):
                verify_backup(archive)

    def test_bad_device_sha_no_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(FlasherError):
                RecoveryClient("192.168.0.1",V1Fake(bad_receipt=True)).backup(temp)
            self.assertFalse(list(Path(temp).glob("*/manifest.json")))

    def test_session_mismatch_no_legacy_downgrade(self):
        with self.assertRaises(FlasherError):
            RecoveryClient("192.168.0.1",V1Fake(swapped=True)).inspect()

    def test_board_scope_unavailable_v1(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(FlasherError):
                RecoveryClient("192.168.0.1",V1Fake()).backup(temp,"board")
            self.assertFalse(list(Path(temp).iterdir()))
