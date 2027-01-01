import hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from first_install import *
class Adapter:
    def __init__(self,fail=None):self.calls=[];self.fail=fail
    def step(self,stage,transaction,**kw):
        self.calls.append(stage)
        return dict(transaction=transaction,verified=stage!=self.fail,same_device=True,
                    physical_geometry_verified=True,rollback_ready=True,session_id="a"*32,
                    logical_sha256=kw.get("sha256"),logical_bytes=kw.get("size"),padding_verified=True,
                    board=BOARD,board_data_readback_verified=True)
class Tests(unittest.TestCase):
    def fixture(self,p):
        assets=[]
        for role in KINDS:
            f=p/(role+".bin");f.write_bytes(role.encode())
            assets.append(dict(filename=f.name,kind=role,match=MATCH,size=f.stat().st_size,sha256=digest_file(f)))
        assets[-1]["first_install_handoff"]="volatile-v1"
        patcher=patch("first_install.QUALIFICATION_PINS",{a["kind"]:(a["sha256"],a["size"]) for a in assets if a["kind"]!="sysupgrade-itb"})
        patcher.start();self.addCleanup(patcher.stop)
        for role in ("bosa","ri"):(p/(role+".bin")).write_bytes(role.encode())
        parts={r:dict(bytes=len(r),sha256=digest_file(p/(r+".bin"))) for r in ("bosa","ri")}
        raw=json.dumps(dict(schema="graphite-flasher-release-v1",release="mock",first_install=dict(layout=LAYOUT,profile=CANDIDATE_PROFILE,enabled=True,handoff="volatile-v1"),assets=assets)).encode()
        key=Ed25519PrivateKey.generate()
        pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        capture=LiveCapture(p,"session","digest","b"*32,"authorized-telnet-stock-session")
        return capture,(p,raw,key.sign(raw),None),pub,parts
    def test_complete_and_stop_at_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            c,b,k,parts=self.fixture(Path(tmp))
            with patch.object(LiveCapture,"check",return_value=parts):
                a=Adapter();r=[]
                execute(c,"session",b,k,a,"FIRST INSTALL STANDARD MD",lambda *k:r.append(k))
                self.assertEqual(a.calls,[s[0] for s in STAGES]);self.assertEqual(r[-1],("handoff","complete"))
                (Path(tmp)/("migration-"+c.transaction+".json")).unlink()
                a=Adapter("ubi-rebuild");r=[]
                with self.assertRaises(FlasherError):execute(c,"session",b,k,a,"FIRST INSTALL STANDARD MD",lambda *k:r.append(k))
                self.assertEqual(a.calls,["stock-backup","bootstrap","recovery","ubi-rebuild"])
                self.assertEqual(r[-1][0],"stopped")
    def test_no_signature_no_writer_no_donor(self):
        with tempfile.TemporaryDirectory() as tmp:
            c,b,k,parts=self.fixture(Path(tmp))
            a=Adapter()
            with self.assertRaises(FlasherError):c.check("different")
            with self.assertRaises(FlasherError):LiveCapture.from_active_capture(tmp,"session","offline-oem-stream-file")
            self.assertFalse(review(c,b,k)["enabled"])
            with patch.object(LiveCapture,"check",return_value=parts):
                with self.assertRaises(FlasherError):execute(c,"session",b,b"X"*32,a,"FIRST INSTALL STANDARD MD",lambda *k:None)
                with self.assertRaises(FlasherError):execute(c,"session",b,k,None,"FIRST INSTALL STANDARD MD",lambda *k:None)
            self.assertEqual(a.calls,[])
