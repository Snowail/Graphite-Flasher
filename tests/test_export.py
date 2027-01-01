import json
import os
import tempfile
from pathlib import Path
import unittest
import zipfile
from flasher import FlasherError,RecoveryClient,verify_backup
from stock_archive import inspect_checked,SIZES
from test_flasher import Fake
from test_v1 import V1Fake

class SidecarFake(V1Fake):
    def __init__(self,corrupt=False,flip=False):
        super().__init__()
        self.legacy=Fake()
        self.legacy.payload={("mtd","nand"):self.data,("ubi","bosa"):os.urandom(380928),("ubi","ri"):os.urandom(380928)}
        self.corrupt=corrupt
        self.flip=flip
    def request(self,path,payload=None,limit=None):
        if not path.startswith("/api/v1/"):
            out=self.legacy.request(path,payload,limit)
            if path=="/api/device":
                d=json.loads(out);d.update(model="Nokia XG-040G-MD",version="Graphite U-Boot",flash_bytes=len(self.data))
                for r in d["board_data"]:r["size"]=262144
                return json.dumps(d).encode()
            if path.startswith("/api/download/") and self.flip and self.legacy.task==2:
                return out[:-1]+bytes([out[-1]^1])
            return out
        out=super().request(path,payload,limit)
        if path=="/api/v1/capabilities":
            d=json.loads(out);d["board_backup"]="catalog-v1";return json.dumps(d).encode()
        if path=="/api/v1/layout":
            d=json.loads(out)
            for r in d["layout"]["board_data"]:
                r.update(declared_type="dynamic",declared_size=262144,actual={"used_bytes":380928,"type":"dynamic","corrupted":self.corrupt,"updating":False,"update_marker":False})
            return json.dumps(d).encode()
        return out

class ExportTests(unittest.TestCase):
    def test_all_three_and_physical_receipt_last(self):
        fake=SidecarFake()
        with tempfile.TemporaryDirectory() as tmp:
            archive=RecoveryClient("192.168.0.1",fake).backup(tmp)
            m=verify_backup(archive)
            self.assertEqual(len(m["files"]),3)
            self.assertEqual(fake.legacy.task,4)
            for n in ["ri","bosa"]:
                self.assertEqual((archive/("ubi-"+n+".bin")).read_bytes(),fake.legacy.payload[("ubi",n)])
            m["files"].pop(0)
            (archive/"manifest.json").write_text(json.dumps(m))
            with self.assertRaises(FlasherError): verify_backup(archive)
    def test_bad_or_changing_volume(self):
        for fake in (SidecarFake(corrupt=True),SidecarFake(flip=True)):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(FlasherError): RecoveryClient("192.168.0.1",fake).backup(tmp)
                self.assertFalse(list(Path(tmp).glob("*/manifest.json")))

class ZipTests(unittest.TestCase):
    def write(self,path,issue=None):
        p={name:os.urandom(n) for name,n in SIZES.items()}
        # Exercise exact matching across a streaming boundary.
        whole=p['bootloader.bin']+b'P'*400000+p['bosa.bin']+p['ri.bin']
        if issue=="duplicate": whole+=p['ri.bin']
        if issue=="absent": whole=whole[:-1]
        with zipfile.ZipFile(path,"w",zipfile.ZIP_DEFLATED) as z:
            for n,b in p.items():z.writestr("OEM/"+n,b)
            z.writestr("OEM/all.bin",whole)
            if issue=="traversal":z.writestr("../touch",b"never")
    def test_offline_verifies_not_provenance(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"orig.zip";self.write(p)
            r=inspect_checked(p);self.assertFalse(r["automatic_restore"])
            self.assertFalse(r["same_device_verified"]);self.assertFalse(r["physical_geometry_verified"])
            self.assertEqual(r["partitions"][0]["file_offset"],524288+400000)
    def test_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"orig.zip"
            for issue in ("duplicate","absent","traversal"):
                self.write(p,issue)
                with self.assertRaises(FlasherError): inspect_checked(p)
