import hashlib, io, json, os, struct, tempfile, time, unittest, urllib.error
from pathlib import Path
from unittest.mock import patch
from flasher import FlasherError
from stock_capture import stream_capture, capture_alias, END
import test_wizard
import test_export

class StreamTests(unittest.TestCase):
    def doc(self):
        files=[{"name":name,"bytes":size} for name,size in zip(("all","bootloader","bosa","ri"),(1048576,524288,262144,262144))]
        hdr=json.dumps({"schema":"graphite-oem-stream-v1","files":files,"physical_geometry_verified":False,"restore_allowed":False}).encode()
        body=b"".join(bytes([33+i])*row["bytes"] for i,row in enumerate(files))
        return b"GSTORE1\n"+struct.pack(">I",len(hdr))+hdr,body
    def test_complete(self):
        hdr,body=self.doc()
        with tempfile.TemporaryDirectory() as t:
            p=stream_capture(io.BytesIO(hdr+body*2+END),t,lambda: True)
            m=json.loads((p/"manifest.json").read_text())
            self.assertFalse(m["restore_allowed"]); self.assertEqual(len(m["files"]),4)
            self.assertTrue(all(hashlib.sha256((p/x["filename"]).read_bytes()).hexdigest()==x["sha256"] for x in m["files"]))
    def test_reject(self):
        hdr,body=self.doc()
        with tempfile.TemporaryDirectory() as t:
            for data,ok in [(hdr+body*2+END,False),(hdr+body+body[:-1]+b"x"+END,True),(hdr+body*2+END+b"x",True),(hdr+body,True),(hdr.replace(b"bootloader",b"../../tmp/")+body*2+END,True)]:
                with self.assertRaises(FlasherError): stream_capture(io.BytesIO(data),t,lambda:ok)
            self.assertFalse(list(Path(t).glob("*/manifest.json")))
    def test_reject_invalid_ssh_alias(self):
        for alias in ("user@hostname","-oProxyCommand=oops","host;echo",None):
            with self.assertRaises(FlasherError): capture_alias(alias,".")
class StockUITests(unittest.TestCase):
    setUp=test_wizard.WizardTests.setUp; tearDown=test_wizard.WizardTests.tearDown; req=test_wizard.WizardTests.req
    def test_only_local_archive_and_no_session_receipt(self):
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/"old.zip"; test_export.ZipTests().write(f)
            self.assertFalse(self.req("/api/stock-check",{"path":str(f)})["report"]["automatic_restore"])
            self.assertIsNone(self.req("/api/state")["archive"])
        with self.assertRaises(urllib.error.HTTPError): self.req("/api/stock-check",{"path":"."},token=False)
    def test_confirm_required_for_original(self):
        with self.assertRaises(urllib.error.HTTPError): self.req("/api/stock-capture",{"alias":"md","dest":"./unused"})
        self.assertIsNone(self.req("/api/state")["archive"])
