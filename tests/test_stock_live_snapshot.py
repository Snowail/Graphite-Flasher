import io,json,struct,tempfile,unittest,hashlib
from pathlib import Path
from unittest.mock import patch
from stock_capture import stream_capture,END
from flasher import FlasherError
from migration_plan import local_capture
B=131072
R=[("bootloader",0,4*B,"boot"),
   ("romfile",4*B,5*B,"device"),("nsb_master",5*B,6*B,"system"),("nsb_slave",6*B,7*B,"system"),
   ("bosa",7*B,9*B,"device"),("ri",9*B,11*B,"device"),("log",11*B,16*B,"mutable")]
L=16*B
class SnapshotTests(unittest.TestCase):
    def fixture(self,changed):
        raw=b"".join(bytes([30+i])*B for i in range(16))
        second=bytearray(raw);second[changed*B]^=1
        parts=[raw[0:4*B],raw[7*B:9*B],raw[9*B:11*B]]
        tails=b"".join(parts)
        files=[{"name":name,"bytes":n} for name,n in zip(("all","bootloader","bosa","ri"),[L,4*B,2*B,2*B])]
        header=json.dumps({"schema":"graphite-oem-stream-v1","files":files,"physical_geometry_verified":False,"restore_allowed":False}).encode()
        stream=b"GSTORE1\n"+struct.pack(">I",len(header))+header+raw+tails+second+tails+END
        proof={"algorithm":"sha256","stream_sha256":hashlib.sha256(stream).hexdigest(),"verified":True}
        return stream,proof
    def test_mutable_changes_preserved_in_manifest(self):
        with patch("stock_layout_review.FILES",R),patch("stock_layout_review.STOCK_EXPORT",L),tempfile.TemporaryDirectory() as t:
            data,proof=self.fixture(11)
            p=stream_capture(io.BytesIO(data),t,lambda:True,allow_live_snapshot=True,transport_proof=lambda:proof)
            m=json.loads((p/"manifest.json").read_text())
            self.assertTrue(m["live_snapshot"]);self.assertFalse(m["atomic_rollback_grade"])
            self.assertEqual(m["whole_snapshot"]["mutable_differences"],[{"region":"log","blocks":1}])
            self.assertEqual(m["verification"],"fixed-two-reads-and-local-readback")
            self.assertEqual(len(local_capture(p)),4)
    def test_fixed_or_bad_proof_denied(self):
        with patch("stock_layout_review.FILES",R),patch("stock_layout_review.STOCK_EXPORT",L),tempfile.TemporaryDirectory() as t:
            for changed,proof_ok in [(5,True),(11,False)]:
                data,proof=self.fixture(changed)
                with self.assertRaises(FlasherError):stream_capture(io.BytesIO(data),t,lambda:proof_ok,allow_live_snapshot=True,transport_proof=lambda:proof)
            self.assertFalse(list(Path(t).glob("*/manifest.json")))
