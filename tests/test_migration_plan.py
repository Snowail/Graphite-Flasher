import json, tempfile, unittest, io
from pathlib import Path
import test_export, test_capture
from migration_plan import plan
from stock_capture import stream_capture, END
from flasher import FlasherError
class PlanTests(unittest.TestCase):
    def test_old_zip_cannot_create_receipt_or_authorize_write(self):
        with tempfile.TemporaryDirectory() as t:
            z=Path(t)/"old.zip";test_export.ZipTests().write(z)
            with self.assertRaises(FlasherError): plan(z,False)
            p=plan(z,True)
            self.assertFalse(p["execution_available"]);self.assertFalse(p["handoff"]["created"])
            self.assertEqual([r["logical_bytes"] for r in p["board_data"]],[262144]*2)
            self.assertNotIn("file_offset",str(p))
    def test_verify_local_capture_again(self):
        h,b=test_capture.StreamTests().doc()
        with tempfile.TemporaryDirectory() as t:
            folder=stream_capture(io.BytesIO(h+b*2+END),t,lambda:True)
            self.assertEqual(plan(folder,True)["source"],"checked-oem-capture")
            with (folder/"ri.bin").open("r+b") as f:f.write(b"X")
            with self.assertRaises(FlasherError):plan(folder,True)
