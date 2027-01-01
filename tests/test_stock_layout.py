import unittest,struct
from stock_layout_review import fip_view, BL33
from flasher import FlasherError
class StockLayoutTests(unittest.TestCase):
    def specimen(self):
        d=bytearray(4096);struct.pack_into("<IIQ",d,0,0xaa640001,1,0)
        struct.pack_into("<16sQQQ",d,16,BL33,512,1024,0)
        struct.pack_into("<16sQQQ",d,56,bytes(16),2048,0,0)
        d[640:644]=b"hsqs"
        struct.pack_into("<IIIIHHHHHHQQ",d,644,10,0,4096,0,1,12,0,1,4,0,0,128)
        return d
    def test_review_does_not_authorize(self):
        r=fip_view(self.specimen())
        self.assertFalse(r["vendor_authentication_verified"])
        self.assertTrue(r["contains_device_data_unknown"])
        self.assertEqual(r["rootfs"]["bytes"],128)
    def test_duplicate_or_truncated_rejected(self):
        d=self.specimen()
        struct.pack_into("<16sQQQ",d,56,BL33,1024,1024,0)
        with self.assertRaises(FlasherError):fip_view(d)
        with self.assertRaises(FlasherError):fip_view(self.specimen()[:80])
