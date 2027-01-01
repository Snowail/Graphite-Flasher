import json,tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from flasher import FlasherError
from md_transport import StandardMDTransport,Recovery,route,MATCH,FIRST,FIP
class FakeRecovery:
    def __init__(self):self.writes=[];self.data=b""
    def inspect(self,session=None):return {"session_id":"a"*32}
    def upload(self,data):self.data=data;return 1
    def task(self,body):self.writes.append(body);return {}
    def backup(self,k,**kw):return self.data+b"\xff"*(380928-len(self.data))
class Transport(unittest.TestCase):
    def session(self):return dict(profile="nokia-md-mobile-standard",service="telnet",reachable=True,existing_terminal_authorized_by_owner=True,address="192.168.1.1")
    def transport(self):
        with patch("md_transport.route",return_value=("labtest","192.168.1.254")):
            return StandardMDTransport(self.session(),"root","authorized-fixture",physical_confirm=True,rescue_confirm=True,secure_area_zero=True,pinned_hosts="/fixture/pinned",identity="/fixture/key")
    def test_gates(self):
        with patch("md_transport.route",return_value=("labtest","192.168.1.254")):
            with self.assertRaises(FlasherError):
                StandardMDTransport(self.session(),"root","fixture",physical_confirm=True,rescue_confirm=True,secure_area_zero=False,pinned_hosts="/fixture/pinned",identity="/fixture/key")
        with self.assertRaises(FlasherError):route("192.168.1.1","Linux",lambda args: '[{"dev":"labtest","prefsrc":"192.168.1.254"}]' if "get" in args else '[{"dst":"default"}]')
    def test_different_same_unit_data_and_readback(self):
        import hashlib
        t=self.transport(); t.gate=lambda addr:None;t.rec=FakeRecovery();t.nonce="a"*32
        # A write stage is reached only after a signed protocol was selected.
        t.artifacts={"sysupgrade-itb":({"first_install_handoff":"volatile-v1"},None)}
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"board.bin"
            for n in (1,2):
                d=bytes([n])*262144;p.write_bytes(d)
                h=hashlib.sha256(d).hexdigest()
                e=t.step("bosa","b"*32,session=t.nonce,path=p,size=len(d),sha256=h)
                self.assertEqual(e["logical_sha256"],h)
                self.assertEqual(t.readbacks["bosa"]["actual_readback_bytes"],380928)
            p.write_bytes(b"changed")
            with self.assertRaises(FlasherError):t.step("bosa","b"*32,session=t.nonce,path=p,size=262144,sha256=h)
            self.assertEqual(len(t.rec.writes),2)
    def test_lab_handoff_excluded(self):
        t=self.transport()
        self.assertTrue(t.step("handoff","b"*32)["skipped"])
