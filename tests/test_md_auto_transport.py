import unittest
from types import SimpleNamespace
from unittest.mock import patch
from md_transport import StandardMDTransport
from handoff import LiveHandoff
from flasher import FlasherError
from urllib.error import URLError,HTTPError
class AutoTransport(unittest.TestCase):
    def fixture(self):
        proof=LiveHandoff("a"*32,"b"*32,(("bosa","1"*64,"2"*64),("ri","3"*64,"4"*64)))
        self.device=dict(board="nokia,xg-040g-md-ubi",session_id=proof.recovery_session,layout_id="c"*64)
        t=object.__new__(StandardMDTransport);t.original=True;t.nonce=proof.recovery_session
        t.artifacts={"sysupgrade-itb":({"first_install_handoff":"volatile-v1"},None)}
        t.capture=SimpleNamespace(folder="/fixture")
        t.readbacks={"bosa":{},"ri":{}};t.activity=lambda msg:None;t.calls=[]
        def request(path,body=None):
            t.calls.append((path,body))
            if path.endswith("/capabilities"):return {"first_install_handoff":"volatile-v1"}
            return {"api":1}
        t.rec=SimpleNamespace(request=request)
        t.wait_service=lambda phase,seconds,fn:(t.calls[-1][1]["handoff"].split(":")[0]+"\n").encode()
        return t,proof
    def test_actual_boot_transport_nomination_and_reply(self):
        t,p=self.fixture()
        with patch("md_transport.bind_verified_capture",return_value=p) as bind:
            e=t.auto_boot(p.transaction_id,self.device)
            self.assertTrue(e["board_data_readback_verified"]);self.assertTrue(t.auto_verified)
            self.assertEqual(len(t.calls),2);self.assertEqual(t.calls[-1][0],"/api/v1/task")
            self.assertEqual(t.calls[-1][1]["operation"],"first-install-handoff-boot")
            self.assertFalse(bind.call_args.kwargs["lab_clone"])
            self.assertEqual(t._step("handoff",p.transaction_id),{})
    def test_wrong_missing_and_no_retry(self):
        for raw in (b"wrong",b"",None):
            t,p=self.fixture();t.wait_service=lambda *args:raw
            with patch("md_transport.bind_verified_capture",return_value=p):
                with self.assertRaises(FlasherError):t.auto_boot(p.transaction_id,self.device)
                self.assertEqual(len(t.calls),2);self.assertFalse(getattr(t,"auto_verified",False))
                with self.assertRaises(FlasherError):t._step("handoff",p.transaction_id)
    def test_clone_old_fit_and_missing_capability(self):
        for mode in ("clone","oldfit","oldrecovery"):
            t,p=self.fixture()
            if mode=="clone":t.original=False
            if mode=="oldfit":t.artifacts["sysupgrade-itb"][0].clear()
            if mode=="oldrecovery":t.rec.request=lambda *args:{}
            with patch("md_transport.bind_verified_capture") as bind:
                with self.assertRaises(FlasherError):t.auto_boot(p.transaction_id,self.device)
                bind.assert_not_called();self.assertFalse(any(c[0]=="/api/v1/task" for c in t.calls))
    def test_lost_post_ack_can_only_use_exact_proof(self):
        t,p=self.fixture();old=t.rec.request
        def lost(path,body=None):
            r=old(path,body)
            if body:raise URLError("connection dropped during boot")
            return r
        t.rec.request=lost
        with patch("md_transport.bind_verified_capture",return_value=p):
            self.assertTrue(t.auto_boot(p.transaction_id,self.device)["board_data_readback_verified"])
            self.assertEqual(len(t.calls),2)
    def test_replug_wait_retries_reads_only(self):
        t,p=self.fixture();t.wait_service=StandardMDTransport.wait_service.__get__(t);t.wait_hint=lambda phase:None
        values=iter([OSError("link down"),None,{"ok":True}])
        def read():
            x=next(values)
            if isinstance(x,Exception):raise x
            return x
        with patch("md_transport.time.sleep"):
            self.assertEqual(t.wait_service("recovery",10,read),{"ok":True})
if __name__=="__main__":unittest.main()
