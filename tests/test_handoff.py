import hashlib,json,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import handoff as h

class Handoff(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        self.p=Path(self.t.name)
        self.tx="a"*32; self.session="b"*32
        self.parts={}; self.readbacks={}
        for name,byte in (("bosa",b"a"),("ri",b"b")):
            data=byte*h.LOGICAL;(self.p/(name+".bin")).write_bytes(data)
            logical=hashlib.sha256(data).hexdigest()
            full=hashlib.sha256(data+b"\xff"*(h.FULL-h.LOGICAL)).hexdigest()
            self.parts[name]={"sha256":logical}
            self.readbacks[name]=dict(logical_bytes=h.LOGICAL,logical_sha256=logical,actual_readback_bytes=h.FULL,actual_readback_sha256=full)
        self.manifest={"source":"authorized-telnet-stock-session","transaction_id":self.tx}
        self.set_manifest()
        self.hosts=self.p/"hosts";self.hosts.write_text("10.0.0.1 ssh-ed25519 AAAA==\n")
    def set_manifest(self):
        (self.p/"manifest.json").write_text(json.dumps(self.manifest))
    def bind(self,**kw):
        args=dict(live_transaction_id=self.tx,recovery_session=self.session,verified_readbacks=self.readbacks,
                  same_physical_device=True,original_source_confirmed=True,lab_clone=False)
        args.update(kw)
        with patch.object(h,"local_capture",return_value=self.parts):
            return h.bind_verified_capture(self.p,**args)
    def test_live(self):
        proof=self.bind()
        def runner(cmd,**kwargs):
            self.assertIn("-oStrictHostKeyChecking=yes",cmd)
            self.assertIn("-oGlobalKnownHostsFile=none",cmd)
            self.assertEqual(cmd[-2:],["root@10.0.0.1","/usr/sbin/ponwrt-migration-receipt"])
            raw=kwargs["input"].splitlines()
            self.assertEqual(len(raw),6);self.assertEqual(raw[1],self.tx.encode())
            return SimpleNamespace(returncode=0,stdout=b"GRAPHITE_RECEIPT_OK "+raw[0]+b"\n")
        self.assertTrue(h.write_receipt(proof,address="10.0.0.1",pinned_hosts=self.hosts,runner=runner))
    def test_donor_and_clone(self):
        for flags in ({"same_physical_device":False},{"original_source_confirmed":False},{"lab_clone":True}):
            with self.assertRaises(h.FlasherError):self.bind(**flags)
    def test_offline_and_wrong_transaction(self):
        with self.assertRaises(h.FlasherError):self.bind(live_transaction_id="9"*32)
        self.manifest["source"]="offline-oem-stream-file";self.set_manifest()
        with self.assertRaises(h.FlasherError):self.bind()
    def test_readback_mismatch(self):
        self.readbacks["ri"]["actual_readback_sha256"]="f"*64
        with self.assertRaises(h.FlasherError):self.bind()
    def test_changed_capture(self):
        (self.p/"bosa.bin").write_bytes(b"x"*h.LOGICAL)
        with self.assertRaises(h.FlasherError):self.bind()
    def test_pin_and_nonce(self):
        proof=self.bind()
        for address in ("192.168.0.1","router.lan"):
            with self.assertRaises(h.FlasherError):h.write_receipt(proof,address=address,pinned_hosts=self.hosts)
        with self.assertRaises(h.FlasherError):h.write_receipt(proof,address="10.0.0.1",pinned_hosts=self.hosts,runner=lambda *a,**kw:SimpleNamespace(returncode=0,stdout=b"GRAPHITE_RECEIPT_OK stale\n"))
        self.hosts.write_text("* ssh-ed25519 AAAA==\n")
        with self.assertRaises(h.FlasherError):h.write_receipt(proof,address="10.0.0.1",pinned_hosts=self.hosts)
if __name__=="__main__":unittest.main()
