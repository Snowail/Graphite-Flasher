import hashlib, json, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from flasher import RecoveryClient, FlasherError
from release_manifest import layout_match
from test_v1 import V1Fake

class Fake(V1Fake):
    def __init__(self, tamper=False, variant=True):
        super().__init__()
        self.raw=None
        self.prepared=False
        self.tamper=tamper
        self.variant=variant
        self.calls=[]
    def request(self,path,payload=None,limit=None):
        self.calls.append((path, payload is not None))
        if path=="/api/upload":
            assert isinstance(payload,bytes)
            self.raw=payload
            return b'{"upload_id":2}'
        if path=="/api/v1/preflight" and payload is not None:
            assert payload["operation"]=="system-upgrade"
            assert payload["acknowledge"]=="erase-rootfs-data"
            assert payload["backup_saved"]==1
            assert payload["upload_id"]==2
            assert payload["upload_sha256"]==hashlib.sha256(self.raw).hexdigest()
            self.prepared=True
            return json.dumps(dict(self.common,preflight_id=3)).encode()
        raw=super().request(path,payload,limit)
        if path in ("/api/v1/device","/api/v1/layout","/api/v1/preflight"):
            v=json.loads(raw)
            v["layout"].update(soc="an7581",variant="standard" if self.variant else "unspecified",
                variant_known=self.variant,supported=True,bl2={"offset":0,"size":131072},
                ubi={"offset":131072,"size":len(self.data)-131072})
            v["layout"]["nand"].update(page=2048,erase=131072,oob=128)
            return json.dumps(v).encode()
        if path=="/api/v1/status" and self.raw is not None:
            v=json.loads(raw)
            v.update(upload_id=2,upload_size=len(self.raw),upload_sha256="0"*64 if self.tamper else hashlib.sha256(self.raw).hexdigest())
            return json.dumps(v).encode()
        return raw

class PrepareTests(unittest.TestCase):
    def run_review(self, tamper=False, stale=False, variant=True):
        with tempfile.TemporaryDirectory() as t:
            f=Fake(tamper=tamper)
            client=RecoveryClient("192.168.0.1",f)
            archive=client.backup(t)
            d=client.inspect()
            image=Path(t)/"fixture.itb"
            data=b"test-not-firmware"
            image.write_bytes(data)
            asset={"filename":image.name,"kind":"sysupgrade-itb",
                   "sha256":hashlib.sha256(data).hexdigest(),"size":len(data),"match":layout_match(d)}
            raw=json.dumps({"schema":"graphite-flasher-release-v1","release":"test-only","assets":[asset]}).encode()
            key=Ed25519PrivateKey.generate()
            pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
            f.variant=variant
            if stale: f.common["session_id"]="c"*32
            if tamper or stale or not variant:
                with self.assertRaises(FlasherError):
                    client.prepare_upgrade(archive,image,raw,key.sign(raw),pub)
                self.assertFalse(f.prepared)
            else:
                result=client.prepare_upgrade(archive,image,raw,key.sign(raw),pub)
                self.assertTrue(f.prepared)
                self.assertFalse(result["writes_performed"])
                self.assertNotIn("preflight_id",result)
            self.assertEqual(f.calls.count(("/api/v1/task",True)),1)
    def test_review_without_execution(self): self.run_review()
    def test_upload_digest_mismatch(self): self.run_review(tamper=True)
    def test_stale_session(self): self.run_review(stale=True)
    def test_unidentified_variant(self): self.run_review(variant=False)
