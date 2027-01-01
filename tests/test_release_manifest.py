import hashlib,json,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from flasher import FlasherError
from release_manifest import verify_release,select_asset,verify_asset,layout_match


class Tests(unittest.TestCase):
    def fixture(self):
        device={"protocol":"graphite-v1","layout":{"board":"nokia,xg-040g-md-ubi",
                "soc":"an7581","variant":"standard","variant_known":True,"supported":True,
                "nand":{"bytes":268435456,"page":2048,"erase":131072,"oob":128},
                "bl2":{"offset":0,"size":131072},"ubi":{"offset":131072,"size":268304384}}}
        payload=b"test-fixture-not-firmware"
        asset={"filename":"test.itb","kind":"sysupgrade-itb","sha256":hashlib.sha256(payload).hexdigest(),
               "size":len(payload),"match":layout_match(device)}
        raw=json.dumps({"schema":"graphite-flasher-release-v1","release":"test-only","assets":[asset]}).encode()
        key=Ed25519PrivateKey.generate()
        pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        return device,payload,raw,key.sign(raw),pub

    def test_signature_hardware_and_file(self):
        d,payload,raw,sig,pub=self.fixture()
        manifest=verify_release(raw,sig,pub)
        asset=select_asset(manifest,d,"sysupgrade-itb")
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"test.itb"
            p.write_bytes(payload)
            self.assertEqual(verify_asset(asset,p),p)
            p.write_bytes(b"X"*len(payload))
            with self.assertRaises(FlasherError): verify_asset(asset,p)
        d["layout"]["nand"]["oob"]=64
        with self.assertRaises(FlasherError): select_asset(manifest,d,"sysupgrade-itb")
        with self.assertRaises(FlasherError): verify_release(raw+b" ",sig,pub)

    def test_unknown_variant(self):
        d,_,raw,sig,pub=self.fixture()
        d["layout"]["variant"]="unknown"
        with self.assertRaises(FlasherError):
            select_asset(verify_release(raw,sig,pub),d,"sysupgrade-itb")
