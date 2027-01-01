import json,tempfile,unittest
from unittest.mock import patch
from wizard import create_server
from first_install import assets_for, ProductionAssets
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from production_enrollment import *
class TestEnrollment(unittest.TestCase):
    def test_exact_and_refuse(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);key=Ed25519PrivateKey.generate()
            pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
            blobs={"migration-helper":bytes.fromhex("7f454c460201")+bytes(12)+bytes.fromhex("b700"),"migration-bootstrap":bytes(131072),"fip":b"FIP","sysupgrade-itb":b"FIT"}
            assets=[]
            for k,b in blobs.items():
                n=k+".bin";(root/n).write_bytes(b)
                a=dict(filename=n,kind=k,sha256=sha(b),size=len(b),match=MATCH)
                if k=="sysupgrade-itb":a["first_install_handoff"]="durable-v2"
                assets.append(a)
            meta=dict(firmware_source="a"*40,uboot_source="b"*40,helper_source="c"*40,qualification_report_sha256="d"*64,bootstrap_sha256="e"*64,recovery_version="b"*12)
            e=dict(**meta,key_sha256=sha(pub),pins={a["kind"]:(a["sha256"],a["size"]) for a in assets})
            c=dict(schema="graphite-flasher-release-v1",release="fixture",assets=assets,first_install=dict(layout=LAYOUT,profile=PROFILE,enabled=True,handoff="durable-v2"),production=dict(deployable=True,**meta))
            def check(c,e=e,pub=pub):
                raw=json.dumps(c).encode();return validate(root,raw,key.sign(raw),pub,enrollment=e)
            self.assertEqual(set(check(c)),KINDS)
            raw=json.dumps(c).encode();sig=key.sign(raw)
            (root/"release.json").write_bytes(raw);(root/"release.sig").write_bytes(sig)
            with patch("production_enrollment.ENROLLED",e):
                self.assertIs(type(assets_for((root,raw,sig,c),pub)),ProductionAssets)
                with patch("wizard.platform.system",return_value="Linux"):
                    server,_=create_server(release_dir=root,trusted_key=pub,production=True)
                    server.server_close()
                    with self.assertRaises(FlasherError):
                        create_server(release_dir=root,trusted_key=pub,production=True,lab_write=True)
                with patch("wizard.platform.system",return_value="Windows"):
                    with self.assertRaises(FlasherError):
                        create_server(release_dir=root,trusted_key=pub,production=True)
            with self.assertRaises(FlasherError):
                create_server(release_dir=root,trusted_key=pub,production=True)

            with self.assertRaises(FlasherError):check(c,None)
            with self.assertRaises(FlasherError):check(c,e,b"x"*32)
            for change in (dict(laboratory={"deployable":False}),dict(production={}),dict(first_install={}),dict(assets=assets[:-1])):
                with self.assertRaises(FlasherError):check({**c,**change})
            with self.assertRaises(FlasherError):check(c,{**e,"recovery_version":"a"*12})
            (root/"fip.bin").write_bytes(b"bad")
            with self.assertRaises(FlasherError):check(c)
