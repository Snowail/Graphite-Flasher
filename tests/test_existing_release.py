import hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import existing_openwrt as e
import existing_release as er
from release_manifest import verify_release
from test_existing_openwrt import WritableSSH,FIP,FIT,LEB
from flasher import FlasherError

class ExactTransport(WritableSSH):
    version=er.INCUMBENT_VERSION
    def current_bootloader(self,snapshot):return self.version
    def write_fip(self,snapshot,raw,records,*,official_fip_update=False):
        assert official_fip_update is True
        super().write_fip(snapshot,raw,records)

class ExactExistingTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.parent=Path(self.tmp.name)
        key=Ed25519PrivateKey.generate()
        self.pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        self.key=key
        f=ExactTransport();self.bl2=(e.sha(f.data["bl2"]),len(f.data["bl2"]))
        self.pre=(e.sha(f.data["fip"]),len(f.data["fip"]))
        self.patch=patch.multiple(er,BL2_PIN=self.bl2,PREIMAGE_PIN=self.pre,FIP_PIN=(e.sha(FIP),len(FIP)),
            FIT_PIN=(e.sha(FIT),len(FIT)),PUBKEY_SHA=e.sha(self.pub),RECEIPT_SHA="a"*64)
        self.patch.start();self.addCleanup(self.patch.stop)
        self.bundle=self.make_bundle()
    def make_bundle(self):
        p=self.parent/"release";p.mkdir()
        assets=[]
        for kind,name,data in (("fip","target.fip",FIP),("sysupgrade-itb","target.itb",FIT)):
            (p/name).write_bytes(data)
            assets.append(dict(kind=kind,filename=name,sha256=e.sha(data),size=len(data),match=e.MATCH))
        c=dict(schema="graphite-flasher-release-v1",release="graphite-v1.0.0",purpose="existing-system-install-preparation-v1",
               qualification=dict(existing_fip_update=er.profile()),assets=assets)
        raw=json.dumps(c).encode()
        return p,raw,self.key.sign(raw),c
    def prepared(self,t,**kw):
        c=e.capture(t,t.inspect(),self.parent/"backups","session")
        r=e.stage(t,c,"session",self.bundle,self.pub,allow_update=True,official_fip_update=True,**kw)
        return c,r
    def test_exact_pair_one_shot_without_raw_efuse_gate(self):
        t=ExactTransport();c,r=self.prepared(t)
        self.assertEqual(r["mode"],"release-fip-update");self.assertTrue(r["execution_available"])
        with self.assertRaises(FlasherError):
            e.execute_fip_update(t,c,"session",self.bundle,self.pub,r,er.CONFIRMATION,False,None,official_fip_update=True)
        self.assertEqual(t.write_count,0)
        with self.assertRaises(FlasherError):
            e.execute_fip_update(t,c,"session",self.bundle,self.pub,r,er.CONFIRMATION,True,None) # no implicit elevation
        x=e.execute_fip_update(t,c,"session",self.bundle,self.pub,r,er.CONFIRMATION,True,None,official_fip_update=True)
        self.assertTrue(x["writes_performed"] and x["bootloader_matches"])
        self.assertEqual(t.write_count,1)
        with self.assertRaises(FlasherError):
            e.execute_fip_update(t,c,"session",self.bundle,self.pub,r,er.CONFIRMATION,True,None,official_fip_update=True)
        self.assertEqual(t.write_count,1)
    def test_wrong_pair_wrong_boot_and_provisioning(self):
        for fld in ("bl2","fip","version","provisioning"):
            t=ExactTransport()
            if fld=="version":t.version="2026.07-other"
            else:t.data[fld]=bytes(len(t.data[fld]))
            c,r=self.prepared(t)
            self.assertFalse(r["execution_available"],fld)
            self.assertEqual(t.write_count,0)
        t=ExactTransport();c,r=self.prepared(t);t.version="changed"
        with self.assertRaises(FlasherError):
            e.execute_fip_update(t,c,"session",self.bundle,self.pub,r,er.CONFIRMATION,True,None,official_fip_update=True)
        self.assertEqual(t.write_count,0)
    def test_signature_key_receipt_and_mode(self):
        p,raw,sig,c=self.bundle
        with self.assertRaises(FlasherError):er.validate_catalog((p,raw+b" ",sig,c),self.pub)
        other=Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        with self.assertRaises(FlasherError):er.validate_catalog(self.bundle,other)
        c=dict(c,qualification={})
        raw=json.dumps(c).encode()
        with self.assertRaises(FlasherError):er.validate_catalog((p,raw,self.key.sign(raw),c),self.pub)
        t=ExactTransport();cap=e.capture(t,t.inspect(),self.parent/"backups","session")
        self.assertFalse(e.stage(t,cap,"session",self.bundle,self.pub,allow_update=True)["execution_available"])
    def test_uncertain_and_never_retry(self):
        t=ExactTransport();t.fault="lost";c,r=self.prepared(t)
        with self.assertRaises(e.UpdateUncertain):
            e.execute_fip_update(t,c,"session",self.bundle,self.pub,r,er.CONFIRMATION,True,None,official_fip_update=True)
        self.assertEqual(t.write_count,1)
        self.assertEqual(json.loads((c.folder/"fip-update-attempt.json").read_text())["state"],"uncertain-no-auto-retry")
        with self.assertRaises(FlasherError):
            e.execute_fip_update(t,c,"session",self.bundle,self.pub,r,er.CONFIRMATION,True,None,official_fip_update=True)
        self.assertEqual(t.write_count,1)
    def test_actual_ssh_command_checks_boot_before_single_fip_write(self):
        p=self.parent
        hosts=p/"known_hosts";identity=p/"id"
        hosts.write_text("10.1.2.3 ssh-ed25519 AAAA\n");identity.write_text("fixture")
        cmds=[]
        class Result:returncode=0
        def run(args,**kw):
            cmd=args[-1];cmds.append(cmd)
            if "ubiupdatevol" in cmd:kw["stdout"].write(b"GRAPHITE_FIP_UPDATED\n")
            else:kw["stdout"].write(er.INCUMBENT_VERSION.encode())
            return Result()
        t=e.SSH("10.1.2.3",hosts,identity,False,True,official_fip_update=True,router=lambda _:("linux:fixture","10.1.2.2"),run=run)
        f=ExactTransport();snapshot=f.inspect()
        records={name:{"sha256":e.sha(raw),"bytes":len(raw)} for name,raw in f.data.items()}
        t.write_fip(snapshot,FIP,records,official_fip_update=True)
        self.assertEqual(len(cmds),2)
        cmd=cmds[-1]
        self.assertIn("chosen/u-boot,version",cmd)
        self.assertEqual(cmd.count('/usr/sbin/ubiupdatevol /dev/ubi0_0 "$tmp"'),1)
        self.assertIn("\nsync\n",cmd)
        self.assertNotIn("ubiformat",cmd)
        self.assertNotIn("reboot",cmd)
        self.assertNotIn("mtd write",cmd)
        # Shell syntax only; no execution.
        import subprocess
        self.assertEqual(subprocess.run(["sh","-n"],input=cmd.encode()).returncode,0)


class ActualInstalledGeometry(unittest.TestCase):
    def test_main_id_roles_and_protected_sizes(self):
        from test_existing_openwrt import META
        head=b"\n".join(line for line in META.splitlines() if not line.startswith(b"VOL|"))+b"\n"
        rows=(
            b"VOL|ubi0_0|fip|static|9|126976|384476|0|0",
            b"VOL|ubi0_1|fit|dynamic|296|126976|37584896|0|0",
            b"VOL|ubi0_2|ri|dynamic|3|126976|380928|0|0",
            b"VOL|ubi0_3|bosa|dynamic|3|126976|380928|0|0",
            b"VOL|ubi0_4|ubootenv|dynamic|1|126976|126976|0|0",
            b"VOL|ubi0_5|ubootenv2|dynamic|1|126976|126976|0|0",
            b"VOL|ubi0_6|rootfs_data|dynamic|1686|126976|214081536|0|0",
            b"VOL|ubi0_127|provisioning|dynamic|2|126976|253952|0|0",
        )
        raw=head+b"\n".join(rows)+b"\n"
        x=e.parse_snapshot(raw,True)
        self.assertTrue(x.ready,x.reason)
        self.assertEqual(x.row("ri")[0],"ubi0_2")
        self.assertEqual(x.row("ubootenv")[0],"ubi0_4")
        self.assertEqual(x.row("fip")[0],"ubi0_0")
        old=raw.replace(b"ubi0_1|fit",b"ubi0_1|rootfs_data").replace(b"ubi0_6|rootfs_data",b"ubi0_6|fit")
        self.assertTrue(e.parse_snapshot(old,True).ready)
        for bad in (raw.replace(b"ubi0_2|ri",b"ubi0_2|bosa").replace(b"ubi0_3|bosa",b"ubi0_3|ri"),
                    raw.replace(b"ubi0_4|ubootenv|dynamic|1",b"ubi0_4|ubootenv|dynamic|2"),
                    raw.replace(b"ubi0_0|fip|static",b"ubi0_0|fip|dynamic"),
                    raw.replace(b"ubi0_127|provisioning|dynamic|2",b"ubi0_127|provisioning|dynamic|3")):
            self.assertFalse(e.parse_snapshot(bad,True).ready)
