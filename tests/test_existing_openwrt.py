import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from existing_openwrt import (BOARD,MATCH,LEB,BL31,BL33,SSH,FlasherError,parse_snapshot,
    capture,stage,verify_capture,check_recovery_fip,fip_check,fit_check)
from wizard import create_server

META=("\n".join((
    "SYSTEM|ImmortalWrt|SNAPSHOT|"+BOARD+"|"+BOARD+"|6.18.55",
    "BOOT|11111111-2222-3333-4444-555555555555",
    "MTD|mtd0|all_flash|268435456|131072|2048|128|?|nand",
    "MTD|mtd1|bl2|131072|131072|2048|128|0|nand",
    "MTD|mtd2|ubi|268304384|131072|2048|128|131072|nand",
    "UBI|ubi0|2|126976|2047|0|0",
    "VOL|ubi0_0|fip|static|9|126976|3072|0|0",
    "VOL|ubi0_1|ubootenv|dynamic|1|126976|126976|0|0",
    "VOL|ubi0_2|ubootenv2|dynamic|1|126976|126976|0|0",
    "VOL|ubi0_3|bosa|dynamic|3|126976|380928|0|0",
    "VOL|ubi0_4|ri|dynamic|3|126976|380928|0|0",
    "VOL|ubi0_5|fit|dynamic|127|126976|16125952|0|0",
    "VOL|ubi0_6|rootfs_data|dynamic|1855|126976|235540480|0|0",
    "VOL|ubi0_127|provisioning|dynamic|2|126976|253952|0|0",
))+"\n").encode()
def hash(raw):return hashlib.sha256(raw).hexdigest()
def fip_fixture():
    raw=bytearray(3072)
    struct.pack_into("<IIQ",raw,0,0xaa640001,1,0)
    struct.pack_into("<16sQQQ",raw,16,BL31,1024,20,0)
    struct.pack_into("<16sQQQ",raw,56,BL33,2048,32,0)
    struct.pack_into("<16sQQQ",raw,96,b"\0"*16,3072,0,0)
    return bytes(raw)

def dtb(nodes):
    """Generate a syntactically real small FDT for parser negative controls."""
    s=bytearray();st=bytearray();offset={}
    def tok(n):st.extend(struct.pack(">I",n))
    def pad():st.extend(b"\0"*((-len(st))%4))
    def node(name,props,children):
        tok(1);st.extend(name.encode()+b"\0");pad()
        for k,v in props.items():
            if k not in offset:offset[k]=len(s);s.extend(k.encode()+b"\0")
            tok(3);st.extend(struct.pack(">II",len(v),offset[k]));st.extend(v);pad()
        for child,(p,c) in children.items():node(child,p,c)
        tok(2)
    node("",*nodes);tok(9)
    total=56+len(st)+len(s)
    return struct.pack(">10I",0xd00dfeed,total,56,56+len(st),40,17,16,0,len(s),len(st))+b"\0"*16+st+s

def fit_fixture(board=BOARD,profile="OpenWrt nokia_xg-040g-md-ubi",variant=None):
    p={"compatible":board.encode()+b"\0airoha,an7581\0"}
    if variant:p["ponwrt,variant"]=variant.encode()+b"\0"
    inner=dtb((p,{}))
    return dtb(({},{"images":({},{
        "kernel-1":({"type":b"kernel\0","data":b"k"},{}),
        "fdt-1":({"type":b"flat_dt\0","compression":b"none\0","data":inner},{}),
        "rootfs-1":({"type":b"filesystem\0","data":b"r"},{}),
        }),"configurations":({"default":b"config-1\0"},{"config-1":({
            "description":profile.encode()+b"\0","kernel":b"kernel-1\0",
            "fdt":b"fdt-1\0","loadables":b"rootfs-1\0"}, {})})}))

def configuration():
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode="w:gz") as t:
        payload=b"config interface lan\n"
        m=tarfile.TarInfo("etc/config/network");m.size=len(payload)
        t.addfile(m,io.BytesIO(payload))
    return b.getvalue()

FIP=fip_fixture();FIT=fit_fixture()
class FakeSSH:
    def __init__(self,*args,matching=False,standard=True):
        self.meta=META;self.standard=standard if not args else args[-1]
        self.data={"bl2":b"L"*131072,"fip":FIP if matching else b"U"*3072,
                   "ubootenv":b"E"*LEB,"ubootenv2":b"e"*LEB,
                   "bosa":b"B"*380928,"ri":b"R"*380928,"provisioning":bytes([255])*(2*LEB)}
        self.calls=[]
    def inspect(self):return parse_snapshot(self.meta,self.standard)
    def read(self,snapshot,role):
        self.calls.append(role);return self.data[role]
    def configuration(self,snapshot):
        self.calls.append("config");return configuration()

def bundle_at(parent):
    parent.mkdir()
    data={"fip":("test.fip",FIP),"sysupgrade-itb":("test.itb",FIT)}
    assets=[]
    for kind,(name,raw) in data.items():
        (parent/name).write_bytes(raw)
        assets.append(dict(kind=kind,filename=name,sha256=hash(raw),size=len(raw),match=MATCH))
    manifest=dict(schema="graphite-flasher-release-v1",release="fixture-release",assets=assets)
    raw=json.dumps(manifest).encode()
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    signature=key.sign(raw)
    (parent/"release.json").write_bytes(raw);(parent/"release.sig").write_bytes(signature)
    return (parent,raw,signature,manifest),pub

class ExistingTests(unittest.TestCase):
    def test_layout(self):
        self.assertTrue(parse_snapshot(META,True).ready)
        self.assertFalse(parse_snapshot(META,False).ready)
        swapped=META.replace(b"ubi0_5|fit",b"ubi0_6|fit").replace(b"ubi0_6|rootfs_data",b"ubi0_5|rootfs_data")
        self.assertTrue(parse_snapshot(swapped,True).ready)
        self.assertFalse(parse_snapshot(META.replace(b"rootfs_data|dynamic",b"fit|dynamic"),True).ready)
        for old,new in ((b"all_flash",b"unknown"),(b"|131072|nand",b"|262144|nand"),
                        (b"|bosa|dynamic|3",b"|bosa|static|3"),
                        (b"|380928|0|0",b"|380928|0|1"),
                        (b"UBI|ubi0|2",b"UBI|ubi0|1"),
                        (b"ImmortalWrt",b"Other"),(b"|fit|dynamic",b"|fit.new|dynamic")):
            self.assertFalse(parse_snapshot(META.replace(old,new),True).ready,(old,new))
        with self.assertRaises(FlasherError):parse_snapshot(META+META,True)
    def test_native_binary_parser(self):
        self.assertTrue(fit_check(FIT))
        self.assertEqual(set(fip_check(FIP)),{BL31,BL33})
        for raw in (FIT[:40],fit_fixture(board="nokia,xg-040g-tf-ubi"),
                    fit_fixture(profile="OpenWrt nokia_xg-040g-md-ubi-usb-sfp"),
                    fit_fixture(variant="usb-sfp")):
            with self.assertRaises(FlasherError):fit_check(raw)
        raw=bytearray(FIP);struct.pack_into("<Q",raw,72,1024)
        with self.assertRaises(FlasherError):fip_check(raw)
    def test_capture_stage_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);bundle,key=bundle_at(p/"release")
            fake=FakeSSH()
            c=capture(fake,fake.inspect(),p/"backup","current-session")
            m=verify_capture(c,"current-session")
            self.assertFalse(m["original_factory_provenance"])
            self.assertFalse(m["physical_nand_backup"])
            self.assertEqual(len(m["files"]),7)
            self.assertEqual(fake.calls.count("ri"),2)
            result=stage(fake,c,"current-session",bundle,key)
            self.assertFalse(result["bootloader_matches"])
            self.assertFalse(result["execution_available"])
            self.assertFalse(result["writes_performed"])
            self.assertTrue((Path(result["folder"])/"release.sig").is_file())
            self.assertTrue((Path(result["folder"])/"test.fip").is_file())
            with self.assertRaises(FlasherError):stage(fake,c,"old-session",bundle,key)
            fake.data["ri"]=b"x"*380928
            with self.assertRaises(FlasherError):stage(fake,c,"current-session",bundle,key)
            fake.data["ri"]=b"R"*380928
            (c.folder/"bosa.bin").write_bytes(b"edited")
            with self.assertRaises(FlasherError):stage(fake,c,"current-session",bundle,key)
            same=FakeSSH(matching=True)
            c2=capture(same,same.inspect(),p/"backup","current2")
            self.assertTrue(stage(same,c2,"current2",bundle,key)["bootloader_matches"])
    def test_ssh_pin_and_isolation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);hosts=p/"known_hosts";identity=p/"identity"
            hosts.write_text("192.168.1.1 ssh-ed25519 AAAA\n");identity.write_text("fake")
            routes=[("linux:fixture","192.168.1.2")];calls=[]
            def run(args,**kwargs):
                calls.append(args)
                kwargs["stdout"].write(META)
                return type("Result",(),{"returncode":0})()
            t=SSH("192.168.1.1",hosts,identity,True,True,router=lambda _:routes[-1],run=run)
            self.assertTrue(t.inspect().ready)
            self.assertIn("-oStrictHostKeyChecking=yes",calls[0])
            self.assertIn("-oProxyCommand=none",calls[0])
            self.assertIn("192.168.1.2",calls[0])
            self.assertIn("root@192.168.1.1",calls[0])
            routes.append(("linux:other","192.168.1.2"))
            with self.assertRaises(FlasherError):t.inspect()
            self.assertEqual(len(calls),1)
            with self.assertRaises(FlasherError):SSH("8.8.8.8",hosts,identity,True,True)
            hosts.write_text("other ssh-ed25519 AAAA\n")
            with self.assertRaises(FlasherError):SSH("192.168.1.1",hosts,identity,True,True,router=lambda _:routes[0])
    def test_recovery_fip_gate(self):
        with tempfile.TemporaryDirectory() as d:
            bundle,key=bundle_at(Path(d)/"release")
            device={"protocol":"graphite-v1","v1":{"board":BOARD,"session_id":"a"*32,"layout_id":"b"*64},
                    "model":"fixture","version":"U-Boot fixture","flash_bytes":MATCH["nand_bytes"],
                    "layout":{"supported":True,"board":BOARD,"soc":MATCH["soc"],
                              "variant":"unspecified","variant_known":False,
                              "nand":{"bytes":MATCH["nand_bytes"],"page":MATCH["page"],"erase":MATCH["erase"],"oob":MATCH["oob"]},
                              "bl2":{"offset":0,"size":MATCH["bl2_size"]},
                              "ubi":{"offset":MATCH["ubi_offset"],"size":MATCH["ubi_size"]}}}
            class R:
                data=FIP
                def inspect(self):return device
                def inspect_legacy(self):return {**{k:device[k] for k in ("model","version","flash_bytes")},
                    "storage":[{"kind":"ubi","name":"fip","size":len(FIP)}]}
                def backup_target(self,target,path):path.write_bytes(self.data)
            r=R()
            self.assertTrue(check_recovery_fip(r,device,bundle,key)["ready"])
            r.data=b"U"*3072
            self.assertFalse(check_recovery_fip(r,device,bundle,key)["ready"])
            self.assertFalse(check_recovery_fip(r,{"protocol":"legacy-recovery-read-only"},bundle,key)["ready"])
            (bundle[0]/"test.fip").write_bytes(b"tampered")
            self.assertFalse(check_recovery_fip(r,device,bundle,key)["ready"])

class WizardExistingTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        bundle,key=bundle_at(self.root/"release")
        self.fake=FakeSSH(matching=True)
        self.server,self.token=create_server(release_dir=bundle[0],trusted_key=key,existing_ssh_factory=lambda *a:self.fake)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.origin=f"http://127.0.0.1:{self.server.server_port}"
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.tmp.cleanup()
    def req(self,path,data=None,token=True):
        headers={"X-Graphite-Session":self.token} if token else {}
        if data is not None:headers.update({"Origin":self.origin,"Content-Type":"application/json"})
        req=urllib.request.Request(self.origin+path,data=None if data is None else json.dumps(data).encode(),headers=headers)
        with urllib.request.urlopen(req,timeout=5) as r:return json.loads(r.read())
    def state(self):
        for _ in range(100):
            s=self.req("/api/state")
            if not s["busy"]:return s
            time.sleep(.05)
        self.fail("timed out")
    def test_actual_loopback_wizard(self):
        with urllib.request.urlopen(self.origin+"/") as r:
            page=r.read().decode()
            self.assertIn('id="choose-existing"',page)
            self.assertIn("已刷入 OpenWrt / ImmortalWrt",page)
        body={"address":"192.168.1.1","pinned_hosts":"local-pin-secret","identity":"local-key-secret","isolated":True,"standard":True}
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/existing-inspect",body,token=False)
        d=self.req("/api/existing-inspect",body)["existing"]
        self.assertTrue(d["snapshot"]["compatible"])
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/existing-stage",{})
        self.req("/api/existing-backup",{"dest":str(self.root/"backups")})
        s=self.state();self.assertTrue(s["existing"]["archive"])
        self.req("/api/existing-stage",{})
        s=self.state()
        self.assertTrue(s["existing"]["stage"]["bootloader_matches"])
        self.assertFalse(s["existing"]["stage"]["execution_available"])
        self.assertNotIn("local-key-secret",str(s));self.assertNotIn("local-pin-secret",str(s))
        self.assertNotIn("11111111-2222",str(s))
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/execute",{"confirmation":"ERASE SETTINGS"})
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/first-install",{"confirmation":"FIRST INSTALL STANDARD MD"})
        self.fake.meta=META.replace(b"|bosa|dynamic|3",b"|bosa|static|3")
        self.assertFalse(self.req("/api/existing-inspect",body)["existing"]["snapshot"]["compatible"])
        self.req("/api/existing-backup",{"dest":str(self.root/"backups")})
        self.assertIsNone(self.state()["existing"]["archive"])

class WritableSSH(FakeSSH):
    def __init__(self):
        super().__init__()
        b=bytearray(FIP);b[1024]=42
        self.data["fip"]=bytes(b)
        self.write_count=0
        self.fault=None
    def write_fip(self,snapshot,raw,records):
        assert hash(self.data["fip"])==records["fip"]["sha256"]
        self.write_count+=1
        self.data["fip"]=raw
        if self.fault=="lost":raise FlasherError("fixture lost SSH after write")
        if self.fault=="readback":self.data["ri"]=b"X"*380928

class CandidateTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch
        self.patch1=patch("existing_openwrt.QUALIFIED_FIP_PIN",(hash(FIP),len(FIP)))
        self.patch2=patch("existing_openwrt.QUALIFIED_BL2",frozenset({hash(b"L"*131072)}))
        self.patch1.start();self.patch2.start()
        self.addCleanup(self.patch1.stop);self.addCleanup(self.patch2.stop)
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.bundle,self.key=bundle_at(self.root/"release")

    def prepared(self,fake=None):
        fake=fake or WritableSSH()
        c=capture(fake,fake.inspect(),self.root/"backups","now")
        r=stage(fake,c,"now",self.bundle,self.key,allow_update=True)
        self.assertTrue(r["execution_available"])
        self.assertEqual(r["mode"],"lab-fip-update")
        return fake,c,r

    def test_one_shot_and_protected_readback(self):
        from existing_openwrt import execute_fip_update,UPDATE_CONFIRMATION
        f,c,r=self.prepared()
        with self.assertRaises(FlasherError):execute_fip_update(f,c,"now",self.bundle,self.key,r,UPDATE_CONFIRMATION,False,True)
        self.assertEqual(f.write_count,0)
        f.data["bosa"]=b"Z"*380928
        with self.assertRaises(FlasherError):execute_fip_update(f,c,"now",self.bundle,self.key,r,UPDATE_CONFIRMATION,True,True)
        self.assertEqual(f.write_count,0)
        f.data["bosa"]=b"B"*380928
        res=execute_fip_update(f,c,"now",self.bundle,self.key,r,UPDATE_CONFIRMATION,True,True)
        self.assertEqual(f.write_count,1)
        self.assertTrue(res["bootloader_matches"] and res["writes_performed"])
        self.assertEqual(json.loads((c.folder/"fip-update-attempt.json").read_text())["state"],"completed-readback-verified")
        with self.assertRaises(FlasherError):execute_fip_update(f,c,"now",self.bundle,self.key,r,UPDATE_CONFIRMATION,True,True)
        self.assertEqual(f.write_count,1)

    def test_uncertain_fault_and_wrong_readback(self):
        from existing_openwrt import execute_fip_update,UPDATE_CONFIRMATION,UpdateUncertain
        for fault in ("lost","readback"):
            f,c,r=self.prepared();f.fault=fault
            with self.assertRaises(UpdateUncertain):
                execute_fip_update(f,c,"now",self.bundle,self.key,r,UPDATE_CONFIRMATION,True,True)
            self.assertEqual(f.write_count,1)
            self.assertEqual(json.loads((c.folder/"fip-update-attempt.json").read_text())["state"],"uncertain-no-auto-retry")
            with self.assertRaises(FlasherError):execute_fip_update(f,c,"now",self.bundle,self.key,r,UPDATE_CONFIRMATION,True,True)
            self.assertEqual(f.write_count,1)

    def test_unqualified_bootloader_and_signed_candidate(self):
        f=WritableSSH();f.data["bl2"]=b"K"*131072
        c=capture(f,f.inspect(),self.root/"backups","now")
        self.assertFalse(stage(f,c,"now",self.bundle,self.key,allow_update=True)["execution_available"])
        f=WritableSSH()
        c=capture(f,f.inspect(),self.root/"backups","now")
        self.assertFalse(stage(f,c,"now",self.bundle,self.key,allow_update=False)["execution_available"])
        from unittest.mock import patch
        with patch("existing_openwrt.QUALIFIED_FIP_PIN",("0"*64,len(FIP))):
            self.assertFalse(stage(f,c,"now",self.bundle,self.key,allow_update=True)["execution_available"])

    def test_exact_native_write_command_syntax(self):
        import subprocess
        f,c,r=self.prepared()
        records={a["name"]:a for a in verify_capture(c,"now")["files"]}
        hosts=self.root/"known_hosts";identity=self.root/"identity"
        hosts.write_text("192.168.1.1 ssh-ed25519 AAAA\n");identity.write_text("fixture")
        commands=[]
        def runner(args,**kwargs):
            commands.append(args)
            self.assertEqual(kwargs["input"],FIP)
            kwargs["stdout"].write(b"GRAPHITE_FIP_UPDATED\n")
            return type("Result",(),{"returncode":0})()
        ssh=SSH("192.168.1.1",hosts,identity,True,True,router=lambda _:("linux:fixture","192.168.1.2"),run=runner)
        ssh.write_fip(f.inspect(),FIP,records)
        self.assertEqual(len(commands),1)
        self.assertNotIn("-n",commands[0])
        cmd=commands[0][-1]
        self.assertEqual(cmd.count('/usr/sbin/ubiupdatevol /dev/ubi0_0 "$tmp"'),1)
        self.assertNotIn("ubiformat",cmd);self.assertNotIn("mtd write",cmd);self.assertNotIn("reboot",cmd)
        write=cmd.index('/usr/sbin/ubiupdatevol /dev/ubi0_0 "$tmp"')
        for role in ("bl2","bosa","ri","fip","ubootenv","ubootenv2"):
            self.assertIn(records[role]["sha256"],cmd[:write])
        self.assertIn(hash(bytes([255])*(2*LEB)),cmd[:write])
        self.assertIn("hash /dev/ubi0_127",cmd[:write])
        self.assertNotIn("ubiupdatevol /dev/ubi0_127",cmd)
        import shutil
        if shutil.which("sh"):
            subprocess.run(["sh","-n"],input=cmd.encode(),check=True)

class WizardCandidateTests(WizardExistingTests):
    def setUp(self):
        from unittest.mock import patch
        self.p1=patch("existing_openwrt.QUALIFIED_FIP_PIN",(hash(FIP),len(FIP)))
        self.p2=patch("existing_openwrt.QUALIFIED_BL2",frozenset({hash(b"L"*131072)}))
        self.p1.start();self.p2.start();self.addCleanup(self.p1.stop);self.addCleanup(self.p2.stop)
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        bundle,key=bundle_at(self.root/"release")
        self.fake=WritableSSH()
        self.server,self.token=create_server(release_dir=bundle[0],trusted_key=key,existing_ssh_factory=lambda *a:self.fake,
                                              lab_write=True,existing_md_candidate=True)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.origin=f"http://127.0.0.1:{self.server.server_port}"
    def test_actual_loopback_wizard(self):
        body={"address":"192.168.1.1","pinned_hosts":"fixture","identity":"fixture","isolated":True,"standard":True}
        self.assertTrue(self.req("/api/existing-inspect",body)["existing"]["snapshot"]["compatible"])
        self.req("/api/existing-backup",{"dest":str(self.root/"backups")});self.state()
        self.req("/api/existing-stage",{})
        self.assertTrue(self.state()["existing"]["stage"]["execution_available"])
        payload={"confirmation":"UPDATE GRAPHITE U-BOOT","rescue_confirm":True,"secure_area_zero":True}
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/existing-update",{**payload,"secure_area_zero":False})
        self.assertEqual(self.fake.write_count,0)
        self.req("/api/existing-update",payload)
        r=self.state()["existing"]["stage"]
        self.assertTrue(r["bootloader_matches"] and r["writes_performed"])
        self.assertEqual(self.fake.write_count,1)
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/existing-update",payload)
        self.assertEqual(self.fake.write_count,1)
    def test_fault_locks_other_writes(self):
        body={"address":"192.168.1.1","pinned_hosts":"fixture","identity":"fixture","isolated":True,"standard":True}
        self.req("/api/existing-inspect",body)
        self.req("/api/existing-backup",{"dest":str(self.root/"backups")});self.state()
        self.req("/api/existing-stage",{});self.state()
        self.fake.fault="lost"
        payload={"confirmation":"UPDATE GRAPHITE U-BOOT","rescue_confirm":True,"secure_area_zero":True}
        self.req("/api/existing-update",payload)
        s=self.state()
        self.assertTrue(s["existing_update_fault"])
        self.assertEqual(s["existing"]["stage"]["update_state"],"uncertain")
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/existing-update",payload)
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/execute",{"confirmation":"ERASE SETTINGS"})
        self.assertEqual(self.fake.write_count,1)
