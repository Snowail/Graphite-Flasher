import unittest, tempfile, io, hashlib, base64, re, json, os, urllib.error, threading, time, struct
from pathlib import Path
from flasher import FlasherError
import stock_web
from stock_telnet import capture_direct
from stock_capture import import_stream, END
import test_capture, test_wizard
from wizard import create_server

class LiveWebGateTests(unittest.TestCase):
    def test_address_and_documented_navigation(self):
        d=stock_web.begin("192.168.1.1","http",stock_web.STANDARD_MD,True)
        self.assertFalse(d["verified_device"])
        with self.assertRaises(FlasherError):stock_web.management(d,False)
        s,url=stock_web.management(d,True)
        self.assertEqual(url,"http://192.168.1.1/system.cgi?telnet")
        d=stock_web.begin("10.4.0.1","https",stock_web.GENERIC,True)
        _,url=stock_web.management(d,True)
        self.assertEqual(url,"https://10.4.0.1/")
        for bad in ("https://192.168.1.1","8.8.8.8","192.168.1.1@other.test","127.0.0.1"):
            with self.assertRaises(FlasherError):stock_web.begin(bad,"http",stock_web.STANDARD_MD,True)
    def test_all_existing_port_combinations(self):
        for ssh,telnet in ((False,False),(True,False),(False,True),(True,True)):
            base=stock_web.begin("192.168.1.1","http",stock_web.STANDARD_MD,True)
            class Link:
                def __enter__(self):return self
                def __exit__(self,*args):pass
            def connect(addr,timeout):
                if {22:ssh,23:telnet}[addr[1]]:return Link()
                raise ConnectionRefusedError()
            r=stock_web.probe_existing(base,connect)
            self.assertEqual(r["services"],{"ssh":ssh,"telnet":telnet})
            self.assertEqual(r["stage"],"existing-access" if ssh or telnet else "web-login")
            if ssh or telnet:
                service="ssh" if ssh else "telnet"
                with self.assertRaises(FlasherError):stock_web.select_existing(r,service,False)
                q=stock_web.select_existing(r,service,True)
                self.assertTrue(q["existing_terminal_authorized_by_owner"])
                self.assertFalse(q["admin_confirmed_by_owner"])
    def test_probe_owner_action_only(self):
        state=stock_web.begin("192.168.1.1","http",stock_web.STANDARD_MD,True)
        seen=[]
        class Link:
            def __enter__(self):return self
            def __exit__(self,*args):pass
        def connect(addr,timeout):
            seen.append((addr,timeout));return Link()
        with self.assertRaises(FlasherError):stock_web.access_check(state,"telnet",True,connect)
        state,_=stock_web.management(state,True)
        with self.assertRaises(FlasherError):stock_web.access_check(state,"telnet",False,connect)
        self.assertFalse(seen)
        result=stock_web.access_check(state,"telnet",True,connect)
        self.assertTrue(result["reachable"]);self.assertFalse(result["verified_device"])
        self.assertEqual(seen,[(("192.168.1.1",23),3)])

class MockStockTerminal:
    """A narrow mock of the RFC854 negotiation, login/password and root shell."""
    def __init__(self,stream,collector,deny=False,uid0=True,hash_bad=False,needs_su=False,su_deny=False):
        self.pending=bytearray(b"\xff\xfb\x01\r\nNokia stock console\r\nlogin: ")
        self.stage=0;self.stream=stream;self.binary=collector;self.file=bytearray();self.sent=[]
        self.deny=deny;self.uid0=uid0;self.hash_bad=hash_bad;self.needs_su=needs_su;self.su_deny=su_deny;self.su_step=0
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def settimeout(self,t):pass
    def recv(self,n):
        n=min(n,8192,len(self.pending));b=bytes(self.pending[:n]);del self.pending[:n];return b
    def sendall(self,b):
        if b.startswith(b"\xff"):return
        self.sent.append(b)
        if self.stage==0:
            self.stage=1;assert b==b"labowner\r\n"
            self.pending+=b"Password: ";return
        if self.stage==1:
            self.stage=2;assert b==b"MyPrivatePassword\r\n"
            self.pending+=b"\r\nLogin incorrect\r\nlogin: " if self.deny else b"\r\nowner@fixture:~$ " if self.needs_su else b"\r\nroot@fixture:~# "
            return
        if self.needs_su and self.su_step==0:
            assert b==b"su maintenance\r\n";self.su_step=1;self.pending+=b"Password: ";return
        if self.needs_su and self.su_step==1:
            assert b==b"SecondPrivatePassword\r\n";self.su_step=2
            self.pending+=b"\r\nAuthentication failed\r\nowner@fixture:~$ " if self.su_deny else b"\r\nroot@fixture:~# "
            return
        if b.startswith(b"\x03"):return
        s=b.decode("ascii")
        if "--stream | base64;" in s:
            begin=re.search(r"'(GRAPHITE_[0-9a-f]+_BEGIN)'",s).group(1)
            end=re.search(r"'(GRAPHITE_[0-9a-f]+_END)'",s).group(1)
            self.pending+=b"\r\n"+begin.encode()+b"\r\n"
            self.pending+=base64.encodebytes(self.stream).replace(b"\n",b"\r\n")
            self.pending+=end.encode()+b":0\r\n"
            return
        m=re.search(r"'(GRAPHITE_[0-9a-f]+_[A-Z]+[0-9]*)' \"\$rc\"",s)
        marker=m.group(1)
        rc=0
        if "_UID" in marker and not self.uid0:rc=1
        if marker.endswith("_HTTP"):rc=1
        if "_CHUNK" in marker:
            c=re.search("printf '%s' '([^']+)'",s).group(1)
            self.file.extend(base64.b64decode(c))
        if "_HASH" in marker:
            assert self.file==self.binary
            path=re.search(r"sha256sum '([^']+)'",s).group(1)
            digest="0"*64 if self.hash_bad else hashlib.sha256(self.file).hexdigest()
            self.pending+=("\r\n"+digest+"  "+path+"\r\n").encode()
        self.pending+=("\r\n"+marker+":"+str(rc)+"\r\nroot@fixture:~# ").encode()

class TelnetBackupTests(unittest.TestCase):
    def make_session(self):
        s=stock_web.begin("192.168.1.1","http",stock_web.STANDARD_MD,True)
        s,_=stock_web.management(s,True)
        return dict(s,stage="access-check",service="telnet",reachable=True)
    def fixture(self,path):
        payload=bytearray(5000);payload[:6]=b"\x7fELF\x02\x01";payload[18:20]=b"\xb7\x00"
        path.write_bytes(payload);hdr,body=test_capture.StreamTests().doc()
        return bytes(payload),hdr+body*2+END
    def test_telnet_double_read(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"collector";binary,data=self.fixture(p)
            fake=MockStockTerminal(data,binary)
            folder=capture_direct(self.make_session(),"labowner","MyPrivatePassword",d,p,connect=lambda *a,**k:fake)
            meta=(folder/"manifest.json").read_text()
            self.assertNotIn("MyPrivatePassword",meta)
            self.assertEqual(json.loads(meta)["source"],"authorized-telnet-stock-session")
            self.assertEqual(len(json.loads(meta)["files"]),4)
            self.assertTrue(any(x.startswith(b"\x03") for x in fake.sent))
    def test_login_denied_uid_or_hash_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"collector";binary,data=self.fixture(p)
            for kw in ({"deny":True},{"uid0":False},{"hash_bad":True}):
                fake=MockStockTerminal(data,binary,**kw)
                with self.assertRaises(FlasherError):capture_direct(self.make_session(),"labowner","MyPrivatePassword",d,p,connect=lambda *a,**k:fake)
                self.assertEqual(fake.sent.count(b"MyPrivatePassword\r\n"),1)
            self.assertFalse(list(Path(d).glob("*/manifest.json")))
    def test_explicit_normal_su_once(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"collector";binary,data=self.fixture(p)
            fake=MockStockTerminal(data,binary,needs_su=True)
            folder=capture_direct(self.make_session(),"labowner","MyPrivatePassword",d,p,maintenance=("maintenance","SecondPrivatePassword"),connect=lambda *a,**k:fake)
            meta=(folder/"manifest.json").read_text()
            self.assertNotIn("SecondPrivatePassword",meta)
            self.assertEqual(fake.sent.count(b"su maintenance\r\n"),1)
            self.assertEqual(fake.sent.count(b"SecondPrivatePassword\r\n"),1)
            fake=MockStockTerminal(data,binary,needs_su=True,su_deny=True)
            with self.assertRaises(FlasherError):
                capture_direct(self.make_session(),"labowner","MyPrivatePassword",d,p,maintenance=("maintenance","SecondPrivatePassword"),connect=lambda *a,**k:fake)
            self.assertEqual(fake.sent.count(b"SecondPrivatePassword\r\n"),1)
            fake=MockStockTerminal(data,binary,needs_su=True)
            with self.assertRaises(FlasherError):
                capture_direct(self.make_session(),"labowner","MyPrivatePassword",d,p,connect=lambda *a,**k:fake)
            self.assertEqual(len(fake.sent),2)
    def test_offline_stream_receipt_distinct(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"collector";_,data=self.fixture(p)
            f=Path(d)/"capture.stream";f.write_bytes(data)
            out=import_stream(f,d)
            self.assertEqual(json.loads((out/"manifest.json").read_text())["source"],"offline-oem-stream-file")

class WebEndpointTests(unittest.TestCase):
    req=test_wizard.WizardTests.req
    tearDown=test_wizard.WizardTests.tearDown
    def setUp(self):
        self.jobs=[]
        def probe(s,service,enabled):
            self.assertTrue(enabled);return dict(s,stage="access-check",service=service,reachable=True)
        def capture(s,user,secret,dest,collector,progress,maintenance=None):
            self.jobs.append((s["profile"],user=="labowner",secret=="MyPrivatePassword"))
            progress("all",4,4);return Path(dest)/"stock-backup-example"
        self.server,self.token=create_server(access_checker=probe,telnet_capturer=capture,existing_probe=lambda s:dict(s,services={"ssh":False,"telnet":False}))
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.origin="http://127.0.0.1:%d"%self.server.server_port
    def test_web_bootstrap_and_no_credentials_in_state(self):
        shape={"address":"192.168.1.1","scheme":"http","profile":stock_web.STANDARD_MD,"isolated":True}
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/stock-start",shape,token=False)
        self.req("/api/stock-start",shape)
        with self.assertRaises(urllib.error.HTTPError):self.req("/api/stock-management",{"authorized":False})
        self.req("/api/stock-management",{"authorized":True})
        self.req("/api/stock-access-check",{"service":"telnet","enabled":True})
        self.req("/api/stock-telnet-capture",{"username":"labowner","password":"MyPrivatePassword","dest":"C:/test","plain_local_consent":True})
        for _ in range(50):
            result=self.req("/api/state")
            if not result["busy"]:break
            time.sleep(.02)
        self.assertEqual(self.jobs,[(stock_web.STANDARD_MD,True,True)])
        self.assertNotIn("MyPrivatePassword",str(result));self.assertNotIn("labowner",str(result))
        self.assertIsNone(result["archive"])
