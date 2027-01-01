"""Exact stock bootstrap entry point with simulated authorized terminal only."""
import hashlib,json,re,tempfile,unittest,socket,threading,time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch,MagicMock
from flasher import FlasherError
from md_transport import StandardMDTransport,busybox_has_reboot,request_stock_reboot
from stock_telnet import Terminal

def sha(b):return hashlib.sha256(b).hexdigest()

def vendor_listing(marker="GRAPHITE_APPLET", names=b"readprofile, realpath, reboot, reformime, renice, reset, resize, rm,",
                   header=b"Currently defined functions:",rc=b"0"):
    # Actual stock 5.4.55 vendor BusyBox v1.16.0 shape, including the
    # observed listing row and successful command() marker.
    return (b"/ # busybox; rc=$?\r\nBusyBox v1.16.0 () multi-call binary.\r\n\r\n"
            b"Usage: busybox [function] [arguments]...\r\n\r\n"+header+b"\r\n"
            b"\t[, [[, ash, cat, grep, ls,\r\n\t"+names+b"\r\n\t"
            b"rmdir, sed, sh, sleep, sync, tar, true\r\n\r\n"+
            marker.encode("ascii")+b":"+rc+b"\r")

class Tests(unittest.TestCase):
    def fixture(self,root,mode):
        tx="a"*32
        session=dict(profile="nokia-md-mobile-standard",service="telnet",reachable=True,
            existing_terminal_authorized_by_owner=True,address="192.168.1.1")
        with patch("md_transport.route",return_value=("linux:labtest","192.168.1.254")):
            t=StandardMDTransport(session,"root","fixture-only",physical_confirm=True,rescue_confirm=True,
                secure_area_zero=True,original_confirm=True)
        t.gate=lambda _:t.source
        t.capture=SimpleNamespace(folder=root)
        t.parts={k:{"bytes":247070720 if k=="all" else 262144,"sha256":"b"*64} for k in ("all","bootloader","bosa","ri")}
        (root/"manifest.json").write_text(json.dumps({"transaction_id":tx,"verification":"two-reads-and-local-readback"}))
        helper=bytearray(64);helper[:6]=bytes.fromhex("7f454c460201");helper[18:20]=bytes.fromhex("b700")
        inputs={"migration-helper":bytes(helper),"migration-bootstrap":b"L"*131072,"fip":b"fixture-fip"}
        assets={}
        for kind,raw in inputs.items():
            p=root/kind;p.write_bytes(raw)
            assets[kind]=({"sha256":sha(raw),"size":len(raw)},p)
        assets["sysupgrade-itb"]=({"first_install_handoff":"durable-v2"},None)
        pins={k:(sha(v),len(v)) for k,v in inputs.items()}
        bootsha="c"*64
        events=[];term=MagicMock()
        t.activity=lambda msg:events.append(("ui",msg))
        data={}
        def send(raw):
            events.append(("send",raw))
            if mode=="disconnect":raise OSError("fixture disconnect after force reboot")
        term.send.side_effect=send
        term.sock.recv.return_value=b""
        def expect(patterns,seconds=20):
            events.append(("wait-marker",seconds))
            raw=next(x[1] for x in reversed(events) if x[0]=="send")
            m=re.search(rb"GRAPHITE_REBOOT_[a-f0-9]{32}:pre-exec",raw)
            assert m is not None
            if mode=="no-marker":raise FlasherError("fixture marker missing")
            return 0,m.group(0)+b"\r\n"
        term.expect.side_effect=expect
        def recv(n):
            events.append(("wait-peer",n));return b""
        term.sock.recv.side_effect=recv
        class Files:
            def __init__(self,source,peer,files):
                data.update(files);self.base="http://192.168.1.254:12345/TEST/";self.sent=set(files)
                events.append(("serve-files",None))
            def close(self):pass
        def command(_term,body,mark,seconds=20):
            events.append((mark.rsplit("_",1)[-1],body))
            if mark.endswith("_UID"):
                assert "command -v sync" in body and "command -v busybox" in body
                assert "--list" not in body and "grep" not in body
                if mode=="no-tools":raise FlasherError("fixture command not available")
            if mark.endswith("_APPLET"):
                assert body=="busybox"
                if mode=="list-failed":raise FlasherError("fixture command failed")
                if mode in ("no-tools","no-applet","list-failed","bad-header"):return vendor_listing(mark,b"readprofile, realpath, reboot-helper, reformime,")
                if mode=="bad-header":return vendor_listing(mark,header=b"Help mentions reboot")
                return vendor_listing(mark)
            if "_HASH_" in mark:
                name=mark.rsplit("_",1)[-1];dest=body.split("'")[-2]
                return (sha(data[name])+"  "+dest+"\n").encode()
            if mark.endswith("_WRITE"):
                if mode=="write-failed":raise FlasherError("fixture helper failed")
                if mode=="malformed":return b"bad output"
                result={"schema":"graphite-md-live-bootstrap-result-v1","capture_id":tx,
                         "source_receipt_sha256":sha(data["receipt"]),
                         "state":"bootstrap-and-bl2-readback-verified-no-reboot",
                         "firstblock_sha256":pins["migration-bootstrap"][0],
                         "fip_sha256":pins["fip"][0],"bootstrap_sha256":bootsha,
                         "verified_board_data_unchanged":mode!="bad-readback"}
                return (json.dumps(result)+"\n").encode()
            if mark.endswith("_SYNC") and mode=="sync-failed":raise FlasherError("fixture sync failed")
            return b""
        return t,tx,assets,pins,bootsha,term,events,Files,command

    def execute(self,mode):
        with tempfile.TemporaryDirectory() as d:
            t,tx,assets,pins,bootsha,term,events,Files,command=self.fixture(Path(d),mode)
            with patch("md_transport.qualification_for",return_value=(pins,bootsha,"12345678")),patch("md_transport.socket.create_connection",return_value=MagicMock()),patch("md_transport.Terminal",return_value=term),patch("md_transport.login"),patch("md_transport.Files",Files),patch("md_transport.command",side_effect=command):
                if mode in ("normal","disconnect","no-marker"):
                    result=t.step("bootstrap",tx,artifacts=assets)
                    self.assertTrue(result["verified"])
                else:
                    with self.assertRaises(FlasherError):t.step("bootstrap",tx,artifacts=assets)
            return events
    def test_exact_force_reboot_once_after_verified_sync(self):
        for mode in ("normal","disconnect","no-marker"):
            e=self.execute(mode);writes=[x for x in e if x[0]=="WRITE"]
            syncs=[x for x in e if x[0]=="SYNC"];sends=[x for x in e if x[0]=="send"]
            self.assertEqual(len(writes),1)
            self.assertEqual(syncs,[("SYNC","sync")])
            self.assertEqual(len(sends),1)
            self.assertRegex(sends[0][1],rb"^printf '\\n%s\\n' 'GRAPHITE_REBOOT_[a-f0-9]{32}:pre-exec' && exec busybox reboot -f\r\n$")
            self.assertEqual(len([x for x in e if x[0]=="wait-peer"]),1)
            self.assertEqual(len([x for x in e if x[0]=="wait-marker"]),0 if mode=="disconnect" else 1)
            self.assertLess(e.index(sends[0]),next(i for i,x in enumerate(e) if x[0]=="wait-peer"))
            self.assertEqual([x for x in e if x[0]=="APPLET"],[("APPLET","busybox")])
            self.assertLess(e.index(("APPLET","busybox")),e.index(writes[0]))
            self.assertLess(e.index(writes[0]),e.index(syncs[0]))
            self.assertLess(e.index(syncs[0]),e.index(sends[0]))
            manual=next(x for x in e if x[0]=="ui" and "断电再上电一次" in x[1])
            self.assertLess(e.index(syncs[0]),e.index(manual))
            self.assertIn("LAN1",manual[1]);self.assertIn("当前会话",manual[1]);self.assertIn("不需要拆机或串口",manual[1])
    def test_no_reboot_on_any_failure_or_unknown_helper_result(self):
        for mode in ("no-tools","no-applet","list-failed","bad-header","write-failed","malformed","bad-readback","sync-failed"):
            e=self.execute(mode)
            self.assertFalse(any(x[0]=="send" for x in e),mode)
            self.assertFalse(any(x[0]=="ui" and "断电再上电" in x[1] for x in e),mode)
            if mode=="no-applet":
                self.assertFalse(any(x[0] in ("serve-files","WRITE") for x in e))
            elif mode!="sync-failed":
                self.assertFalse(any(x[0]=="SYNC" for x in e),mode)
    def test_manual_power_cycle_keeps_same_live_recovery_wait(self):
        with tempfile.TemporaryDirectory() as d:
            t,tx,assets,*_=self.fixture(Path(d),"normal")
            t.artifacts=assets;t.dev="linux:labtest";messages=[];t.activity=messages.append
            t.rec=MagicMock()
            with self.assertRaises(FlasherError):t.step("recovery",tx)
            self.assertEqual(t.rec.inspect.call_count,0)
            t.bootstrap_synchronized=True
            t.rec.inspect.side_effect=[ConnectionError("offline"),OSError("booting"),
                {"session_id":"b"*32}]
            t.rec.request.return_value={"first_install_handoff":"durable-v2",
                                       "first_install_handoff_persist":"explicit-v1"}
            with patch("md_transport.time.sleep"):
                result=t.step("recovery",tx)
            self.assertTrue(result["verified"]);self.assertEqual(t.nonce,"b"*32)
            self.assertEqual(t.rec.inspect.call_count,3)
            self.assertTrue(all(c.kwargs=={"timeout":5} for c in t.rec.inspect.call_args_list))
            t.rec.request.assert_called_once_with("/api/v1/capabilities")
            self.assertTrue(any("断电再上电一次" in x and "LAN1" in x for x in messages))
            self.assertFalse(any("LAN2" in x for x in messages))
            t.rec.reset_mock()
            with patch.object(t,"wait_service",side_effect=__import__("md_transport").WaitTimeout("fixture")):
                with self.assertRaises(FlasherError) as e:t.step("recovery",tx)
            self.assertIn("10 分钟内未识别",str(e.exception))
            self.assertIn("不要重新开始安装",str(e.exception))
            self.assertFalse(t.rec.request.called)
    def test_vendor_noargs_listing_exact_names_and_marker(self):
        mark="GRAPHITE_APPLET"
        self.assertTrue(busybox_has_reboot(vendor_listing(),mark))
        for raw in (
            vendor_listing(names=b"readprofile, realpath, reboot-helper,"),
            vendor_listing(names=b"readprofile, realpath, autoreboot,"),
            vendor_listing(header=b"Currently defined functions: reboot"),
            vendor_listing(rc=b"1"),
            vendor_listing().replace(b"Usage: busybox [function] [arguments]...",b"Usage: reboot"),
            vendor_listing().replace(b"\treadprofile",b"readprofile"),
            vendor_listing().replace(b"reboot,",b"reboot now,"),
            vendor_listing().replace(b"Currently defined functions:",b"Currently defined functions:\r\nCurrently defined functions:"),
            b"BusyBox --list: applet not found\r\n"+mark.encode()+b":0",
            vendor_listing().replace(b"reboot,",b"autoreboot,").replace(b"/ # busybox",b"/ # reboot"),
        ):
            self.assertFalse(busybox_has_reboot(raw,mark),raw[:100])
        self.assertFalse(busybox_has_reboot(vendor_listing(),"wrong-marker"))
    def test_hold_connection_until_peer_close_or_bounded_timeout(self):
        marker="GRAPHITE_REBOOT_"+"a"*32
        for mode in ("marked-close","no-marker","echo-only","marked-timeout","send-failure"):
            term=MagicMock();events=[];clock=[0.0]
            def now():return clock[0]
            def send(raw):
                events.append(("send",raw))
                if mode=="send-failure":raise OSError("fixture partial send")
            term.send.side_effect=send
            def expect(patterns,seconds):
                events.append(("marker",seconds))
                if mode=="no-marker":raise FlasherError("fixture timeout")
                if mode=="echo-only":return 0,("echo "+marker+":pre-exec\r\n").encode()
                return 0,(marker+":pre-exec\r\n").encode()
            term.expect.side_effect=expect
            calls=[0]
            def recv(n):
                calls[0]+=1;events.append(("recv",n));clock[0]+=5
                if mode=="marked-timeout":raise socket.timeout("fixture still open")
                if mode=="marked-close" and calls[0]==1:return b"still closing"
                return b""
            term.sock.recv.side_effect=recv
            reports=[]
            with patch("md_transport.time.monotonic",side_effect=now):
                seen,closed=request_stock_reboot(term,marker,reports.append,seconds=12)
            self.assertEqual(seen,mode in ("marked-close","marked-timeout"),mode)
            self.assertEqual(closed,mode!="marked-timeout",mode)
            self.assertEqual(len([x for x in events if x[0]=="send"]),1,mode)
            self.assertEqual(len([x for x in events if x[0]=="marker"]),0 if mode=="send-failure" else 1)
            self.assertLessEqual(calls[0],3)
            self.assertTrue(reports and "等待" in reports[-1])
            self.assertNotIn("已完成重启",reports[-1])
    def test_real_terminal_socketpair_holds_open_for_delayed_peer_marker(self):
        # Local AF_UNIX/socketpair only, no host/SSH/device connections.
        mark="GRAPHITE_REBOOT_"+"b"*32
        for actual_marker in (True,False):
            a,b=socket.socketpair();seen=[];events=[];errs=[]
            def fake_peer():
                try:
                    b.settimeout(1);raw=bytearray()
                    while not raw.endswith(b"\r\n"):
                        raw.extend(b.recv(4096))
                    seen.append(bytes(raw))
                    # A command echo with marker as a substring is insufficient.
                    b.sendall(b"echo "+mark.encode()+b":pre-exec\r\n")
                    time.sleep(.04)
                    if actual_marker:b.sendall(mark.encode()+b":pre-exec\r\n")
                    time.sleep(.04)
                    events.append("peer-closed")
                    b.close()
                except Exception as e:errs.append(e);b.close()
            worker=threading.Thread(target=fake_peer);worker.start()
            try:
                accepted,closed=request_stock_reboot(Terminal(a),mark,lambda msg:events.append("reported"),seconds=1)
                worker.join(2)
                self.assertFalse(errs)
                self.assertEqual((accepted,closed),(actual_marker,True))
                self.assertEqual(events,["peer-closed","reported"])
                self.assertEqual(len(seen),1)
                self.assertIn(b"&& exec busybox reboot -f\r\n",seen[0])
            finally:
                a.close();worker.join(2)
if __name__=="__main__":unittest.main(verbosity=2)
