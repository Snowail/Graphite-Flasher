import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import URLError,HTTPError
from handoff import LiveHandoff
from handoff_auto import (BoundImage,nominate,verify_reply,DURABLE,VOLATILE,ProofPending)
from md_transport import StandardMDTransport,WaitTimeout
from handoff_commit import CAPABILITY,PERSIST,BOOT,record_digest
from copy import deepcopy
from flasher import FlasherError
from first_install import (LiveCapture,PendingProof,assets_for,execute,retry_pending_proof,
                           CANDIDATE_PROFILE,DURABLE_PROFILE,KINDS,MATCH,LAYOUT,STAGES)

def sha(data):
    return hashlib.sha256(data).hexdigest()
PROOF=LiveHandoff("a"*32,"b"*32,(("bosa","1"*64,"2"*64),("ri","3"*64,"4"*64)))
DEVICE={"session_id":PROOF.recovery_session,"layout_id":"c"*64,"board":MATCH["board"],
        "layout":{"provisioning_state":"empty","system_upgrade_ready":True}}
FIT=BoundImage(123456,"5"*64);FIP=BoundImage(372736,"6"*64)

class WireTests(unittest.TestCase):
    def test_exact_v2_transcript_and_immutable_body(self):
        with patch("handoff_auto.secrets.token_bytes",return_value=b"x"*32):
            n=nominate(PROOF,DEVICE,isolated_direct_link=True,protocol=DURABLE,fit=FIT,fip=FIP)
        transcript=":".join(("GRAPHITE_INSTALL_PROOF_V2","b"*32,"c"*64,"a"*32,
            "1"*64,"2"*64,"3"*64,"4"*64,"123456","5"*64,"372736","6"*64))
        token=hmac.new(b"x"*32,transcript.encode("ascii"),hashlib.sha256).hexdigest()
        self.assertEqual(n.expected,token)
        self.assertEqual(n.body,{"operation":"first-install-handoff-persist-boot","board":MATCH["board"],
            "session_id":"b"*32,"layout_id":"c"*64,
            "handoff":":".join((token,"a"*32,"1"*64,"2"*64,"3"*64,"4"*64)),
            "fit_bytes":123456,"fit_sha256":"5"*64,"fip_bytes":372736,"fip_sha256":"6"*64})
        self.assertEqual(len(n.body["handoff"]),357)
        modified=n.body;modified["fit_bytes"]=0;modified["handoff"]="tamper"
        self.assertEqual(n.body["fit_bytes"],123456)
        self.assertNotEqual(n.body["handoff"],"tamper")
        self.assertNotIn(token,repr(n))
        self.assertTrue(verify_reply(n,(token+"\n").encode("ascii")))
        self.assertFalse(verify_reply(n,(token+"\r\n").encode("ascii")))
        self.assertFalse(verify_reply(n,(token+"\nextra").encode("ascii")))
    def test_explicit_record_digest_canonical_bytes(self):
        with patch("handoff_auto.secrets.token_bytes",return_value=b"x"*32):
            n=nominate(PROOF,DEVICE,isolated_direct_link=True,protocol=DURABLE,fit=FIT,fip=FIP,explicit_persist=True)
        prefix=("GRAPHITE-MD-HANDOFF-V2\nlayout="+"c"*64+"\nsession="+"b"*32+
                "\ntoken="+n.expected+"\ntransaction="+"a"*32+"\nbosa="+"1"*64+
                "\nbosa_full="+"2"*64+"\nri="+"3"*64+"\nri_full="+"4"*64+
                "\nfit_bytes=123456\nfit="+"5"*64+"\nfip_bytes=372736\nfip="+"6"*64+"\n").encode("ascii")
        self.assertEqual(n.body["operation"],PERSIST)
        self.assertEqual(record_digest(n),hashlib.sha256(prefix).hexdigest())
        self.assertNotIn(n.expected,record_digest(n))
    def test_all_image_fields_bound_and_bad_types(self):
        with patch("handoff_auto.secrets.token_bytes",return_value=b"x"*32):
            a=nominate(PROOF,DEVICE,isolated_direct_link=True,protocol=DURABLE,fit=FIT,fip=FIP)
            for fit,fip in ((BoundImage(FIT.size+1,FIT.sha256),FIP),(BoundImage(FIT.size,"7"*64),FIP),
                            (FIT,BoundImage(FIP.size+1,FIP.sha256)),(FIT,BoundImage(FIP.size,"7"*64))):
                n=nominate(PROOF,DEVICE,isolated_direct_link=True,protocol=DURABLE,fit=fit,fip=fip)
                self.assertNotEqual(n.expected,a.expected)
            volatile=nominate(PROOF,DEVICE,isolated_direct_link=True)
            self.assertNotEqual(volatile.expected,a.expected)
        for fit,fip in ((None,FIP),(FIT,None),(BoundImage(True,"5"*64),FIP),
                        (BoundImage(0,"5"*64),FIP),(FIT,BoundImage(1048577,"6"*64)),
                        (FIT,BoundImage(FIP.size,"G"*64))):
            with self.assertRaises(FlasherError):
                nominate(PROOF,DEVICE,isolated_direct_link=True,protocol=DURABLE,fit=fit,fip=fip)
        with self.assertRaises(FlasherError):
            nominate(PROOF,DEVICE,isolated_direct_link=True,protocol=VOLATILE,fit=FIT,fip=FIP)

class DurableTransportTests(unittest.TestCase):
    def fixture(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);p=Path(tmp.name)
        fit=b"fixture-fit";fip=b"fixture-fip"
        (p/"fit.itb").write_bytes(fit);(p/"fip.bin").write_bytes(fip)
        t=object.__new__(StandardMDTransport);t.original=True;t.nonce=PROOF.recovery_session
        t.artifacts={"sysupgrade-itb":({"first_install_handoff":DURABLE,"size":len(fit),"sha256":sha(fit)},p/"fit.itb"),
                     "fip":({"size":len(fip),"sha256":sha(fip)},p/"fip.bin")}
        t.capture=SimpleNamespace(folder=p)
        t.readbacks={"bosa":{},"ri":{},"fit":{"logical_bytes":len(fit),"logical_sha256":sha(fit),
                        "actual_readback_bytes":len(fit)+7,"actual_readback_sha256":sha(fit+bytes([255])*7)},
                     "fip":{"logical_bytes":len(fip),"logical_sha256":sha(fip),
                        "actual_readback_bytes":len(fip),"actual_readback_sha256":sha(fip)}}
        t.events=[];t.activity=lambda msg:t.events.append(msg);t.gate=lambda address:"10.0.0.2";t.calls=[]
        t.caps={"first_install_handoff":DURABLE,"first_install_handoff_volatile":VOLATILE,
                "first_install_handoff_persist":CAPABILITY}
        t.accepted=False;t.commit_mode="done";t.boot_accepted=False
        def status(mode):
            before={"api":1,"board":MATCH["board"],"session_id":DEVICE["session_id"],
                "layout_id":DEVICE["layout_id"],"busy":False,"id":100,"code":0,"state":"done",
                "handoff_commit":{"state":"none","task_id":0,"origin_session":"","origin_layout":"","record_sha256":""}}
            if not t.accepted:return before
            d=t.commit_plan
            ack={"state":"queued","task_id":d.task,"origin_session":d.session,"origin_layout":d.layout,
                 "record_sha256":""}
            result={**before,"busy":True,"id":d.task,"state":"queued","handoff_commit":ack}
            if mode=="queued":return result
            if mode=="verifying":return {**result,"state":"running","handoff_commit":{**ack,"state":"verifying"}}
            if mode=="failed":return {**result,"busy":False,"state":"done","code":1,
                                       "handoff_commit":{**ack,"state":"failed"}}
            result={**result,"busy":False,"state":"done","layout_id":"d"*64,
                    "handoff_commit":{**ack,"state":"persisted","record_sha256":d.record_sha256}}
            if mode=="recovered":
                return {**result,"session_id":"e"*32,"id":9,"state":"idle",
                        "handoff_commit":{**result["handoff_commit"],"task_id":0}}
            if mode=="reboot-empty":
                return {**before,"session_id":"e"*32,"id":9,"state":"idle"}
            if mode=="bad-digest":result["handoff_commit"]["record_sha256"]="0"*64
            if mode=="wrong-task":result["handoff_commit"]["task_id"]+=1
            if mode=="wrong-origin":result["handoff_commit"]["origin_layout"]="f"*64
            return result
        t.fake_status=status
        def request(path,body=None,**kw):
            t.calls.append((path,body))
            if path.endswith("/capabilities"):return t.caps
            if path.endswith("/status"):return status(t.commit_mode)
            if body and body.get("operation")==PERSIST:
                t.accepted=True
                return status("queued")
            if body and body.get("operation")==BOOT:
                t.boot_accepted=True
                return {"api":1}
            return {"api":1}
        def inspect(*args,**kw):
            v=status(t.commit_mode)
            d={**deepcopy(DEVICE),"session_id":v["session_id"],"layout_id":v["layout_id"]}
            if t.accepted and t.commit_mode not in ("queued","verifying","failed","reboot-empty"):
                d["layout"].update(provisioning_state="blocked",system_upgrade_ready=False)
            if t.commit_mode=="drift":d["layout"]["unexpected"]="drift"
            return d
        t.rec=SimpleNamespace(request=request,inspect=inspect)
        t.wait_service=lambda *args:(t.handoff_nomination.expected+"\n").encode()
        t.proof_reply=lambda:None
        return t,p
    @staticmethod
    def posts(t):return [v for k,v in t.calls if v is not None]
    def test_verified_images_and_two_distinct_posts(self):
        t,p=self.fixture()
        with patch("md_transport.bind_verified_capture",return_value=PROOF):
            e=t.auto_boot(PROOF.transaction_id,DEVICE)
            self.assertTrue(e["board_data_readback_verified"])
            posts=self.posts(t)
            self.assertEqual([v["operation"] for v in posts],[PERSIST,BOOT])
            self.assertEqual(posts[0]["fit_bytes"],len(b"fixture-fit"))
            self.assertEqual(posts[0]["fip_sha256"],sha(b"fixture-fip"))
            self.assertEqual(posts[1]["record_sha256"],t.commit_plan.record_sha256)
            self.assertEqual(posts[1]["layout_id"],"d"*64)
            self.assertTrue(t.commit_verified)
            with self.assertRaises(FlasherError):t.auto_boot(PROOF.transaction_id,DEVICE)
            with self.assertRaises(FlasherError):t.retry_durable_proof()
            self.assertEqual(self.posts(t),posts)
            self.assertIsNone(t.handoff_nomination)
    def test_lost_ack_repeated_timeout_then_exact_proof(self):
        t,p=self.fixture();original=t.rec.request
        def lost(path,body=None,**kw):
            r=original(path,body,**kw)
            if body:raise URLError("fixture link changed during boot")
            return r
        t.rec.request=lost
        def timeout(*args):raise WaitTimeout("fixture timeout")
        t.wait_service=timeout
        with patch("md_transport.bind_verified_capture",return_value=PROOF):
            with self.assertRaises(ProofPending) as e:t.auto_boot(PROOF.transaction_id,DEVICE)
        self.assertEqual(e.exception.phase,"proof-pending")
        old=t.handoff_nomination
        with self.assertRaises(ProofPending):t.retry_durable_proof()
        self.assertIs(t.handoff_nomination,old)
        self.assertEqual([v["operation"] for v in self.posts(t)],[PERSIST,BOOT])
        seen=iter([None,OSError("cable down"),None,(old.expected+"\n").encode()])
        def get():
            v=next(seen)
            if isinstance(v,Exception):raise v
            return v
        t.wait_service=StandardMDTransport.wait_service.__get__(t)
        t.proof_reply=get;t.wait_hint=lambda phase:None
        with patch("md_transport.time.sleep"):
            self.assertTrue(t.retry_durable_proof()["board_data_readback_verified"])
        self.assertEqual(len(self.posts(t)),2)
        with self.assertRaises(FlasherError):t.retry_durable_proof()
    def test_queued_is_not_persisted_and_retry_read_only(self):
        t,p=self.fixture();t.commit_mode="verifying"
        clock=iter((0,1,601))
        with patch("md_transport.bind_verified_capture",return_value=PROOF),patch("md_transport.time.monotonic",side_effect=lambda:next(clock)),patch("md_transport.time.sleep"):
            with self.assertRaises(ProofPending) as e:t.auto_boot(PROOF.transaction_id,DEVICE)
        self.assertEqual(e.exception.phase,"commit-pending")
        self.assertFalse(t.commit_verified)
        self.assertFalse(any("可以安全复位" in x for x in t.events))
        self.assertEqual([v["operation"] for v in self.posts(t)],[PERSIST])
        t.commit_mode="done"
        with self.assertRaises(ProofPending) as e:t.retry_durable_proof()
        self.assertEqual(e.exception.phase,"committed-await-boot")
        self.assertTrue(t.commit_verified);self.assertTrue(t.commit_manual)
        self.assertEqual([v["operation"] for v in self.posts(t)],[PERSIST])
        self.assertTrue(t.retry_durable_proof()["board_data_readback_verified"])
        self.assertEqual(len(self.posts(t)),1)
    def test_explicit_lab_manual_wait_only_after_persistence(self):
        t,p=self.fixture();t.handoff_source=t.gate("10.0.0.1")
        fit=t.verified_image("fit","sysupgrade-itb");fip=t.verified_image("fip","fip")
        n=nominate(PROOF,DEVICE,isolated_direct_link=True,protocol=DURABLE,fit=fit,fip=fip,explicit_persist=True)
        with self.assertRaises(ProofPending) as e:t._start_explicit_commit(n,DEVICE,manual_boot=True)
        self.assertEqual(e.exception.phase,"committed-await-boot")
        self.assertTrue(t.commit_verified)
        self.assertEqual([v["operation"] for v in self.posts(t)],[PERSIST])
        self.assertTrue(t.retry_durable_proof()["board_data_readback_verified"])
        self.assertEqual(len(self.posts(t)),1)
    def test_restarted_recovery_readonly_exact_record(self):
        t,p=self.fixture();t.commit_mode="recovered"
        with patch("md_transport.bind_verified_capture",return_value=PROOF):
            with self.assertRaises(ProofPending) as e:t.auto_boot(PROOF.transaction_id,DEVICE)
        self.assertEqual(e.exception.phase,"committed-await-boot")
        self.assertTrue(t.commit_verified)
        self.assertEqual([v["operation"] for v in self.posts(t)],[PERSIST])
        self.assertTrue(t.retry_durable_proof()["board_data_readback_verified"])
        self.assertEqual(len(self.posts(t)),1)
    def test_queued_reboot_without_record_and_bad_evidence_never_replays(self):
        for mode in ("reboot-empty","failed","wrong-task","wrong-origin","bad-digest","drift"):
            t,p=self.fixture();t.commit_mode=mode
            with patch("md_transport.bind_verified_capture",return_value=PROOF):
                with self.assertRaises(FlasherError):t.auto_boot(PROOF.transaction_id,DEVICE)
            self.assertEqual([v["operation"] for v in self.posts(t)],[PERSIST])
            self.assertFalse(t.commit_verified)
            with self.assertRaises(FlasherError):t.auto_boot(PROOF.transaction_id,DEVICE)
    def test_mismatch_cannot_replay(self):
        t,p=self.fixture()
        t.wait_service=lambda *args:(_ for _ in ()).throw(WaitTimeout("timeout"))
        with patch("md_transport.bind_verified_capture",return_value=PROOF):
            with self.assertRaises(ProofPending):t.auto_boot(PROOF.transaction_id,DEVICE)
        t.wait_service=lambda *args:b"0"*64+b"\n"
        with self.assertRaises(FlasherError):t.retry_durable_proof()
        self.assertIsNone(t.handoff_nomination)
        with self.assertRaises(FlasherError):t.retry_durable_proof()
        self.assertEqual(len(self.posts(t)),2)
    def test_no_signed_fallback_or_mutation_or_clone(self):
        for reason in ("old-cap","old-durable-cap","missing-provisioning","mutated-fit","mutated-fip","wrong-readback","clone"):
            t,p=self.fixture();dev={**DEVICE}
            if reason=="old-cap":t.caps={"first_install_handoff":VOLATILE}
            if reason=="old-durable-cap":t.caps={"first_install_handoff":DURABLE}
            if reason=="missing-provisioning":dev["layout"]={}
            if reason=="mutated-fit":(p/"fit.itb").write_bytes(b"bad")
            if reason=="mutated-fip":(p/"fip.bin").write_bytes(b"bad")
            if reason=="wrong-readback":t.readbacks["fit"]["actual_readback_sha256"]="0"*64
            if reason=="clone":t.original=False
            with patch("md_transport.bind_verified_capture",return_value=PROOF):
                with self.assertRaises(FlasherError):t.auto_boot(PROOF.transaction_id,dev)
            self.assertFalse(self.posts(t),reason)
    def test_capability_rejected_before_rebuild(self):
        t,p=self.fixture()
        t.caps={"first_install_handoff":DURABLE}
        t.bootstrap_synchronized=True
        t.rec.inspect=lambda *args,**kwargs:DEVICE
        t.wait_service=lambda phase,seconds,fn:fn()
        with self.assertRaises(FlasherError):
            t.step("recovery",PROOF.transaction_id)
        self.assertEqual(t.calls,[("/api/v1/capabilities",None)])
    def test_route_pin_rejects_source_change_and_explicit_volatile(self):
        t,p=self.fixture();t.handoff_source="10.0.0.2";t.gate=lambda _: "10.0.0.3"
        with patch("md_transport.build_opener") as opener:
            with self.assertRaises(FlasherError):StandardMDTransport.proof_reply(t)
            opener.assert_not_called()
        t,p=self.fixture();t.artifacts["sysupgrade-itb"][0]["first_install_handoff"]=VOLATILE
        with patch("md_transport.bind_verified_capture",return_value=PROOF):
            self.assertTrue(t.auto_boot(PROOF.transaction_id,DEVICE)["board_data_readback_verified"])
        self.assertEqual([v["operation"] for v in self.posts(t)],["first-install-handoff-boot"])

def signed_fixture(root,tag=DURABLE,profile=DURABLE_PROFILE,asset_tag=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    assets=[]
    for kind in KINDS:
        p=root/(kind+".bin");p.write_bytes(kind.encode())
        a={"filename":p.name,"kind":kind,"size":p.stat().st_size,"sha256":sha(p.read_bytes()),"match":MATCH}
        if kind=="sysupgrade-itb":a["first_install_handoff"]=asset_tag or tag
        assets.append(a)
    data=json.dumps({"schema":"graphite-flasher-release-v1","release":"test","assets":assets,
       "first_install":{"layout":LAYOUT,"profile":profile,"enabled":True,"handoff":tag}}).encode()
    key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    sig=key.sign(data)
    (root/"release.json").write_bytes(data);(root/"release.sig").write_bytes(sig)
    pins={a["kind"]:(a["sha256"],a["size"]) for a in assets if a["kind"]!="sysupgrade-itb"}
    return (root,data,sig,None),pub,pins

class PendingAdapter:
    def __init__(self):self.calls=[];self.waits=0
    def step(self,stage,transaction,**kw):
        self.calls.append(stage)
        if stage=="boot":raise ProofPending("fixture boot timeout")
        return dict(transaction=transaction,verified=True,same_device=True,physical_geometry_verified=True,
                    rollback_ready=True,session_id="b"*32,logical_sha256=kw.get("sha256"),
                    logical_bytes=kw.get("size"),padding_verified=True,board=MATCH["board"],
                    board_data_readback_verified=True)
    def retry_durable_proof(self):
        self.waits+=1
        if self.waits==1:raise ProofPending("fixture still booting")
        return dict(board=MATCH["board"],board_data_readback_verified=True)

class ReleaseAndContinuationTests(unittest.TestCase):
    def fixture(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);p=Path(tmp.name)
        bundle,key,pins=signed_fixture(p)
        return p,bundle,key,pins
    def enroll(self,pins):
        return patch.multiple("first_install",DURABLE_QUALIFICATION_PINS=pins,
                             DURABLE_BOOTSTRAP_SHA="f"*64,DURABLE_RECOVERY_VERSION="12345678")
    def test_unenrolled_profile_wrong_signature_or_asset(self):
        p,b,k,pins=self.fixture()
        with self.assertRaises(FlasherError):assets_for(b,k)
        with self.enroll(pins):
            self.assertEqual(assets_for(b,k)["sysupgrade-itb"][0]["first_install_handoff"],DURABLE)
            with self.assertRaises(FlasherError):assets_for(b,b"1"*32)
            (p/"fip.bin").write_bytes(b"tampered")
            with self.assertRaises(FlasherError):assets_for(b,k)
        b,k,pins=signed_fixture(p,asset_tag=VOLATILE)
        with self.enroll(pins):
            with self.assertRaises(FlasherError):assets_for(b,k)
        b,k,pins=signed_fixture(p,profile=CANDIDATE_PROFILE)
        with self.enroll(pins):
            with self.assertRaises(FlasherError):assets_for(b,k)
    def test_journal_and_retry_only_current_live_object(self):
        p,b,k,pins=self.fixture();c=LiveCapture(p,"session","mock","a"*32,"authorized-telnet-stock-session")
        for name in ("bosa","ri"):(p/(name+".bin")).write_bytes(name.encode())
        parts={r:{"bytes":len(r),"sha256":sha(r.encode())} for r in ("bosa","ri")}
        a=PendingAdapter();reports=[]
        with self.enroll(pins),patch.object(LiveCapture,"check",return_value=parts):
            result=execute(c,"session",b,k,a,"FIRST INSTALL STANDARD MD",lambda *x:reports.append(x))
            self.assertIs(type(result),PendingProof)
            state=json.loads(result.journal.read_text())
            self.assertEqual(state["state"],"handoff-proof-pending:read-only")
            self.assertEqual(set(state),{"state","transaction","time"})
            initial=list(a.calls)
            self.assertFalse(retry_pending_proof(result,lambda *x:reports.append(x)))
            self.assertEqual(a.calls,initial)
            self.assertTrue(retry_pending_proof(result,lambda *x:reports.append(x)))
            self.assertEqual(a.calls,initial+["handoff"])
            self.assertEqual(json.loads(result.journal.read_text())["state"],"handoff:complete")
            self.assertFalse(result.active)
            with self.assertRaises(FlasherError):retry_pending_proof(result,lambda *x:None)

class ProvisioningTests(unittest.TestCase):
    def test_pending_unknown_absent_and_mutated_gate(self):
        from test_existing_openwrt import WritableSSH,FakeSSH,META,FIP,bundle_at,LEB
        from existing_openwrt import (capture,stage,execute_fip_update,provisioning_state,UPDATE_CONFIRMATION)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);b,k=bundle_at(p/"release")
            with patch("existing_openwrt.QUALIFIED_FIP_PIN",(sha(FIP),len(FIP))),patch("existing_openwrt.QUALIFIED_BL2",frozenset({sha(b"L"*131072)})):
                f=WritableSSH()
                c=capture(f,f.inspect(),p/"backups","current")
                self.assertEqual(provisioning_state(f,f.inspect()),"empty")
                r=stage(f,c,"current",b,k,allow_update=True)
                self.assertTrue(r["execution_available"])
                pending=b"GRAPHITE-MD-HANDOFF-V2\n"+b"synthetic-proof-not-to-log"
                f.data["provisioning"]=pending+bytes([255])*(2*LEB-len(pending))
                self.assertEqual(provisioning_state(f,f.inspect()),"pending")
                with self.assertRaises(FlasherError):
                    execute_fip_update(f,c,"current",b,k,r,UPDATE_CONFIRMATION,True,True)
                self.assertEqual(f.write_count,0)
                q=stage(f,c,"current",b,k,allow_update=True)
                self.assertTrue(q["provisioning_blocked"])
                self.assertFalse(q["execution_available"])
                self.assertNotIn("synthetic-proof",json.dumps(q))
                f.data["provisioning"]=bytes(2*LEB)
                self.assertEqual(provisioning_state(f,f.inspect()),"blocked")
                self.assertFalse(stage(f,c,"current",b,k,allow_update=True)["execution_available"])
                # Genuine no-provisioning layouts remain available.
                f=WritableSSH();f.meta=b"\n".join(x for x in META.splitlines() if not x.startswith(b"VOL|ubi0_127"))+b"\n"
                self.assertTrue(f.inspect().ready)
                self.assertEqual(provisioning_state(f,f.inspect()),"absent")
                c2=capture(f,f.inspect(),p/"backups","other")
                self.assertTrue(stage(f,c2,"other",b,k,allow_update=True)["execution_available"])
                # Current matched FIP may not proceed to system update while pending.
                f=FakeSSH(matching=True);f.data["provisioning"]=pending+bytes([255])*(2*LEB-len(pending))
                c=capture(f,f.inspect(),p/"backups","matched")
                r=stage(f,c,"matched",b,k,allow_update=True)
                self.assertTrue(r["bootloader_matches"] and r["provisioning_blocked"])
    def test_recovery_blocked_and_missing_durable_state(self):
        from existing_openwrt import recovery_provisioning_clear,check_recovery_fip
        for state in ("blocked","unavailable","unknown","pending"):
            d={"layout":{"provisioning_state":state},"protocol":"graphite-v1","capabilities":{"first_install_handoff":DURABLE}}
            self.assertFalse(recovery_provisioning_clear(d))
            self.assertFalse(check_recovery_fip(None,d,object(),b"pin")["ready"])
        self.assertFalse(recovery_provisioning_clear({"layout":{},"capabilities":{"first_install_handoff":DURABLE}}))
        self.assertTrue(recovery_provisioning_clear({"layout":{},"capabilities":{"first_install_handoff":VOLATILE}}))
        self.assertTrue(recovery_provisioning_clear({"layout":{"provisioning_state":"absent"},"capabilities":{"first_install_handoff":DURABLE}}))
    def test_recovery_client_even_if_server_preflight_inconsistent(self):
        from test_prepare import Fake
        from flasher import RecoveryClient
        class R(Fake):
            def __init__(self,status):super().__init__();self.status=status
            def request(self,path,payload=None,limit=None):
                raw=super().request(path,payload,limit)
                if path=="/api/v1/capabilities":
                    v=json.loads(raw);v["first_install_handoff"]=DURABLE;return json.dumps(v).encode()
                if path in ("/api/v1/device","/api/v1/layout","/api/v1/preflight"):
                    v=json.loads(raw)
                    if self.status is not None:v["layout"]["provisioning_state"]=self.status
                    return json.dumps(v).encode()
                return raw
        for status in (None,"blocked","unavailable","unknown"):
            self.assertFalse(RecoveryClient("192.168.0.1",R(status)).inspect()["system_upgrade_ready"])
        for status in ("empty","absent"):
            self.assertTrue(RecoveryClient("192.168.0.1",R(status)).inspect()["system_upgrade_ready"])
    def test_config_archive_cannot_export_proof_sidecar(self):
        import io,tarfile
        from existing_openwrt import verify_config
        for name in ("etc/ponwrt-calibration/install-proof-v2",
                     "etc/ponwrt-calibration/.install-proof-v2.tmp"):
            b=io.BytesIO()
            with tarfile.open(fileobj=b,mode="w:gz") as t:
                for path in ("etc/config/network",name):
                    raw=b"fixture";m=tarfile.TarInfo(path);m.size=len(raw)
                    t.addfile(m,io.BytesIO(raw))
            with self.assertRaises(FlasherError):verify_config(b.getvalue())

class WizardDurableFixture:
    """Actual loopback server, original-stock and signed hardware operations mocked."""
    def __init__(self,root):
        import contextlib,threading
        from wizard import create_server
        self.root=root
        self.bundle,self.key,pins=signed_fixture(root)
        for role in ("bosa","ri"):(root/(role+".bin")).write_bytes(role.encode())
        self.parts={r:{"bytes":len(r),"sha256":sha(r.encode())} for r in ("bosa","ri")}
        self.adapter=PendingAdapter()
        self.stack=contextlib.ExitStack()
        self.stack.enter_context(patch.multiple("first_install",DURABLE_QUALIFICATION_PINS=pins,
                                  DURABLE_BOOTSTRAP_SHA="f"*64,DURABLE_RECOVERY_VERSION="12345678"))
        self.stack.enter_context(patch.object(LiveCapture,"from_active_capture",
             side_effect=lambda folder,session,source:LiveCapture(root,session,"fixture","a"*32,source)))
        self.stack.enter_context(patch.object(LiveCapture,"check",return_value=self.parts))
        self.server,self.token=create_server(release_dir=root,trusted_key=self.key,lab_write=True,
             migration_adapter=self.adapter,telnet_capturer=lambda *args,**kw:root,
             existing_probe=lambda state:{**state,"stage":"existing-access","services":{"ssh":False,"telnet":True}})
        self.worker=threading.Thread(target=self.server.serve_forever,daemon=True);self.worker.start()
        self.origin=f"http://127.0.0.1:{self.server.server_port}"
    def close(self):
        self.server.shutdown();self.server.server_close();self.worker.join();self.stack.close()
    def req(self,path,data=None,token=True):
        import urllib.request
        headers={"X-Graphite-Session":self.token} if token else {}
        if data is not None:headers.update({"Origin":self.origin,"Content-Type":"application/json"})
        req=urllib.request.Request(self.origin+path,data=None if data is None else json.dumps(data).encode(),headers=headers)
        with urllib.request.urlopen(req,timeout=4) as r:return json.loads(r.read())
    def state(self):
        import time
        for _ in range(100):
            s=self.req("/api/state")
            if not s["busy"]:return s
            time.sleep(.05)
        raise AssertionError("fixture operation timed out")

class WizardDurableTests(unittest.TestCase):
    def test_loopback_retry_is_only_current_server_owned_read(self):
        import urllib.error
        with tempfile.TemporaryDirectory() as d:
            f=WizardDurableFixture(Path(d));self.addCleanup(f.close)
            with self.assertRaises(urllib.error.HTTPError):f.req("/api/first-install-proof-retry",{})
            f.req("/api/stock-start",{"address":"192.168.1.1","scheme":"http","profile":"nokia-md-mobile-standard","isolated":True})
            f.req("/api/stock-select-existing",{"service":"telnet","authorized":True})
            f.req("/api/stock-telnet-capture",{"username":"fixture","password":"synthetic-secret","dest":"fixture","plain_local_consent":True})
            self.assertTrue(f.state()["first_install"]["enabled"])
            f.req("/api/first-install",{"confirmation":"FIRST INSTALL STANDARD MD"})
            s=f.state();self.assertTrue(s["first_install"]["proof_retry"]);self.assertFalse(s["first_install"]["enabled"])
            self.assertNotIn("synthetic-secret",str(s))
            initial=list(f.adapter.calls)
            with self.assertRaises(urllib.error.HTTPError):f.req("/api/first-install-proof-retry",{"token":"fake"})
            with self.assertRaises(urllib.error.HTTPError):f.req("/api/first-install-proof-retry",{},token=False)
            with self.assertRaises(urllib.error.HTTPError):f.req("/api/first-install",{"confirmation":"FIRST INSTALL STANDARD MD"})
            f.req("/api/first-install-proof-retry",{})
            self.assertTrue(f.state()["first_install"]["proof_retry"])
            self.assertEqual(f.adapter.calls,initial)
            f.req("/api/first-install-proof-retry",{})
            s=f.state()
            self.assertFalse(s["first_install"]["proof_retry"])
            self.assertEqual(s["first_install"]["blocker"],"首次安装和交接已完成")
            self.assertEqual(f.adapter.calls,initial+["handoff"])
            with self.assertRaises(urllib.error.HTTPError):f.req("/api/first-install-proof-retry",{})
