import io,json,re,socket,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from http.client import IncompleteRead
from md_transport import Recovery
from migration_diagnostic import MigrationFailure
from flasher import FlasherError

class Fake(Recovery):
    def __init__(self,mode="normal"):
        super().__init__()
        self.mode=mode;self.data=b"A"*(700000);self.size=len(self.data)
        self.id=100;self.session="a"*32;self.layout="b"*64
        self.ready=False;self.code=0;self.posts=[];self.ranges=[];self.status_reads=0
        self.attempted=False;self.upload="c"*64
    def request(self,path,body=None,**kw):
        if path=="/api/v1/status":
            self.status_reads+=1
            return {"api":1,"board":"nokia,xg-040g-md-ubi","session_id":self.session,
                    "layout_id":self.layout,"id":self.id,"code":self.code,
                    "state":"done","busy":self.ready,"upload_id":9,"upload_size":111,"upload_sha256":self.upload}
        if path=="/api/task":
            if body:
                self.posts.append(body);self.id+=1;self.ready=True
                return {"id":self.id}
            return {"id":self.id,"state":"done","code":self.code,
                    "download_id":self.id if self.ready else 0,"download_size":self.size,"busy":self.ready,
                    "output":"DO NOT LEAK raw remote credentials or data"}
        assert path.startswith("/api/download/")
        parts=path.split("/");ident,off,count=map(int,parts[-3:])
        assert ident==self.id and self.ready and count<=512*1024
        assert kw["raw"] and kw["expected_length"]==count and kw["timeout"]==30
        assert self.status_reads>=2
        self.ranges.append((ident,off,count))
        first=not self.attempted;self.attempted=True
        if first or self.mode=="exhausted":
            if self.mode in ("retry","exhausted"):raise HTTPError(path,409,"secret-url",None,None)
            if self.mode=="timeout":raise socket.timeout("secret")
            if self.mode=="short":return self.data[off:off+count-1]
            if self.mode=="expired":
                self.ready=False;raise IncompleteRead(b"private board data",count)
            if self.mode=="changed":
                self.id+=1;raise socket.timeout("secret")
            if self.mode=="session":
                self.session="d"*32;raise socket.timeout("secret")
            if self.mode=="layout":
                self.layout="d"*64;raise socket.timeout("secret")
            if self.mode=="upload":
                self.upload="d"*64;raise socket.timeout("secret")
            if self.mode=="header":raise MigrationFailure("fit","range-read","response-header",expected_bytes=count)
        if off+count==len(self.data):
            self.ready=False # final lease released
            if self.mode=="final-expired":raise IncompleteRead(b"secret",count)
        return self.data[off:off+count]

class RangeTests(unittest.TestCase):
    def test_smaller_ranges_exact_final_release(self):
        f=Fake();progress=[]
        self.assertEqual(f.backup("fit",session="a"*32,expected_size=len(f.data),progress=lambda a,b:progress.append((a,b))),f.data)
        self.assertEqual(f.ranges,[(101,0,524288),(101,524288,len(f.data)-524288)])
        self.assertFalse(f.ready)
        self.assertEqual(progress[-1],(len(f.data),len(f.data)))
        self.assertEqual(f.posts,[{"upload_id":0,"operation":"backup","kind":"ubi","target":"fit","size":0,"offset":0}])
    def test_only_identical_range_is_retried(self):
        for mode in ("retry","timeout","short"):
            f=Fake(mode);self.assertEqual(f.backup("fit",session="a"*32,expected_size=len(f.data)),f.data)
            self.assertEqual(f.ranges[:2],[(101,0,524288)]*2)
            self.assertEqual(len(f.posts),1)
    def test_no_retry_after_expired_or_context_change(self):
        for mode,category in (("expired","download-expired"),("changed","task-changed"),("session","session-changed"),
                              ("layout","session-changed"),("upload","task-changed"),("header","response-header")):
            f=Fake(mode)
            with self.assertRaises(MigrationFailure) as e:f.backup("fit",session="a"*32,expected_size=len(f.data))
            self.assertEqual(e.exception.detail["category"],category,mode)
            self.assertEqual(len(f.posts),1,mode);self.assertEqual(len(f.ranges),1,mode)
            self.assertNotIn("secret",str(e.exception));self.assertNotIn("private board data",str(e.exception))
            if mode=="expired":
                self.assertEqual(e.exception.detail["actual_bytes"],len(b"private board data"))
                self.assertEqual(e.exception.detail["prior_category"],"short-read")
    def test_lost_backup_post_ack_recovers_once_exact_id(self):
        for mode in ("accept-timeout","status-timeout","wrong-next","expired-after-post","changed-session"):
            f=Fake();orig=f.request;poll_error=False
            def request(path,body=None,**kw):
                nonlocal poll_error
                result=orig(path,body,**kw)
                if path=="/api/task" and body:
                    self.assertEqual(kw["timeout"],5)
                    if mode=="wrong-next":f.id+=1
                    elif mode=="expired-after-post":f.ready=False
                    elif mode=="changed-session":f.session="e"*32
                    if mode!="status-timeout":raise socket.timeout("private")
                if path=="/api/task" and not body and mode=="status-timeout" and not poll_error:
                    self.assertEqual(kw["timeout"],5)
                    poll_error=True;raise socket.timeout("private")
                return result
            f.request=request
            if mode in ("accept-timeout","status-timeout"):
                self.assertEqual(f.backup("fit",session="a"*32,expected_size=f.size),f.data)
            else:
                with self.assertRaises(MigrationFailure) as e:
                    f.backup("fit",session="a"*32,expected_size=f.size)
                self.assertEqual(e.exception.detail["category"],dict(
                    **{"wrong-next":"task-changed","expired-after-post":"download-expired",
                       "changed-session":"session-changed"})[mode])
                self.assertFalse(f.ranges)
                self.assertEqual(e.exception.detail["task_id"],101)
            self.assertEqual(len(f.posts),1)
    def test_lost_post_without_any_task_bounded_no_resubmit(self):
        f=Fake();orig=f.request
        def request(path,body=None,**kw):
            if path=="/api/task" and body:
                f.posts.append(body);raise socket.timeout("private")
            return orig(path,body,**kw)
        f.request=request
        # Simulate 60 seconds elapsing in the polling loop, without sleeping.
        with patch("md_transport.time.monotonic",side_effect=[0,0,61]),patch("md_transport.time.sleep"):
            with self.assertRaises(MigrationFailure) as e:f.backup("fit",session="a"*32,expected_size=f.size)
        self.assertEqual(e.exception.detail["category"],"timeout")
        self.assertEqual(e.exception.detail["task_id"],101)
        self.assertEqual(len(f.posts),1);self.assertFalse(f.ranges)
    def test_exact_size_and_bounded_retry(self):
        f=Fake()
        with self.assertRaises(MigrationFailure) as e:f.backup("fit",session="a"*32,expected_size=99)
        self.assertEqual(e.exception.detail["category"],"size-mismatch");self.assertFalse(f.ranges)
        f=Fake("exhausted")
        with self.assertRaises(MigrationFailure) as e:f.backup("fit",session="a"*32,expected_size=len(f.data))
        self.assertEqual(e.exception.detail["category"],"retry-exhausted")
        self.assertEqual(f.ranges,[(101,0,524288)]*3);self.assertEqual(len(f.posts),1)
    def test_final_partial_response_released_lease_cannot_retry(self):
        f=Fake("final-expired")
        with self.assertRaises(MigrationFailure) as e:f.backup("fit",session="a"*32,expected_size=len(f.data))
        self.assertEqual(e.exception.detail["category"],"download-expired")
        self.assertEqual(e.exception.detail["offset"],524288)
        self.assertEqual(e.exception.detail["actual_bytes"],6)
        self.assertEqual(len(f.posts),1);self.assertEqual(len(f.ranges),2)
    def test_nonzero_server_task_returns_code_without_output(self):
        f=Fake();orig=f.request
        def request(path,body=None,**kw):
            result=orig(path,body,**kw)
            if path=="/api/task" and body is None:result["code"]=-5
            return result
        f.request=request
        with self.assertRaises(MigrationFailure) as e:f.backup("fit",session="a"*32,expected_size=len(f.data))
        self.assertEqual(e.exception.detail["category"],"server-task-error")
        self.assertEqual(e.exception.detail["server_code"],-5)
        self.assertEqual(e.exception.detail["task_id"],101)
        self.assertNotIn("raw remote",str(e.exception))
        self.assertEqual(len(f.posts),1);self.assertFalse(f.ranges)
if __name__=="__main__":unittest.main(verbosity=2)
