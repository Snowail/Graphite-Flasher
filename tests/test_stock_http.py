import hashlib,http.client, tempfile, threading, unittest, urllib.parse, io,json
from pathlib import Path
from flasher import FlasherError
from stock_http import Transfer
import test_capture
from stock_capture import END
class TransferTests(unittest.TestCase):
    def test_chunked_roundtrip_and_single_use(self):
        hdr,body=test_capture.StreamTests().doc();payload=hdr+body*2+END
        with tempfile.TemporaryDirectory() as t, Transfer("127.0.0.1",b"tool",t,bind="127.0.0.1") as srv:
            u=urllib.parse.urlsplit(srv.base)
            def request(method,path,data=None,chunked=False):
                c=http.client.HTTPConnection(u.hostname,u.port,timeout=5)
                c.request(method,path,body=data,encode_chunked=chunked)
                r=c.getresponse();result=(r.status,r.read());c.close();return result
            self.assertEqual(request("GET","/bad"),(404,b""))
            self.assertEqual(request("GET",u.path+"collector"),(200,b"tool"))
            self.assertEqual(request("GET",u.path+"collector"),(404,b""))
            parts=(payload[i:i+65536] for i in range(0,len(payload),65536))
            self.assertEqual(request("PUT",u.path+"capture",parts,True),(204,b""))
            p=srv.finish(True,hashlib.sha256(payload).hexdigest())
            self.assertTrue((p/"manifest.json").exists())
            self.assertEqual(request("PUT",u.path+"capture",b"x"),(404,b""))
    def test_remote_exit_failure_has_no_completed_manifest(self):
        hdr,body=test_capture.StreamTests().doc();payload=hdr+body*2+END
        with tempfile.TemporaryDirectory() as t, Transfer("127.0.0.1",b"tool",t,bind="127.0.0.1") as srv:
            u=urllib.parse.urlsplit(srv.base)
            c=http.client.HTTPConnection(u.hostname,u.port,timeout=5)
            c.request("GET",u.path+"collector");r=c.getresponse();r.read();c.close()
            c=http.client.HTTPConnection(u.hostname,u.port,timeout=10)
            c.request("PUT",u.path+"capture",payload);r=c.getresponse();self.assertEqual(r.status,204);r.read();c.close()
            with self.assertRaises(FlasherError):srv.finish(False,hashlib.sha256(payload).hexdigest())
            self.assertFalse(list(Path(t).glob("*/manifest.json")))
