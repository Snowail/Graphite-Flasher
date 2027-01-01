import io,json,logging,socket,tempfile,threading,time,unittest
from pathlib import Path
import paramiko
from embedded_ssh import SSHManager,HostPinStore,parse_login_key,fingerprint
from flasher import FlasherError
logging.getLogger("paramiko").setLevel(logging.CRITICAL)

class LocalServer:
    def __init__(self):
        self.host_key=paramiko.RSAKey.generate(2048)
        self.login_key=paramiko.RSAKey.generate(2048)
        self.auths=[];self.commands=[];self.stop=False;self.work=[]
        self.sock=socket.socket();self.sock.bind(("127.0.0.1",0));self.sock.listen();self.sock.settimeout(.1)
        self.port=self.sock.getsockname()[1]
        self.thread=threading.Thread(target=self.loop,daemon=True);self.thread.start()
    def loop(self):
        while not self.stop:
            try:c,_=self.sock.accept()
            except socket.timeout:continue
            except OSError:break
            t=threading.Thread(target=self.handle,args=(c,self.host_key),daemon=True);self.work.append(t);t.start()
    def handle(self,c,host_key):
        parent=self
        class Auth(paramiko.ServerInterface):
            def check_auth_publickey(self,user,key):
                parent.auths.append((user,key.get_name()))
                return paramiko.AUTH_SUCCESSFUL if user=="root" and key.asbytes()==parent.login_key.asbytes() else paramiko.AUTH_FAILED
            def get_allowed_auths(self,user):return "publickey"
            def check_channel_request(self,kind,chanid):
                return paramiko.OPEN_SUCCEEDED if kind=="session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
            def check_channel_exec_request(self,channel,command):
                parent.commands.append(command)
                event=threading.Event()
                def respond():
                    # Simulate a bounded binary command response and payload read.
                    try:
                        if command==b"upload":
                            raw=bytearray()
                            while True:
                                d=channel.recv(65536)
                                if not d:break
                                raw.extend(d)
                            channel.sendall(bytes(raw))
                        else:channel.sendall(b"OK")
                        channel.send_exit_status(0);channel.shutdown_write()
                    except OSError:pass
                    finally:event.set()
                threading.Thread(target=respond,daemon=True).start()
                return True
        t=paramiko.Transport(c)
        try:
            t.add_server_key(host_key);t.start_server(server=Auth())
            ch=t.accept(2)
            if ch is not None:
                deadline=time.monotonic()+3
                while t.is_active() and time.monotonic()<deadline:time.sleep(.01)
        except (EOFError,OSError,paramiko.SSHException):pass
        finally:t.close()
    def dial(self,address,source,timeout):
        return socket.create_connection(("127.0.0.1",self.port),timeout=timeout)
    def close(self):
        self.stop=True;self.sock.close();self.thread.join(1)
        for t in self.work:t.join(4)
    def text(self,password=None):
        out=io.StringIO();self.login_key.write_private_key(out,password=password);return out.getvalue()

class EmbeddedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.server=LocalServer();self.addCleanup(self.server.close)
        self.store=HostPinStore(self.root/"pins",legacy=[])
        self.manager=SSHManager(self.store,router=lambda address,allow_default=False:("fixture","127.0.0.1"),dial=self.server.dial)
    def probe(self):return self.manager.probe("192.168.1.1","uboot",True,False)
    def test_first_connection_approved_then_real_ssh_and_changed_host(self):
        p=self.probe();self.assertFalse(p.trusted)
        self.assertEqual(p.public()["fingerprint"],fingerprint(self.server.host_key.asbytes()))
        self.assertEqual(self.server.auths,[])
        with self.assertRaises(FlasherError):self.manager.authenticate(p,p.nonce,self.server.text(),"")
        with self.assertRaises(FlasherError):self.manager.confirm(p,p.nonce,False)
        q=self.manager.confirm(p,p.nonce,True)
        self.assertTrue(q.trusted);self.assertEqual(self.server.auths,[])
        self.assertIn("192.168.1.1",json.loads(self.store.path.read_text()))
        self.assertNotIn("PRIVATE KEY",self.store.path.read_text())
        t=self.manager.authenticate(q,q.nonce,self.server.text(),"")
        self.assertEqual(t.call("fixture",2),b"OK")
        self.assertEqual(t.call("upload",4,payload=b"DATA"),b"DATA")
        self.assertGreater(len(self.server.auths),0)
        n=len(self.server.auths);self.server.host_key=paramiko.RSAKey.generate(2048)
        with self.assertRaises(FlasherError):self.probe()
        with self.assertRaises(FlasherError):t.call("fixture",2)
        self.assertEqual(len(self.server.auths),n)
        t.dispose()
        with self.assertRaises(FlasherError):t.call("fixture",2)
    def test_existing_known_host_record_trusted_and_key_input(self):
        f=self.root/"known_hosts"
        f.write_text("192.168.1.1 "+self.server.host_key.get_name()+" "+self.server.host_key.get_base64()+"\n")
        m=SSHManager(HostPinStore(self.root/"pins2",legacy=[f]),router=self.manager.router,dial=self.server.dial)
        p=m.probe("192.168.1.1","uboot",True,False)
        self.assertTrue(p.trusted)
        encrypted=self.server.text("fixture-passphrase")
        with self.assertRaises(FlasherError):parse_login_key(encrypted,"wrong")
        k=parse_login_key(encrypted,"fixture-passphrase")
        self.assertEqual(k.asbytes(),self.server.login_key.asbytes())
        t=m.authenticate(p,p.nonce,encrypted,"fixture-passphrase")
        self.assertEqual(t.call("fixture",2),b"OK")
        t.dispose()
        self.assertFalse((self.root/"pins2"/"trusted-hosts.json").exists())
