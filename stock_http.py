"""One-cable temporary HTTP transfer for an already authenticated stock shell.

The server binds the route-selected local interface only; a random per-run URL
and exact peer IPv4 constrain both endpoints. The only served object is the
bundled read-only collector; both independent reads are consumed as one stream.
"""
import io,ipaddress,socket,secrets,threading,hashlib,re
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from flasher import FlasherError,PRIVATE
from stock_capture import stream_capture,STREAM_MAX

LIMIT=2*STREAM_MAX+8192

class Body:
    def __init__(self,rfile,chunked,length=None):
        self.rfile=rfile;self.chunked=chunked;self.left=0 if chunked else length
        self.hash=hashlib.sha256();self.remaining=LIMIT;self.done=False;self.need_crlf=False
    def read(self,n):
        out=bytearray()
        while len(out)<n and not self.done:
            if self.left==0:
                if not self.chunked:self.done=True;break
                if self.need_crlf:
                    if self.rfile.read(2)!=b"\r\n":raise FlasherError("HTTP chunk terminator invalid")
                    self.need_crlf=False
                line=self.rfile.readline(25)
                if not line.endswith(b"\r\n") or not line[:-2] or any(c not in b"0123456789abcdefABCDEF" for c in line[:-2]):
                    raise FlasherError("HTTP upload chunk header invalid")
                self.left=int(line[:-2],16)
                if self.left==0:
                    # curl's stream emits an empty trailer section.
                    if self.rfile.read(2)!=b"\r\n":raise FlasherError("Unexpected HTTP upload trailer")
                    self.done=True;break
                if self.left>self.remaining:raise FlasherError("HTTP upload too large")
                self.need_crlf=True
            take=min(n-len(out),self.left)
            part=self.rfile.read(take)
            if len(part)!=take:raise FlasherError("HTTP upload interrupted")
            out.extend(part);self.left-=take;self.remaining-=take
        self.hash.update(out);return bytes(out)

def source_address(target):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as route:
        route.connect((target,23))
        return route.getsockname()[0]

class Transfer:
    def __init__(self,peer,binary,dest,progress=None,*,bind=None):
        self.peer=str(ipaddress.IPv4Address(peer));self.host=bind or source_address(self.peer)
        if not any(ipaddress.IPv4Address(self.host) in n for n in PRIVATE) and not self.host.startswith("127."):raise FlasherError("请选择直连光猫的本地维护网卡")
        self.token=secrets.token_hex(24);self.binary=binary;self.dest=dest;self.progress=progress
        self.get=False;self.put=False;self.result=None;self.error=None
        self.lock=threading.Lock();self.terminal=threading.Event();self.done=threading.Event()
        self.command_ok=False;self.remote_digest=None;self.verified_digest=None
        owner=self
        class Handler(BaseHTTPRequestHandler):
            protocol_version="HTTP/1.1"
            def setup(self):
                super().setup();self.connection.settimeout(45)
            def log_message(self,*args):pass
            def response(self,status,n=0):
                self.send_response(status);self.send_header("Content-Length",str(n))
                self.send_header("Connection","close");self.send_header("Cache-Control","no-store")
                self.end_headers();self.close_connection=True
            def peer_path(self,kind):
                return self.client_address[0]==owner.peer and self.path=="/"+owner.token+"/"+kind
            def do_GET(self):
                with owner.lock:
                    if not self.peer_path("collector") or owner.get:
                        self.response(404);return
                    owner.get=True
                try:self.response(200,len(owner.binary));self.wfile.write(owner.binary)
                except OSError:pass
            def do_PUT(self):
                with owner.lock:
                    if not self.peer_path("capture") or not owner.get or owner.put:
                        self.response(404);return
                    owner.put=True
                replied=False
                try:
                    te=self.headers.get("Transfer-Encoding","").lower()
                    rawlen=self.headers.get("Content-Length")
                    if te=="chunked" and rawlen is None:body=Body(self.rfile,True)
                    elif not te and rawlen and rawlen.isdecimal() and 0<int(rawlen)<=LIMIT:body=Body(self.rfile,False,int(rawlen))
                    else:raise FlasherError("Unsupported HTTP stock upload framing")
                    def finish_source():
                        nonlocal replied
                        # Remote curl waits for the HTTP response before the
                        # authorized terminal can report the command exit code.
                        # The archive manifest stays partial until both sides
                        # have proved completion.
                        self.response(204);self.wfile.flush();replied=True
                        if (owner.terminal.wait(45) and owner.command_ok and owner.remote_digest==body.hash.hexdigest()):
                            owner.verified_digest=owner.remote_digest;return True
                        return False
                    def proof():
                        return {"algorithm":"sha256","stream_sha256":owner.verified_digest,"verified":True}
                    result=stream_capture(body,owner.dest,finish_source,owner.progress,
                        source="authorized-telnet-stock-session",allow_live_snapshot=True,transport_proof=proof)
                    owner.result=result
                except (FlasherError,OSError,ValueError) as e:
                    # Never including remote response body, path or credentials.
                    owner.error=str(e) if isinstance(e,FlasherError) else "HTTP stock capture interrupted"
                    if not replied:
                        try:self.response(400)
                        except OSError:pass
                finally:owner.done.set()
        self.server=ThreadingHTTPServer((self.host,0),Handler);self.server.daemon_threads=True
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.base="http://%s:%d/%s/"%(self.host,self.server.server_port,self.token)
    def __enter__(self):self.thread.start();return self
    def finish(self,success,remote_sha256=None):
        self.remote_digest=remote_sha256 if isinstance(remote_sha256,str) and re.fullmatch("[0-9a-f]{64}",remote_sha256) else None
        self.command_ok=success and self.remote_digest is not None;self.terminal.set()
        if not self.done.wait(60):raise FlasherError("原厂HTTP采集未结束")
        if not success or not self.result:raise FlasherError(self.error or "原厂HTTP采集失败")
        return self.result
    def __exit__(self,*exc):
        self.terminal.set()
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=2)
