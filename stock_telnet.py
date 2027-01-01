"""Explicitly authorized direct-stock Telnet backup, requiring an existing UID0 login.

No automatic account discovery, privilege acquisition, retry, service enable or remote
flash writes. Telnet sends the terminal password unencrypted on the isolated
cable; use a trusted SSH connection instead where available.
"""
import base64
import binascii
import re
import secrets
import socket
import time
from pathlib import Path
from flasher import FlasherError, digest_file
from stock_capture import stream_capture
from stock_web import STANDARD_MD
from stock_http import Transfer

MAX_LINE=128*1024
USERONLY=re.compile(rb"(?m)^([A-Za-z0-9_.:/~@\[\]-]{0,128})\$ ?$")
ROOTONLY=re.compile(rb"(?m)^([A-Za-z0-9_.:/~@\[\]-]{0,128})# ?$")
class Terminal:
    def __init__(self, sock):
        self.sock=sock;self.buf=bytearray();self.iac=b"";self.subneg=False
    def send(self,b):
        # Only verified printable credential lines and generated ASCII shell
        # commands go over the terminal. Never log sent or received bytes.
        if b"\xff" in b: raise FlasherError("终端字符格式不支持")
        self.sock.sendall(b)
    def receive(self,until):
        left=until-time.monotonic()
        if left<=0: raise FlasherError("原厂终端等待超时")
        self.sock.settimeout(min(left,90))
        try: chunk=self.sock.recv(65536)
        except socket.timeout:
            if time.monotonic()<until:return
            raise FlasherError("原厂终端等待超时") from None
        except OSError: raise FlasherError("原厂终端连接中断") from None
        if not chunk: raise FlasherError("原厂终端关闭连接")
        chunk=self.iac+chunk;self.iac=b""; pos=0
        # Refuse requested terminal options; all transfers are ASCII.
        while pos<len(chunk):
            if self.subneg:
                e=chunk.find(b"\xff\xf0",pos)
                if e<0:
                    if chunk.endswith(b"\xff"):self.iac=b"\xff"
                    return
                self.subneg=False;pos=e+2;continue
            e=chunk.find(b"\xff",pos)
            if e<0:self.buf.extend(chunk[pos:]);break
            self.buf.extend(chunk[pos:e])
            if e+1>=len(chunk):self.iac=chunk[e:];break
            k=chunk[e+1]
            if k==255:self.buf.append(255);pos=e+2
            elif k==250:self.subneg=True;pos=e+2
            elif k in (251,252,253,254):
                if e+2>=len(chunk):self.iac=chunk[e:];break
                if k in (251,253):
                    self.sock.sendall(bytes([255,254 if k==251 else 252,chunk[e+2]]))
                pos=e+3
            else:pos=e+2
        if len(self.buf)>2*MAX_LINE: raise FlasherError("原厂终端输出格式异常")
    def expect(self,patterns,seconds=12):
        deadline=time.monotonic()+seconds
        while True:
            for index,pat in enumerate(patterns):
                if (m:=pat.search(self.buf)):
                    result=bytes(self.buf[:m.end()]);del self.buf[:m.end()]
                    return index,result
            if len(self.buf)>MAX_LINE:raise FlasherError("原厂终端提示符未识别")
            self.receive(deadline)
    def line(self,deadline):
        while True:
            if (at:=self.buf.find(b"\n"))>=0:
                l=bytes(self.buf[:at]).rstrip(b"\r");del self.buf[:at+1];return l
            if len(self.buf)>MAX_LINE:raise FlasherError("原厂终端传输行过长")
            self.receive(deadline)

def text_credential(value,username=False):
    if not isinstance(value,str) or not value or len(value)>256:
        raise FlasherError("请输入已授权的终端账号和密码")
    try: b=value.encode("ascii")
    except UnicodeError: raise FlasherError("此原厂终端需使用 ASCII 凭据")
    if (username and not re.fullmatch(rb"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}",b)) or any(c<32 or c>126 for c in b):
        raise FlasherError("终端账号或密码格式不支持")
    return b

LOGIN=re.compile(rb"(?im)(?:^|\n)[^\r\n]{0,70}login:\s*$")
PASSWORD=re.compile(rb"(?im)(?:^|\n)[^\r\n]{0,70}password:\s*$")
FAIL=re.compile(rb"(?im)(?:incorrect|authentication failed|login failed|permission denied)")

def login(term,username,password,maintenance=None):
    # A single attempt only. Existing administrative session required.
    term.expect([LOGIN])
    term.send(username+b"\r\n")
    idx,_=term.expect([PASSWORD,FAIL,LOGIN])
    if idx!=0:raise FlasherError("原厂终端登录失败")
    term.send(password+b"\r\n")
    idx,_=term.expect([ROOTONLY,USERONLY,FAIL,LOGIN,PASSWORD],seconds=15)
    if idx==0:return
    if idx!=1 or maintenance is None:raise FlasherError("需要已授权的 UID 0 原厂终端")
    # An optional normal su login using only the separately specified,
    # owner-authorized maintenance credentials. No discovery or retry.
    account,secret=maintenance
    term.send(b"su "+account+b"\r\n")
    idx,_=term.expect([PASSWORD,ROOTONLY,USERONLY,FAIL,LOGIN],seconds=12)
    if idx==1:return
    if idx!=0:raise FlasherError("授权维护账号登录失败")
    term.send(secret+b"\r\n")
    idx,_=term.expect([ROOTONLY,FAIL,USERONLY,LOGIN,PASSWORD],seconds=15)
    if idx!=0:raise FlasherError("授权维护账号登录失败")

def command(term,body,marker,seconds=20):
    # Marker is emitted on its own line only after command termination. Echoed
    # command text is never considered evidence.
    term.send((body+"; rc=$?; printf '\\n%s:%s\\n' '"+marker+"' \"$rc\"\r\n").encode("ascii"))
    pattern=re.compile(rb"(?m)^"+marker.encode()+rb":([0-9]{1,3})\r?$")
    _,out=term.expect([pattern],seconds)
    m=pattern.search(out)
    if not m or m.group(1)!=b"0":raise FlasherError("原厂终端命令未成功完成")
    return out

class DecodeStream:
    """Convert bounded, validated remotely generated base64 lines to a file stream."""
    def __init__(self,term,end):
        self.term=term;self.end=end.encode()+b":";self.buf=bytearray()
        self.done=False;self.ok=False;self.deadline=time.monotonic()+900
    def read(self,n):
        while len(self.buf)<n and not self.done:
            l=self.term.line(min(self.deadline,time.monotonic()+40))
            if not l:continue
            if l.startswith(self.end):
                self.ok=l==self.end+b"0";self.done=True;break
            try: self.buf.extend(base64.b64decode(l,validate=True))
            except binascii.Error:raise FlasherError("原厂读取数据格式异常") from None
        out=bytes(self.buf[:n]);del self.buf[:n];return out

def capture_direct(session,username,password,dest,collector,progress=None,*,maintenance=None,connect=socket.create_connection,http_factory=Transfer):
    if (not isinstance(session,dict) or session.get("profile")!=STANDARD_MD
            or session.get("stage")!="access-check" or session.get("service")!="telnet"
            or session.get("reachable") is not True or not (session.get("admin_confirmed_by_owner") is True or session.get("existing_terminal_authorized_by_owner") is True)):
        raise FlasherError("请先完成标准 MD 原厂管理与 Telnet 连通检查")
    user=text_credential(username,True); secret=text_credential(password)
    if maintenance is not None:
        if not isinstance(maintenance,(tuple,list)) or len(maintenance)!=2:
            raise FlasherError("请输入已授权的第二维护账号")
        maintenance=(text_credential(maintenance[0],True),text_credential(maintenance[1]))
    p=Path(collector)
    if p.is_symlink() or not p.is_file() or not 1000<=p.stat().st_size<=4*1024*1024:
        raise FlasherError("缺少 ARM64 原厂只读采集器")
    binary=p.read_bytes();expected=digest_file(p)
    if binary[:6]!=b"\x7fELF\x02\x01" or binary[18:20]!=b"\xb7\x00":
        raise FlasherError("原厂采集器架构不匹配")
    marker="GRAPHITE_"+secrets.token_hex(12)
    remote="/tmp/graphite-stock-inspect-"+secrets.token_hex(12)
    with connect((session["address"],23),timeout=6) as sock:
        term=Terminal(sock)
        login(term,user,secret,maintenance)
        # Probe only selected stock shell, no elevation. Verify every required
        # applet before sending the tool. stty state lasts only this terminal.
        # We do NOT start FTP/SSH or install files persistently.
        stage=marker+"_UID"
        out=command(term,"[ \"$(id -u)\" = 0 ] && command -v sha256sum >/dev/null && command -v stty >/dev/null",stage)
        created=False;proof_created=False
        try:
            command(term,"stty -echo",marker+"_QUIET")
            # Incremental shell writes: bounded each command/line. Each chunk
            # independently encoded and confirmed by a fresh marker; avoids
            # unbounded echo, terminal canonical-mode limits, and heredoc races.
            command(term,"umask 077 && [ ! -e '"+remote+"' ] && : > '"+remote+"'",marker+"_CREATE")
            created=True
            # Stock Nokia images may lack BusyBox base64. Prefer native curl
            # over a narrowly bound direct-LAN ephemeral transfer server.
            use_http=True
            try:command(term,"command -v curl >/dev/null",marker+"_HTTP")
            except FlasherError:use_http=False
            if use_http:
                try:command(term,"command -v tee >/dev/null && command -v mkfifo >/dev/null",marker+"_PROOF")
                except FlasherError:raise FlasherError("原厂缺少同源流校验工具 tee/mkfifo")
                fifo=remote+".fifo";hashfile=remote+".sha"
                command(term,"umask 077 && [ ! -e '"+fifo+"' ] && [ ! -e '"+hashfile+"' ] && mkfifo '"+fifo+"'",marker+"_FIFO")
                proof_created=True
                with http_factory(session["address"],binary,dest,progress) as transfer:
                    command(term,"curl -fsS --connect-timeout 8 -o '"+remote+"' '"+transfer.base+"collector'",marker+"_DOWNLOAD",seconds=60)
                    out=command(term,"printf '\\n'; sha256sum '"+remote+"'",marker+"_HASH")
                    if not re.search(rb"(?m)^"+expected.encode()+rb" [ *]"+remote.encode()+rb"\r?$",out):
                        raise FlasherError("设备上的采集器 SHA-256 校验失败")
                    command(term,"chmod 700 '"+remote+"'",marker+"_MODE")
                    ok=False;remote_digest=None
                    try:
                        # Hash the exact bytes of the collector stream, not a
                        # later independently read mutable snapshot.
                        out=command(term,"sha256sum < '"+fifo+"' > '"+hashfile+"' & hp=$!; '"+remote+
                            "' --stream | tee '"+fifo+"' | curl -fsS --connect-timeout 8 --max-time 900 -T - '"+transfer.base+
                            "capture'; cr=$?; wait \"$hp\"; hr=$?; printf '\\n'; cat '"+hashfile+
                            "'; [ \"$cr\" = 0 ] && [ \"$hr\" = 0 ]",marker+"_TRANSFER",seconds=915)
                        matches=re.findall(rb"(?m)^([a-f0-9]{64}) [ *]-\r?$",out)
                        if len(matches)!=1:raise FlasherError("缺少原厂同源流 SHA-256")
                        remote_digest=matches[0].decode("ascii");ok=True
                    finally:
                        result=transfer.finish(ok,remote_digest)
                    return result
            command(term,"command -v base64 >/dev/null",marker+"_B64")
            for i in range(0,len(binary),1536):
                chunk=base64.b64encode(binary[i:i+1536]).decode("ascii")
                command(term,"printf '%s' '"+chunk+"' | base64 -d >> '"+remote+"'",marker+"_CHUNK"+str(i))
            out=command(term,"printf '\\n'; sha256sum '"+remote+"'",marker+"_HASH")
            if not re.search(rb"(?m)^"+expected.encode()+rb" [ *]"+remote.encode()+rb"\r?$",out):
                raise FlasherError("设备上的采集器 SHA-256 校验失败")
            command(term,"chmod 700 '"+remote+"'",marker+"_MODE")
            term.send(("printf '\\n%s\\n' '"+marker+"_BEGIN'; '"+remote+
                       "' --stream | base64; rc=$?; printf '\\n%s:%s\\n' '"+marker+"_END' \"$rc\"\r\n").encode("ascii"))
            term.expect([re.compile(rb"(?m)^"+(marker+"_BEGIN").encode()+rb"\r?$\n")])
            pipe=DecodeStream(term,marker+"_END")
            return stream_capture(pipe,dest,lambda:pipe.ok,progress,source="authorized-telnet-stock-session")
        finally:
            # If a stream was interrupted, disconnect stops the foreground
            # process; any unique /tmp file is nonpersistent. Best-effort
            # cleanup only on this newly created temporary tool.
            try:term.send(("\x03\r\n"+("rm -f '"+remote+"'; " if created else "") + ("rm -f '"+remote+".fifo' '"+remote+".sha'; " if proof_created else "")+"stty echo; exit\r\n").encode("ascii"))
            except (OSError,FlasherError):pass
