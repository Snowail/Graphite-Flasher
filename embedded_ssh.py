"""Embedded, source-bound SSH with explicit local host-key approval.

No host receives a login key until its current server key is trusted.
Private login material is held in memory only. Only public host pins persist.
"""
import base64,hashlib,hmac,io,json,os,secrets,socket,stat,time
from dataclasses import dataclass
from pathlib import Path
from existing_openwrt import SSH, require, private_ipv4
from route_probe import route
from flasher import FlasherError

MAX_KEY_TEXT=32768
MAX_PASSPHRASE=1024

def _paramiko():
    try:import paramiko
    except ImportError as e:raise FlasherError("内置 SSH 组件尚未安装，请重新启动助手完成依赖准备") from e
    return paramiko

def fingerprint(blob):
    return "SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")

def default_state_dir():
    if os.name=="nt" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"])/"GraphiteFlasher"
    return Path.home()/".config"/"graphite-flasher"

class HostPinStore:
    def __init__(self, folder=None, legacy=None):
        self.folder=Path(folder) if folder is not None else default_state_dir()
        self.path=self.folder/"trusted-hosts.json"
        self.legacy=tuple(legacy) if legacy is not None else (
            Path.home()/".ssh"/"known_hosts",Path.home()/".ssh"/"known_hosts2")

    def _read(self):
        if not self.path.exists():return {}
        require(self.path.is_file() and not self.path.is_symlink() and self.path.stat().st_size<1024*1024,
                "本机可信主机记录异常，请检查助手存储目录")
        try:data=json.loads(self.path.read_bytes())
        except (ValueError,OSError) as e:raise FlasherError("本机可信主机记录读取失败") from e
        require(isinstance(data,dict),"本机可信主机记录格式异常")
        return data

    def _value(self,algorithm,blob):
        return {"algorithm":algorithm,"key":base64.b64encode(blob).decode("ascii")}

    def verify(self,address,algorithm,blob):
        """Return trusted/new, or halt on any existing conflicting key."""
        existing=self._read().get(address)
        expected=self._value(algorithm,blob)
        if existing is not None:
            require(existing==expected,"设备 SSH 主机指纹已变化；本次连接已停止，请从设备端核实")
            return "trusted"
        p=_paramiko()
        found=False;matched=False
        for f in self.legacy:
            if not f.exists():continue
            require(f.is_file() and f.stat().st_size<=4*1024*1024,"既有 SSH 主机记录异常")
            try:
                keys=p.HostKeys(str(f))
                rows=keys.lookup(address) or keys.lookup("["+address+"]:22")
            except (OSError,p.SSHException,ValueError) as e:raise FlasherError("既有 SSH 主机记录读取失败") from e
            if rows:
                found=True
                k=rows.get(algorithm)
                if k is not None:
                    require(hmac.compare_digest(k.asbytes(),blob),"设备 SSH 主机指纹已变化；本次连接已停止，请从设备端核实")
                    matched=True
        if found:
            require(matched,"设备 SSH 主机密钥类型或指纹与既有可信记录不同；本次连接已停止")
            return "trusted"
        return "new"

    def remember(self,address,algorithm,blob):
        # Recheck before writing to avoid replacing an existing record.
        state=self.verify(address,algorithm,blob)
        data=self._read();value=self._value(algorithm,blob)
        if address in data:
            require(data[address]==value,"设备 SSH 主机指纹已变化")
            return
        self.folder.mkdir(mode=0o700,parents=True,exist_ok=True)
        require(self.folder.is_dir() and not self.folder.is_symlink(),"本机可信主机目录异常")
        data[address]=value
        tmp=self.folder/(".hosts-"+secrets.token_hex(8))
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        try:
            with os.fdopen(fd,"wb") as f:
                f.write((json.dumps(data,sort_keys=True,indent=2)+"\n").encode());f.flush();os.fsync(f.fileno())
            os.replace(tmp,self.path)
        finally:
            if tmp.exists():tmp.unlink()

@dataclass(frozen=True)
class HostProbe:
    address:str
    mode:str
    binding:tuple
    algorithm:str
    blob:bytes
    nonce:str
    created:float
    trusted:bool
    def public(self):
        return {"id":self.nonce,"fingerprint":fingerprint(self.blob),"algorithm":self.algorithm,
                "trusted":self.trusted,"address":self.address}

def _dial(address,source,timeout):
    return socket.create_connection((address,22),timeout=timeout,source_address=(source,0))

def _handshake(address,binding,dial=_dial):
    p=_paramiko();sock=None;t=None
    try:
        sock=dial(address,binding[1],10)
        t=p.Transport(sock);t.banner_timeout=10;t.auth_timeout=10
        t.start_client(timeout=10)
        k=t.get_remote_server_key()
        return t,k.get_name(),k.asbytes()
    except Exception as e:
        if t is not None:t.close()
        elif sock is not None:sock.close()
        raise FlasherError("无法建立 SSH 连接，请核对管理地址和设备 SSH 服务") from None

def parse_login_key(text,passphrase):
    p=_paramiko()
    require(isinstance(text,str) and 0<len(text)<=MAX_KEY_TEXT and
            isinstance(passphrase,str) and len(passphrase)<=MAX_PASSPHRASE,
            "请选择或粘贴有效的 SSH 私钥")
    text=text.strip()+"\n"
    for cls in (p.Ed25519Key,p.RSAKey,p.ECDSAKey):
        stream=io.StringIO(text)
        try:
            return cls.from_private_key(stream,password=passphrase or None)
        except (p.SSHException,ValueError,TypeError,IndexError):pass
        finally:stream.close()
    raise FlasherError("私钥格式或解锁密码不正确；请选择有效的 OpenSSH/PEM 私钥")

class SSHManager:
    def __init__(self,store=None,router=route,dial=_dial):
        self.store=store if store is not None else HostPinStore()
        self.router=router;self.dial=dial
    def bind(self,address,mode):
        return self.router(address,allow_default=mode=="uboot")
    def _key(self,address,binding):
        t,a,b=_handshake(address,binding,self.dial)
        t.close()
        return a,b
    def probe(self,address,mode,standard,isolated):
        require(mode in ("existing","uboot") and standard is True,"请核对标准 Nokia XG-040G-MD")
        require(mode=="uboot" or isolated is True,"安装迁移请使用独立直连网络")
        address=private_ipv4(address);binding=self.bind(address,mode)
        algorithm,blob=self._key(address,binding)
        trusted=self.store.verify(address,algorithm,blob)=="trusted"
        return HostProbe(address,mode,binding,algorithm,blob,secrets.token_hex(16),time.monotonic(),trusted)
    def confirm(self,probe,nonce,verified):
        require(isinstance(probe,HostProbe) and nonce==probe.nonce and verified is True and
                time.monotonic()-probe.created<180,"主机指纹核对已失效，请重新检测")
        require(self.bind(probe.address,probe.mode)==probe.binding,"连接路由已改变，请重新检测")
        a,b=self._key(probe.address,probe.binding)
        require(a==probe.algorithm and hmac.compare_digest(b,probe.blob),"设备 SSH 主机指纹已变化；本次连接已停止")
        self.store.remember(probe.address,a,b)
        return HostProbe(probe.address,probe.mode,probe.binding,a,b,probe.nonce,time.monotonic(),True)
    def authenticate(self,probe,nonce,private_text,passphrase):
        require(isinstance(probe,HostProbe) and nonce==probe.nonce and probe.trusted and
                time.monotonic()-probe.created<180,"请先核对 SSH 主机指纹")
        key=parse_login_key(private_text,passphrase)
        return EmbeddedSSH(probe,key,self)

class EmbeddedSSH(SSH):
    """Reuse the existing exact board/volume/backup/write implementation."""
    def __init__(self,probe,key,manager):
        self.probe=probe;self.address=probe.address;self.standard=True
        self.manager=manager;self._pkey=key
    def dispose(self):
        self._pkey=None
    def call(self,command,limit,timeout=45,payload=None):
        p=_paramiko();t=None;ch=None
        require(self._pkey is not None,"SSH 登录已结束，请重新连接")
        require(self.manager.bind(self.address,self.probe.mode)==self.probe.binding,
                "目标路由已改变，请重新连接")
        try:
            t,a,b=_handshake(self.address,self.probe.binding,self.manager.dial)
            require(a==self.probe.algorithm and hmac.compare_digest(b,self.probe.blob),
                    "设备 SSH 主机指纹已变化；本次连接已停止")
            # The host pin is checked before any login key is used.
            t.auth_publickey("root",self._pkey)
            require(t.is_authenticated(),"SSH 私钥登录失败，请确认设备已授权该公钥")
            ch=t.open_session(timeout=10)
            ch.settimeout(10)
            ch.exec_command(command)
            if payload is not None:ch.sendall(payload)
            ch.shutdown_write()
            deadline=time.monotonic()+timeout;out=bytearray();err_count=0
            while True:
                if time.monotonic()>deadline:raise FlasherError("SSH 操作超时，请检查设备状态")
                while ch.recv_ready():
                    data=ch.recv(min(65536,limit+1-len(out)))
                    if not data:break
                    out.extend(data)
                    require(len(out)<=limit,"SSH 分区读取长度异常")
                    if len(out)==limit and ch.recv_ready():
                        require(not ch.recv(1),"SSH 分区读取长度异常")
                while ch.recv_stderr_ready():
                    x=ch.recv_stderr(65536)
                    if not x:break
                    err_count+=len(x);require(err_count<=1024*1024,"SSH 错误输出异常")
                if ch.exit_status_ready() and not ch.recv_ready() and not ch.recv_stderr_ready():break
                time.sleep(.01)
            require(ch.recv_exit_status()==0,"SSH 操作未确认完成，请检查设备状态")
            return bytes(out)
        except FlasherError:raise
        except (p.AuthenticationException,p.SSHException,OSError,ValueError,EOFError):
            raise FlasherError("SSH 连接或登录失败，请核对授权私钥与设备状态") from None
        finally:
            if ch is not None:ch.close()
            if t is not None:t.close()
