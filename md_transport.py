"""Explicit Linux isolated-link standard MD migration candidate.

This is not a general-purpose writer. Only the exact physically qualified
standard-MD geometry/recovery version and signed helper/BL2/FIP/FIT are used.
All requests are one-shot. No production key is bundled.
"""
import hashlib,ipaddress,json,os,re,secrets,socket,subprocess,time,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.request import build_opener,ProxyHandler,Request,HTTPRedirectHandler,HTTPHandler
from http.client import HTTPConnection,IncompleteRead,HTTPException
class BoundHTTP(HTTPHandler):
    def __init__(self,source):super().__init__();self.source=source
    def http_open(self,req):return self.do_open(lambda host,**kw:HTTPConnection(host,source_address=(self.source,0),**kw),req)
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
from flasher import FlasherError,digest_file
from first_install import MATCH,require,FIP_PIN,qualification_for,ProductionAssets
from migration_diagnostic import MigrationFailure,error_category
from stock_telnet import Terminal,login,command,text_credential
from handoff import bind_verified_capture,write_receipt
from handoff_auto import nominate,verify_reply,BoundImage,ProofPending,VOLATILE,DURABLE
from handoff_commit import (CAPABILITY,before_submit,queue_ack,classify,verified_layout,
                            boot_payload)
from urllib.error import HTTPError,URLError
FIRST="6c96f1a332246a9327955215337473c9714eec001270e638b283dfd6acdae0bf"
FIP,FIP_BYTES=FIP_PIN
BOOTSTRAP="ea20275cdc6ce86dcf166fc494a322a152e36984c932e316782de2528ae75276"
VERSION="ee6bc518"
def sha(b):return hashlib.sha256(b).hexdigest()
from route_probe import route,probe
class Files:
    def __init__(self,source,peer,files):
        self.sent=set(); self.token=secrets.token_hex(16); lock=threading.Lock();o=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*a):pass
            def do_GET(self):
                name=self.path.removeprefix("/"+o.token+"/")
                with lock:
                    if self.client_address[0]!=peer or self.path!="/"+o.token+"/"+name or name not in files or name in o.sent:return self.send_error(404)
                    b=files[name];self.send_response(200);self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b);self.wfile.flush();o.sent.add(name)
        self.http=ThreadingHTTPServer((source,0),Handler)
        self.worker=threading.Thread(target=self.http.serve_forever,daemon=True);self.worker.start()
        self.base=f"http://{source}:{self.http.server_port}/{self.token}/"
    def close(self):self.http.shutdown();self.http.server_close();self.worker.join(5)

class Recovery:
    def __init__(self,gate=None,version=VERSION):self.gate=gate or (lambda address:None);self.version=version
    def request(self,path,body=None,raw=False,timeout=300,expected_length=None):
        source=self.gate("192.168.0.1")
        opener=build_opener(ProxyHandler({}),NoRedirect(),BoundHTTP(source))
        payload=body if isinstance(body,bytes) else json.dumps(body,separators=(",",":")).encode() if body is not None else None
        req=Request("http://192.168.0.1"+path,data=payload,headers={"Content-Type":"application/octet-stream" if isinstance(body,bytes) else "application/json","Connection":"close","Cache-Control":"no-cache"})
        with opener.open(req,timeout=timeout) as resp:
            require(resp.status==200 and resp.geturl()=="http://192.168.0.1"+path,"恢复请求失败")
            if raw and expected_length is not None:
                if (type(expected_length) is not int or not 0<expected_length<=4*1024*1024 or
                    resp.headers.get("Content-Length")!=str(expected_length) or
                    resp.headers.get("Content-Type")!="application/octet-stream"):
                    raise MigrationFailure("precheck","range-read","response-header",expected_bytes=expected_length)
            limit=expected_length if raw and expected_length is not None else (4*1024*1024 if raw else 128*1024)
            b=resp.read(limit+1)
            require(len(b)<=limit,"恢复响应超过限制")
        return b if raw else json.loads(b)
    def inspect(self,nonce=None,timeout=300):
        d=self.request("/api/v1/device",timeout=timeout);l=d["layout"];n=l["nand"];b=l["bl2"];u=l["ubi"];legacy=self.request("/api/device",timeout=timeout)
        actual=dict(board=d["board"],soc=l["soc"],variant="standard",nand_bytes=n["bytes"],page=n["page"],erase=n["erase"],oob=n["oob"],bl2_offset=b["offset"],bl2_size=b["size"],ubi_offset=u["offset"],ubi_size=u["size"])
        require(actual==MATCH and d["api"]==1 and legacy.get("rebuild") is True and self.version in str(legacy.get("version")) and n.get("bad_blocks")=="ff-filled","恢复设备版型/几何/版本不匹配")
        require(re.fullmatch("[a-f0-9]{32}",d["session_id"]) and (nonce is None or nonce==d["session_id"]),"恢复会话变化")
        return d
    def task(self,body):
        op="backup-request" if body.get("operation")=="backup" else "write-task"
        r=self.request("/api/task",{"upload_id":0,**body})
        i=r.get("id") if isinstance(r,dict) else None
        if type(i) is not int or not 0<i<=0xffffffff:
            raise MigrationFailure("precheck",op,"protocol")
        until=time.monotonic()+1200
        while time.monotonic()<until:
            t=self.request("/api/task")
            if not isinstance(t,dict) or t.get("id")!=i:
                raise MigrationFailure("precheck",op,"task-changed",task_id=i)
            if t.get("state")=="done":
                code=t.get("code")
                if type(code) is not int:
                    raise MigrationFailure("precheck",op,"protocol",task_id=i)
                if code:
                    raise MigrationFailure("precheck",op,"server-task-error",task_id=i,server_code=code)
                return t
            time.sleep(.7)
        raise MigrationFailure("precheck",op,"timeout",task_id=i)
    def _readback_context(self,target,expected_session,*,prior=None,task=None,offset=None,count=None):
        """Read-only v1 status binds the original session/layout and task.
        Legacy backup ID is exposed only by /api/task, checked separately.
        """
        try:
            v=self.request("/api/v1/status",timeout=6)
        except Exception as exc:
            category,fields=error_category(exc)
            raise MigrationFailure(target if target!="bl2" else "boot","range-status",category,
                    target=target,task_id=task,offset=offset,expected_bytes=count,prior_category=prior,**fields) from None
        if (not isinstance(v,dict) or type(v.get("api")) is not int or v.get("api")!=1 or v.get("board")!=MATCH["board"] or
            not isinstance(v.get("session_id"),str) or not re.fullmatch(r"[a-f0-9]{32}",v["session_id"]) or
            not isinstance(v.get("layout_id"),str) or not re.fullmatch(r"[a-f0-9]{64}",v["layout_id"]) or
            type(v.get("id")) is not int or not 0<=v["id"]<=0xffffffff or
            type(v.get("busy")) is not bool or type(v.get("code")) is not int or
            type(v.get("upload_id")) is not int or not 0<=v["upload_id"]<=0xffffffff or
            type(v.get("upload_size")) is not int or not 0<=v["upload_size"]<=128*1024**2 or
            not isinstance(v.get("upload_sha256"),str) or
            (v["upload_size"]>0 and not re.fullmatch(r"[a-f0-9]{64}",v["upload_sha256"])) or
            (v["upload_size"]==0 and v["upload_sha256"]!="")):
            raise MigrationFailure(target if target!="bl2" else "boot","range-status","protocol",target=target,
                                   task_id=task,offset=offset,expected_bytes=count,prior_category=prior)
        if expected_session is not None and v["session_id"]!=expected_session:
            raise MigrationFailure(target if target!="bl2" else "boot","range-status","session-changed",target=target,
                                   task_id=task,offset=offset,expected_bytes=count,prior_category=prior)
        return v

    def _backup_task(self,name,context,kind,size,expected_size):
        """Submit one read-only task. A lost POST acknowledgement can be
        resolved only by observing the exact next ID in both status APIs,
        bound to the pre-submit session/layout/upload and expected length.
        Never send the POST again, even if no task appears."""
        st=name if name!="bl2" else "boot"
        i=context["id"]+1
        prior=None;prior_fields={}
        def fail(category,**fields):
            detail={**prior_fields,**fields}
            return MigrationFailure(st,"backup-request",category,target=name,
                task_id=i,prior_category=prior,**detail)
        try:
            a=self.request("/api/task",dict(upload_id=0,operation="backup",kind=kind,target=name,
                                          size=size,offset=0),timeout=5)
        except Exception as exc:
            prior,prior_fields=error_category(exc)
            if prior not in ("timeout","transport","short-read") and not (
                prior=="http-status" and prior_fields.get("http_status") in (408,500,502,503,504)):
                raise fail(prior) from None
            # Ambiguous read-only POST. Poll; no second submission.
        else:
            if not isinstance(a,dict) or type(a.get("id")) is not int or a["id"]!=i:
                raise fail("task-changed")
        until=time.monotonic()+60
        seen=False;attempt=0;errors=0
        while time.monotonic()<until:
            attempt+=1
            try:
                v=self._readback_context(name,context["session_id"],prior=prior,task=i)
                t=self.request("/api/task",timeout=5)
            except Exception as exc:
                if isinstance(exc,MigrationFailure):
                    cat=exc.detail["category"]
                    fields={k:v for k,v in exc.detail.items() if k in ("http_status","actual_bytes")}
                else:cat,fields=error_category(exc)
                if cat not in ("timeout","transport","short-read"):
                    raise fail(cat,attempt=attempt,**fields) from None
                errors+=1
                if errors>=3:raise fail(cat,attempt=attempt,**fields) from None
                if prior is None:prior=cat;prior_fields=fields
                time.sleep(.15)
                continue
            errors=0
            if v["layout_id"]!=context["layout_id"]:raise fail("session-changed",attempt=attempt)
            if any(v.get(k)!=context.get(k) for k in ("upload_id","upload_size","upload_sha256")):
                raise fail("task-changed",attempt=attempt)
            if (not isinstance(t,dict) or type(t.get("id")) is not int or
                type(t.get("download_id")) is not int or type(t.get("download_size")) is not int or
                type(t.get("code")) is not int or type(t.get("busy")) is not bool or
                not isinstance(t.get("state"),str)):
                raise fail("protocol",attempt=attempt)
            a,b=v["id"],t["id"]
            if a not in (i-1,i) or b not in (i-1,i) or (seen and a!=i) or (a==i and b!=i):
                raise fail("task-changed",attempt=attempt)
            if a==i and b==i:
                seen=True
                code=v["code"] or t["code"]
                if code:raise fail("server-task-error",server_code=code,attempt=attempt)
                if v.get("state")=="done" and t["state"]=="done":
                    if t["download_id"]!=i:
                        raise fail("download-expired",attempt=attempt)
                    if t["download_size"]!=expected_size:
                        raise fail("size-mismatch",expected_bytes=expected_size,
                                   actual_bytes=t["download_size"],attempt=attempt)
                    if not t["busy"] or not v["busy"]:raise fail("protocol",attempt=attempt)
                    return t
                if (v.get("state") not in ("queued","running","done") or
                    t["state"] not in ("queued","running","done")):
                    raise fail("task-changed",attempt=attempt)
            else:
                # A queued request may advance between the two GETs.
                # Old task must still match the pre-submit idle context;
                # never treat an old ID/result as the requested download.
                if v.get("code")!=0 or v.get("busy") is True:
                    raise fail("task-changed",attempt=attempt)
                if b==i-1 and (t["code"]!=0 or t["busy"]):
                    raise fail("task-changed",attempt=attempt)
            time.sleep(.2)
        raise fail("timeout",attempt=attempt)

    def _range_ready(self,name,context,i,n,off,count,prior=None,prior_fields=None):
        # 30s server lease per completed range. Wait only briefly for the
        # previous response to close; never issue a new backup POST.
        def fail(category,**kw):
            fields=dict(prior_fields or {});fields.update(kw)
            return MigrationFailure(name if name!="bl2" else "boot","range-status",category,
                target=name,task_id=i,offset=off,expected_bytes=count,prior_category=prior,**fields)
        for wait in range(4):
            try:
                v=self._readback_context(name,context["session_id"],prior=prior,task=i,offset=off,count=count)
            except MigrationFailure as exc:
                if exc.detail["category"] in ("timeout","transport") and wait<3:
                    time.sleep(.25);continue
                raise exc.with_context(name if name!="bl2" else "boot",**(prior_fields or {})) from None
            if v["layout_id"]!=context["layout_id"]:
                raise fail("session-changed")
            if v["id"]!=i or any(v.get(k)!=context.get(k) for k in ("upload_id","upload_size","upload_sha256")):
                raise fail("task-changed")
            if v["code"]!=0:raise fail("server-read-error",server_code=v["code"])
            try:t=self.request("/api/task",timeout=6)
            except Exception as exc:
                category,fields=error_category(exc)
                if category in ("timeout","transport") and wait<3:
                    time.sleep(.25);continue
                raise fail(category,**fields) from None
            if (not isinstance(t,dict) or type(t.get("id")) is not int or
                type(t.get("download_id")) is not int or type(t.get("download_size")) is not int or
                type(t.get("code")) is not int or type(t.get("busy")) is not bool or not isinstance(t.get("state"),str)):
                raise fail("protocol")
            if t["id"]!=i or t["download_size"]!=n:raise fail("task-changed")
            if t["code"]!=0:raise fail("server-read-error",server_code=t["code"])
            if t["download_id"]!=i:
                # Incomplete/expired/final GET releases the legacy server's
                # lease. Never reconstruct a task or resume with a new POST.
                raise fail("download-expired")
            if not t["busy"] or not v["busy"]:raise fail("protocol")
            if t["state"]=="done" and v.get("state")=="done":return
            if t["state"] not in ("done","downloading") or v.get("state") not in ("done","downloading"):
                raise fail("task-changed")
            time.sleep(.25)
        raise fail("download-busy")

    def backup(self,name,kind="ubi",size=0,*,session=None,expected_size=None,progress=None):
        require((kind=="mtd" and name=="bl2" and size==131072) or
                (kind=="ubi" and name in ("fip","bosa","ri","fit") and size==0),"不支持的迁移回读目标")
        require(isinstance(session,str) and re.fullmatch(r"[a-f0-9]{32}",session) and
                type(expected_size) is int and 0<expected_size<=64*1024**2,
                "迁移回读必须绑定原始恢复会话及确切预期卷长度")
        # Recovery.inspect() already proves the board; bind exact live v1
        # context before this single read-only legacy task POST.
        context=self._readback_context(name,session)
        st=name if name!="bl2" else "boot"
        # A successful final range may still be closing its TCP response.
        # Only wait read-only for exactly the preceding task to become idle.
        original=context
        for _ in range(3):
            if not context["busy"] or context.get("state")!="downloading":break
            time.sleep(.25)
            context=self._readback_context(name,original["session_id"])
            if any(context.get(k)!=original.get(k) for k in ("layout_id","id","upload_id","upload_size","upload_sha256")):
                raise MigrationFailure(st,"backup-request","task-changed",target=name)
        if context["busy"] or context["code"]!=0 or context["id"]>=0xffffffff:
            raise MigrationFailure(st,"backup-request","download-busy",target=name)
        try:t=self._backup_task(name,context,kind,size,expected_size)
        except MigrationFailure as exc:
            raise exc.with_context(st,"backup-request",target=name) from None
        except Exception as exc:
            cat,fields=error_category(exc)
            raise MigrationFailure(st,"backup-request",cat,target=name,**fields) from None
        if (not isinstance(t,dict) or type(t.get("id")) is not int or type(t.get("download_size")) is not int or
            type(t.get("download_id")) is not int or t["id"]!=context["id"]+1 or
            t["download_id"]!=t["id"] or t.get("state")!="done" or t.get("code")!=0):
            raise MigrationFailure(st,"backup-request","task-changed",target=name)
        n=t["download_size"];i=t["download_id"]
        if not 0<n<=64*1024*1024 or (expected_size is not None and n!=expected_size):
            raise MigrationFailure(st,"backup-request","size-mismatch",target=name,task_id=i,
                                   expected_bytes=expected_size,actual_bytes=n)
        out=bytearray()
        # Smaller windows reduce legacy server cache/connection pressure.
        # Only the exact same range may be retried, after fresh status.
        for off in range(0,n,512*1024):
            count=min(n-off,512*1024);prior=None;prior_fields={}
            for attempt in range(1,4):
                self._range_ready(name,context,i,n,off,count,prior,prior_fields)
                try:
                    p=self.request(f"/api/download/{i}/{off}/{count}",raw=True,timeout=30,expected_length=count)
                    if not isinstance(p,bytes) or len(p)!=count:
                        raise MigrationFailure(st,"range-read","short-read",target=name,
                                               actual_bytes=len(p) if isinstance(p,bytes) else None)
                except Exception as exc:
                    if isinstance(exc,MigrationFailure):
                        category=exc.detail["category"]
                        extra={k:v for k,v in exc.detail.items() if k in ("http_status","actual_bytes")}
                    else:
                        category,extra=error_category(exc)
                    transient=category in ("timeout","transport","short-read") or (
                        category=="http-status" and extra.get("http_status") in (408,409,429,500,502,503,504))
                    if not transient or attempt==3:
                        raise MigrationFailure(st,"range-read","retry-exhausted" if transient else category,
                            target=name,task_id=i,offset=off,expected_bytes=count,attempt=attempt,
                            prior_category=category if transient else prior,**extra) from None
                    prior=category;prior_fields={**extra,"attempt":attempt}
                    continue
                out.extend(p)
                if progress is not None:progress(len(out),n)
                break
        # Final successful range releases download_id by design. Do not
        # demand a still-active ID or issue another POST/GET after completion.
        return bytes(out)
    def upload(self,data):
        r=self.request("/api/upload",data);u=r["upload_id"];s=self.request("/api/v1/status")
        require(type(u)==int and u>0 and s["upload_id"]==u and s["upload_size"]==len(data) and s["upload_sha256"]==sha(data),"设备端上传 SHA 校验失败")
        return u

def require_handoff_capability(protocol,cap):
    require(isinstance(cap,dict),"恢复程序交接能力异常")
    if protocol==DURABLE:
        require(cap.get("first_install_handoff")==DURABLE and
                cap.get("first_install_handoff_persist")==CAPABILITY,
                "恢复程序不支持独立持久提交确认；不会退回旧组合操作")
    elif protocol==VOLATILE:
        require(cap.get("first_install_handoff")==VOLATILE or
                (cap.get("first_install_handoff")==DURABLE and cap.get("first_install_handoff_volatile")==VOLATILE),
                "恢复程序不支持签名一次性交接协议")
    else:raise FlasherError("签名 FIT 未声明交接协议")

def busybox_has_reboot(raw, marker):
    """Old vendor BusyBox v1.16 lists applets only with no arguments.

    Accept an exact comma-delimited applet after the literal listing header.
    command() already validates the marker's successful exit status; verify
    the output boundary again. Never execute reboot (even --help) to probe.
    """
    if not isinstance(raw,bytes) or len(raw)>128*1024:
        return False
    lines=raw.splitlines()
    if not lines or lines[-1]!=marker.encode("ascii")+b":0":
        return False
    header=b"Currently defined functions:"
    if lines.count(header)!=1:
        return False
    start=lines.index(header)
    intro=lines[:start]
    banners=[i for i,line in enumerate(intro)
             if re.fullmatch(rb"BusyBox v[0-9]+(?:\.[0-9]+){1,3}[^\r\n]* multi-call binary\.",line)]
    if len(banners)!=1 or not any(
            line.strip()==b"Usage: busybox [function] [arguments]..."
            for line in intro[banners[0]+1:]):
        return False
    rows=[line for line in lines[start+1:-1] if line.strip()]
    if not rows or any(not line.startswith((b" ",b"\t")) for line in rows):
        return False
    # A complete wrapped comma-separated listing, not a substring in usage,
    # an echoed shell command, a similarly named applet, or a failure message.
    if any(not line.rstrip().endswith(b",") for line in rows[:-1]):
        return False
    names=[name.strip() for name in b" ".join(rows).split(b",")]
    if not names or any(not re.fullmatch(rb"[A-Za-z0-9_.+\-\[\]]+",name) for name in names):
        return False
    return b"reboot" in names

def request_stock_reboot(term, marker, activity, seconds=45):
    """One force reboot request after verified helper and confirmed sync.

    Holding the authorized Telnet connection until the shell executes (or a
    bounded timeout) avoids dropping a buffered command on client hangup.
    A pre-exec marker or peer disconnect alone is NOT proof of a kernel
    restart: only subsequent exact recovery inspection establishes it.
    No command or write is ever repeated.
    """
    require(isinstance(marker,str) and re.fullmatch(r"GRAPHITE_REBOOT_[a-f0-9]{32}",marker)
            and 0<seconds<=60,"原厂重启确认标记异常")
    deadline=time.monotonic()+seconds
    mark=marker+":pre-exec"
    pattern=re.compile(rb"(?m)^"+re.escape(mark.encode("ascii"))+rb"\r?$")
    marked=False;disconnected=False
    # exec replaces the stock shell rather than invoking a vendor wrapper.
    # A fresh standalone marker is emitted immediately before executing it.
    body=("printf '\\n%s\\n' '"+mark+"' && exec busybox reboot -f\r\n").encode("ascii")
    try:
        term.send(body)
    except OSError:
        # A partial send/disconnect cannot authorize a second request.
        pass
    else:
        left=min(10,deadline-time.monotonic())
        if left>0:
            try:
                _,out=term.expect([pattern],seconds=left)
                marked=bool(pattern.search(out))
            except (FlasherError,OSError):
                pass
    # Preserve the original socket. Only consume/discard remaining bytes,
    # waiting for the peer to close it. No further shell commands are sent.
    # The marker regex uses Terminal's IAC/echo-safe treatment; post-marker
    # raw drainage is deliberately not used as evidence or logged.
    while True:
        left=deadline-time.monotonic()
        if left<=0:break
        try:
            term.sock.settimeout(min(2,left))
            if not term.sock.recv(65536):
                disconnected=True;break
        except socket.timeout:
            continue
        except OSError:
            disconnected=True;break
    if marked and disconnected:
        activity("已收到原厂重启执行前确认，终端连接关闭；等待同一设备恢复服务。")
    elif marked:
        activity("已收到原厂重启执行前确认，尚未确认设备已重启；仅等待恢复服务。")
    else:
        activity("原厂重启指令结果未确认；仅等待当前设备恢复服务，不重复刷写或重启。")
    return marked,disconnected

class WaitTimeout(FlasherError):
    pass

class StandardMDTransport:
    def __init__(self,session,username,password,*,maintenance=None,physical_confirm=False,rescue_confirm=False,secure_area_zero=False,original_confirm=False,pinned_hosts=None,identity=None,activity=None):
        require(os.name=="posix" and __import__("platform").system()=="Linux" and session.get("profile")=="nokia-md-mobile-standard" and session.get("service")=="telnet" and session.get("reachable") is True and (session.get("admin_confirmed_by_owner") is True or session.get("existing_terminal_authorized_by_owner") is True),"选择已授权标准 MD 原厂 Telnet")
        require(physical_confirm and rescue_confirm and secure_area_zero,"确认标准版实物、隔离网线、独立救援及串口已核实 SECURE_AREA=0")
        self.peer=session["address"];self.dev,self.source=route(self.peer)
        self.gate("192.168.0.1");self.gate("10.0.0.1")
        self.user=text_credential(username,True);self.password=text_credential(password)
        self.maintenance=tuple(text_credential(x,i==0) for i,x in enumerate(maintenance)) if maintenance else None
        self.original=original_confirm is True;self.hosts=pinned_hosts;self.identity=identity;self.activity=activity or (lambda s:None)
        require(self.original or (self.hosts and self.identity),"实验模式请填写独立核验的主机公钥路径及授权 SSH 私钥路径")
        self.rec=Recovery(self.gate);self.readbacks={};self.capture=None;self.artifacts=None
    def gate(self,address):
        dev,source=route(address);require(dev==self.dev,"物理连接接口已改变");return source
    def wait_hint(self,phase):
        # Read local carrier only. Cable may be replugged without switching
        # the isolated interface. No extra flash or reset command is sent.
        carrier=None
        try:
            dev=self.dev.removeprefix("linux:")
            if re.fullmatch(r"[A-Za-z0-9_.:-]+",dev):carrier=(Path("/sys/class/net")/dev/"carrier").read_text().strip()=="1"
        except OSError:pass
        if phase=="recovery" and getattr(self,"bootstrap_synchronized",False):
            # This guidance is authorized ONLY after exact helper readback
            # and successful sync. On unknown or failed writes no such flag.
            # Keep the actual live migration waiting on the same interface.
            msg=(
                "引导写入完整回读与同步均已通过。保持原 LAN1 网线；若 60 秒后恢复服务仍未出现，可断电再上电一次。"
                "助手会在当前会话内自动识别并继续，不需要拆机或串口。请勿重新点击安装。"
                if carrier is not False else
                "引导写入完整回读与同步均已通过。请重新接好同一台光猫的 LAN1 网线；必要时断电再上电一次。"
                "助手仍在当前会话等待恢复服务，不需要拆机或串口。")
        elif phase=="recovery":
            msg="等待恢复服务；保持同一条光猫网线，不切换端口。当前写入状态未确认，请保持供电。"
        elif carrier is False:
            msg="专用网卡未连接，请重新插入同一台光猫的网线。"
        else:msg="正在等待新系统服务；请保持同一条光猫网线并等待启动。"
        if getattr(self,"last_hint",None)!=msg:self.last_hint=msg;self.activity(msg)
    def wait_service(self,phase,seconds,probe):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            try:
                value=probe()
                if value is not None:return value
            except (OSError,FlasherError,ValueError,KeyError,subprocess.SubprocessError):pass
            self.wait_hint(phase);time.sleep(2)
        raise WaitTimeout("等待"+("恢复页面" if phase=="recovery" else "新系统服务")+"超时；保留设备并人工检查，不重复刷写")
    def proof_reply(self):
        source=self.gate("10.0.0.1")
        pinned=getattr(self,"handoff_source",None)
        require(pinned is None or source==pinned,"交接专用网卡源地址已改变")
        url="http://10.0.0.1/cgi-bin/graphite-install-proof"
        opener=build_opener(ProxyHandler({}),NoRedirect(),BoundHTTP(source))
        try:
            with opener.open(Request(url,headers={"Cache-Control":"no-cache","Connection":"close"}),timeout=5) as resp:
                require(resp.status==200 and resp.geturl()==url,"新系统交接响应异常")
                return resp.read(66)
        except HTTPError as e:
            if e.code==404:return None
            raise
        except (OSError,URLError):return None
    def verified_image(self,role,kind):
        """Reopen exact signed image and verify earlier actual full readback."""
        a,p=self.artifacts[kind];rb=self.readbacks.get(role)
        maximum=1048576 if role=="fip" else 128*1024**2
        require(type(a.get("size")) is int and 0<a["size"]<=maximum and
                isinstance(a.get("sha256"),str) and re.fullmatch(r"[0-9a-f]{64}",a["sha256"]),
                "签名交接镜像记录无效")
        p=Path(p)
        require(p.is_file() and not p.is_symlink() and p.stat().st_size==a["size"],"交接镜像已改变")
        raw=p.read_bytes()
        require(len(raw)==a["size"] and sha(raw)==a["sha256"],"交接镜像已改变")
        require(isinstance(rb,dict) and type(rb.get("logical_bytes")) is int and rb.get("logical_bytes")==len(raw) and
                rb.get("logical_sha256")==a["sha256"] and type(rb.get("actual_readback_bytes")) is int and
                len(raw)<=rb["actual_readback_bytes"]<=maximum,"交接镜像独立回读缺失")
        tail=rb["actual_readback_bytes"]-len(raw)
        require(role!="fip" or tail==0,"引导分区回读长度不匹配")
        h=hashlib.sha256(raw)
        pad=bytes([255])*65536
        while tail:
            n=min(tail,len(pad));h.update(pad[:n]);tail-=n
        require(h.hexdigest()==rb.get("actual_readback_sha256"),"交接镜像回读摘要不匹配")
        return BoundImage(len(raw),a["sha256"])
    def _await_handoff(self,seconds):
        nomination=getattr(self,"handoff_nomination",None)
        require(nomination is not None and getattr(self,"handoff_started",False),"没有当前交接等待")
        try:
            raw=self.wait_service("system",seconds,self.proof_reply)
        except WaitTimeout:
            if nomination.protocol==DURABLE:
                self.handoff_pending=True
                pending_phase="committed-await-boot" if getattr(self,"commit_manual",False) and getattr(self,"commit_verified",False) else "proof-pending"
                raise ProofPending("尚未收到持久交接证明。仅可继续等待，不重复刷写。",pending_phase) from None
            self.handoff_nomination=None;self.handoff_pending=False
            raise
        if not verify_reply(nomination,raw):
            self.handoff_nomination=None;self.handoff_pending=False
            raise FlasherError("新系统交接证明缺失或不匹配")
        self.handoff_nomination=None;self.handoff_pending=False;self.auto_verified=True
        return dict(board=MATCH["board"],board_data_readback_verified=True)
    def retry_durable_proof(self):
        nomination=getattr(self,"handoff_nomination",None)
        require(self.original is True and getattr(self,"handoff_pending",False) and
                nomination is not None and nomination.protocol==DURABLE and not getattr(self,"auto_verified",False),
                "没有当前会话的持久交接等待")
        if getattr(self,"commit_plan",None) is not None and not getattr(self,"commit_verified",False):
            self.activity("只读确认持久记录写入及完整回读。保持供电，不重复提交。")
            # This is a read-only retry, even if the original task now finishes.
            # Never start a second POST automatically inside a retry.
            return self._await_commit(600,allow_auto_boot=False)
        self.activity("正在等待新系统交接证明；本次只读取状态，不重复刷写。")
        return self._await_handoff(600)

    def _start_explicit_commit(self,nomination,device,*,manual_boot=False):
        require(not getattr(self,"handoff_started",False),"交接已发起，不重复提交")
        before=self.rec.request("/api/v1/status",timeout=10)
        plan=before_submit(nomination,device,before)
        self.commit_plan=plan;self.commit_verified=False;self.commit_manual=manual_boot
        self.commit_queue_confirmed=False;self.commit_boot_started=False
        self.handoff_nomination=nomination;self.handoff_started=True;self.handoff_pending=False
        self.activity("全部刷写已回读，正在提交持久记录并核对完整回读。保持供电，尚不可复位。")
        try:
            reply=self.rec.request("/api/v1/task",nomination.body,timeout=15)
        except HTTPError as e:
            if e.code in (400,404,409):
                self.handoff_nomination=None
                raise FlasherError("恢复程序拒绝持久提交；不重复提交") from e
            # A server error may have happened after the task was queued.
        except (OSError,URLError,FlasherError,ValueError):
            # Unknown request result; any next step is read-only.
            pass
        else:
            try:self.commit_queue_confirmed=queue_ack(plan,reply)
            except FlasherError:pass
        return self._await_commit(600,allow_auto_boot=not manual_boot)

    def _await_commit(self,seconds,*,allow_auto_boot):
        plan=getattr(self,"commit_plan",None);nomination=getattr(self,"handoff_nomination",None)
        require(plan is not None and nomination is not None and getattr(self,"handoff_started",False)
                and not getattr(self,"commit_verified",False),"没有当前持久提交等待")
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            status=None
            try:status=self.rec.request("/api/v1/status",timeout=8)
            except HTTPError as e:
                if e.code in (400,404,409):
                    raise FlasherError("恢复状态接口拒绝读取；保持设备状态，不重复提交") from e
            except (OSError,URLError):pass
            if status is not None:
                kind=classify(plan,status)
                if kind=="wait":
                    require(not self.commit_queue_confirmed or status["id"]==plan.task,
                            "已确认的恢复任务消失；不重复提交")
                else:
                    # The original HTTP task completed or a restarted recovery
                    # revalidated its immutable on-flash receipt. Recheck actual
                    # signed version, geometry and protected layout.
                    try:
                        dev=self.rec.inspect(timeout=10)
                    except (OSError,URLError):pass
                    else:
                        verified_layout(plan,status,dev,kind)
                        self.commit_verified=True
                        # A read-only retry or a *new* session never issues a
                        # boot POST; a physical user decision can boot/reset.
                        if self.commit_manual or not allow_auto_boot or kind=="recovered":
                            self.commit_manual=True;self.handoff_pending=True
                            self.activity("持久记录完整回读已验证，可以安全复位或启动。")
                            raise ProofPending("持久记录已验证，可以安全复位或启动；之后继续只读等待。",
                                               "committed-await-boot")
                        return self._boot_committed(plan,status)
            else:
                # If the operator already rebooted, only the exact original
                # receiver response can prove successful consumption. Never
                # infer persistence from address availability or lost ACK.
                raw=self.proof_reply()
                if raw is not None:
                    if not verify_reply(nomination,raw):
                        self.handoff_nomination=None;self.handoff_pending=False
                        raise FlasherError("新系统交接证明缺失或不匹配")
                    self.handoff_nomination=None;self.handoff_pending=False;self.auto_verified=True
                    return dict(board=MATCH["board"],board_data_readback_verified=True)
            self.activity("正在确认持久记录完整回读。保持供电；不会重复提交。")
            time.sleep(2)
        self.handoff_pending=True
        raise ProofPending("持久记录尚未确认。保持供电，可继续只读核对。","commit-pending")

    def _boot_committed(self,plan,status):
        require(self.commit_verified and not self.commit_boot_started and not self.commit_manual,
                "持久记录已确认，但不允许重复启动提交")
        body=boot_payload(plan,status)
        self.commit_boot_started=True
        self.activity("持久记录完整回读已验证，正在一次性提交启动。")
        try:self.rec.request("/api/v1/task",body,timeout=15)
        except HTTPError as e:
            if e.code in (400,404,409):
                # The record is already independently verified. It is safe
                # for the operator to choose physical boot, not another POST.
                self.commit_manual=True;self.handoff_pending=True
                raise ProofPending("持久记录已确认，但自动启动未接受。请手动启动后继续等待。",
                                   "committed-await-boot") from e
        except (OSError,URLError,FlasherError,ValueError):pass
        return self._await_handoff(600)

    def auto_boot(self,tx,device):
        require(self.original is True,"实验克隆不能发起原始身份交接")
        require(not getattr(self,"handoff_started",False),"交接已发起，不重复提交")
        protocol=self.artifacts["sysupgrade-itb"][0].get("first_install_handoff")
        require(protocol in (VOLATILE,DURABLE),"签名 FIT 未声明交接协议")
        cap=self.rec.request("/api/v1/capabilities")
        require_handoff_capability(protocol,cap)
        if protocol==DURABLE:
            require(device.get("layout",{}).get("provisioning_state")=="empty","持久交接卷尚未就绪")
            # The recovery and new-system links are both routed to the same
            # dedicated NIC. For repeated proof GETs also pin the source IP.
            self.handoff_source=self.gate("10.0.0.1")
            fit=self.verified_image("fit","sysupgrade-itb")
            fip=self.verified_image("fip","fip")
        else:
            fit=fip=None
        proof=bind_verified_capture(self.capture.folder,live_transaction_id=tx,recovery_session=self.nonce,
                verified_readbacks={k:self.readbacks[k] for k in ("bosa","ri")},
                same_physical_device=True,original_source_confirmed=True,lab_clone=False)
        nomination=nominate(proof,device,isolated_direct_link=True,protocol=protocol,fit=fit,fip=fip,
                            explicit_persist=protocol==DURABLE)
        if protocol==DURABLE:
            return self._start_explicit_commit(nomination,device)
        self.handoff_nomination=nomination;self.handoff_started=True;self.handoff_pending=False
        self.activity("全部刷写已回读校验，正在启动新系统并交接首次设置。")
        # The sole nomination POST. A lost acknowledgement is ambiguous. Only
        # exact proof can establish success; a retry is always a read-only GET.
        try:
            self.rec.request("/api/v1/task",nomination.body)
        except HTTPError as e:
            self.handoff_nomination=None
            raise FlasherError("恢复程序拒绝交接启动；请人工检查") from e
        except (OSError,URLError,FlasherError,ValueError):
            pass
        return self._await_handoff(600)
    def step(self,k,transaction,**kw):
        self._stage_operation="stage";self._write_task_completed=False
        try:
            e=self._step(k,transaction,**kw)
            return dict(transaction=transaction,verified=True,**e)
        except ProofPending:
            raise
        except MigrationFailure as exc:
            raise exc.with_context(k,write_task_completed=self._write_task_completed) from None
        except Exception as exc:
            category,fields=error_category(exc)
            raise MigrationFailure(k,self._stage_operation,category,
                                   write_task_completed=self._write_task_completed,**fields) from None
    def _step(self,k,tx,**kw):
        if k=="stock-backup":
            self.capture=kw["capture"];self.parts=kw["parts"]
            require(self.capture.source=="authorized-telnet-stock-session" and self.parts["all"]["bytes"]==247070720,"要求当前标准 MD 真实实时完整采集")
            self.gate(self.peer)
            # The authenticated helper verifies actual geometry and repeats fixed
            # reads immediately before any write. Independent rescue was
            # owner-confirmed; live stock snapshot is not atomic rollback.
            return dict(same_device=True,physical_geometry_verified=True,rollback_ready=True)
        if k=="bootstrap":
            self.bootstrap_synchronized=False
            self._stage_operation="precheck"
            self.artifacts=kw["artifacts"]
            protocol=self.artifacts["sysupgrade-itb"][0].get("first_install_handoff")
            if type(self.artifacts) is ProductionAssets:
                from production_enrollment import ENROLLED
                require(ENROLLED is not None and protocol==DURABLE,"No independently enrolled durable release")
                pins,boot_sha,recovery_version=ENROLLED["pins"],ENROLLED["bootstrap_sha256"],ENROLLED["recovery_version"]
            else:
                pins,boot_sha,recovery_version=qualification_for(protocol)
            first_sha,first_bytes=pins["migration-bootstrap"]
            fip_sha,fip_bytes=pins["fip"]
            self.first_sha=first_sha;self.rec.version=recovery_version
            a,p=self.artifacts["migration-bootstrap"];require((a["sha256"],a["size"])==(first_sha,first_bytes) and first_bytes==131072,"未验证首块资产")
            f,q=self.artifacts["fip"];require((f["sha256"],f["size"])==(fip_sha,fip_bytes),"未验证 FIP 资产")
            h,r=self.artifacts["migration-helper"];helper=r.read_bytes()
            require((h["sha256"],h["size"])==pins["migration-helper"] and len(helper)==h["size"] and
                    helper[:6]==bytes.fromhex("7f454c460201") and helper[18:20]==bytes.fromhex("b700") and sha(helper)==h["sha256"],
                    "迁移工具不是已签名 ARM64 资产")
            m=json.loads((self.capture.folder/"manifest.json").read_bytes())
            require(m["transaction_id"]==tx,"采集事务变化")
            receipt=dict(schema="graphite-md-live-bootstrap-v1",mode="isolated-current-stock-standard-md",capture_id=tx,source_whole_bytes=self.parts["all"]["bytes"],source_whole_sha256=self.parts["all"]["sha256"],source_bootloader_sha256=self.parts["bootloader"]["sha256"],source_bosa_sha256=self.parts["bosa"]["sha256"],source_ri_sha256=self.parts["ri"]["sha256"],source_fixed_two_pass_verified=True,source_whole_snapshot_verification="two-reads-identical" if m["verification"]=="two-reads-and-local-readback" else "live-snapshot-nonatomic-transport-verified",same_current_stock=True,firstblock_sha256=first_sha,fip_sha256=fip_sha,bootstrap_sha256=boot_sha)
            z=json.dumps(receipt,separators=(",",":")).encode()
            data={"helper":helper,"firstblock":p.read_bytes(),"fip":q.read_bytes(),"receipt":z}
            require(len(data["firstblock"])==first_bytes and len(data["fip"])==fip_bytes and sha(data["firstblock"])==first_sha and sha(data["fip"])==fip_sha,"资产已改变")
            self.gate(self.peer)
            with socket.create_connection((self.peer,23),timeout=6,source_address=(self.source,0)) as sock:
                term=Terminal(sock);login(term,self.user,self.password,self.maintenance)
                self.password=self.maintenance=None
                mark="GRAPHITE_"+secrets.token_hex(8);remote="/tmp/graphite-md-"+tx+"-"+secrets.token_hex(4)
                command(term,'[ "$(id -u)" = 0 ] && command -v curl >/dev/null && command -v sha256sum >/dev/null && command -v sync >/dev/null && command -v busybox >/dev/null',mark+"_UID")
                listing=command(term,"busybox",mark+"_APPLET")
                require(busybox_has_reboot(listing,mark+"_APPLET"),"原厂 BusyBox 未提供已核对的 reboot applet，停止写入")
                command(term,"stty -echo && umask 077 && [ ! -e '"+remote+"' ] && mkdir '"+remote+"'",mark+"_DIR")
                srv=Files(self.source,self.peer,data)
                try:
                    for name,b in data.items():
                        dest=remote+"/"+name
                        command(term,"curl -fsS --connect-timeout 8 -o '"+dest+"' '"+srv.base+name+"'",mark+"_GET_"+name,60)
                        out=command(term,"printf '\\n'; sha256sum '"+dest+"'",mark+"_HASH_"+name)
                        require(re.search(rb"(?m)^"+sha(b).encode()+rb" [ *]"+re.escape(dest.encode())+rb"\r?$",out),"迁移工具上传摘要不一致")
                    require(srv.sent==set(data),"文件传输不完整")
                finally:srv.close()
                command(term,"chmod 700 '"+remote+"/helper'",mark+"_MODE")
                self._stage_operation="helper-write"
                out=command(term,"cd '"+remote+"' && ./helper --execute receipt "+sha(z)+" firstblock fip STANDARD-MD-STOCK-BOOTSTRAP-BL2-LAST",mark+"_WRITE",600)
                lines=re.findall(rb"(?m)^\{[^\r\n]+\}\r?$",out);require(len(lines)==1,"首块写入结果未知，不重启")
                r=json.loads(lines[0]);require(r.get("schema")=="graphite-md-live-bootstrap-result-v1" and r.get("capture_id")==tx and r.get("source_receipt_sha256")==sha(z) and r.get("state")=="bootstrap-and-bl2-readback-verified-no-reboot" and r.get("firstblock_sha256")==first_sha and r.get("fip_sha256")==fip_sha and r.get("bootstrap_sha256")==boot_sha and r.get("verified_board_data_unchanged") is True,"首块回读失败，不重启")
                # The exact stock 5.4.55 vendor reboot command only restarts
                # services. Sync with a confirmed exit status, then use the
                # physically qualified BusyBox force-reboot applet exactly
                # once. Nothing here may repeat a flash or a reboot request.
                self._write_task_completed=True
                self._stage_operation="force-reboot"
                command(term,"sync",mark+"_SYNC",60)
                self.bootstrap_synchronized=True
                self.activity("引导程序回读与同步通过，正在请求原厂强制重启并等待终端确认。")
                request_stock_reboot(term,"GRAPHITE_REBOOT_"+secrets.token_hex(16),self.activity)
            # A remote pre-exec/EOF is not proof of reboot. Never retry it.
            # Allow the user to power-cycle only after the verified sync.
            self.wait_hint("recovery")
            return {}
        if k=="recovery":
            self._stage_operation="layout-check"
            require(getattr(self,"bootstrap_synchronized",False),"首块写入或同步未确认，请保持供电")
            try:
                d=self.wait_service("recovery",600,lambda:self.rec.inspect(timeout=5))
            except WaitTimeout:
                raise MigrationFailure("recovery","layout-check","recovery-wait-timeout") from None
            protocol=self.artifacts["sysupgrade-itb"][0].get("first_install_handoff")
            # Validate the signed protocol before rebuilding any UBI volume.
            require_handoff_capability(protocol,self.rec.request("/api/v1/capabilities"))
            self.nonce=d["session_id"];return dict(session_id=self.nonce)
        if k=="ubi-rebuild":
            self._stage_operation="layout-check"
            self.gate("192.168.0.1");self.rec.inspect(kw["session"])
            for name in ("bl2","ubi"):
                out=self.rec.task(dict(operation="command",command="mtd bad "+name))["output"]
                require("MTD device "+name+" bad blocks list:" in out and not re.search(r"(?m)^\s*0x[0-9a-fA-F]+\s*$",out),"未知或损坏的 NAND 块")
            self._stage_operation="readback"
            require(sha(self.rec.backup("bl2","mtd",131072,session=self.nonce,expected_size=131072))==getattr(self,"first_sha",FIRST),"当前 BL2 不匹配")
            self._stage_operation="write-task"
            self.rec.task(dict(operation="ubi-rebuild"));self._write_task_completed=True
            self._stage_operation="layout-check"
            d=self.rec.inspect(self.nonce)
            if self.artifacts["sysupgrade-itb"][0].get("first_install_handoff")==DURABLE:
                require(d.get("layout",{}).get("provisioning_state")=="empty","新持久交接卷未初始化")
            return {}
        if k in ("fip","bosa","ri","fit"):
            self._stage_operation="layout-check"
            self.gate("192.168.0.1");d=self.rec.inspect(kw["session"])
            if self.artifacts["sysupgrade-itb"][0].get("first_install_handoff")==DURABLE:
                require(d.get("layout",{}).get("provisioning_state")=="empty","持久交接卷存在数据，请停止刷写")
            data=kw["path"].read_bytes()
            require(sha(data)==kw["sha256"] and len(data)==kw["size"],"资产变化")
            self._stage_operation="upload"
            u=self.rec.upload(data);body=dict(operation={"fip":"flash-uboot","bosa":"flash-board-data","ri":"flash-board-data","fit":"flash"}[k],upload_id=u)
            if k in ("bosa","ri"):body["target"]=k
            self._stage_operation="write-task"
            self.rec.task(body);self._write_task_completed=True
            self._stage_operation="layout-check"
            self.rec.inspect(self.nonce)
            self._stage_operation="readback"
            expected=len(data) if k=="fip" else 380928 if k in ("bosa","ri") else ((len(data)+126975)//126976)*126976
            got=self.rec.backup(k,session=self.nonce,expected_size=expected,
                    progress=lambda done,total:self.activity(k.upper()+" 独立回读 "+str(done)+" / "+str(total)+" B"))
            self._stage_operation="readback-verify"
            if len(got)!=expected or len(data)>len(got) or (k in ("bosa","ri") and len(data)!=262144):
                raise MigrationFailure(k,"readback-verify","size-mismatch",target=k,expected_bytes=expected,actual_bytes=len(got))
            if got[:len(data)]!=data:
                # Report only the location, not either board-data byte/digest.
                mismatch=next(i for i,(a,b) in enumerate(zip(got,data)) if a!=b)
                raise MigrationFailure(k,"readback-verify","content-mismatch",target=k,offset=mismatch,
                                       expected_bytes=len(data),actual_bytes=len(got))
            tail=got[len(data):]
            if any(v!=255 for v in tail):
                mismatch=len(data)+next(i for i,v in enumerate(tail) if v!=255)
                raise MigrationFailure(k,"readback-verify","padding-mismatch",target=k,offset=mismatch,
                                       expected_bytes=expected,actual_bytes=len(got))
            self.readbacks[k]=dict(logical_bytes=len(data),logical_sha256=sha(data),actual_readback_bytes=len(got),actual_readback_sha256=sha(got));return dict(logical_bytes=len(data),logical_sha256=sha(data),padding_verified=True)
        if k=="boot":
            self._stage_operation="readback"
            self.gate("192.168.0.1");d=self.rec.inspect(self.nonce)
            require(sha(self.rec.backup("bl2","mtd",131072,session=self.nonce,expected_size=131072))==getattr(self,"first_sha",FIRST) and all(d["layout"]["volumes"].get(n) for n in ("fip","fit","ubootenv","ubootenv2")),"最终布局或 BL2 校验失败")
            # The signed candidate FIT must explicitly declare this protocol,
            # and the running recovery must advertise the same capability.
            if self.original:
                return self.auto_boot(tx,d)
            # Human-controlled boot; the independent host key must be collected
            # from the new system's physical console, not from unauthenticated LAN.
            self.activity("写入及独立回读完成。请重启进入新系统，核验串口 SSH 主机公钥后完成交接")
            require(self.hosts and self.identity,"固件已刷写；新系统启动及交接等待可信主机密钥")
            # The operator can create the one-line console-derived key file
            # and authorize the specified SSH key after manually booting.
            until=time.monotonic()+300
            while time.monotonic()<until:
                try:
                    self.gate("10.0.0.1")
                    p=Path(self.hosts)
                    require(not p.is_symlink() and p.is_file() and p.stat().st_size<=4096,"等待独立核验的 SSH 主机公钥")
                    lines=p.read_text(encoding="ascii").splitlines()
                    require(len(lines)==1 and re.fullmatch(r"10\.0\.0\.1 (ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+",lines[0]),"主机公钥格式无效")
                    cmd=["ssh","-b",self.gate("10.0.0.1"),"-F","none","-T","-oBatchMode=yes","-oStrictHostKeyChecking=yes","-oGlobalKnownHostsFile=none","-oUserKnownHostsFile="+str(p.resolve()),"-oIdentitiesOnly=yes","-i",str(Path(self.identity).resolve()),"-oConnectTimeout=5","-oForwardAgent=no","-oClearAllForwardings=yes","-oUpdateHostKeys=no","root@10.0.0.1"]
                    # Only read fixed kernel volume metadata and repeated hashes.
                    body="cat /tmp/sysinfo/board_name; for d in /sys/class/ubi/ubi*_*; do n=$(cat $d/name); case $n in bosa|ri) echo $n; cat $d/data_bytes $d/reserved_ebs $d/usable_eb_size; sha256sum /dev/$(basename $d); sha256sum /dev/$(basename $d);; esac; done"
                    out=subprocess.run(cmd+[body],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=12)
                    if out.returncode==0:break
                except (OSError,ValueError,FlasherError,subprocess.SubprocessError):pass
                self.wait_hint("system");time.sleep(3)
            else:raise FlasherError("固件已校验；新系统独立认证/启动验证等待人工完成")
            lines=out.stdout.decode("ascii").splitlines(); require(lines and lines[0]==MATCH["board"],"新系统机型不匹配")
            for k in ("bosa","ri"):
                require(lines.count(k)==1,"缺少唯一的新系统分区")
                i=lines.index(k);require(lines[i+1:i+4]==["380928","3","126976"] and len(lines)>i+5,"新系统分区几何不匹配")
                h=self.readbacks[k]["actual_readback_sha256"]
                require(all(line.split()[0]==h for line in lines[i+4:i+6]),"新系统板级分区双次回读不匹配")
            return dict(board=MATCH["board"],board_data_readback_verified=True)
        if k=="handoff":
            if not self.original:return {"skipped":True}
            require(getattr(self,"auto_verified",False),"新系统一次性交接证明尚未验证")
            return {}
        raise FlasherError("未知迁移阶段")
