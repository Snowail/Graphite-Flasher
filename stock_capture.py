"""Archive the read-only OEM collector's binary stdout from an authorized SSH alias."""
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import uuid
import stat
from pathlib import Path
from flasher import CHUNK, FlasherError, digest_file

NAMES=("all","bootloader","bosa","ri")
END=b"END-GSTORE1\n"


def read_exact(stream, n):
    pieces=[]
    while n:
        data=stream.read(n)
        if not data: raise FlasherError("原厂读取中断，请保留旧备份并重新采集")
        n-=len(data); pieces.append(data)
    return b"".join(pieces)


def stream_capture(stream, dest, require_success, progress=None, *, source="authenticated-ssh-stock-session",allow_live_snapshot=False,transport_proof=None):
    if read_exact(stream,8)!=b"GSTORE1\n": raise FlasherError("未读到原厂采集器数据")
    hl=struct.unpack(">I",read_exact(stream,4))[0]
    if not 2<=hl<=4096: raise FlasherError("原厂备份头异常")
    try: header=json.loads(read_exact(stream,hl))
    except (UnicodeDecodeError,ValueError): raise FlasherError("原厂备份头异常")
    if (not isinstance(header,dict) or header.get("schema")!="graphite-oem-stream-v1"
            or header.get("physical_geometry_verified") is not False or header.get("restore_allowed") is not False):
        raise FlasherError("不支持的原厂备份格式")
    files=header.get("files")
    if (not isinstance(files,list) or len(files)!=4 or not all(isinstance(p,dict) for p in files)
            or tuple(p.get("name") for p in files)!=NAMES or any(type(p.get("bytes")) is not int for p in files)
            or not 1048576<=files[0]["bytes"]<=268435456
            or [p["bytes"] for p in files[1:]]!=[524288,262144,262144]):
        raise FlasherError("原厂导出分区目录或大小不匹配")
    root=Path(dest).expanduser()
    root.mkdir(parents=True,exist_ok=True)
    total=sum(p["bytes"] for p in files)
    if shutil.disk_usage(root).free<total+1048576: raise FlasherError("备份磁盘空间不足")
    uid=uuid.uuid4().hex
    out=root/("Graphite-stock-"+uid)
    out.mkdir(mode=0o700)
    entries=[]; done=0; fixed=[]; changes={}; second_all=None
    from stock_layout_review import FILES,STOCK_EXPORT
    live=allow_live_snapshot and files[0]["bytes"]==STOCK_EXPORT
    mutable={"flag","flagback","config","data","oopsfs","log"}
    def compare_blocks(old,new,offset):
        size=131072
        if len(old)!=len(new) or len(new)%size!=0 or offset%size:raise FlasherError("原厂逻辑分区块对齐异常")
        for i in range(0,len(new),size):
            if old[i:i+size]==new[i:i+size]:continue
            at=offset+i
            found=[name for name,start,end,_ in FILES if start<=at and at+size<=end]
            if len(found)!=1 or found[0] not in mutable:
                raise FlasherError("原厂固定区域两次读取不同："+(found[0] if len(found)==1 else "unknown"))
            name=found[0];changes[name]=changes.get(name,0)+1

    # Only a completed manifest indicates a complete backup; partial data is never reused.
    for pass_no in (0,1):
        for i, item in enumerate(files):
            role=item["name"]; left=item["bytes"]; h=hashlib.sha256()
            f=(out/(role+".bin.partial")).open("xb") if pass_no==0 else None
            prior=(out/"all.bin.partial").open("rb") if pass_no==1 and role=="all" and live else None
            try:
                while left:
                    offset=item["bytes"]-left
                    chunk=read_exact(stream,min(CHUNK,left)); left-=len(chunk)
                    if f: f.write(chunk)
                    if prior: compare_blocks(prior.read(len(chunk)),chunk,offset)
                    h.update(chunk); done+=len(chunk)
                    if progress: progress(role,done,total*2)
                if f: f.flush(); os.fsync(f.fileno())
            finally:
                if f: f.close()
                if prior:prior.close()
            if pass_no==0: entries.append({"name":role,"filename":role+".bin","bytes":item["bytes"],"sha256":h.hexdigest()})
            elif role=="all" and live:second_all=h.hexdigest()
            elif entries[i]["sha256"]!=h.hexdigest(): raise FlasherError("原厂两次读取内容不同："+role)
    if read_exact(stream,len(END))!=END or stream.read(1): raise FlasherError("原厂采集未正常结束")
    if not require_success(): raise FlasherError("原厂采集器退出或传输 SHA-256 未通过")
    transport=transport_proof() if transport_proof else None
    if live:
        if not transport or transport.get("verified") is not True:raise FlasherError("原厂实时快照缺少源流 SHA-256")
        with (out/"all.bin.partial").open("rb") as f:
            for name,start,end,_ in FILES:
                if name in mutable:continue
                f.seek(start);n=end-start;h=hashlib.sha256()
                while n:
                    chunk=read_exact(f,min(CHUNK,n));n-=len(chunk);h.update(chunk)
                fixed.append({"name":name,"file_offset":start,"bytes":end-start,"sha256":h.hexdigest()})
        checks={p["name"]:p["sha256"] for p in entries}
        for row in fixed:
            if row["name"] in ("bootloader","bosa","ri") and row["sha256"]!=checks[row["name"]]:
                raise FlasherError("独立导出与整盘逻辑固定区不一致："+row["name"])

    for p in entries:
        partial=out/(p["filename"]+".partial")
        if digest_file(partial)!=p["sha256"]: raise FlasherError("备份落盘校验失败")
        partial.rename(out/p["filename"])
    result={"schema":"graphite-oem-capture-v1","transaction_id":uid,
            "source":source,"verification":"two-reads-and-local-readback",
            "physical_geometry_verified":False,"restore_allowed":False,"files":entries}
    if transport:result["transport"]=transport
    if live:
        result.update(live_snapshot=True,atomic_rollback_grade=False,
            whole_snapshot={"first_sha256":entries[0]["sha256"],"second_sha256":second_all,
              "dual_read_identical":entries[0]["sha256"]==second_all,
              "mutable_differences":[{"region":n,"blocks":changes[n]} for n in sorted(changes)]},
            fixed_regions=fixed)
        if changes:result["verification"]="fixed-two-reads-and-local-readback"
    part=out/"manifest.json.partial"
    with part.open("x",encoding="utf-8") as f:
        json.dump(result,f,indent=2);f.flush();os.fsync(f.fileno())
    part.rename(out/"manifest.json")
    return out


def capture_alias(alias, dest, progress=None):
    if not isinstance(alias,str) or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9._-]{0,80}",alias):
        raise FlasherError("请输入已经配置并验证主机密钥的 SSH 主机别名")
    cmd=["ssh","-n","-T","-oBatchMode=yes","-oStrictHostKeyChecking=yes","-oConnectTimeout=10",
         "-oServerAliveInterval=15","-oServerAliveCountMax=2","-oForwardAgent=no","-oClearAllForwardings=yes",
         alias,"/tmp/graphite-stock-inspect","--stream"]
    with subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
        try: return stream_capture(p.stdout,dest,lambda:p.wait(timeout=15)==0,progress)
        except subprocess.TimeoutExpired: raise FlasherError("原厂采集未正常结束")
        finally:
            if p.poll() is None: p.kill()

def import_stream(path,dest,progress=None):
    # Import a completed local USB collector stream, not an SSH/live-session
    # attestation. Exact framing/readback checked; no remote connection.
    p=Path(path).expanduser()
    if p.is_symlink() or not p.is_file() or not stat.S_ISREG(p.stat().st_mode) or p.stat().st_size>2*STREAM_MAX+8192:
        raise FlasherError("请选择原厂采集器写入 U 盘的本地 stream 文件")
    with p.open("rb") as f:
        return stream_capture(f,dest,lambda:True,progress,source="offline-oem-stream-file")

STREAM_MAX=268435456+524288+262144+262144
