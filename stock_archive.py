"""Validate a local OEM Nokia MD dump without sending it to a device.

Offsets below are FILE offsets, never chip offsets. No serials, identity
fields or dump bytes are exposed to the UI. No automatic restore path.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import zipfile
from flasher import FlasherError, CHUNK

# Known individual parts of the Nokia MD vendor export, not a partition map.
SIZES = {"bosa.bin":262144, "ri.bin":262144, "bootloader.bin":524288}
MAX_MAIN = 256*CHUNK

def inspect_stock_zip(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_MAIN+16*CHUNK:
        raise FlasherError("请选择本地 Nokia MD 原厂备份 ZIP")
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        if len(entries)>64:
            raise FlasherError("备份包含过多条目")
        members = {}
        for info in entries:
            member = PurePosixPath(info.filename)
            if (member.is_absolute() or ".." in member.parts or "\\" in info.filename
                    or info.flag_bits&1 or info.compress_type not in (zipfile.ZIP_DEFLATED,zipfile.ZIP_STORED)):
                raise FlasherError("备份路径或压缩格式异常")
            if member.name not in (*SIZES,"all.bin"):
                continue
            if member.name in members or info.is_dir():
                raise FlasherError("同名分区文件有多个，请确认备份目录")
            members[member.name] = info
        if set(members)!=set(SIZES)|{"all.bin"} or len({PurePosixPath(x.filename).parent for x in members.values()})!=1:
            raise FlasherError("需要同一目录的 all.bin、bootloader.bin、bosa.bin、ri.bin")
        if not max(SIZES.values()) <= members["all.bin"].file_size <= MAX_MAIN:
            raise FlasherError("all.bin 大小不在支持范围内")
        parts = {}
        for name,size in SIZES.items():
            if members[name].file_size!=size:
                raise FlasherError("原始分区大小不匹配："+name)
            blob=z.read(members[name])
            if len(blob)!=size or len(set(blob))<3:
                raise FlasherError("分区内容为空或异常："+name)
            parts[name]=blob
        # Stream the combined OEM file; bounded RAM and CRC validation at EOF.
        offsets={name:[] for name in SIZES}
        full=hashlib.sha256(); count=0; carry=b""
        with z.open(members["all.bin"]) as f:
            while chunk:=f.read(CHUNK):
                full.update(chunk); window=carry+chunk; base=count-len(carry)
                for name,pattern in parts.items():
                    at=max(0,len(carry)-len(pattern)+1)
                    while (at:=window.find(pattern,at))>=0:
                        offsets[name].append(base+at)
                        if len(offsets[name])>1:
                            raise FlasherError("无法唯一定位分区："+name)
                        at+=1
                count+=len(chunk)
                carry=window[-(max(SIZES.values())-1):]
        if count!=members["all.bin"].file_size or any(len(v)!=1 for v in offsets.values()):
            raise FlasherError("独立分区与 all.bin 的内容不一致")
        spans=sorted((v[0],v[0]+SIZES[k]) for k,v in offsets.items())
        if any(a[1]>b[0] for a,b in zip(spans,spans[1:])):
            raise FlasherError("导出的分区范围重叠")
        return {"schema":"graphite-stock-archive-inspection-v1",
                "format":"oem-combined-export","physical_geometry_verified":False,
                "automatic_restore":False,"same_device_verified":False,
                "archive_bytes":count,"sha256":full.hexdigest(),
                "partitions":[{"name":n[:-4],"bytes":SIZES[n],"file_offset":off[0],
                               "sha256":hashlib.sha256(parts[n]).hexdigest()} for n,off in offsets.items()]}

def inspect_checked(path):
    try:
        return inspect_stock_zip(path)
    except (zipfile.BadZipFile,RuntimeError,OSError,EOFError,ValueError) as e:
        if isinstance(e,FlasherError): raise
        raise FlasherError("备份读取失败，请确认文件完整") from e
