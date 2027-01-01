"""Offline migration review for the physically confirmed *standard* Nokia MD.

This plan describes logical targets and required evidence. It cannot authorize a
flash, designate a donor backup as the current device, or issue a Linux receipt.
"""
import json, re
from pathlib import Path
from flasher import FlasherError,digest_file
from stock_archive import inspect_checked
from stock_capture import NAMES

BOARD="nokia,xg-040g-md-ubi"
LAYOUT="nokia-md-ubi-bosa-ri-v1"
LIMITS={"all":(1048576,268435456),"bosa":(262144,262144),"ri":(262144,262144),"bootloader":(524288,524288)}
def local_capture(folder):
    path=Path(folder)/"manifest.json"
    if path.is_symlink() or not path.is_file() or path.stat().st_size>16384: raise FlasherError("原厂采集清单缺失")
    try: m=json.loads(path.read_bytes())
    except (ValueError,OSError) as e: raise FlasherError("无法读取原厂采集清单") from e
    if (not isinstance(m,dict) or m.get("schema")!="graphite-oem-capture-v1"
            or m.get("source") not in ("authenticated-ssh-stock-session","offline-oem-stream-file","authorized-telnet-stock-session") or m.get("restore_allowed") is not False
            or m.get("verification") not in ("two-reads-and-local-readback","fixed-two-reads-and-local-readback") or m.get("physical_geometry_verified") is not False
            or not isinstance(m.get("transaction_id"),str) or not re.fullmatch("[0-9a-f]{32}",m["transaction_id"])
            or not isinstance(m.get("files"),list) or len(m["files"])!=4):
        raise FlasherError("不支持的原厂采集清单")
    results={}
    for row in m["files"]:
        if not isinstance(row,dict): raise FlasherError("原厂分区记录异常")
        role=row.get("name")
        if not isinstance(role,str) or role not in NAMES or role in results or row.get("filename")!=role+".bin":
            raise FlasherError("原厂分区名或文件名异常")
        p=path.parent/(role+".bin"); n=row.get("bytes"); h=row.get("sha256")
        if type(n)!=int or not LIMITS[role][0]<=n<=LIMITS[role][1] or not isinstance(h,str) or not re.fullmatch("[0-9a-f]{64}",h):
            raise FlasherError("原厂分区长度或摘要异常")
        if p.is_symlink() or not p.is_file() or p.stat().st_size!=n or digest_file(p)!=h:
            raise FlasherError("备份文件未通过复读校验："+role)
        results[role]=dict(name=role,bytes=n,sha256=h)
    if m.get("live_snapshot") is True:
        from stock_layout_review import FILES,STOCK_EXPORT
        import hashlib
        if m.get("atomic_rollback_grade") is not False or results.get("all",{}).get("bytes")!=STOCK_EXPORT:
            raise FlasherError("原厂实时快照标记异常")
        whole=m.get("whole_snapshot");trans=m.get("transport");fixed=m.get("fixed_regions")
        if (not isinstance(whole,dict) or whole.get("first_sha256")!=results["all"]["sha256"]
                or not isinstance(whole.get("second_sha256"),str) or not re.fullmatch("[0-9a-f]{64}",whole["second_sha256"])
                or whole.get("dual_read_identical") is not (whole["first_sha256"]==whole["second_sha256"])
                or not isinstance(trans,dict) or trans.get("algorithm")!="sha256" or trans.get("verified") is not True
                or not isinstance(trans.get("stream_sha256"),str) or not re.fullmatch("[0-9a-f]{64}",trans["stream_sha256"])):
            raise FlasherError("原厂实时快照或传输记录异常")
        mutable={"flag","flagback","config","data","oopsfs","log"}
        diff=whole.get("mutable_differences")
        if (not isinstance(diff,list) or bool(diff)==whole["dual_read_identical"] or len(diff)>len(mutable)
                or any(not isinstance(r,dict) or r.get("region") not in mutable or type(r.get("blocks")) is not int or r["blocks"]<=0 for r in diff)
                or len({r["region"] for r in diff})!=len(diff)
                or m["verification"]!=("two-reads-and-local-readback" if whole["dual_read_identical"] else "fixed-two-reads-and-local-readback")):
            raise FlasherError("未知或不一致的原厂快照变化")
        want={n:(a,b-a) for n,a,b,_ in FILES if n not in mutable}
        if not isinstance(fixed,list) or len(fixed)!=len(want) or any(not isinstance(r,dict) for r in fixed) or {r.get("name") for r in fixed}!=set(want):
            raise FlasherError("原厂固定区域记录缺失")
        with (path.parent/"all.bin").open("rb") as f:
            for row in fixed:
                role=row["name"];offset,n=want[role]
                if row.get("file_offset")!=offset or row.get("bytes")!=n:raise FlasherError("原厂固定区域边界异常")
                f.seek(offset);h=hashlib.sha256();left=n
                while left:
                    data=f.read(min(1024*1024,left))
                    if not data:raise FlasherError("原厂固定区域读取失败")
                    h.update(data);left-=len(data)
                if h.hexdigest()!=row.get("sha256") or (role in results and row["sha256"]!=results[role]["sha256"]):
                    raise FlasherError("原厂固定区域复核失败")
    elif m.get("verification")!="two-reads-and-local-readback":
        raise FlasherError("原厂实时快照记录缺失")
    return results

def plan(source, standard_md):
    if standard_md is not True: raise FlasherError("请先核对机身，只有标准版 Nokia XG-040G-MD 可使用此计划")
    source=Path(source)
    if source.is_dir(): parts=local_capture(source); origin="checked-oem-capture"
    else:
        doc=inspect_checked(source); parts={r["name"]:r for r in doc["partitions"]}; origin="checked-historical-zip"
    return {"schema":"graphite-first-install-plan-v1","mode":"local-review-only","target_board":BOARD,
        "target_layout":LAYOUT,"source":origin,"execution_available":False,
        "steps":[
            {"id":"stock-backup","state":"files-verified","requires":"Retain off-device originals and reviewed board model"},
            {"id":"rollback","state":"required","requires":"Same-device raw physical backup with bad-block geometry and validated rescue path"},
            {"id":"bootloader-and-system","state":"required","requires":"Signed matching standard-MD U-Boot and firmware; trusted recovery handoff"},
            {"id":"rebuild","state":"unavailable","requires":"Exact original BL2, UBI and bad-block mapping on a physical stock MD"},
            {"id":"restore-board-data","state":"planned","requires":"Same-device transaction proof before restore"},
            {"id":"boot-and-handoff","state":"planned","requires":"Authorized post-boot channel, byte-verified restore and new-system identity"}
        ],
        "board_data":[{"source_file":key+".bin","target_kind":"ubi-dynamic","target_name":key,
                       "logical_bytes":parts[key]["bytes"],"original_sha256":parts[key]["sha256"],
                       "readback":"verify-original-262144-and-erased-0xff-tail"} for key in ("bosa","ri")],
        "preserve":["Do not use OEM all.bin file offsets as physical NAND offsets","Do not replace BL2 from an old OEM backup"],
        "handoff":{"receipt_after":"successful-restored-readback","path":"/etc/ponwrt-calibration/migration-receipt.json",
                   "schema":"graphite-first-install-receipt-v1","created":False}}
