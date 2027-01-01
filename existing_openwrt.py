"""Read-only installed OpenWrt-family migration preflight (standard Nokia MD).

Default inspection/backup/staging performs no flash writes. A separately enrolled
lab-only candidate updates the single static FIP volume. No reboot, UBI attach/resize,
factory receipt or automatic restore is performed. Current data and authenticated package
candidate are preserved separately. The existing Graphite recovery executor
must independently establish current signed FIP and recovery-session backup.
"""
from dataclasses import dataclass
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import struct
import subprocess
import tarfile
import tempfile
import threading
import time

from flasher import FlasherError, digest_file, PRIVATE
from release_manifest import verify_release, verify_asset, select_asset
from route_probe import route

# Independent enrollment: no future stock-migration pin change can silently
# authorize this existing-system write path.
MATCH=dict(board="nokia,xg-040g-md-ubi",soc="airoha,an7581",variant="standard",
           nand_bytes=268435456,page=2048,erase=131072,oob=128,
           bl2_offset=0,bl2_size=131072,ubi_offset=131072,ubi_size=268304384)
BOARD = MATCH["board"]
FIP_MAGIC = 0xaa640001
BL31 = bytes.fromhex("47d4086d4cfe98469b952950cbbd5a00")
BL33 = bytes.fromhex("d6d0eea7fcead54b97829934f234b6e4")
DISTRIBUTIONS = {"openwrt", "immortalwrt", "ponwrt", "zwrt", "openonu", "graphite", "ponwrtgraphite", "ponwrtgraphiteos"}
FIXED_VOLUMES = {0: "fip", 1: "ubootenv", 2: "ubootenv2", 3: "bosa", 4: "ri"}
LEB = 126976
MAX_CONFIG = 32 * 1024**2
MAX_FIT = 128 * 1024**2
QUALIFIED_FIP_PIN = ("0ace00a06b83c70e69c75434d02403a2db1eef9634535e45fc5ab8e07291549b",372736)
# Exact preloader measured on the independent standard MD lab candidate.
QUALIFIED_BL2 = frozenset({"6c96f1a332246a9327955215337473c9714eec001270e638b283dfd6acdae0bf"})
UPDATE_CONFIRMATION = "UPDATE GRAPHITE U-BOOT"

class UpdateUncertain(FlasherError):
    """Once transport starts, a lost result is not permission to retry."""

META = r'''
set -eu
[ "$(id -u)" = 0 ]
g() { if [ -r "$1" ]; then tr -d '\n\r' < "$1"; else printf '?'; fi; }
id=$(sed -n "s/^DISTRIB_ID=['\"]\{0,1\}\([^'\"]*\)['\"]\{0,1\}$/\1/p" /etc/openwrt_release)
release=$(sed -n "s/^DISTRIB_RELEASE=['\"]\{0,1\}\([^'\"]*\)['\"]\{0,1\}$/\1/p" /etc/openwrt_release)
board=$(g /tmp/sysinfo/board_name)
compatible=$(tr '\000' '\n' < /proc/device-tree/compatible | head -n 1)
printf 'SYSTEM|%s|%s|%s|%s|%s\n' "$id" "$release" "$board" "$compatible" "$(uname -r)"
printf 'BOOT|%s\n' "$(g /proc/sys/kernel/random/boot_id)"
for p in /sys/class/mtd/mtd[0-9]*; do
  [ -d "$p" ] || continue
  case "$(basename "$p")" in *ro) continue;; esac
  n=$(basename "$p")
  printf 'MTD|%s|%s|%s|%s|%s|%s|%s|%s\n' "$n" "$(g "$p/name")" "$(g "$p/size")" "$(g "$p/erasesize")" "$(g "$p/writesize")" "$(g "$p/oobsize")" "$(g "$p/offset")" "$(g "$p/type")"
done
for p in /sys/class/ubi/ubi[0-9]*; do
  [ -d "$p" ] || continue
  n=$(basename "$p")
  case "$n" in
    *_*) printf 'VOL|%s|%s|%s|%s|%s|%s|%s|%s\n' "$n" "$(g "$p/name")" "$(g "$p/type")" "$(g "$p/reserved_ebs")" "$(g "$p/usable_eb_size")" "$(g "$p/data_bytes")" "$(g "$p/corrupted")" "$(g "$p/upd_marker")";;
    *) printf 'UBI|%s|%s|%s|%s|%s|%s\n' "$n" "$(g "$p/mtd_num")" "$(g "$p/eraseblock_size")" "$(g "$p/total_eraseblocks")" "$(g "$p/avail_eraseblocks")" "$(g "$p/ro_mode")";;
  esac
done
'''

def require(ok, message):
    if not ok:
        raise FlasherError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def private_ipv4(value):
    try:
        addr = ipaddress.IPv4Address(value)
    except (TypeError, ValueError) as e:
        raise FlasherError("请输入光猫的管理 IPv4 地址") from e
    require(any(addr in n for n in PRIVATE), "仅支持独立维护网线上的局域网地址")
    return str(addr)

def text_field(x):
    require(bool(re.fullmatch(r"[A-Za-z0-9_.+(), -]{1,120}", x)), "系统识别信息异常")
    return x

def decimal(x):
    require(bool(re.fullmatch(r"0|[1-9][0-9]{0,10}", x)), "分区几何数据不完整")
    return int(x)

@dataclass(frozen=True)
class Snapshot:
    system: tuple
    boot: str
    mtd: tuple
    ubi: tuple
    volumes: tuple
    ready: bool
    reason: str

    def public(self):
        return {"distribution": self.system[0], "release": self.system[1],
                "board": self.system[2], "kernel": self.system[4],
                "compatible": self.ready, "reason": self.reason,
                "layout": "Nokia MD · UBI" if self.ready else "未确认",
                "nand_bytes": MATCH["nand_bytes"] if self.ready else None}

    def row(self, name):
        return next((r for r in self.volumes if r[1] == name), None)

    def immutable(self):
        # Root filesystem and free PEB counts can legitimately change while
        # Linux is running; known types/capacities remain part of the gate.
        return (self.system, self.boot, self.mtd, tuple((k,v[:3],v[4]) for k,v in self.ubi),
                tuple(r for r in self.volumes if r[1] not in ("fit","rootfs_data")))

def parse_snapshot(raw, standard):
    require(isinstance(raw, bytes) and len(raw) <= 65536, "系统识别响应异常")
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeError as e:
        raise FlasherError("系统识别响应异常") from e
    system = boot = None
    mtd, ubi, vols = {}, {}, {}
    for line in lines:
        row = line.split("|")
        kind = row[0]
        if kind == "SYSTEM" and len(row) == 6 and system is None:
            system = tuple(text_field(x) for x in row[1:])
        elif kind == "BOOT" and len(row) == 2 and boot is None:
            require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", row[1]), "设备启动会话异常")
            boot = row[1]
        elif kind == "MTD" and len(row) == 9 and re.fullmatch(r"mtd[0-9]{1,3}", row[1]) and row[1] not in mtd:
            mtd[row[1]] = (text_field(row[2]), *(decimal(x) for x in row[3:7]),
                           None if row[7]=="?" else decimal(row[7]),text_field(row[8]))
        elif kind == "UBI" and len(row) == 7 and re.fullmatch(r"ubi[0-9]{1,2}", row[1]) and row[1] not in ubi:
            ubi[row[1]] = tuple(None if x=="?" else decimal(x) for x in row[2:])
        elif kind == "VOL" and len(row) == 9 and re.fullmatch(r"ubi[0-9]{1,2}_[0-9]{1,3}", row[1]) and row[1] not in vols:
            vols[row[1]] = (text_field(row[2]),text_field(row[3]), *(None if x=="?" else decimal(x) for x in row[4:]))
        else:
            raise FlasherError("系统识别响应不完整或重复")
    require(system and boot, "未检测到 OpenWrt 系统和启动会话")

    reason = "标准 MD UBI 布局已识别"
    def compatible():
        if re.sub(r"[^a-z0-9]","",system[0].lower()) not in DISTRIBUTIONS:
            return "当前系统未识别为 OpenWrt 系列"
        if standard is not True or system[2]!=BOARD or system[3]!=BOARD:
            return "请核对标准版 Nokia XG-040G-MD 实物；其他机型或变体走专用恢复流程"
        expected = {
            "mtd0": ("all_flash",MATCH["nand_bytes"],MATCH["erase"],MATCH["page"],MATCH["oob"],None,"nand"),
            "mtd1": ("bl2",MATCH["bl2_size"],MATCH["erase"],MATCH["page"],MATCH["oob"],0,"nand"),
            "mtd2": ("ubi",MATCH["ubi_size"],MATCH["erase"],MATCH["page"],MATCH["oob"],MATCH["ubi_offset"],"nand"),
        }
        # Whole device normally has no sysfs offset; children must have exact offsets.
        if mtd.get("mtd0") and mtd["mtd0"][5] == 0:
            expected["mtd0"] = expected["mtd0"][:5]+(0,)+expected["mtd0"][6:]
        if mtd != expected:
            return "当前物理闪存布局不同，请使用对应机型恢复流程"
        u=ubi.get("ubi0")
        if (set(ubi)!={"ubi0"} or not u or u[0]!=2 or u[1]!=LEB or
                u[2] is None or not 0<u[2]<=2047 or u[3] is None or not 0<=u[3]<=u[2] or u[4]!=0):
            return "UBI 附加、容量或写保护状态未通过检查"
        base={f"ubi0_{i}" for i in range(7)}
        if set(vols) not in (base,base|{"ubi0_127"}):
            return "检测到非标准 UBI 卷布局，请使用手动恢复"
        # Only two independently observed standard-MD installed layouts.
        # The system upgrade can exchange the fit/rootfs_data IDs within each
        # layout; fixed protected roles have prescribed IDs in each variant.
        names={idx:vols[f"ubi0_{idx}"][0] for idx in range(7)}
        legacy=(all(names[idx]==name for idx,name in FIXED_VOLUMES.items()) and
                {names[5],names[6]}=={"fit","rootfs_data"})
        installed=(names[0]=="fip" and names[2]=="ri" and names[3]=="bosa" and
                   names[4]=="ubootenv" and names[5]=="ubootenv2" and
                   {names[1],names[6]}=={"fit","rootfs_data"})
        if not (legacy or installed):
            return "系统与配置卷名称不匹配"
        known=names
        for idx,name in known.items():
            r=vols[f"ubi0_{idx}"]
            if (r[0]!=name or r[1]!=("static" if idx==0 else "dynamic") or
                    any(x is None for x in r[2:]) or r[2]<=0 or r[3]!=LEB or
                    not 0<r[4]<=r[2]*r[3] or r[5:]!=(0,0)):
                return "卷状态异常：" + name
            if idx==0 and (r[2]!=9 or r[4]>1048576):
                return "引导程序卷容量不匹配"
            if name in ("ubootenv","ubootenv2") and (r[2]!=1 or r[4]!=LEB):
                return "引导环境卷容量不匹配"
            if name in ("bosa","ri") and (r[2]!=3 or r[4]!=3*LEB):
                return "校准或身份卷长度不匹配"
        if "ubi0_127" in vols and vols["ubi0_127"] != ("provisioning","dynamic",2,LEB,2*LEB,0,0):
            return "扩展分区布局未识别"
        if sum(r[2] for r in vols.values())+u[3]>u[2]:
            return "UBI 容量记录不一致"
        return None
    failure=compatible()
    return Snapshot(system,boot,tuple(sorted(mtd.items())),tuple(sorted(ubi.items())),
                    tuple((k,*v) for k,v in sorted(vols.items())),not failure,failure or reason)

class SSH:
    """Explicit key-authenticated, pinned, route-bound OpenSSH transport."""
    def __init__(self,address,pinned_hosts,identity,isolated,standard,*,router=route,run=None,official_fip_update=False):
        require(isolated is True or official_fip_update is True,"请拔掉光纤并确认电脑通过专用网线直连")
        if official_fip_update is True and router is route:
            router=lambda address:route(address,allow_default=True)
        self.address=private_ipv4(address);self.standard=standard is True
        self.router=router;self.run=run
        self.interface,self.source=router(self.address)
        p=Path(pinned_hosts).expanduser()
        require(p.is_file() and not p.is_symlink() and p.stat().st_size<=4096,"请选择已核对的 SSH 主机密钥文件")
        lines=p.read_text(encoding="ascii").splitlines()
        require(len(lines)==1 and re.fullmatch(re.escape(self.address)+r" (ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+",lines[0]),"主机密钥必须仅包含该地址已独立核对的一条记录")
        key=Path(identity).expanduser()
        require(key.is_file() and not key.is_symlink(),"请选择已授权的 SSH 登录私钥文件")
        self.identity=key.resolve(strict=True)
        self.pin=lines[0]+"\n"
        self.pin_hash=sha(self.pin.encode("ascii"))

    def call(self,command,limit,timeout=45,payload=None):
        require(self.router(self.address)==(self.interface,self.source),"专用网卡或源地址已改变，请重新连接")
        # The pinned public record is copied into a fresh local file. No SSH
        # config, agent forwarding, known_hosts updates, proxies or passwords.
        with tempfile.TemporaryDirectory(prefix="graphite-ssh-") as d:
            host=Path(d)/"known_hosts"
            host.write_text(self.pin,encoding="ascii")
            cmd=["ssh","-F","none",*(["-n"] if payload is None else []),"-T","-b",self.source,"-i",str(self.identity),
                 "-oBatchMode=yes","-oIdentitiesOnly=yes","-oStrictHostKeyChecking=yes",
                 "-oGlobalKnownHostsFile=none","-oUserKnownHostsFile="+chr(34)+host.as_posix()+chr(34),
                 "-oUpdateHostKeys=no","-oConnectTimeout=10","-oServerAliveInterval=10",
                 "-oServerAliveCountMax=2","-oForwardAgent=no","-oClearAllForwardings=yes",
                 "-oProxyCommand=none","-oProxyJump=none","root@"+self.address,command]
            # Native read is hard-bounded in memory before any backup file is
            # created. A silent or excessive remote stream is terminated.
            # The optional injected runner exists only for offline tests.
            try:
                if self.run is not None:
                    out=Path(d)/"response"
                    with out.open("xb") as f:
                        r=self.run(cmd,stdout=f,stderr=subprocess.DEVNULL,timeout=timeout,
                                   **({"stdin":subprocess.DEVNULL} if payload is None else {"input":payload}))
                    require(r.returncode==0 and out.stat().st_size<=limit,"SSH 读取失败或长度异常")
                    return out.read_bytes()
                with subprocess.Popen(cmd,stdin=subprocess.DEVNULL if payload is None else subprocess.PIPE,
                                      stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
                    timed_out=threading.Event()
                    def stop():
                        timed_out.set()
                        try:p.kill()
                        except OSError:pass
                    timer=threading.Timer(timeout,stop)
                    timer.daemon=True;timer.start()
                    sender=None;send_error=[]
                    if payload is not None:
                        def send():
                            try:p.stdin.write(payload);p.stdin.close()
                            except (OSError,ValueError) as e:send_error.append(e)
                        sender=threading.Thread(target=send,daemon=True);sender.start()
                    try:
                        raw=p.stdout.read(limit+1)
                        if len(raw)>limit:
                            p.kill()
                            raise FlasherError("SSH 分区读取长度异常")
                        rc=p.wait()
                        if sender is not None:sender.join(2)
                        require(not timed_out.is_set() and rc==0 and not send_error,
                                "SSH 读取失败，请检查授权登录和设备状态")
                        return raw
                    finally:
                        timer.cancel()
                        if p.poll() is None:p.kill()
            except (OSError,subprocess.SubprocessError) as e:
                raise FlasherError("SSH 连接或读取失败，请核对主机密钥和登录权限") from e

    def inspect(self):
        return parse_snapshot(self.call(META,65536),self.standard)

    def read(self,snapshot,role):
        require(snapshot.ready and role in ("bl2","fip","ubootenv","ubootenv2","bosa","ri","provisioning"),"不支持的分区")
        check="[ \"$(cat /proc/sys/kernel/random/boot_id)\" = '"+snapshot.boot+"' ] && "
        if role=="bl2":
            command=check+"[ \"$(cat /sys/class/mtd/mtd1/name)\" = bl2 ] && dd if=/dev/mtd1 bs=131072 count=1 2>/dev/null"
            n=131072
        else:
            row=snapshot.row(role);require(row is not None,"分区不存在")
            node=row[0];n=row[5]
            command=check+"[ \"$(cat /sys/class/ubi/"+node+"/name)\" = "+role+" ] && cat /dev/"+node
        raw=self.call(command,n)
        require(len(raw)==n,"分区读取长度不匹配："+role)
        return raw

    def current_bootloader(self,snapshot):
        check="[ \"$(cat /proc/sys/kernel/random/boot_id)\" = '"+snapshot.boot+"' ] && "
        value=self.call(check+"[ -r /proc/device-tree/chosen/u-boot,version ] && tr -d '\\000\\n\\r' < /proc/device-tree/chosen/u-boot,version",256)
        return text_field(value.decode("ascii"))

    def write_fip(self,snapshot,raw,records,*,official_fip_update=False):
        if official_fip_update:
            from existing_release import pair_matches,INCUMBENT_VERSION
            require(pair_matches(records,raw,snapshot),"当前运行引导组件不是已登记的精确组合")
            require(self.current_bootloader(snapshot)==INCUMBENT_VERSION,"当前启动引导与 FIP 备份不一致")
        else:
            require(snapshot.ready and (sha(raw),len(raw))==QUALIFIED_FIP_PIN,"未登记的引导更新组件")
            require(records["bl2"]["sha256"] in QUALIFIED_BL2,"当前预加载器尚未登记为兼容")
        require(all(re.fullmatch(r"[0-9a-f]{64}",records[k]["sha256"]) for k in ("bl2","fip","ubootenv","ubootenv2","bosa","ri")),"备份摘要异常")
        require(len(raw)<=snapshot.row("fip")[3]*LEB,"引导组件超过卷容量")
        # Every interpolated value is a fixed name, validated decimal,
        # exact SHA-256 or validated boot UUID. Browser cannot supply paths.
        checks=[
          '[ "$(id -u)" = 0 ]',
          '[ "$(cat /proc/sys/kernel/random/boot_id)" = "%s" ]'%snapshot.boot,
          '[ "$(cat /tmp/sysinfo/board_name)" = "%s" ]'%BOARD,
          '[ "$(tr "\\000" "\\n" < /proc/device-tree/compatible | head -n 1)" = "%s" ]'%BOARD,
          '[ "$(cat /sys/class/ubi/ubi0/mtd_num)" = 2 ]',
          '[ "$(cat /sys/class/ubi/ubi0/ro_mode)" = 0 ]',
          '[ "$(cat /sys/class/ubi/ubi0/eraseblock_size)" = 126976 ]',
          '[ -x /usr/sbin/ubiupdatevol ]',
          'command -v sha256sum >/dev/null',
        ]
        if official_fip_update:
            from existing_release import INCUMBENT_VERSION
            checks.append('[ "$(tr -d \'\\000\\n\\r\' < /proc/device-tree/chosen/u-boot,version)" = "%s" ]'%INCUMBENT_VERSION)
        for node,record in snapshot.mtd:
            name,size,erase,page,oob,offset,typ=record
            for attr,value in (("name",name),("size",size),("erasesize",erase),("writesize",page),("oobsize",oob),("type",typ)):
                checks.append('[ "$(cat /sys/class/mtd/%s/%s)" = "%s" ]'%(node,attr,value))
            if offset is not None:checks.append('[ "$(cat /sys/class/mtd/%s/offset)" = "%s" ]'%(node,offset))
        for node,name,typ,res,leb,n,corrupt,marker in snapshot.volumes:
            checks.append('[ "$(cat /sys/class/ubi/%s/name)" = "%s" ]'%(node,name))
            checks.append('[ "$(cat /sys/class/ubi/%s/type)" = "%s" ]'%(node,typ))
            for attr,value in (("corrupted",0),("upd_marker",0)):
                checks.append('[ "$(cat /sys/class/ubi/%s/%s)" = "%s" ]'%(node,attr,value))
            if name in records:
                for attr,value in (("reserved_ebs",res),("usable_eb_size",leb),("data_bytes",n)):
                    checks.append('[ "$(cat /sys/class/ubi/%s/%s)" = "%s" ]'%(node,attr,value))
                checks.append('[ "$(hash /dev/%s)" = "%s" ]'%(node,records[name]["sha256"]))
        checks.append('[ "$(hash /dev/mtd1)" = "%s" ]'%records["bl2"]["sha256"])
        if snapshot.row("provisioning") is not None:
            checks.append('[ "$(hash /dev/ubi0_127)" = "%s" ]'%sha(bytes([255])*(2*LEB)))
        target=sha(raw)
        command="set -eu\numask 077\nhash() { r=$(sha256sum \"$1\") || return 1; printf '%s' \"$r\" | cut -d' ' -f1; }\n"
        command+="""tmp=$(mktemp /tmp/graphite-fip.XXXXXX)
trap 'rm -f "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$tmp"
[ "$(wc -c < "$tmp")" -eq %d ]
[ "$(hash "$tmp")" = "%s" ]
"""%(len(raw),target)
        checks.append('set -- /sys/class/ubi/ubi0_*; [ "$#" -eq %d ]'%len(snapshot.volumes))
        command+="\n".join(checks)+"\n"
        command+="""/usr/sbin/ubiupdatevol /dev/ubi0_0 "$tmp" </dev/null >/dev/null
[ "$(cat /sys/class/ubi/ubi0_0/data_bytes)" -eq %d ]
[ "$(cat /sys/class/ubi/ubi0_0/corrupted)" = 0 ]
[ "$(cat /sys/class/ubi/ubi0_0/upd_marker)" = 0 ]
[ "$(hash /dev/ubi0_0)" = "%s" ]
sync
printf 'GRAPHITE_FIP_UPDATED\\n'
"""%(len(raw),target)
        reply=self.call(command,64,timeout=180,payload=raw)
        require(reply==b"GRAPHITE_FIP_UPDATED\n","引导更新响应未确认")
    def configuration(self,snapshot):
        require(snapshot.ready,"未确认设备布局")
        command="[ \"$(cat /proc/sys/kernel/random/boot_id)\" = '"+snapshot.boot+"' ] && sysupgrade -b -"
        raw=self.call(command,MAX_CONFIG,120)
        verify_config(raw)
        return raw

def verify_config(raw):
    import io
    require(0<len(raw)<=MAX_CONFIG,"系统配置备份大小异常")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            plain=stream.read(128*1024**2+1)
        require(len(plain)<=128*1024**2,"系统配置归档过大")
        with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as t:
            total=0;count=0;network=False
            for m in t:
                count+=1;total+=max(0,m.size)
                # No extraction. Check paths, bounded content and presence of
                # native network config; symlinks remain inert archived bytes.
                require(count<=8192 and total<=128*1024**2,"系统配置归档过大")
                require(not m.name.startswith("/") and ".." not in m.name.split("/"),"系统配置归档路径异常")
                canonical=m.name.lstrip("./")
                if canonical=="etc/ponwrt-calibration/install-proof-v2" or canonical.startswith("etc/ponwrt-calibration/.install-proof-v2."):
                    raise FlasherError("配置归档含交接验证数据，请先完成首次配置")
                if canonical=="etc/config/network" and m.isfile():
                    network=True
            require(network,"系统配置归档中缺少网络配置")
    except (tarfile.TarError,EOFError,OSError) as e:
        raise FlasherError("系统配置归档校验失败") from e

def fip_check(raw):
    require(56<=len(raw)<=1048576 and struct.unpack_from("<I",raw)[0]==FIP_MAGIC,"引导 FIP 格式无效")
    entries={};cursor=16
    end=None
    while cursor+40<=len(raw) and len(entries)<32:
        typ,offset,size,_=struct.unpack_from("<16sQQQ",raw,cursor);cursor+=40
        if not any(typ):
            require(size==0 and cursor<=offset<=len(raw) and all(x==255 for x in raw[offset:]),"FIP 终止边界无效")
            end=offset;break
        require(typ not in entries and size>0 and offset+size<=len(raw),"FIP 组件范围无效")
        entries[typ]=(offset,size)
    require(end is not None and BL31 in entries and BL33 in entries,"引导 FIP 缺少 BL31/U-Boot")
    previous=cursor
    for offset,size in sorted(entries.values()):
        require(offset>=previous and offset+size<=end,"FIP 组件重叠或越界")
        previous=offset+size
    return entries

def fdt_tree(raw):
    """Strict bounded native FDT (FIT is a flattened device tree)."""
    require(len(raw)>=40,"FIT/FDT 头部无效")
    magic,total,st,strings,resv,ver,last,_,ns,nn=struct.unpack_from(">10I",raw)
    require(magic==0xd00dfeed and 40<=total<=len(raw) and ver>=17 and last<=17 and
            40<=st<=total-nn and 40<=strings<=total-ns and st%4==0 and
            (st+nn<=strings or strings+ns<=st) and 40<=resv<total,"FIT/FDT 边界无效")
    nodes={};stack=[];pos=st;limit=st+nn;ended=False
    def align(x):return (x+3)&~3
    def cstring(off,end):
        n=raw.find(b"\0",off,end)
        require(off<end and n>=off,"FIT/FDT 字符串无效")
        try:return raw[off:n].decode("ascii"),n+1
        except UnicodeError as e:raise FlasherError("FIT/FDT 字符串无效") from e
    while pos+4<=limit:
        token=struct.unpack_from(">I",raw,pos)[0];pos+=4
        if token==1:
            name,pos=cstring(pos,limit);pos=align(pos)
            require(len(stack)<32 and len(nodes)<4096 and "/" not in name,"FIT/FDT 节点异常")
            path=("/" if not stack else stack[-1].rstrip("/")+"/"+name)
            require(path not in nodes and (stack or name==""),"FIT/FDT 节点重复")
            stack.append(path);nodes[path]={}
        elif token==2:
            require(stack,"FIT/FDT 节点不完整");stack.pop()
        elif token==3:
            require(stack and pos+8<=limit,"FIT/FDT 属性异常")
            n,off=struct.unpack_from(">II",raw,pos);pos+=8
            require(off<ns and pos+n<=limit,"FIT/FDT 属性越界")
            name,_=cstring(strings+off,strings+ns)
            require(name not in nodes[stack[-1]],"FIT/FDT 属性重复")
            nodes[stack[-1]][name]=raw[pos:pos+n];pos=align(pos+n)
        elif token==4:
            continue
        elif token==9:
            require(not stack,"FIT/FDT 节点未闭合");ended=True;break
        else:
            raise FlasherError("FIT/FDT 标记无效")
    require(ended and "/" in nodes,"FIT/FDT 结构不完整")
    return nodes,total

def fit_check(raw):
    require(0<len(raw)<=MAX_FIT,"系统 FIT 大小异常")
    nodes,total=fdt_tree(raw)
    def field(props,k):
        value=props.get(k,b"")
        require(value.endswith(b"\0") and b"\0" not in value[:-1],"FIT 配置属性无效")
        return value[:-1].decode("ascii")
    default=field(nodes.get("/configurations",{}),"default")
    config=nodes.get("/configurations/"+default,{})
    require(field(config,"description")=="OpenWrt nokia_xg-040g-md-ubi","FIT 不是标准 MD 配置")
    dt=nodes.get("/images/"+field(config,"fdt"),{})
    require(field(dt,"type")=="flat_dt" and field(dt,"compression")=="none","FIT 设备树格式异常")
    if "data" in dt:
        data=dt["data"]
    else:
        def number(k):
            value=dt.get(k,b"")
            require(len(value)==4,"FIT 外部数据长度异常")
            return struct.unpack(">I",value)[0]
        n=number("data-size")
        off=number("data-position") if "data-position" in dt else ((total+3)&~3)+number("data-offset")
        require(off>=total and n>0 and off+n<=len(raw),"FIT 外部数据越界")
        data=raw[off:off+n]
    tree,_=fdt_tree(data)
    root=tree["/"]
    require(root.get("compatible",b"").split(b"\0")[0]==BOARD.encode() and
            root.get("ponwrt,variant",b"standard\0")==b"standard\0","FIT 设备树与标准 MD 不匹配")
    kernel=nodes.get("/images/"+field(config,"kernel"),{})
    require(field(kernel,"type")=="kernel","FIT 内核缺失")
    loadables=config.get("loadables",b"").split(b"\0")
    require(any(nodes.get("/images/"+x.decode("ascii"),{}).get("type")==b"filesystem\0" for x in loadables if x),"FIT 根文件系统缺失")
    return True

def signed_assets(bundle,key,*,fip_only=False):
    require(bundle and key,"请加载可信签名的 Graphite 发布包")
    root,raw,sig,_=bundle
    catalog=verify_release(raw,sig,key)
    result={}
    for kind in (("fip",) if fip_only else ("fip","sysupgrade-itb")):
        rows=[a for a in catalog["assets"] if a["kind"]==kind and a["match"]==MATCH]
        require(len(rows)==1,"缺少标准 MD 的唯一签名组件："+kind)
        a=rows[0];p=verify_asset(a,root/a["filename"])
        require(a["size"]<= (1048576 if kind=="fip" else MAX_FIT),"签名组件大小异常")
        rawfile=p.read_bytes()
        require(len(rawfile)==a["size"] and sha(rawfile)==a["sha256"],"组件在校验后改变")
        (fip_check if kind=="fip" else fit_check)(rawfile)
        result[kind]=(a,p)
    return catalog["release"],result

@dataclass(frozen=True)
class Capture:
    folder: Path
    connection: str
    snapshot: Snapshot
    manifest_hash: str
    fip_hash: str

def save_file(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    require(digest_file(path)==sha(raw),"本地落盘校验失败")

def capture(transport,snapshot,dest,connection,progress=None):
    require(snapshot.ready,"该布局仅支持识别，请使用对应恢复流程")
    current=transport.inspect()
    require(current.ready and current.immutable()==snapshot.immutable(),"设备或分区布局已改变，请重新识别")
    parent=Path(dest).expanduser()
    require(not parent.is_symlink(),"请选择本地备份目录")
    parent.mkdir(parents=True,exist_ok=True)
    out=parent/("Graphite-existing-"+time.strftime("%Y%m%d-%H%M%S")+"-"+secrets.token_hex(4))
    out.mkdir(mode=0o700)
    records=[]
    for role in ("bl2","fip","ubootenv","ubootenv2","bosa","ri"):
        first=transport.read(snapshot,role)
        second=transport.read(snapshot,role)
        require(first==second,"两次分区读取不一致："+role)
        filename=role+".bin"
        save_file(out/filename,first)
        records.append({"name":role,"filename":filename,"bytes":len(first),"sha256":sha(first)})
        if progress:progress(role,len(first),len(first))
    conf=transport.configuration(snapshot)
    verify_config(conf)
    save_file(out/"sysupgrade-config.tar.gz",conf)
    records.append({"name":"config","filename":"sysupgrade-config.tar.gz","bytes":len(conf),"sha256":sha(conf)})
    after=transport.inspect()
    require(after.ready and after.immutable()==snapshot.immutable(),"采集期间设备或布局已改变")
    manifest={"schema":"graphite-existing-openwrt-backup-v1","source":"authenticated-current-openwrt-session",
              "board":BOARD,"match":MATCH,"files":records,"original_factory_provenance":False,
              "automatic_restore":False,"atomic_rollback":False,"physical_nand_backup":False,
              "verification":"fixed-volumes-double-read-and-local-readback"}
    raw=json.dumps(manifest,ensure_ascii=False,indent=2).encode()
    save_file(out/"manifest.json",raw)
    return Capture(out,connection,snapshot,sha(raw),next(r["sha256"] for r in records if r["name"]=="fip"))

def verify_capture(c,connection):
    require(type(c) is Capture and c.connection==connection,"请在当前连接重新备份")
    require(digest_file(c.folder/"manifest.json")==c.manifest_hash,"备份清单已改变")
    m=json.loads((c.folder/"manifest.json").read_bytes())
    require(m["schema"]=="graphite-existing-openwrt-backup-v1" and m["original_factory_provenance"] is False,"备份类型异常")
    for r in m["files"]:
        p=c.folder/r["filename"]
        require(not p.is_symlink() and p.is_file() and p.stat().st_size==r["bytes"] and digest_file(p)==r["sha256"],"备份文件已改变："+r["name"])
    return m

def provisioning_state(transport,snapshot):
    row=snapshot.row("provisioning")
    if row is None:return "absent"
    if not snapshot.ready or row[0]!="ubi0_127" or row[2:]!=("dynamic",2,LEB,2*LEB,0,0):
        return "unavailable"
    try:
        first=transport.read(snapshot,"provisioning");second=transport.read(snapshot,"provisioning")
    except (FlasherError,OSError,ValueError,KeyError):
        return "unavailable"
    if len(first)!=2*LEB or first!=second:return "blocked"
    if first==bytes([255])*(2*LEB):return "empty"
    if first.startswith(b"GRAPHITE-MD-HANDOFF-V2"+bytes([10])):return "pending"
    return "blocked"

def provisioning_clear(state):
    return state in ("absent","empty")

def recovery_provisioning_clear(device):
    state=device.get("layout",{}).get("provisioning_state")
    # Older explicitly volatile recovery lacks this field. A durable build
    # must report its actual state: absence/malformed are not a safe value.
    if state is None:return device.get("capabilities",{}).get("first_install_handoff")!="durable-v2"
    return state in ("absent","empty")

def stage(transport,c,connection,bundle,key,allow_update=False,*,official_fip_update=False):
    if official_fip_update:
        from existing_release import validate_catalog
        validate_catalog(bundle,key)
    verify_capture(c,connection)
    current=transport.inspect()
    require(current.ready and current.immutable()==c.snapshot.immutable(),"设备或布局已改变，请重新备份")
    # Re-read protected volumes and installed FIP after backup, before staging.
    m=verify_capture(c,connection)
    for r in m["files"]:
        if r["name"] in ("fip","bosa","ri","bl2"):
            require(sha(transport.read(current,r["name"]))==r["sha256"],"当前分区已改变："+r["name"])
    release,assets=signed_assets(bundle,key,fip_only=official_fip_update)
    folder=c.folder/("candidate-"+secrets.token_hex(4))
    folder.mkdir(mode=0o700)
    for kind,(a,p) in assets.items():
        raw=p.read_bytes();require(sha(raw)==a["sha256"],"签名组件已改变")
        save_file(folder/p.name,raw)
    save_file(folder/"release.json",bundle[1])
    save_file(folder/"release.sig",bundle[2])
    matches=c.fip_hash==assets["fip"][0]["sha256"]
    provision=provisioning_state(transport,current)
    blocked=not provisioning_clear(provision)
    records={r["name"]:r for r in m["files"]}
    if official_fip_update:
        from existing_release import pair_matches,INCUMBENT_VERSION
        try:
            qualified=(allow_update is True and not matches and not blocked and
                hasattr(transport,"write_fip") and hasattr(transport,"current_bootloader") and
                pair_matches(records,(folder/assets["fip"][0]["filename"]).read_bytes(),current) and
                transport.current_bootloader(current)==INCUMBENT_VERSION)
        except (FlasherError,OSError,ValueError,UnicodeError):
            qualified=False
    else:
        qualified=(allow_update is True and not matches and not blocked and
            (assets["fip"][0]["sha256"],assets["fip"][0]["size"])==QUALIFIED_FIP_PIN and
            records["bl2"]["sha256"] in QUALIFIED_BL2 and hasattr(transport,"write_fip"))
    if qualified:
        try:fip_check((c.folder/"fip.bin").read_bytes())
        except FlasherError:qualified=False
    summary={"release":release,"folder":str(folder),"bootloader_matches":matches,
             "fip":assets["fip"][0]["filename"],"firmware":assets["sysupgrade-itb"][0]["filename"] if "sysupgrade-itb" in assets else None,
             "mode":"provisioning-blocked" if blocked else ("recovery-required" if matches else (("release-fip-update" if official_fip_update else "lab-fip-update") if qualified else "staged-only")),
             "provisioning_blocked":blocked,
             "writes_performed":False,"execution_available":qualified,
             "message":("首次配置交接尚未完成。请先完成向导，再更新引导及系统。" if provision=="pending" else
                        "交接分区含未知数据或无法核对。请先人工检查，不更新引导及系统。" if blocked else
                        ("当前引导已与目标一致，无需重复更新。" if official_fip_update else
                        "当前引导与签名 Graphite U-Boot 一致。进入恢复模式后重新备份并安装。")
                        if matches else ("已核对正式引导更新组合。确认已完成备份且准备恢复方式后，可更新 FIP。" if official_fip_update else
                        "已核对受限引导更新候选。确认串口救援与安全启动条件后，可执行实验更新。")
                        if qualified else "签名组件与备份已就绪。当前引导更新尚需实机验证，请使用已验证的专用恢复流程。")}
    save_file(folder/"plan.json",json.dumps(summary,ensure_ascii=False,indent=2).encode())
    return summary

def execute_fip_update(transport,c,connection,bundle,key,staged,confirmation,rescue,secure,*,official_fip_update=False):
    """One-shot exact FIP-only update; raw stock and older lab gates unaffected."""
    if official_fip_update:
        from existing_release import validate_catalog,CONFIRMATION,INCUMBENT_VERSION,pair_matches,FIP_PIN
        validate_catalog(bundle,key)
        require(confirmation==CONFIRMATION and rescue is True,"请确认仅更新引导及已准备恢复方式")
        mode="release-fip-update"
    else:
        require(confirmation==UPDATE_CONFIRMATION and rescue is True and secure is True,
                "请确认引导更新、独立救援及 SECURE_AREA=0")
        mode="lab-fip-update"
    require(isinstance(staged,dict) and staged.get("execution_available") is True and
            staged.get("mode")==mode and staged.get("bootloader_matches") is False,
            "请重新完成引导更新预检")
    m=verify_capture(c,connection);records={r["name"]:r for r in m["files"]}
    if not official_fip_update:
        require(records["bl2"]["sha256"] in QUALIFIED_BL2,"当前预加载器尚未登记为兼容")
    current=transport.inspect()
    require(current.ready and current.immutable()==c.snapshot.immutable(),"设备或布局已改变")
    require(provisioning_clear(provisioning_state(transport,current)),"交接分区尚未清空，请先完成首次配置")
    if official_fip_update:
        require(transport.current_bootloader(current)==INCUMBENT_VERSION,"当前启动引导与 FIP 备份不一致")
    for role in ("bl2","fip","ubootenv","ubootenv2","bosa","ri"):
        require(sha(transport.read(current,role))==records[role]["sha256"],"当前分区已改变："+role)
    fip_check((c.folder/"fip.bin").read_bytes())
    release,assets=signed_assets(bundle,key,fip_only=official_fip_update);a,_=assets["fip"]
    target_pin=FIP_PIN if official_fip_update else QUALIFIED_FIP_PIN
    require((a["sha256"],a["size"])==target_pin and release==staged.get("release"),"未登记的引导更新组件")
    folder=Path(staged["folder"])
    require(folder.parent==c.folder and folder.is_dir() and not folder.is_symlink(),"候选目录已改变")
    for kind,(asset,_) in assets.items():
        verify_asset(asset,folder/asset["filename"])
    raw=(folder/a["filename"]).read_bytes()
    require((sha(raw),len(raw))==target_pin,"引导组件已改变")
    if official_fip_update:
        require(pair_matches(records,raw,current),"当前引导与预加载器组合未登记")
    fip_check(raw)
    require(c.fip_hash!=a["sha256"],"当前 Graphite U-Boot 已匹配")
    journal=c.folder/"fip-update-attempt.json"
    require(not journal.exists() and not journal.is_symlink(),"此备份已有引导更新记录；请先检查设备状态")
    def record(status):
        value=json.dumps({"state":status,"target_sha256":a["sha256"],"operation":"fip-only",
                          "previous_sha256":c.fip_hash,"time":time.time()},indent=2).encode()
        if not journal.exists():save_file(journal,value)
        else:
            tmp=journal.with_suffix(".tmp")
            save_file(tmp,value);os.replace(tmp,journal)
    record("started-no-auto-retry")
    try:
        if official_fip_update:
            transport.write_fip(current,raw,records,official_fip_update=True)
        else:
            transport.write_fip(current,raw,records)
        after=transport.inspect()
        require(after.ready and after.system==current.system and after.boot==current.boot and after.mtd==current.mtd,
                "引导更新后设备或布局异常")
        require(provisioning_clear(provisioning_state(transport,after)),"交接分区内容发生变化")
        before_other=tuple(r for r in current.volumes if r[1]!="fip")
        after_other=tuple(r for r in after.volumes if r[1]!="fip")
        require(before_other==after_other and after.row("fip")[5]==len(raw),"引导更新后卷布局异常")
        for role in ("bl2","ubootenv","ubootenv2","bosa","ri"):
            require(sha(transport.read(after,role))==records[role]["sha256"],"其它分区回读不一致："+role)
        first=transport.read(after,"fip");second=transport.read(after,"fip")
        require(first==second and first==raw,"新引导独立回读不匹配")
        record("completed-readback-verified")
    except BaseException as e:
        try:record("uncertain-no-auto-retry")
        except (OSError,FlasherError):pass
        raise UpdateUncertain("引导更新结果待确认。请保持供电，检查串口与当前设备状态，不要重复写入。") from e
    return {**staged,"bootloader_matches":True,"execution_available":False,"writes_performed":True,
            "mode":"recovery-required","update_state":"complete",
            "message":("Graphite U-Boot 已更新并通过回读校验。请自行重启光猫，即可继续使用现有系统。" if official_fip_update else
            "Graphite U-Boot 已写入并独立回读校验，校准、身份与其他分区保持一致。请进入恢复模式继续安装系统。")}

def check_recovery_fip(recovery,device,bundle,key):
    """Read before the v1 full backup; legacy read invalidates old receipts."""
    if not bundle or not key or device.get("protocol")!="graphite-v1":
        return {"ready":False,"message":"安装 Graphite U-Boot 后再继续系统安装"}
    if not recovery_provisioning_clear(device):
        return {"ready":False,"message":"交接分区尚未完成验证；请先完成首次配置或人工检查"}
    try:
        release,assets=signed_assets(bundle,key)
        a,_=assets["fip"]
        # Only the exact standard MD layout is qualified, never auto-select
        # a physically ambiguous variant for writing.
        expect=select_asset(bundle[3],device,"fip","standard")
        require(expect==a,"签名引导与设备布局不匹配")
        legacy=recovery.inspect_legacy()
        require(all(legacy[k]==device[k] for k in ("model","version","flash_bytes")),"恢复设备已改变")
        entries=[t for t in legacy["storage"] if t["kind"]=="ubi" and t["name"]=="fip" and t["size"]==a["size"]]
        require(len(entries)==1,"当前引导卷与签名组件不同")
        with tempfile.TemporaryDirectory(prefix="graphite-fip-review-") as d:
            path=Path(d)/"fip.bin"
            recovery.backup_target(entries[0],path)
            require(digest_file(path)==a["sha256"],"当前引导需要更新")
            fip_check(path.read_bytes())
        require(recovery.inspect()==device,"恢复设备布局已改变")
        return {"ready":True,"message":"当前 Graphite U-Boot 已核对","release":release,
                "sha256":a["sha256"],"session":device["v1"]}
    except (FlasherError,OSError,ValueError,KeyError,TypeError,AttributeError):
        return {"ready":False,"message":"请先安装与签名发布包匹配的 Graphite U-Boot，再继续系统安装"}

