"""One-shot standard MD installed-system FIP update, never raw stock/BL2."""
import argparse,json,secrets,sys
from pathlib import Path
from flasher import FlasherError
from existing_openwrt import SSH,capture,stage,execute_fip_update
from existing_release import validate_catalog,CONFIRMATION
from release_manifest import verify_release,MAX_MANIFEST

def load_bundle(folder,public_key):
    p=Path(folder).resolve(strict=True)
    files=(p/"release.json",p/"release.sig")
    if any(x.is_symlink() or not x.is_file() for x in files):
        raise FlasherError("选择本地签名发行目录")
    if files[0].stat().st_size>MAX_MANIFEST or files[1].stat().st_size!=64:
        raise FlasherError("签名发行文件大小异常")
    k=Path(public_key).resolve(strict=True)
    if k.stat().st_size!=32:raise FlasherError("需要独立可信的原始32字节 Ed25519 公钥")
    key=k.read_bytes()
    raw,sig=(x.read_bytes() for x in files)
    c=verify_release(raw,sig,key)
    bundle=(p,raw,sig,c)
    validate_catalog(bundle,key)
    return bundle,key

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--address",required=True)
    p.add_argument("--pinned-hosts",type=Path,required=True,help="已独立核对的单行目标 SSH 主机公钥")
    p.add_argument("--identity",type=Path,required=True,help="已授权登录的本机 SSH 私钥")
    p.add_argument("--backup-dir",type=Path,required=True)
    p.add_argument("--release-dir",type=Path,required=True)
    p.add_argument("--trusted-public-key",type=Path,required=True)
    p.add_argument("--confirm-standard-md",action="store_true",help="实际设备为标准版 Nokia XG-040G-MD")
    p.add_argument("--execute",action="store_true",help="备份与验证完成后交互确认一次写入")
    a=p.parse_args()
    try:
        if not a.confirm_standard_md:raise FlasherError("请先核对实际标准版 Nokia XG-040G-MD")
        bundle,key=load_bundle(a.release_dir,a.trusted_public_key)
        t=SSH(a.address,a.pinned_hosts,a.identity,False,True,official_fip_update=True)
        snap=t.inspect()
        if not snap.ready:raise FlasherError(snap.reason)
        connection=secrets.token_hex(16)
        print("已识别标准 MD UBI 布局，开始私有备份。",flush=True)
        c=capture(t,snap,a.backup_dir,connection,lambda n,d,total:print(n,"已独立双读",d,"bytes",flush=True))
        result=stage(t,c,connection,bundle,key,allow_update=True,official_fip_update=True)
        print("备份目录:",c.folder)
        print(result["message"])
        if not a.execute:
            print("预检结束，未写入。")
            return 0
        if result["bootloader_matches"] and not result["provisioning_blocked"]:
            print("已是本次目标 Graphite U-Boot，未重复写入。")
            return 0
        if not result["execution_available"]:raise FlasherError("当前精确引导组合未登记；仅保留备份及候选文件")
        print("此次仅更新静态 FIP 卷，不改 BL2、校准、身份或系统；当前已完成备份。")
        recovery=input("确认设备供电稳定、备份已保存且具备恢复方式，输入 READY: ")
        if recovery!="READY":raise FlasherError("用户取消写入")
        confirm=input("确认更新 Graphite U-Boot 1.0.0，输入 "+CONFIRMATION+": ")
        if confirm!=CONFIRMATION:raise FlasherError("用户取消写入")
        result=execute_fip_update(t,c,connection,bundle,key,result,confirm,True,None,official_fip_update=True)
        print(result["message"])
        print("已写后回读及同步。请自行重启，确认启动引导版本；助手没有自动重启。")
        return 0
    except (FlasherError,OSError,ValueError,UnicodeError) as e:
        print(str(e),file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())
